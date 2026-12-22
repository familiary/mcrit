"""POST /query/pichashes/summary counts families and samples for many pichashes at once, and has
to agree with GET /query/pichash/{pichash}/summary on both storages (mcritweb#450).
"""

import logging
import os
import unittest
from copy import deepcopy
from unittest.mock import MagicMock, patch

import falcon.testing
import pytest
from smda.common.SmdaReport import SmdaReport

from mcrit.client.McritClient import McritClient
from mcrit.config.McritConfig import McritConfig
from mcrit.config.QueueConfig import QueueConfig
from mcrit.config.StorageConfig import StorageConfig
from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.queue.QueueFactory import QueueFactory
from mcrit.server.application_routes import get_app
from mcrit.server.QueryResource import QueryResource
from mcrit.storage.FunctionEntry import FunctionEntry
from mcrit.storage.StorageFactory import StorageFactory

from .context import config, getTestMongoServerAndPort

logging.disable(logging.CRITICAL)

# the top bit set and all bits set, where a signed 64 bit field would wrap; 0x4d2 needs padding
SHARED = 0xFFFFFFFFFFFFFFFF
HIGH = 0x8000000000000001
SMALL = 0x4D2
UNKNOWN = 0x1234567890ABCDEF


def key(pichash):
    return f"{pichash:016x}"


class PicHashCountsTest(unittest.TestCase):
    def _mcritConfig(self):
        return deepcopy(config)

    def setUp(self):
        with patch("mcrit.server.application_routes.create_index", return_value=MinHashIndex(self._mcritConfig())) as create_index:
            app = get_app()
        self.index = create_index.return_value
        self.api = falcon.testing.TestClient(app)
        self.storage = self.index.getStorage()
        self.storage.clearStorage()
        report = SmdaReport.fromFile(os.path.join(os.path.dirname(os.path.abspath(__file__)), "example_report.smda"))
        # family_a has two samples, family_b one; SHARED is in all three, HIGH twice in one sample
        self._addSample(report, "a", "family_a", [SHARED, HIGH, HIGH])
        self._addSample(report, "b", "family_a", [SHARED, SMALL])
        self._addSample(report, "c", "family_b", [SHARED, 0])

    def _addSample(self, report, name, family, pichashes):
        copied = deepcopy(report)
        copied.sha256 = name * 64
        copied.family = family
        copied.xcfg = {}
        sample = self.storage.addSmdaReport(copied)
        template = next(iter(report.getFunctions()))
        for pichash in pichashes:
            function_entry = FunctionEntry(sample, template, 0)
            function_entry.pichash = pichash
            self.assertIsNotNone(self.storage.importFunctionEntry(function_entry))

    def _post(self, body):
        return self.api.simulate_post("/query/pichashes/summary", body=body)

    def test_counts_distinct_families_and_samples(self):
        response = self._post(",".join(key(h) for h in (SHARED, HIGH, SMALL, UNKNOWN, 0)))
        self.assertEqual(200, response.status_code)
        self.assertEqual(
            {
                key(SHARED): {"families": 2, "samples": 3},
                key(HIGH): {"families": 1, "samples": 1},
                key(SMALL): {"families": 1, "samples": 1},
                key(UNKNOWN): {"families": 0, "samples": 0},
                key(0): {"families": 0, "samples": 0},
            },
            response.json["data"],
        )

    def test_agrees_with_the_single_pichash_summary(self):
        hashes = (SHARED, HIGH, SMALL, UNKNOWN, 0)
        batch = self._post(",".join(key(h) for h in hashes)).json["data"]
        for pichash in hashes:
            single = self.api.simulate_get(f"/query/pichash/{key(pichash)}/summary").json["data"]
            self.assertEqual({"families": single["families"], "samples": single["samples"]}, batch[key(pichash)], key(pichash))

    def test_the_match_count_cutoff_does_not_apply(self):
        with patch.object(self.index.config.MINHASH_CONFIG, "MINHASH_PICHASH_MAX_MATCHES", 1):
            self.assertEqual({"families": 2, "samples": 3}, self._post(key(SHARED)).json["data"][key(SHARED)])

    def test_duplicates_and_spelling_collapse_into_one_key(self):
        response = self._post(f" {key(SHARED).upper()}, {key(SHARED)}\n,{key(SHARED)}\n")
        self.assertEqual({key(SHARED): {"families": 2, "samples": 3}}, response.json["data"])

    def test_malformed_bodies_answer_400(self):
        for body in ("", "4d2", key(SMALL) + "0", key(SMALL) + ",", "0x" + key(SMALL)[2:], f"{key(SMALL)} {key(HIGH)}", "[1234]"):
            response = self._post(body)
            self.assertEqual(400, response.status_code, repr(body))
            self.assertIn("16 hex digits", response.json["data"]["message"])

    def test_the_batch_is_capped_as_sent(self):
        limit = QueryResource.MAX_PICHASHES
        self.assertEqual(200, self._post(",".join(key(h) for h in range(limit))).status_code)
        response = self._post(",".join([key(SMALL)] * (limit + 1)))
        self.assertEqual(400, response.status_code)
        self.assertEqual(f"At most {limit} pichashes per request.", response.json["data"]["message"])

    def test_needs_the_api_token_where_one_is_set(self):
        with patch("mcrit.config.McritConfig.McritConfig.AUTH_TOKEN", "secret"):
            self.assertEqual(401, self._post(key(SMALL)).status_code)
            response = self.api.simulate_post("/query/pichashes/summary", body=key(SMALL), headers={"apitoken": "secret"})
            self.assertEqual(200, response.status_code)


@pytest.mark.mongo
class MongoPicHashCountsTest(PicHashCountsTest):
    def _mcritConfig(self):
        # a config of its own: a copy of the shared one still shares the STORAGE_CONFIG of the class
        server, port = getTestMongoServerAndPort()
        mongo_config = McritConfig()
        mongo_config.STORAGE_CONFIG = StorageConfig(
            STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MONGODB, STORAGE_SERVER=server, STORAGE_PORT=port, STORAGE_MONGODB_DBNAME="test_pichash_counts_mcrit"
        )
        mongo_config.QUEUE_CONFIG = QueueConfig(QUEUE_METHOD=QueueFactory.QUEUE_METHOD_FAKE)
        return mongo_config

    def test_both_spellings_of_an_unpadded_instance_count_once(self):
        db = self.storage._getDb()
        holder = db.functions.find_one({"_pichash": "0x%016x" % SMALL}, {"_id": 0})
        db.functions.insert_one(dict(holder, function_id=1000, sample_id=1000, _pichash=hex(SMALL)))
        with patch.object(self.storage, "_pichash_padded", False):
            self.assertEqual({SMALL: {"families": 1, "samples": 2}}, self.storage.getPicHashCounts([SMALL]))


def _answer(data):
    response = MagicMock(status_code=200)
    response.json.return_value = {"status": "successful", "data": data}
    return response


class ClientPicHashCountsTest(unittest.TestCase):
    def test_sends_hex_in_chunks_and_answers_integer_keys(self):
        hashes = [SHARED] + list(range(McritClient.MAX_PICHASHES_PER_REQUEST)) + [SHARED]
        count = {"families": 1, "samples": 2}

        def post(url, data, **kwargs):
            return _answer({pichash: count for pichash in data.split(",")})

        with patch("mcrit.client.McritClient.requests.Session.post", side_effect=post) as posted:
            result = McritClient("http://mcrit.test").getPicHashCounts(hashes)
        self.assertEqual(2, posted.call_count)
        self.assertEqual("http://mcrit.test/query/pichashes/summary", posted.call_args_list[0].args[0])
        self.assertTrue(posted.call_args_list[0].kwargs["data"].startswith("ffffffffffffffff,0000000000000000,"))
        assert result is not None
        self.assertEqual(set(hashes), set(result))
        self.assertEqual(count, result[SHARED])

    def test_nothing_to_ask_sends_nothing(self):
        with patch("mcrit.client.McritClient.requests.Session.post") as posted:
            self.assertEqual({}, McritClient("http://mcrit.test").getPicHashCounts([]))
        posted.assert_not_called()

    def test_a_failed_request_answers_none(self):
        response = MagicMock(status_code=400)
        response.json.return_value = {"status": "failed", "data": {"message": "no"}}
        with patch("mcrit.client.McritClient.requests.Session.post", return_value=response):
            self.assertIsNone(McritClient("http://mcrit.test").getPicHashCounts([SMALL]))


if __name__ == "__main__":
    unittest.main()
