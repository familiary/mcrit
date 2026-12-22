"""POST /query/function has to say what is wrong with a function it cannot match, not answer a 500."""

import copy
import json
import os
import unittest
from unittest.mock import patch

import falcon
import falcon.testing

from mcrit.config.McritConfig import McritConfig
from mcrit.config.QueueConfig import QueueConfig
from mcrit.config.StorageConfig import StorageConfig
from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.queue.QueueFactory import QueueFactory
from mcrit.server.application_routes import get_app
from mcrit.storage.StorageFactory import StorageFactory

REPORT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "example_report.smda")


class FunctionQueryErrorsTest(unittest.TestCase):
    def setUp(self):
        config = McritConfig()
        config.STORAGE_CONFIG = StorageConfig(STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MEMORY)
        config.QUEUE_CONFIG = QueueConfig(QUEUE_METHOD=QueueFactory.QUEUE_METHOD_FAKE)
        with patch("mcrit.server.application_routes.create_index", return_value=MinHashIndex(config)):
            self.client = falcon.testing.TestClient(get_app())
        with open(REPORT) as handle:
            self.report = json.load(handle)
        by_size = sorted(self.report["xcfg"], key=lambda offset: sum(map(len, self.report["xcfg"][offset]["blocks"].values())))
        self.smallest, self.largest = by_size[0], by_size[-1]

    def _query(self, *offsets):
        report = copy.deepcopy(self.report)
        report["xcfg"] = {offset: self.report["xcfg"][offset] for offset in offsets}
        return self.client.simulate_post("/query/function", json=report)

    def _assertRefused(self, response, reason):
        self.assertEqual(falcon.HTTP_400, response.status)
        self.assertEqual("failed", response.json["status"])
        self.assertIn(reason, response.json["data"]["message"])

    def test_a_function_too_small_for_a_minhash_is_refused(self):
        self._assertRefused(self._query(self.smallest), "too small")

    def test_a_report_without_exactly_one_function_is_refused(self):
        self._assertRefused(self._query(), "exactly one function")
        self._assertRefused(self._query(self.smallest, self.largest), "exactly one function")

    def test_a_function_that_can_be_matched_still_is(self):
        response = self._query(self.largest)
        self.assertEqual(falcon.HTTP_200, response.status)
        self.assertEqual("successful", response.json["status"])


if __name__ == "__main__":
    unittest.main()
