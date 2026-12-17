"""jsonify answers what bson.json_util.dumps answered, byte for byte, without its copy of the payload (#328)."""

import datetime
import math
import re
import unittest
import uuid
from collections import Counter, OrderedDict
from types import MappingProxyType
from unittest import mock

import bson
import numpy as np
from bson import json_util
from bson.binary import Binary
from bson.decimal128 import Decimal128
from bson.int64 import Int64
from bson.max_key import MaxKey
from bson.min_key import MinKey
from bson.objectid import ObjectId
from bson.regex import Regex
from bson.son import SON
from bson.timestamp import Timestamp

from mcrit.server import utils
from mcrit.server.utils import jsonify


def before(content) -> bytes:
    """What jsonify returned before: json_util.dumps for every response."""
    return json_util.dumps(content).encode("utf-8")


def jobDocument():
    """A job document as MongoQueue stores it and pymongo hands it back: ObjectIds, naive datetimes."""
    document = {
        "_id": ObjectId("65f0c0ffee0000000000abcd"),
        "number": 17,
        "payload": {"method": "getMatchesForSample", "params": '{"0": 3}', "descriptor": "getMatchesForSample(3)"},
        "created_at": datetime.datetime(2026, 12, 1, 9, 30, 15, 123456),
        "started_at": datetime.datetime(2026, 12, 1, 9, 30, 16),
        "finished_at": None,
        "locked_by": "worker-1",
        "locked_at": datetime.datetime(1969, 7, 20, 20, 17, 40),
        "result": ObjectId("65f0c0ffee0000000000dcba"),
        "required_by": [],
        "unfinished_dependencies": [],
        "attempts_left": 3,
        "progress": 0.25,
        "heartbeats": {"worker-1": datetime.datetime(2026, 12, 1, 9, 31)},
        "terminated": False,
    }
    # through BSON and back, so the values are the types pymongo decodes them to
    return bson.decode(bson.encode(document))


class JsonifyTest(unittest.TestCase):
    def assertSameAsBefore(self, content, message=None):
        self.assertEqual(before(content), jsonify(content), message)

    def testPlainPayloads(self):
        payloads = [
            None,
            True,
            0,
            -(2**63),
            2**80,
            1.5,
            -0.0,
            1e300,
            "",
            "plain",
            'ünïcödé ☃ \U0001f600 "quoted" \\ \n\t\x00',
            [],
            {},
            {"status": "successful", "data": {"message": "Welcome to MCRIT"}},
            {1: "int key", 2.5: "float key", False: "bool key", None: "none key"},
        ]
        for payload in payloads:
            self.assertSameAsBefore(payload, repr(payload))

    def testNestedTuples(self):
        # the shape of /query/pichash and of match lists: tuples in lists in dicts
        pichash_matches = [(family_id, sample_id, function_id) for family_id, sample_id, function_id in zip(range(50), range(100, 150), range(1000, 1050))]
        payload = {"status": "successful", "data": {"pichash": 0x1234, "matches": pichash_matches, "nested": ((1, (2, (3, ()))), [(), [()]])}}
        self.assertSameAsBefore(payload)

    def testBsonValues(self):
        payloads = {
            "objectid": ObjectId("65f0c0ffee0000000000abcd"),
            "naive datetime": datetime.datetime(2026, 12, 16, 8, 0, 0, 999999),
            "datetime without milliseconds": datetime.datetime(2026, 12, 16, 8, 0, 0),
            "aware datetime": datetime.datetime(2026, 12, 16, 8, 0, 0, 1000, tzinfo=datetime.timezone(datetime.timedelta(hours=2))),
            "utc datetime": datetime.datetime(2026, 12, 16, 8, 0, tzinfo=datetime.UTC),
            "pre-epoch datetime": datetime.datetime(1960, 1, 1, 0, 0, 0, 500000),
            "bytes": b"\x00\x01binary\xff",
            "empty bytes": b"",
            "binary": Binary(b"\x01\x02", 128),
            "int64": Int64(2**40),
            "decimal128": Decimal128("1.10"),
            "timestamp": Timestamp(1700000000, 3),
            "regex": Regex("^mcrit", "i"),
            "pattern": re.compile("^mcrit", re.IGNORECASE),
            "minkey": MinKey(),
            "maxkey": MaxKey(),
        }
        for name, value in payloads.items():
            self.assertSameAsBefore(value, name)
            self.assertSameAsBefore({"data": [value, (value, {"inner": value})]}, name)

    def testNonFiniteFloatsKeepTheirExtendedJson(self):
        for value in (math.nan, math.inf, -math.inf, np.float64("nan"), np.float64("inf")):
            payload = {"score": value, "scores": [1.0, value], "finite": np.float64(0.1)}
            self.assertSameAsBefore(payload, repr(value))
            self.assertIn(b"$numberDouble", jsonify(payload))

    def testContainersJsonCannotEncodeItself(self):
        cases = {
            "set": lambda: {3, 1, 2},
            "frozenset": lambda: frozenset(["a"]),
            "generator": lambda: (index * 2 for index in range(5)),
            "range": lambda: range(4),
            "dict keys": lambda: {"a": 1, "b": 2}.keys(),
            "dict values": lambda: {"a": ObjectId("65f0c0ffee0000000000abcd")}.values(),
            "mapping proxy": lambda: MappingProxyType({"a": (1, 2)}),
            "son": lambda: SON([("b", 1), ("a", datetime.datetime(2026, 1, 1))]),
            "ordered dict": lambda: OrderedDict([("b", 1), ("a", 2)]),
            "counter": lambda: Counter({"x": 2, "y": 1}),
            "numpy float array": lambda: np.array([0.5, 1.5]),
        }
        for name, make in cases.items():
            # generators are spent by the first encoding, so each side gets its own
            self.assertEqual(before({"data": make()}), jsonify({"data": make()}), name)

    def testJobResponses(self):
        job = jobDocument()
        self.assertIsInstance(job["_id"], ObjectId)
        self.assertIsInstance(job["created_at"], datetime.datetime)
        stats = {"_id": ObjectId("65f0c0ffee0000000000aaaa"), "last_updated": datetime.datetime(2026, 12, 16, 7, 0, 0, 250000), "getMatchesForSample": {"finished": 3}}
        for payload in (
            {"status": "successful", "data": job},
            {"status": "successful", "data": [job, job]},
            {"status": "successful", "data": bson.decode(bson.encode(stats))},
        ):
            self.assertSameAsBefore(payload)
        self.assertIn(b'"_id": {"$oid": "65f0c0ffee0000000000abcd"}', jsonify(job))
        self.assertIn(b'"created_at": {"$date": "2026-12-01T09:30:15.123Z"}', jsonify(job))
        self.assertIn(b'"locked_at": {"$date": {"$numberLong": "-14182940000"}}', jsonify(job))

    def testWhatCannotBeEncodedFailsAsBefore(self):
        for value in (np.int64(3), object(), uuid.UUID(int=1)):
            with self.assertRaises(Exception) as old:
                before({"data": [value]})
            with self.assertRaises(Exception) as new:
                jsonify({"data": [value]})
            self.assertIs(type(old.exception), type(new.exception), repr(value))
            self.assertEqual(str(old.exception), str(new.exception), repr(value))
        # a key json cannot take is refused the same way
        with self.assertRaises(TypeError):
            before({ObjectId(): 1})
        with self.assertRaises(TypeError):
            jsonify({ObjectId(): 1})

    def testAPlainPayloadIsNotCopiedByJsonUtil(self):
        with mock.patch.object(utils.json_util, "dumps", side_effect=AssertionError("json_util.dumps")):
            self.assertEqual(b'{"status": "successful", "data": [[1, 2, 3]]}', jsonify({"status": "successful", "data": [(1, 2, 3)]}))
            # a BSON value is encoded by json_util's encoder, not by json_util.dumps
            self.assertEqual(b'{"_id": {"$oid": "65f0c0ffee0000000000abcd"}}', jsonify({"_id": ObjectId("65f0c0ffee0000000000abcd")}))

    def testDebugPrintPrintsWhatIsReturned(self):
        with mock.patch("builtins.print") as printed:
            serialized = jsonify({"a": (1,)}, debug_print=True)
        self.assertEqual(b'{"a": [1]}', serialized)
        self.assertEqual([mock.call({"a": (1,)}), mock.call(serialized)], printed.call_args_list)


if __name__ == "__main__":
    unittest.main()
