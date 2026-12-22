"""Addresses count from 0 to 2**64 - 1. MongoDB stores one of 2**63 and above as a negative number,
so a sort by `offset` or `base_addr` listed kernel space first, a range such as `offset:>4096` left
it out and a range bound up there was refused (#361). The in-memory storage always had it right,
and every test here holds both storages to the same answer."""

import copy
import json
import os
import unittest
from unittest import mock

import pymongo
import pytest
from pymongo.collection import Collection
from smda.common.SmdaReport import SmdaReport

from mcrit.config.McritConfig import McritConfig
from mcrit.config.QueueConfig import QueueConfig
from mcrit.config.StorageConfig import StorageConfig
from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.queue.QueueFactory import QueueFactory
from mcrit.storage.StorageFactory import StorageFactory

from .context import config, getTestMongoServerAndPort

EXAMPLE_REPORT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "example_report.smda")

HALF = 2**63
KERNEL = 0xFFFFFFFF80001000
TOP = 2**64 - 1
# by sample id; the sign boundary lies between two pairs of equal addresses
BASE_ADDRS = [KERNEL, HALF, 0x400000, HALF - 1, TOP, HALF, 0, HALF - 1]
# dealt out to the functions in turn: seven addresses over ten functions a sample, so every address
# repeats within a sample and across them
OFFSETS = [HALF, 0x1000, TOP, HALF - 1, 0, KERNEL, HALF - 1 - 0x1000]
BOUNDS = [0, 0x1000, 0x1001, HALF - 1, HALF, HALF + 1, KERNEL, TOP]
OPERATORS = {
    "<": lambda value, bound: value < bound,
    "<=": lambda value, bound: value <= bound,
    ">": lambda value, bound: value > bound,
    ">=": lambda value, bound: value >= bound,
    "": lambda value, bound: value == bound,
    "!=": lambda value, bound: value != bound,
}


class AddressOrder(unittest.TestCase):
    index: MinHashIndex
    function_offsets: dict

    @classmethod
    def _config(cls):
        return config

    @classmethod
    def _set_offset(cls, storage, function_id, offset):
        storage._functions[function_id].offset = offset

    @classmethod
    def setUpClass(cls):
        cls.index = cls._filled_index(cls._config())

    @classmethod
    def _filled_index(cls, index_config, set_offset=None):
        index = MinHashIndex(index_config)
        storage = index.getStorage()
        storage.clearStorage()
        with open(EXAMPLE_REPORT) as fjson:
            report_dict = json.load(fjson)
        for number, base_addr in enumerate(BASE_ADDRS):
            sample_dict = copy.deepcopy(report_dict)
            sample_dict["sha256"] = "%064x" % (number + 1)
            report = SmdaReport.fromDict(sample_dict)
            assert report is not None
            report.base_addr = base_addr
            sample_entry = storage.addSmdaReport(report)
            assert sample_entry is not None and sample_entry.sample_id == number
        cls.function_offsets = {}
        for position, function_id in enumerate(sorted(entry.function_id for number in range(len(BASE_ADDRS)) for entry in storage.getFunctionsBySampleId(number))):
            cls.function_offsets[function_id] = OFFSETS[position % len(OFFSETS)]
            (set_offset or cls._set_offset)(storage, function_id, cls.function_offsets[function_id])
        return index

    def _search(self, kind):
        """The search of the kind and what its records hold, by id."""
        if kind == "functions":
            return self.index.getFunctionSearchResults, "offset", self.function_offsets
        return self.index.getSampleSearchResults, "base_addr", dict(enumerate(BASE_ADDRS))

    def _ordered(self, addresses, is_ascending, matches=lambda address: True):
        ordered = sorted((address, record_id) for record_id, address in addresses.items() if matches(address))
        return [record_id for _, record_id in (ordered if is_ascending else reversed(ordered))]

    def _pages(self, search, term, sort_by, is_ascending, limit):
        """Every page of the listing, read forwards to its end and from there backwards again."""
        forwards, backward_cursors, cursor = [], [], None
        while True:
            result = search(term, sort_by=sort_by, is_ascending=is_ascending, cursor=cursor, limit=limit)
            forwards.append([int(record_id) for record_id in result["search_results"]])
            backward_cursors.append(result["cursor"]["backward"])
            cursor = result["cursor"]["forward"]
            if cursor is None:
                break
            self.assertLess(len(forwards), 200)
        backwards, cursor = [forwards[-1]], backward_cursors[-1]
        while cursor is not None and len(backwards) < 200:
            result = search(term, sort_by=sort_by, is_ascending=is_ascending, cursor=cursor, limit=limit)
            backwards.append([int(record_id) for record_id in result["search_results"]])
            cursor = result["cursor"]["backward"]
        return forwards, backwards[::-1]

    def test_the_setup_puts_ties_on_both_sides_of_the_sign_boundary(self):
        for addresses in (BASE_ADDRS, list(self.function_offsets.values())):
            for address in (HALF - 1, HALF):
                self.assertGreater(addresses.count(address), 1)

    def test_kernel_addresses_sort_last(self):
        for kind in ("functions", "samples"):
            search, field, addresses = self._search(kind)
            for is_ascending in (True, False):
                with self.subTest(kind=kind, is_ascending=is_ascending):
                    found = search("", sort_by=field, is_ascending=is_ascending, limit=100)
                    self.assertEqual(self._ordered(addresses, is_ascending), [int(record_id) for record_id in found["search_results"]])
                    self.assertIsNone(found["cursor"]["forward"])

    def test_pages_cross_the_sign_boundary_in_both_directions(self):
        for kind, limits in (("functions", (1, 3, 7, 16)), ("samples", (1, 2, 3))):
            search, field, addresses = self._search(kind)
            for is_ascending in (True, False):
                expected = self._ordered(addresses, is_ascending)
                for limit in limits:
                    with self.subTest(kind=kind, is_ascending=is_ascending, limit=limit):
                        expected_pages = [expected[start : start + limit] for start in range(0, len(expected), limit)]
                        forwards, backwards = self._pages(search, "", field, is_ascending, limit)
                        self.assertEqual(expected_pages, forwards)
                        # read backwards from the last page, which may be a short one, the pages are
                        # full ones counted from the end
                        ends = range(len(expected) - len(expected_pages[-1]), 0, -limit)
                        self.assertEqual([expected[max(0, end - limit) : end] for end in ends][::-1] + [expected_pages[-1]], backwards)

    def test_ranges_and_exact_values_compare_unsigned(self):
        for kind in ("functions", "samples"):
            search, field, addresses = self._search(kind)
            for bound in BOUNDS:
                for operator, holds in OPERATORS.items():
                    for term, expected in ((f"{field}:{operator}{bound:#x}", True), (f"NOT {field}:{operator}{bound}", False)):
                        with self.subTest(term=term):
                            found = search(term, sort_by=field, limit=100)["search_results"]
                            matching = self._ordered(addresses, True, lambda address: holds(address, bound) is expected)
                            self.assertEqual(matching, [int(record_id) for record_id in found])

    def test_a_range_across_the_sign_boundary_is_paged_in_order(self):
        for kind in ("functions", "samples"):
            search, field, addresses = self._search(kind)
            for term, matches in (
                (f"{field}:>0x1000 {field}:<{KERNEL:#x}", lambda address: 0x1000 < address < KERNEL),
                (f"{field}:>={HALF - 1} {field}:<={HALF}", lambda address: HALF - 1 <= address <= HALF),
                (f"{field}:<{HALF - 1} OR {field}:>{HALF}", lambda address: address < HALF - 1 or address > HALF),
            ):
                for is_ascending in (True, False):
                    with self.subTest(term=term, is_ascending=is_ascending):
                        expected = self._ordered(addresses, is_ascending, matches)
                        self.assertGreater(len(expected), 2)
                        forwards, backwards = self._pages(search, term, field, is_ascending, 2)
                        self.assertEqual(expected, [record_id for page in forwards for record_id in page])
                        self.assertEqual(expected, [record_id for page in backwards for record_id in page])

    def test_a_range_holds_under_another_sort_order(self):
        search, field, addresses = self._search("functions")
        found = search(f"{field}:>4096", sort_by="function_id", limit=100)["search_results"]
        self.assertEqual(sorted(function_id for function_id, address in addresses.items() if address > 4096), [int(function_id) for function_id in found])


@pytest.mark.mongo
class AddressOrderMongo(AddressOrder):
    DB_NAME = "test_address_order"

    @classmethod
    def _config(cls):
        server, port = getTestMongoServerAndPort()
        mongo_config = McritConfig()
        mongo_config.STORAGE_CONFIG = StorageConfig(
            STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MONGODB, STORAGE_SERVER=server, STORAGE_PORT=port, STORAGE_MONGODB_DBNAME=cls.DB_NAME
        )
        mongo_config.QUEUE_CONFIG = QueueConfig(QUEUE_METHOD=QueueFactory.QUEUE_METHOD_FAKE)
        return mongo_config

    @classmethod
    def _set_offset(cls, storage, function_id, offset):
        storage._getDb().functions.update_one({"function_id": function_id}, {"$set": {"offset": offset - 2**64 if offset >= 2**63 else offset}})

    @classmethod
    def setUpClass(cls):
        server, port = getTestMongoServerAndPort()
        client = pymongo.MongoClient(server, int(port))
        client.drop_database(cls.DB_NAME)
        cls.addClassCleanup(client.close)
        cls.addClassCleanup(client.drop_database, cls.DB_NAME)
        super().setUpClass()
        cls.memory_index = cls._filled_index(config, set_offset=AddressOrder._set_offset)

    def test_every_page_and_cursor_equals_the_memory_storage(self):
        for kind, terms in (("functions", ("", "offset:>4096", f"offset:<={HALF:#x}")), ("samples", ("", f"base_addr:>={HALF - 1}"))):
            field = "offset" if kind == "functions" else "base_addr"
            for term in terms:
                for is_ascending in (True, False):
                    with self.subTest(kind=kind, term=term, is_ascending=is_ascending):
                        seen = self._compare_pages(kind, term, field, is_ascending)
                        self.assertGreater(seen, 2)

    def _compare_pages(self, kind, term, field, is_ascending):
        """Walks the listing forwards and back on both storages, which must answer the same pages and cursors."""
        name = "getFunctionSearchResults" if kind == "functions" else "getSampleSearchResults"
        cursor, direction, seen = None, "forward", 0
        for _ in range(200):
            results = [getattr(index, name)(term, sort_by=field, is_ascending=is_ascending, cursor=cursor, limit=3) for index in (self.memory_index, self.index)]
            self.assertEqual(list(results[0]["search_results"]), list(results[1]["search_results"]))
            self.assertEqual(results[0]["cursor"], results[1]["cursor"])
            seen += 1
            if results[0]["cursor"][direction] is None:
                if direction == "backward":
                    return seen
                direction = "backward"
            cursor = results[0]["cursor"][direction]
        self.fail("the listing does not end")

    def test_a_sort_by_offset_reads_along_its_index(self):
        """No query of a page sorts in memory or reads the collection: on 11.7 million functions
        either would be the whole search time limit."""
        collection = self.index.getStorage()._getDb().functions
        for term in ("", "offset:>4096", f"offset:<{KERNEL:#x}", f"offset:>={HALF:#x}"):
            for is_ascending in (True, False):
                first = self.index.getFunctionSearchResults(term, sort_by="offset", is_ascending=is_ascending, limit=3)
                for cursor in (None, first["cursor"]["forward"]):
                    with mock.patch.object(Collection, "find", autospec=True, side_effect=Collection.find) as find:
                        self.index.getFunctionSearchResults(term, sort_by="offset", is_ascending=is_ascending, cursor=cursor, limit=3)
                    queries = [call for call in find.call_args_list if call.args[0].name == "functions"]
                    self.assertTrue(queries)
                    for call in queries:
                        with self.subTest(term=term, is_ascending=is_ascending, paged=cursor is not None, query=call.args[1]):
                            plan = json.dumps(collection.find(call.args[1], sort=call.kwargs["sort"]).explain()["queryPlanner"]["winningPlan"])
                            if '"stage": "EOF"' in plan:
                                # MongoDB 8 sees that this half cannot match and reads nothing
                                continue
                            self.assertIn('"indexName": "offset_1_function_id_1"', plan)
                            self.assertNotIn('"SORT"', plan)
                            self.assertNotIn('"COLLSCAN"', plan)


if __name__ == "__main__":
    unittest.main()
