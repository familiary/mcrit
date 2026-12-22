"""A search condition is compared as the type its field is stored in. A query holds every value as
text, so `bitness:32` compared "32" with 32 and matched nothing, on either storage and without an
error (#357)."""

import copy
import json
import os
import unittest

import pymongo
import pytest
from smda.common.SmdaReport import SmdaReport

from mcrit.config.McritConfig import McritConfig
from mcrit.config.QueueConfig import QueueConfig
from mcrit.config.StorageConfig import StorageConfig
from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.queue.QueueFactory import QueueFactory
from mcrit.storage.StorageFactory import StorageFactory

from .context import config, getTestMongoServerAndPort

EXAMPLE_REPORT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "example_report.smda")

KERNEL_BASE = 0xFFFFF80000000000
# by sample id: base_addr, binary_size, bitness, binweight, is_library
SAMPLES = [
    (0x400000, 100, 32, 1.5, False),
    (0, 200, 64, 3.0, True),
    (KERNEL_BASE, 300, 64, 0, False),
]


class SearchFieldTypes(unittest.TestCase):
    def _index(self, index_config=None):
        index = MinHashIndex(index_config or config)
        index.getStorage().clearStorage()
        with open(EXAMPLE_REPORT) as fjson:
            report_dict = json.load(fjson)
        for number, (base_addr, binary_size, bitness, binweight, is_library) in enumerate(SAMPLES):
            sample_dict = copy.deepcopy(report_dict)
            sample_dict["sha256"] = "%064x" % (number + 1)
            report = SmdaReport.fromDict(sample_dict)
            assert report is not None
            report.base_addr, report.binary_size, report.bitness, report.is_library = base_addr, binary_size, bitness, is_library
            report.binweight = binweight
            report.family = "lib" if is_library else "mal"
            sample_entry = index.getStorage().addSmdaReport(report)
            assert sample_entry is not None and sample_entry.sample_id == number
        return index

    def _search(self, index, term):
        return sorted(int(sample_id) for sample_id in index.getSampleSearchResults(term)["search_results"])

    def test_conditions_match_the_stored_values(self):
        index = self._index()
        for term, expected in {
            "bitness:32": [0],
            "bitness:=64": [1, 2],
            "bitness:!=32": [1, 2],
            "bitness:>32": [1, 2],
            "NOT bitness:32": [1, 2],
            "binary_size:0x64": [0],
            "binary_size:>=200": [1, 2],
            "base_addr:0x400000": [0],
            "base_addr:0": [1],
            f"base_addr:{KERNEL_BASE:#x}": [2],
            "base_addr:<0x500000 base_addr:>0": [0],
            "binweight:1.5": [0],
            "binweight:3": [1],
            "binweight:>1": [0, 1],
            "is_library:true": [1],
            "is_library:False": [0, 2],
            "is_library:!=true": [0, 2],
        }.items():
            with self.subTest(term=term):
                self.assertEqual(expected, self._search(index, term))

    def test_families_are_found_by_their_library_flag(self):
        # derived from num_library_samples, and not a field of the family document in MongoDB
        index = self._index()
        for term, expected in {
            "is_library:true": ["lib"],
            "is_library:!=false": ["lib"],
            "is_library:false": ["", "mal"],
            "NOT is_library:true": ["", "mal"],
            "is_library:false family_name:mal": ["mal"],
        }.items():
            with self.subTest(term=term):
                found = index.getFamilySearchResults(term)["search_results"]
                self.assertEqual(expected, sorted(family["family_name"] for family in found.values()))
        with self.assertRaises(ValueError):
            index.getFamilySearchResults("is_library:maybe")

    def test_a_value_the_field_cannot_hold_is_refused(self):
        index = self._index()
        for term in ("bitness:wide", "binary_size:1.5", "base_addr:-1", "binweight:heavy", "is_library:maybe", "is_library:1"):
            with self.subTest(term=term), self.assertRaises(ValueError):
                self._search(index, term)

    def test_paging_by_these_fields_visits_every_sample_once(self):
        # the cursor's conditions go through the same comparison, with the stored value itself
        index = self._index()
        for sort_by in ("base_addr", "binary_size", "bitness", "binweight", "is_library"):
            for is_ascending in (True, False):
                with self.subTest(sort_by=sort_by, is_ascending=is_ascending):
                    seen, cursor = [], None
                    while True:
                        result = index.getSampleSearchResults("", sort_by=sort_by, is_ascending=is_ascending, cursor=cursor, limit=1)
                        seen += [int(sample_id) for sample_id in result["search_results"]]
                        cursor = result["cursor"]["forward"]
                        if cursor is None:
                            break
                    self.assertEqual([0, 1, 2], sorted(seen))


@pytest.mark.mongo
class SearchFieldTypesMongo(SearchFieldTypes):
    DB_NAME = "test_search_field_types"

    def _index(self, index_config=None):
        server, port = getTestMongoServerAndPort()
        self.addCleanup(lambda: pymongo.MongoClient(server, int(port)).drop_database(self.DB_NAME))
        mongo_config = McritConfig()
        mongo_config.STORAGE_CONFIG = StorageConfig(
            STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MONGODB, STORAGE_SERVER=server, STORAGE_PORT=port, STORAGE_MONGODB_DBNAME=self.DB_NAME
        )
        mongo_config.QUEUE_CONFIG = QueueConfig(QUEUE_METHOD=QueueFactory.QUEUE_METHOD_FAKE)
        pymongo.MongoClient(server, int(port)).drop_database(self.DB_NAME)
        return super()._index(mongo_config)


if __name__ == "__main__":
    unittest.main()
