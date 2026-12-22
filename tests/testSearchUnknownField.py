"""A colon in a search term does not make the text before it a field (#360).

The parser reads any "<word>:<rest>" as a condition on a field, and a condition on a field no entry
has matched nothing, so a C++ name such as "CWinApp::Run" was never found.
"""

import json
import logging
import os
import unittest

import pymongo
import pytest
from smda.common.SmdaReport import SmdaReport

from mcrit.index.MinHashIndex import MinHashIndex

from .context import config, getTestMongoServerAndPort
from .testExportImportRoundTrip import mongo_config

logging.disable(logging.CRITICAL)

EXAMPLE_REPORT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "example_report.smda")
MONGO_DB_NAME = "test_search_unknown_field_mcrit"


class SearchUnknownFieldTest(unittest.TestCase):
    def _config(self):
        return config

    def setUp(self):
        self.index = MinHashIndex(self._config())
        self.index.getStorage().clearStorage()
        with open(EXAMPLE_REPORT) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        report.family = "lib:crypto"
        report.filename = "C:evil.exe"
        self.names = ["CWinApp::Run", "std::vector<int>::push_back", "version::Compare", "kernel32.dll:?Sleep"]
        for smda_function, name in zip(report.getFunctions(), self.names):
            smda_function.function_name = name
        self.index.getStorage().addSmdaReport(report)

    def _names(self, term):
        return sorted(entry["function_name"] for entry in self.index.getFunctionSearchResults(term, limit=1000)["search_results"].values())

    def test_a_term_with_a_colon_is_searched_as_it_was_typed(self):
        for term, expected in {
            "CWinApp::Run": ["CWinApp::Run"],
            "cwinapp::r": ["CWinApp::Run"],
            "std::vector": ["std::vector<int>::push_back"],
            "std::vector CWinApp::Run": [],
            "std::vector OR CWinApp::Run": ["CWinApp::Run", "std::vector<int>::push_back"],
            # a field of samples, but not of functions
            "version::Compare": ["version::Compare"],
            # an operator is part of the text as well
            "kernel32.dll:?Sleep": ["kernel32.dll:?Sleep"],
            "CWinApp::Walk": [],
        }.items():
            with self.subTest(term=term):
                self.assertEqual(expected, self._names(term))
        self.assertNotIn("CWinApp::Run", self._names("NOT CWinApp::Run"))
        self.assertIn("version::Compare", self._names("NOT CWinApp::Run"))
        self.assertEqual(1, len(self.index.getFamilySearchResults("lib:crypto")["search_results"]))
        self.assertEqual(1, len(self.index.getSampleSearchResults("C:evil")["search_results"]))

    def test_a_field_is_still_a_field(self):
        self.assertEqual(["CWinApp::Run"], self._names("function_name:CWinApp::Run"))
        self.assertEqual([], self._names("function_name:CWinApp"))
        self.assertEqual(1, len(self.index.getSampleSearchResults("statistics.num_functions:>0")["search_results"]))
        self.assertEqual(1, len(self.index.getFamilySearchResults("family_name:?crypto num_samples:1")["search_results"]))
        with self.assertRaises(ValueError):
            self._names("num_blocks:many")

    def test_paging_goes_on_past_a_term_with_a_colon(self):
        first = self.index.getFunctionSearchResults("std::vector OR CWinApp::Run", sort_by="function_name", limit=1)
        second = self.index.getFunctionSearchResults("std::vector OR CWinApp::Run", sort_by="function_name", limit=1, cursor=first["cursor"]["forward"])
        found = [entry["function_name"] for page in (first, second) for entry in page["search_results"].values()]
        self.assertEqual(["CWinApp::Run", "std::vector<int>::push_back"], found)


@pytest.mark.mongo
class MongoSearchUnknownFieldTest(SearchUnknownFieldTest):
    def _config(self):
        return mongo_config(MONGO_DB_NAME)

    @classmethod
    def tearDownClass(cls):
        server, port = getTestMongoServerAndPort()
        pymongo.MongoClient(server, int(port)).drop_database(MONGO_DB_NAME)


if __name__ == "__main__":
    unittest.main()
