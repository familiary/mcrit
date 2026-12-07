import hashlib
import json
import logging
import os
import re
import threading
import time
import types
from collections import OrderedDict
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from unittest import TestCase, main
from unittest.mock import patch

import pytest
from bson import ObjectId
from bson import encode as bson_encode
from pymongo.collection import Collection
from pymongo.errors import BulkWriteError, ExecutionTimeout, OperationFailure, WriteError
from smda.common.SmdaReport import SmdaReport

from mcrit.config.McritConfig import McritConfig
from mcrit.config.MinHashConfig import MinHashConfig
from mcrit.config.QueueConfig import QueueConfig
from mcrit.config.ShinglerConfig import ShinglerConfig
from mcrit.config.StorageConfig import StorageConfig
from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.index.SearchCursor import FullSearchCursor
from mcrit.index.SearchQueryParser import SearchQueryParser
from mcrit.minhash.MinHash import MinHash
from mcrit.storage import MongoDbStorage as mongo_db_storage_module
from mcrit.storage.FunctionEntry import OTHER_LABELS_FIELD, FunctionEntry
from mcrit.storage.MongoDbStorage import MongoDbStorage, MongoSearchTranspiler
from mcrit.storage.SampleEntry import TIMESTAMP_FORMAT, SampleEntry
from mcrit.storage.StorageFactory import StorageFactory

from .context import getTestMongoServerAndPort

LOG = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)-15s %(message)s")
logging.disable(logging.CRITICAL)


def buildMongoStorageConfig(dbname):
    """A mongo StorageConfig pointed at the server TEST_MONGODB names."""
    server, port = getTestMongoServerAndPort()
    return StorageConfig(
        STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MONGODB,
        STORAGE_SERVER=server,
        STORAGE_PORT=port,
        STORAGE_MONGODB_DBNAME=dbname,
    )


class _MemoryStorageFixture:
    def setUp(self):
        self._storage_config = StorageConfig(
            STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MEMORY,
            STORAGE_DROP_DISASSEMBLY=False,
        )
        mcrit_config = McritConfig()
        mcrit_config.STORAGE_CONFIG = self._storage_config
        mcrit_config.MINHASH_CONFIG = MinHashConfig()
        mcrit_config.MINHASH_CONFIG.MINHASH_SIGNATURE_LENGTH = 10
        mcrit_config.MINHASH_CONFIG.MINHASH_SIGNATURE_BITS = 8
        mcrit_config.SHINGLER_CONFIG = ShinglerConfig()
        mcrit_config.QUEUE_CONFIG = QueueConfig()
        self.storage = StorageFactory.getStorage(mcrit_config)
        # get example_file_path
        THIS_FILE_PATH = str(os.path.abspath(__file__))
        PROJECT_ROOT = str(os.path.abspath(os.sep.join([THIS_FILE_PATH, "..", ".."])))
        self.example_file_path = os.sep.join([PROJECT_ROOT, "tests", "example_report.smda"])

    def tearDown(self):
        self.storage.clearStorage()

    def _twoReports(self, family="family_1"):
        with open(self.example_file_path) as fjson:
            smda_json = json.load(fjson)
        report_a = SmdaReport.fromDict(smda_json)
        report_b = SmdaReport.fromDict(smda_json)
        assert report_a is not None and report_b is not None
        report_a.family = report_b.family = family
        report_b.sha256 = 64 * "b"
        return report_a, report_b


class MemoryStorageTest(_MemoryStorageFixture, TestCase):
    def testBasicStorageUsage(self):
        self.storage.clearStorage()
        smda_report = SmdaReport.fromFile(self.example_file_path)
        assert smda_report is not None
        self.storage.addSmdaReport(smda_report)
        stats = self.storage.getStats()
        self.assertEqual(1, stats["num_samples"])
        self.assertEqual(10, stats["num_functions"])
        self.assertEqual(10, stats["num_pichashes"])
        # without pichash aggregation, the field is reported as None instead of a misleading 0
        stats_without_pichash = self.storage.getStats(with_pichash=False)
        self.assertEqual(1, stats_without_pichash["num_samples"])
        self.assertEqual(10, stats_without_pichash["num_functions"])
        self.assertIsNone(stats_without_pichash["num_pichashes"])

    def testDeletingSamplesDropsPicHashesOnlyWithTheirLastFunction(self):
        report_a, report_b = self._twoReports()
        # one function of the second sample differs, so the first holds a PicHash the second does not
        next(iter(report_b.xcfg.values())).pic_hash = 12345
        sample_a = self.storage.addSmdaReport(report_a)
        sample_b = self.storage.addSmdaReport(report_b)
        assert sample_a is not None and sample_b is not None
        hashes_a = {entry.pichash for entry in self.storage.getFunctionsBySampleId(sample_a.sample_id) or []}
        hashes_b = {entry.pichash for entry in self.storage.getFunctionsBySampleId(sample_b.sample_id) or []}
        self.assertEqual(1, len(hashes_a - hashes_b))
        self.assertIn(12345, hashes_b - hashes_a)
        self.assertTrue(self.storage.deleteSample(sample_a.sample_id))
        for pichash in hashes_b:
            self.assertTrue(self.storage.isPicHash(pichash))
            self.assertEqual(1, len(self.storage.getMatchesForPicHash(pichash)))
        for pichash in hashes_a - hashes_b:
            self.assertFalse(self.storage.isPicHash(pichash))
        self.assertEqual(len(hashes_b), self.storage.getStats()["num_pichashes"])
        self.assertTrue(self.storage.deleteSample(sample_b.sample_id))
        self.assertFalse(self.storage.isPicHash(12345))
        self.assertEqual(0, self.storage.getStats()["num_pichashes"])

    def testDiscardingAnImportedSampleRemovesItsLastPicHashReferences(self):
        report_a, report_b = self._twoReports()
        sample_a = self.storage.addSmdaReport(report_a)
        sample_b = self.storage.addSmdaReport(report_b)
        assert sample_a is not None and sample_b is not None
        self.storage.discardImportedSample(sample_a)
        self.assertEqual(10, self.storage.getStats()["num_pichashes"])
        self.storage.discardImportedSample(sample_b)
        self.assertEqual(0, self.storage.getStats()["num_pichashes"])

    def _storeASampleAndAnotherFamily(self):
        report_a, _ = self._twoReports()
        source = self.storage.addSmdaReport(report_a)
        assert source is not None
        return source, self.storage.addFamily("family_2")

    def _importTwoSampleEntries(self, source, other_family_id):
        """The stored sample imported twice under new sha256s, once in its own family and once in the
        other, with its functions ready for importFunctionEntries - as addImportData has them at that
        point. Returns the imported entries and the function entries."""
        imported, function_entries = [], []
        for sha256, family_id in (("c" * 64, source.family_id), ("d" * 64, other_family_id)):
            sample_entry = deepcopy(self.storage.getSampleById(source.sample_id))
            sample_entry.sha256, sample_entry.family_id = sha256, family_id
            imported_entry = self.storage.importSampleEntry(sample_entry)
            assert imported_entry is not None
            imported.append(imported_entry)
            for function_entry in deepcopy(self.storage.getFunctionsBySampleId(source.sample_id)):
                function_entry.sample_id, function_entry.family_id = imported_entry.sample_id, family_id
                function_entries.append(function_entry)
        return imported, function_entries

    def _failingForFamily(self, failing_family_id):
        update_family_stats = self.storage._updateFamilyStats

        def updateFamilyStats(family_id, num_samples_inc, num_functions_inc, num_library_samples_inc):
            if family_id == failing_family_id and num_functions_inc > 0:
                raise RuntimeError("connection lost")
            update_family_stats(family_id, num_samples_inc, num_functions_inc, num_library_samples_inc)

        return patch.object(self.storage, "_updateFamilyStats", side_effect=updateFamilyStats)

    def _familyCounters(self):
        counters = {}
        for family_id in self.storage.getFamilyIds():
            family_entry = self.storage.getFamily(family_id)
            counters[family_id] = (family_entry.num_samples, family_entry.num_functions, family_entry.num_library_samples)
        return counters

    def _picHashCountDocuments(self):
        # only MongoDB storage keeps a pichash count index
        if not isinstance(self.storage, MongoDbStorage):
            return None
        collection = self.storage._getDb()[self.storage._PICHASH_COUNT_COLLECTION]
        return sorted((document["_pichash"], document["df"]) for document in collection.find({}, {"_id": 0}))

    def testAFailedFamilyCountLeavesEveryFamilyAsItWasAfterTheDiscard(self):
        # an import of two samples in two families, whose second family's function counter fails
        # after the first one's was raised: the import is rolled back sample by sample, and each
        # discard takes off the functions it finds stored, so those must be exactly the ones counted
        self.storage.clearStorage()
        source, other_family_id = self._storeASampleAndAnotherFamily()
        families_before, counts_before, stats_before = self._familyCounters(), self._picHashCountDocuments(), self.storage.getStats()
        imported, function_entries = self._importTwoSampleEntries(source, other_family_id)

        with self._failingForFamily(other_family_id):
            with self.assertRaises(RuntimeError):
                self.storage.importFunctionEntries(function_entries)
        for imported_entry in imported:
            self.storage.discardImportedSample(imported_entry)

        self.assertEqual(families_before, self._familyCounters())
        self.assertEqual(counts_before, self._picHashCountDocuments())
        stats_after = self.storage.getStats()
        self.assertEqual((stats_before["num_samples"], stats_before["num_functions"]), (stats_after["num_samples"], stats_after["num_functions"]))

    def testModifyFunction(self):
        # fkie-cad/mcritweb#72: a function's name can be set; the name is recorded as a label
        # by the user who set it, once per (user, name); query functions and unknown ids are refused
        self.storage.clearStorage()
        smda_report = SmdaReport.fromFile(self.example_file_path)
        assert smda_report is not None
        sample_entry = self.storage.addSmdaReport(smda_report)
        assert sample_entry is not None
        function_entry = (self.storage.getFunctionsBySampleId(sample_entry.sample_id) or [])[0]
        function_id = function_entry.function_id
        labels_before = len(function_entry.function_labels)
        self.assertTrue(self.storage.modifyFunction(function_id, {"function_name": "decrypt_config"}, username="alice"))
        modified = self.storage.getFunctionById(function_id)
        assert modified is not None
        self.assertEqual("decrypt_config", modified.function_name)
        self.assertEqual(labels_before + 1, len(modified.function_labels))
        self.assertEqual(("decrypt_config", "alice"), (modified.function_labels[-1].function_label, modified.function_labels[-1].username))
        # the same label by the same user is not recorded twice, by another user it is
        self.assertTrue(self.storage.modifyFunction(function_id, {"function_name": "decrypt_config"}, username="alice"))
        self.assertTrue(self.storage.modifyFunction(function_id, {"function_name": "decrypt_config"}, username="bob"))
        modified = self.storage.getFunctionById(function_id)
        assert modified is not None
        self.assertEqual(labels_before + 2, len(modified.function_labels))
        self.assertEqual("bob", modified.function_labels[-1].username)
        # without a user the label is anonymous; an empty name clears the name and records nothing
        self.assertTrue(self.storage.modifyFunction(function_id, {"function_name": "sub_1234"}))
        modified = self.storage.getFunctionById(function_id)
        assert modified is not None
        self.assertEqual("anonymous", modified.function_labels[-1].username)
        self.assertTrue(self.storage.modifyFunction(function_id, {"function_name": ""}, username="alice"))
        modified = self.storage.getFunctionById(function_id)
        assert modified is not None
        self.assertEqual("", modified.function_name)
        self.assertEqual(labels_before + 3, len(modified.function_labels))
        # the other functions of the sample are untouched, the entry round-trips through toDict
        untouched = (self.storage.getFunctionsBySampleId(sample_entry.sample_id) or [])[1]
        self.assertEqual(labels_before, len(untouched.function_labels))
        self.assertEqual(modified.toDict()["function_labels"], [label.toDict() for label in modified.function_labels])
        self.assertFalse(self.storage.modifyFunction(function_id + 100000, {"function_name": "x"}, username="alice"))
        self.assertFalse(self.storage.modifyFunction(-1, {"function_name": "x"}, username="alice"))
        self.assertTrue(self.storage.modifyFunction(function_id, {}, username="alice"))

    def testStatusAnswersInlineXcfgOnMemoryStorage(self):
        # the interface default is None ("not applicable"), so /status must keep working on
        # backends without the pre-split shape - a raise here broke every memory-backed call.
        # Any definitive answer is fine; what must not happen is an exception.
        self.assertIn(self.storage.hasInlineXcfgRemaining(), (True, False, None))
        # this index is memory-backed regardless of the suite it runs in, so it exercises the
        # interface default specifically: answered, and omitted from /status rather than False
        from .context import config as memory_index_config

        status = MinHashIndex(memory_index_config).getStatus(with_pichash=False)["status"]
        self.assertNotIn("inline_xcfg_remaining", status)

    def testFamilyHandling(self):
        self.storage.clearStorage()
        self.storage.addFamily("family_1")
        self.storage.addFamily("family_2")
        id_3 = self.storage.addFamily("family_3")
        id_3_again = self.storage.addFamily("family_3")
        self.assertEqual(id_3, 3)
        self.assertEqual(id_3_again, 3)

        # family 0 is default: ""
        self.assertEqual(0, self.storage.getFamilyId(""))
        self.assertEqual("", self.storage.getFamily(0).family_name)
        self.assertEqual(4, len(self.storage.getFamilyIds()))
        self.assertEqual("family_1", self.storage.getFamily(1).family_name)
        self.assertEqual(3, self.storage.getFamilyId("family_3"))
        self.assertIsNone(self.storage.getFamily(1000))
        self.assertIsNone(self.storage.getFamilyId("nonexistent"))

        # family modification
        self.storage.modifyFamily(1, {"family_name": "family_1a"})
        self.assertEqual(None, self.storage.getFamilyId("family_1"))
        self.assertEqual(4, self.storage.getFamilyId("family_1a"))
        # family deletion
        self.storage.deleteFamily(4)
        self.assertEqual(None, self.storage.getFamilyId("family_1a"))
        # actors (#57): set, normalised, kept through a rename, cleared
        self.assertEqual([], self.storage.getFamily(2).actors)
        self.assertTrue(self.storage.modifyFamily(2, {"actors": [" Actor A", "Actor B", "Actor A"]}))
        self.assertEqual(["Actor A", "Actor B"], self.storage.getFamily(2).actors)
        self.storage.modifyFamily(2, {"family_name": "family_2b", "actors": ["Actor C"]})
        family_2b = self.storage.getFamilyId("family_2b")
        self.assertIsNotNone(family_2b)
        self.assertTrue(self.storage.modifyFamily(family_2b, {"actors": []}))
        self.assertEqual([], self.storage.getFamily(family_2b).actors)
        self.assertFalse(self.storage.modifyFamily(4242, {"actors": ["x"]}))
        # a rename keeps the actors, and a rename onto an existing family merges both lists
        self.storage.modifyFamily(family_2b, {"actors": ["Actor D"]})
        self.storage.modifyFamily(family_2b, {"family_name": "family_2c"})
        family_2c = self.storage.getFamilyId("family_2c")
        self.assertEqual(["Actor D"], self.storage.getFamily(family_2c).actors)
        self.assertEqual(None, self.storage.getFamilyId("family_2b"))
        other = self.storage.addFamily("family_2d")
        self.storage.modifyFamily(other, {"actors": ["Actor E", "Actor D"]})
        self.storage.modifyFamily(family_2c, {"family_name": "family_2d"})
        self.assertEqual(["Actor E", "Actor D"], self.storage.getFamily(other).actors)

    def _reportWithDataRefs(self, num_refs=2):
        with open(self.example_file_path) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        report.data_refs_from = {0x10000000 + 16 * index: [0x20000000 + index, 0x30000000 + index] for index in range(num_refs)}
        report.data_refs_to = {0x20000000 + index: [0x10000000 + 16 * index] for index in range(num_refs)}
        return report

    def testTheSmdaReportCanBeRebuiltFromStorage(self):
        # #94: the extras live beside the sample, the disassembly beside the functions
        self.storage.clearStorage()
        report = self._reportWithDataRefs()
        sample_entry = self.storage.addSmdaReport(report)
        assert sample_entry is not None
        rebuilt = self.storage.getSmdaReportForSample(sample_entry.sample_id)
        assert rebuilt is not None
        self.assertEqual(report.toDict(), rebuilt.smda_report.toDict())
        self.assertTrue(rebuilt.complete)
        self.assertEqual([], rebuilt.incomplete_reasons)
        self.assertEqual(0, rebuilt.num_functions_without_disassembly)
        self.assertIsNone(self.storage.getSmdaReportForSample(4242))
        # a query sample keeps its extras too
        query_entry = self.storage.addSmdaReport(report, isQuery=True)
        assert query_entry is not None
        rebuilt = self.storage.getSmdaReportForSample(query_entry.sample_id)
        assert rebuilt is not None
        self.assertEqual(report.toDict(), rebuilt.smda_report.toDict())

    def testTheSmdaExtrasNeverTravelWithTheSample(self):
        # #94 review: SampleEntry.toDict() is the wire format of /samples, job results and
        # exports, so the extras must not be part of it
        self.storage.clearStorage()
        sample_entry = self.storage.addSmdaReport(self._reportWithDataRefs())
        assert sample_entry is not None
        self.assertIsNotNone(self.storage.getSmdaExtras(sample_entry.sample_id))
        loaded = self.storage.getSampleById(sample_entry.sample_id)
        assert loaded is not None
        for entry_dict in [sample_entry.toDict(), loaded.toDict()] + [entry.toDict() for entry in self.storage.getSamples(0, 0)]:
            self.assertNotIn("smda_extras", entry_dict)
            self.assertNotIn("xdata_refs_from", json.dumps(entry_dict))

    def testALargeReportRoundTripsWhileTheSampleStaysSmall(self):
        # #94 review: whole-binary data references grow with the binary and have no cap; about
        # 25 MB of them here, past MongoDB's 16 MiB document limit
        self.storage.clearStorage()
        report = self._reportWithDataRefs(num_refs=400_000)
        extras_size = len(json.dumps(SampleEntry.smdaExtrasOf(report)))
        self.assertGreater(extras_size, 16 * 1024 * 1024)
        sample_entry = self.storage.addSmdaReport(report)
        assert sample_entry is not None
        self.assertLess(len(json.dumps(sample_entry.toDict())), 4096)
        rebuilt = self.storage.getSmdaReportForSample(sample_entry.sample_id)
        assert rebuilt is not None
        self.assertTrue(rebuilt.complete)
        self.assertEqual(report.toDict(), rebuilt.smda_report.toDict())
        if isinstance(self.storage, MongoDbStorage):
            db = self.storage._getDb()
            sample_document = db.samples.find_one({"sample_id": sample_entry.sample_id})
            self.assertLess(len(bson_encode(sample_document)), 4096)
            chunks = list(db.smda_extras.find({"sample_id": sample_entry.sample_id}))
            self.assertGreater(len(chunks), 1)
            self.assertTrue(all(len(bson_encode(chunk)) < 16 * 1024 * 1024 for chunk in chunks))

    def testASampleStoredWithoutExtrasIsFlaggedIncomplete(self):
        # #94 review: a sample stored before the extras were kept must not pass for complete
        self.storage.clearStorage()
        report = self._reportWithDataRefs()
        sample_entry = self.storage.addSmdaReport(report)
        assert sample_entry is not None
        self.storage._deleteSmdaExtras(sample_entry.sample_id)
        rebuilt = self.storage.getSmdaReportForSample(sample_entry.sample_id)
        assert rebuilt is not None
        self.assertFalse(rebuilt.complete)
        self.assertEqual(["extras_missing"], rebuilt.incomplete_reasons)
        self.assertEqual(report.sha256, rebuilt.smda_report.sha256)
        self.assertEqual(len(report.xcfg), len(rebuilt.smda_report.xcfg))
        self.assertEqual({}, rebuilt.smda_report.data_refs_from)

    def testDroppedDisassemblyIsFlaggedWithItsCount(self):
        # #94 review: functions without stored disassembly are counted, not silently left out
        self.storage.clearStorage()
        report = self._reportWithDataRefs()
        sample_entry = self.storage.addSmdaReport(report)
        assert sample_entry is not None
        self.storage.deleteXcfgForSampleId(sample_entry.sample_id)
        rebuilt = self.storage.getSmdaReportForSample(sample_entry.sample_id)
        assert rebuilt is not None
        self.assertFalse(rebuilt.complete)
        self.assertEqual(["disassembly_missing"], rebuilt.incomplete_reasons)
        self.assertEqual(report.num_functions, rebuilt.num_functions_without_disassembly)
        self.assertGreater(rebuilt.num_functions_without_disassembly, 0)
        self.assertEqual(0, len(rebuilt.smda_report.xcfg))

    def testTheSmdaExtrasGoWithTheirSample(self):
        self.storage.clearStorage()
        report_a, report_b = self._twoReports(family="family_x")
        entry_a = self.storage.addSmdaReport(report_a)
        entry_b = self.storage.addSmdaReport(report_b)
        query_entry = self.storage.addSmdaReport(report_a, isQuery=True)
        assert entry_a is not None and entry_b is not None and query_entry is not None
        self.assertTrue(self.storage.deleteSample(entry_a.sample_id))
        self.assertIsNone(self.storage.getSmdaExtras(entry_a.sample_id))
        self.assertIsNotNone(self.storage.getSmdaExtras(entry_b.sample_id))
        self.assertTrue(self.storage.deleteSample(query_entry.sample_id))
        self.assertIsNone(self.storage.getSmdaExtras(query_entry.sample_id))
        self.assertTrue(self.storage.deleteFamily(entry_b.family_id))
        self.assertIsNone(self.storage.getSmdaExtras(entry_b.sample_id))
        entry_c = self.storage.addSmdaReport(report_a)
        assert entry_c is not None
        self.storage.clearStorage()
        self.assertIsNone(self.storage.getSmdaExtras(entry_c.sample_id))

    def testSha256VerifiedIsRecordedPerSample(self):
        # #270: only a sample MCRIT disassembled from the bytes itself is verified; a submitted
        # report is not, and a query sample is left unknown
        self.storage.clearStorage()
        report_a, report_b = self._twoReports()
        from_report = self.storage.addSmdaReport(report_a)
        from_binary = self.storage.addSmdaReport(report_b, sha256_verified=True)
        assert from_report is not None and from_binary is not None
        self.assertIs(False, from_report.sha256_verified)
        self.assertIs(True, from_binary.sha256_verified)
        for sample_entry, expected in ((from_report, False), (from_binary, True)):
            stored = self.storage.getSampleById(sample_entry.sample_id)
            by_sha256 = self.storage.getSampleBySha256(sample_entry.sha256)
            assert stored is not None and by_sha256 is not None
            self.assertIs(expected, stored.sha256_verified)
            self.assertIs(expected, by_sha256.sha256_verified)
            self.assertIs(expected, stored.toDict()["sha256_verified"])
        self.assertEqual({False, True}, {sample_entry.sha256_verified for sample_entry in self.storage.getSamples(0, 0)})
        query_report, _ = self._twoReports()
        query_report.sha256 = 64 * "c"
        query_entry = self.storage.addSmdaReport(query_report, isQuery=True, sha256_verified=True)
        assert query_entry is not None
        self.assertIsNone(query_entry.sha256_verified)

    def testAnImportedSampleIsUnverifiedWhateverTheExportSays(self):
        self.storage.clearStorage()
        report_a, _ = self._twoReports()
        exported = SampleEntry.fromDict(SampleEntry(report_a, sample_id=3, family_id=0, sha256_verified=True).toDict())
        imported = self.storage.importSampleEntry(exported)
        assert imported is not None
        self.assertIs(False, imported.sha256_verified)
        stored = self.storage.getSampleBySha256(report_a.sha256)
        assert stored is not None
        self.assertIs(False, stored.sha256_verified)

    def _twoReports(self, family="family_1"):
        with open(self.example_file_path) as fjson:
            smda_json = json.load(fjson)
        report_a = SmdaReport.fromDict(smda_json)
        report_b = SmdaReport.fromDict(smda_json)
        assert report_a is not None and report_b is not None
        report_a.family = report_b.family = family
        report_b.sha256 = 64 * "b"
        return report_a, report_b

    def _actualFamilyCounts(self, family_id):
        samples = [s for s in self.storage.getSamples(0, 1000) if s.family_id == family_id]
        num_functions = sum(len(self.storage.getFunctionsBySampleId(s.sample_id) or []) for s in samples)
        return {"num_samples": len(samples), "num_functions": num_functions, "num_library_samples": len([s for s in samples if s.is_library])}

    def _storedFamilyCounts(self, family_id):
        family = self.storage.getFamily(family_id)
        assert family is not None
        return {"num_samples": family.num_samples, "num_functions": family.num_functions, "num_library_samples": family.num_library_samples}

    def testFamilyStatsFollowTheSamplesThroughMovesAndDeletions(self):
        # #151: the per-family counters are what the samples and functions say, after every write path
        self.storage.clearStorage()
        report_a, report_b = self._twoReports()
        sample_a = self.storage.addSmdaReport(report_a)
        sample_b = self.storage.addSmdaReport(report_b)
        assert sample_a is not None and sample_b is not None
        family_1 = sample_a.family_id
        self.assertEqual({"num_samples": 2, "num_functions": 20, "num_library_samples": 0}, self._storedFamilyCounts(family_1))
        self.storage.modifySample(sample_a.sample_id, {"is_library": True})
        self.assertEqual(1, self._storedFamilyCounts(family_1)["num_library_samples"])
        self.storage.modifySample(sample_a.sample_id, {"is_library": True})  # unchanged: no double count
        self.assertEqual(1, self._storedFamilyCounts(family_1)["num_library_samples"])
        # moving a sample moves its counts, and the same family is not a move at all
        self.storage.modifySample(sample_a.sample_id, {"family_name": "family_1"})
        self.assertEqual(self._actualFamilyCounts(family_1), self._storedFamilyCounts(family_1))
        self.storage.modifySample(sample_a.sample_id, {"family_name": "family_2"})
        family_2 = self.storage.getFamilyId("family_2")
        self.assertEqual({"num_samples": 1, "num_functions": 10, "num_library_samples": 1}, self._storedFamilyCounts(family_2))
        self.assertEqual({"num_samples": 1, "num_functions": 10, "num_library_samples": 0}, self._storedFamilyCounts(family_1))
        self.assertEqual(self._actualFamilyCounts(family_2), self._storedFamilyCounts(family_2))
        # deleting the last sample of a family deletes the family; deleting one of two keeps it
        self.storage.deleteSample(sample_a.sample_id)
        self.assertIsNone(self.storage.getFamily(family_2))
        self.assertEqual({"num_samples": 1, "num_functions": 10, "num_library_samples": 0}, self._storedFamilyCounts(family_1))
        self.assertEqual(
            {"num_families": 0, "num_families_corrected": 0, "num_families_created": 0, "num_families_merged": 0, "corrections": {}}
            | {"num_families": len(self.storage.getFamilyIds())},
            self.storage.recomputeFamilyStats(),
        )

    def testRenamingAFamilyToItsOwnNameChangesNothing(self):
        # the name resolves to the family itself: merging it into itself deleted the family (mongo),
        # raised KeyError (memory), and doubled the counters of family 0, whose name is ""
        self.storage.clearStorage()
        report_a, report_b = self._twoReports()
        report_b.family = ""
        sample_a = self.storage.addSmdaReport(report_a)
        sample_b = self.storage.addSmdaReport(report_b)
        assert sample_a is not None and sample_b is not None
        family_1 = sample_a.family_id
        self.assertEqual(0, sample_b.family_id)
        counts_before = {family_id: self._storedFamilyCounts(family_id) for family_id in (0, family_1)}
        self.assertTrue(self.storage.modifyFamily(family_1, {"family_name": "family_1"}))
        self.assertIsNotNone(self.storage.getFamily(family_1))
        self.assertTrue(self.storage.modifyFamily(0, {"family_name": ""}))
        for family_id, counts in counts_before.items():
            self.assertEqual(counts, self._storedFamilyCounts(family_id))
            self.assertEqual(self._actualFamilyCounts(family_id), self._storedFamilyCounts(family_id))
        self.assertEqual("family_1", self.storage.getFamily(family_1).family_name)
        self.assertEqual(family_1, self.storage.getSampleById(sample_a.sample_id).family_id)
        self.assertEqual(0, self.storage.getSampleById(sample_b.sample_id).family_id)
        # the rest of the update still applies
        self.assertTrue(self.storage.modifyFamily(family_1, {"family_name": "family_1", "is_library": True}))
        self.assertTrue(self.storage.getSampleById(sample_a.sample_id).is_library)
        self.assertEqual(1, self._storedFamilyCounts(family_1)["num_library_samples"])

    def testRenamingAFamilyToItsOwnNameLeavesAnotherOfTheSameNameAlone(self):
        # names are not unique: resolving the name found the other family, and merged this one into it
        self.storage.clearStorage()
        report_a, report_b = self._twoReports()
        report_b.family = "family_2"
        sample_a = self.storage.addSmdaReport(report_a)
        sample_b = self.storage.addSmdaReport(report_b)
        assert sample_a is not None and sample_b is not None
        family_1, family_2 = sample_a.family_id, sample_b.family_id
        self._nameFamilyInStorage(family_2, "family_1")
        self.assertEqual(family_1, self.storage.getFamilyId("family_1"))
        counts_before = {family_id: self._storedFamilyCounts(family_id) for family_id in (family_1, family_2)}
        self.assertTrue(self.storage.modifyFamily(family_2, {"family_name": "family_1"}))
        for family_id, counts in counts_before.items():
            self.assertEqual(counts, self._storedFamilyCounts(family_id))
        self.assertEqual(family_2, self.storage.getSampleById(sample_b.sample_id).family_id)

    def testRenamingAFamilyReindexesEachFunctionUnderItsOwnSample(self):
        # MemoryStorage re-keyed the moved functions with whichever sample its loop over all samples
        # had ended on, so renaming a family whose samples were not the last ones stored raised KeyError
        self.storage.clearStorage()
        report_a, report_b = self._twoReports()
        report_b.family = "family_2"
        sample_a = self.storage.addSmdaReport(report_a)
        sample_b = self.storage.addSmdaReport(report_b)
        assert sample_a is not None and sample_b is not None
        family_1, family_2 = sample_a.family_id, sample_b.family_id
        self.assertTrue(self.storage.modifyFamily(family_1, {"family_name": "family_1a"}))
        family_1a = self.storage.getFamilyId("family_1a")
        self.assertEqual(family_1a, self.storage.getSampleById(sample_a.sample_id).family_id)
        self.assertEqual(self._actualFamilyCounts(family_1a), self._storedFamilyCounts(family_1a))
        # both reports hold the same functions, so each pichash names one function of each sample
        for function_entry in self.storage.getFunctionsBySampleId(sample_a.sample_id) or []:
            self.assertEqual(family_1a, function_entry.family_id)
            pichash_matches = self.storage.getMatchesForPicHash(function_entry.pichash)
            self.assertIn((family_1a, sample_a.sample_id, function_entry.function_id), pichash_matches)
            self.assertNotIn((family_1, sample_a.sample_id, function_entry.function_id), pichash_matches)
            self.assertEqual({family_1a, family_2}, {family_id for family_id, _, _ in pichash_matches})

    def testRecomputeFamilyStatsCorrectsDriftedCounters(self):
        self.storage.clearStorage()
        report_a, _ = self._twoReports()
        sample_a = self.storage.addSmdaReport(report_a)
        assert sample_a is not None
        family_id = sample_a.family_id
        self._driftFamilyCounters(family_id, num_samples=5, num_functions=3)
        self.assertEqual({"num_samples": 5, "num_functions": 3, "num_library_samples": 0}, self._storedFamilyCounts(family_id))
        report = self.storage.recomputeFamilyStats()
        self.assertEqual(1, report["num_families_corrected"])
        self.assertEqual(
            {"before": {"num_samples": 5, "num_functions": 3, "num_library_samples": 0}, "after": {"num_samples": 1, "num_functions": 10, "num_library_samples": 0}},
            report["corrections"][family_id],
        )
        self.assertEqual({"num_samples": 1, "num_functions": 10, "num_library_samples": 0}, self._storedFamilyCounts(family_id))
        stats = self.storage.getStats(with_pichash=False)
        self.assertEqual(1, stats["num_samples"])
        self.assertEqual(10, stats["num_functions"])

    def _nameFamilyInStorage(self, family_id, family_name):
        # bypasses modifyFamily: a name held by two families, as a MongoDB database from before family
        # names were unique (#299) can hold one. recomputeFamilyStats no longer makes one, it files the
        # samples of a missing family under the family of their name
        self.storage._families[family_id].family_name = family_name

    def _removeFamilyEntry(self, family_id):
        del self.storage._families[family_id]

    def testRecomputeFilesTheSamplesOfAMissingFamilyUnderTheFamilyOfItsName(self):
        # a name is one family (#299): the family's entry is gone, and its name another family's by now
        self.storage.clearStorage()
        report_a, _ = self._twoReports()
        sample_a = self.storage.addSmdaReport(report_a)
        assert sample_a is not None
        missing_family_id = sample_a.family_id
        self._removeFamilyEntry(missing_family_id)
        family_id = self.storage.addFamily("family_1")
        self.assertNotEqual(missing_family_id, family_id)
        report = self.storage.recomputeFamilyStats()
        self.assertEqual((0, 1), (report["num_families_created"], report["num_families_merged"]))
        self.assertIsNone(self.storage.getFamily(missing_family_id))
        self.assertEqual(family_id, self.storage.getSampleById(sample_a.sample_id).family_id)
        function_entries = self.storage.getFunctionsBySampleId(sample_a.sample_id) or []
        self.assertEqual({family_id}, {function_entry.family_id for function_entry in function_entries})
        function_entry = function_entries[0]
        self.assertIn((family_id, sample_a.sample_id, function_entry.function_id), self.storage.getMatchesForPicHash(function_entry.pichash))
        self.assertEqual({"num_samples": 1, "num_functions": 10, "num_library_samples": 0}, self._storedFamilyCounts(family_id))
        self.assertEqual(self._actualFamilyCounts(family_id), self._storedFamilyCounts(family_id))

    def _driftFamilyCounters(self, family_id, num_samples, num_functions):
        family = self.storage._families[family_id]
        family.num_samples = num_samples
        family.num_functions = num_functions

    def testMinHashesOfOneSampleCanBeDroppedAndTheirVersionTracked(self):
        # #142
        self.storage.clearStorage()
        with open(self.example_file_path) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        sample_entry = self.storage.addSmdaReport(report)
        assert sample_entry is not None
        sample_id = sample_entry.sample_id
        minhashes = [MinHash(function_id=function_id, minhash_signature=[0x30 + function_id + index for index in range(10)], minhash_bits=8) for function_id in [0, 2, 3, 5, 7, 8]]
        for minhash in minhashes:
            minhash.shingler_composition = {"EscapedBlockShingler": 1}
        self.storage.addMinHashes(minhashes)
        self.assertEqual(6, sum(1 for f in self.storage.getFunctionsBySampleId(sample_id) if f.minhash_shingle_composition == {"EscapedBlockShingler": 1}))
        # nothing recorded yet: stale; recorded below the threshold: stale; at or above: current
        self.assertEqual([sample_id], self.storage.getSamplesWithStaleMinHashes("4.4.5"))
        self.assertEqual(1, self.storage.countSamplesWithStaleMinHashes("4.4.5"))
        self.storage.setMinHashVersionForSamples("4.4.0", [sample_id])
        self.assertEqual([sample_id], self.storage.getSamplesWithStaleMinHashes("4.4.5"))
        self.storage.setMinHashVersionForSamples("4.4.5", [sample_id])
        self.assertEqual([], self.storage.getSamplesWithStaleMinHashes("4.4.5"))
        self.assertEqual(0, self.storage.countSamplesWithStaleMinHashes("4.4.5"))
        self.storage.setMinHashVersionForSamples("4.9.9")  # all samples
        self.assertEqual([], self.storage.getSamplesWithStaleMinHashes("4.9.9"))
        # dropping the sample's minhashes empties its functions and the band index, and forgets the version
        self.assertEqual(6, self.storage.deleteMinHashesForSample(sample_id))
        self.assertTrue(all(not f.minhash for f in self.storage.getFunctionsBySampleId(sample_id)))
        self.assertTrue(all(not f.minhash_shingle_composition for f in self.storage.getFunctionsBySampleId(sample_id)))
        self.assertEqual(0, self._numBandEntries())
        self.assertEqual([sample_id], self.storage.getSamplesWithStaleMinHashes("4.4.5"))
        self.assertEqual(0, self.storage.deleteMinHashesForSample(sample_id))
        self.assertEqual(0, self.storage.deleteMinHashesForSample(4242))

    def _numBandEntries(self):
        return sum(len(function_ids) for band in self.storage._bands.values() for function_ids in band.values())

    def _numStoredBinaries(self):
        return len(self.storage._sample_binaries)

    def _addSample(self, sha256):
        with open(self.example_file_path) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        report.sha256 = sha256
        sample_entry = self.storage.addSmdaReport(report)
        assert sample_entry is not None
        return sample_entry.sample_id

    def _addTwoSamples(self):
        return [self._addSample(sha256) for sha256 in (64 * "a", 64 * "b")]

    def testTheSameBytesAreStoredOnceForEverySampleTheyBelongTo(self):
        """#95: binaries are keyed by content, listing their samples, and a binary goes only with
        the last sample that refers to it."""
        self.storage.clearStorage()
        sample_a, sample_b = self._addTwoSamples()
        payload = b"MZ\x90\x00" * 5000
        self.assertTrue(self.storage.storeSampleBinary(sample_a, payload))
        self.assertTrue(self.storage.storeSampleBinary(sample_b, payload))
        self.assertEqual(1, self._numStoredBinaries())
        self.assertEqual(payload, self.storage.getSampleBinary(sample_a))
        self.assertEqual(payload, self.storage.getSampleBinary(sample_b))
        self.storage.deleteSample(sample_a)
        self.assertFalse(self.storage.hasSampleBinary(sample_a))
        self.assertEqual(payload, self.storage.getSampleBinary(sample_b), "still referred to by the other sample")
        self.assertEqual(1, self._numStoredBinaries())
        self.storage.deleteSample(sample_b)
        self.assertEqual(0, self._numStoredBinaries())

    def testStoringOtherBytesForASampleReleasesTheOnesItHadBefore(self):
        self.storage.clearStorage()
        sample_a, sample_b = self._addTwoSamples()
        self.storage.storeSampleBinary(sample_a, b"shared")
        self.storage.storeSampleBinary(sample_b, b"shared")
        self.storage.storeSampleBinary(sample_a, b"only a")
        self.assertEqual(b"only a", self.storage.getSampleBinary(sample_a))
        self.assertEqual(b"shared", self.storage.getSampleBinary(sample_b))
        self.assertEqual(2, self._numStoredBinaries())
        self.storage.storeSampleBinary(sample_b, b"only a")
        self.assertEqual(b"only a", self.storage.getSampleBinary(sample_b))
        self.assertEqual(1, self._numStoredBinaries(), "the shared bytes went with the last sample on them")
        # the same bytes again change nothing
        self.assertTrue(self.storage.storeSampleBinary(sample_b, b"only a"))
        self.assertEqual(1, self._numStoredBinaries())

    def testABinaryCanBeCheckedForAndStreamedWithoutReadingItWhole(self):
        """hasSampleBinary answers from the GridFS metadata and openSampleBinary hands back a
        handle, so neither the resubmission check in Worker.addBinarySample nor serving a
        sample pulls the whole file into memory."""
        self.storage.clearStorage()
        with open(self.example_file_path) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        sample_entry = self.storage.addSmdaReport(report)
        assert sample_entry is not None
        sample_id = sample_entry.sample_id
        self.assertFalse(self.storage.hasSampleBinary(sample_id))
        self.assertIsNone(self.storage.openSampleBinary(sample_id))
        payload = b"MZ\x00\x01" * 1000
        self.storage.storeSampleBinary(sample_id, payload)
        self.assertTrue(self.storage.hasSampleBinary(sample_id))
        handle = self.storage.openSampleBinary(sample_id)
        assert handle is not None
        self.assertEqual(payload[:4], handle.read(4), "a stream, not the whole file")
        self.assertEqual(payload[4:], handle.read())
        handle.close()
        self.storage.deleteSampleBinary(sample_id)
        self.assertFalse(self.storage.hasSampleBinary(sample_id))
        self.assertFalse(self.storage.hasSampleBinary(4242))

    def testASubmittedBinaryCanBeKeptAndGoesWithItsSample(self):
        # #95
        self.storage.clearStorage()
        with open(self.example_file_path) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        sample_entry = self.storage.addSmdaReport(report)
        assert sample_entry is not None
        self.assertIsNone(self.storage.getSampleBinary(sample_entry.sample_id))
        self.assertFalse(self.storage.storeSampleBinary(4242, b"nope"))
        self.assertTrue(self.storage.storeSampleBinary(sample_entry.sample_id, b"MZ\x00\x01" * 1000))
        self.assertEqual(b"MZ\x00\x01" * 1000, self.storage.getSampleBinary(sample_entry.sample_id))
        # storing again replaces
        self.assertTrue(self.storage.storeSampleBinary(sample_entry.sample_id, b"second"))
        self.assertEqual(b"second", self.storage.getSampleBinary(sample_entry.sample_id))
        self.assertTrue(self.storage.deleteSampleBinary(sample_entry.sample_id))
        self.assertFalse(self.storage.deleteSampleBinary(sample_entry.sample_id))
        self.storage.storeSampleBinary(sample_entry.sample_id, b"third")
        self.storage.deleteSample(sample_entry.sample_id)
        self.assertIsNone(self.storage.getSampleBinary(sample_entry.sample_id))

    def _deleteSampleButNotItsBinary(self, sample_id):
        """A deletion that dies between the sample and its binary, as a crash or a lost connection leaves it."""
        with patch.object(self.storage, "deleteSampleBinary", side_effect=RuntimeError("died")):
            with self.assertRaises(RuntimeError):
                self.storage.deleteSample(sample_id)
        self.assertFalse(self.storage.isSampleId(sample_id))

    def testBinariesOfSamplesThatAreGoneAreCountedThenDeleted(self):
        """#80: a deletion interrupted between a sample and its binary left the binary for good, and
        on a binary shared with another sample, the id left on it kept it past that one's deletion."""
        self.storage.clearStorage()
        sample_a, sample_b = self._addTwoSamples()
        payload = b"MZ" + bytes(range(256)) * 2000
        self.storage.storeSampleBinary(sample_a, payload)
        self.storage.storeSampleBinary(sample_b, payload)
        self._deleteSampleButNotItsBinary(sample_a)
        stale_id = {"binaries": 0, "stale_sample_ids": 1, "chunk_files": 0}
        self.assertEqual({"dry_run": True, **stale_id}, self.storage.deleteOrphanedSampleBinaries(dry_run=True))
        self.assertEqual({"dry_run": False, **stale_id}, self.storage.deleteOrphanedSampleBinaries())
        self.assertEqual(payload, self.storage.getSampleBinary(sample_b))
        # with the gone sample taken off, the binary goes with the last one that exists
        self.storage.deleteSample(sample_b)
        self.assertEqual(0, self._numStoredBinaries())
        sample_c, _ = self._addTwoSamples()
        self.storage.storeSampleBinary(sample_c, payload)
        self._deleteSampleButNotItsBinary(sample_c)
        orphan = {"binaries": 1, "stale_sample_ids": 0, "chunk_files": 0}
        self.assertEqual({"dry_run": True, **orphan}, self.storage.deleteOrphanedSampleBinaries(dry_run=True))
        self.assertEqual(1, self._numStoredBinaries())
        self.assertEqual({"dry_run": False, **orphan}, self.storage.deleteOrphanedSampleBinaries())
        self.assertEqual(0, self._numStoredBinaries())
        self.assertEqual({"dry_run": False, "binaries": 0, "stale_sample_ids": 0, "chunk_files": 0}, self.storage.deleteOrphanedSampleBinaries())

    def _storeBinaryForIds(self, payload, sample_ids):
        """A binary carrying whatever ids, as an edit outside MCRIT can leave them."""
        self.storage._sample_binaries[hashlib.sha256(payload).hexdigest()] = (payload, set(sample_ids))

    def testAnIdOfAnotherNumericTypeIsLookedUpAndAnyOtherIdKept(self):
        """#80: 5.0 names sample 5 as 5 does, and a number naming no sample is gone whatever its type;
        an id that is not a number cannot be looked up, and keeps its binary as a missing list does."""
        self.storage.clearStorage()
        sample_a, sample_b = self._addTwoSamples()
        self._storeBinaryForIds(b"MZ double", [float(sample_a)])
        self._storeBinaryForIds(b"MZ mixed", [sample_b, 4242.0])
        self._storeBinaryForIds(b"MZ no numbers", ["4242", None, True])
        self.assertEqual({"dry_run": False, "binaries": 0, "stale_sample_ids": 1, "chunk_files": 0}, self.storage.deleteOrphanedSampleBinaries())
        self.assertEqual(3, self._numStoredBinaries())
        self.assertEqual(b"MZ double", self.storage.getSampleBinary(sample_a))
        self.assertEqual(b"MZ mixed", self.storage.getSampleBinary(sample_b))
        self.assertEqual({"dry_run": False, "binaries": 0, "stale_sample_ids": 0, "chunk_files": 0}, self.storage.deleteOrphanedSampleBinaries())

    def testANegativeIdIsLookedUpAmongTheQuerySamples(self):
        """#80: a negative id names a query sample, as in isSampleId: its binary stays while the
        query sample exists, and goes once no query sample has the id."""
        self.storage.clearStorage()
        with open(self.example_file_path) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        query_entry = self.storage.addSmdaReport(report, isQuery=True)
        assert query_entry is not None
        self.assertLess(query_entry.sample_id, 0)
        self.assertTrue(self.storage.storeSampleBinary(query_entry.sample_id, b"MZ query"))
        self._storeBinaryForIds(b"MZ gone query", [-4242])
        self.assertEqual({"dry_run": False, "binaries": 1, "stale_sample_ids": 0, "chunk_files": 0}, self.storage.deleteOrphanedSampleBinaries())
        self.assertEqual(b"MZ query", self.storage.getSampleBinary(query_entry.sample_id))
        self.assertEqual(1, self._numStoredBinaries())

    def testSampleHandling(self):
        self.storage.clearStorage()
        # addSmdaReport rejects duplicate SHA256 values, so each fixture report gets a distinct hash.
        with open(self.example_file_path) as fjson:
            smda_json = json.load(fjson)
        smda_report_a = SmdaReport.fromDict(smda_json)
        assert smda_report_a is not None
        smda_report_a.family = "family_1"
        smda_report_a.is_library = False
        smda_report_a.sha256 = 64 * "a"
        smda_report_b = SmdaReport.fromDict(smda_json)
        assert smda_report_b is not None
        smda_report_b.family = "family_1"
        smda_report_b.is_library = False
        smda_report_b.sha256 = 64 * "b"
        smda_report_c = SmdaReport.fromDict(smda_json)
        assert smda_report_c is not None
        smda_report_c.family = "family_2"
        smda_report_c.is_library = False
        smda_report_c.sha256 = 64 * "c"
        smda_report_d = SmdaReport.fromDict(smda_json)
        assert smda_report_d is not None
        smda_report_d.family = "family_3"
        smda_report_d.is_library = True
        smda_report_d.version = "3.42"
        smda_report_d.sha256 = 64 * "d"
        self.storage.addSmdaReport(smda_report_a)
        self.storage.addSmdaReport(smda_report_b)
        self.storage.addSmdaReport(smda_report_c)
        sample_entry_d = self.storage.addSmdaReport(smda_report_d)
        # produce minhashes for  later testing of clean deletion
        unhashed_function_ids = self.storage.getUnhashedFunctions(None, only_function_ids=True)
        unhashed_functions = self.storage.getUnhashedFunctions(unhashed_function_ids)
        # minhashes = self.calculateMinHashes(unhashed_functions)
        from smda.common.BinaryInfo import BinaryInfo
        from smda.common.SmdaFunction import SmdaFunction

        from mcrit.minhash.MinHasher import MinHasher

        minhasher = MinHasher(MinHashConfig(), ShinglerConfig())
        minhashes = []
        smda_functions = []
        for func in unhashed_functions:
            binary_info = BinaryInfo(b"")
            binary_info.architecture = func.architecture
            smda_functions.append((func.function_id, SmdaFunction.fromDict(func.xcfg, binary_info=binary_info)))
        smda_functions = [(function_id, smda_function) for function_id, smda_function in smda_functions if minhasher.isMinHashableFunction(smda_function)]
        for smda_function in smda_functions:
            minhashes.append(minhasher.calculateMinHashFromStorage(smda_function))
        if minhashes:
            self.storage.addMinHashes(minhashes)
        # start tests
        self.assertIsInstance(sample_entry_d, SampleEntry)
        self.assertEqual(sample_entry_d.sample_id, 3)
        self.assertEqual(None, self.storage.addSmdaReport(smda_report_d))

        self.assertEqual([0, 1, 2, 3], self.storage.getSampleIds())
        self.assertTrue(self.storage.isSampleId(0))
        self.assertFalse(self.storage.isSampleId(4))
        self.assertEqual(None, self.storage.getSampleById(4))
        self.assertEqual(2, self.storage.getSampleById(2).sample_id)
        self.assertEqual(None, self.storage.getSampleIdByFunctionId(40))
        self.assertEqual(3, self.storage.getSampleIdByFunctionId(30))
        self.assertEqual(None, self.storage.getSamplesByFamilyId(4))
        self.assertEqual([0, 1], [s.sample_id for s in self.storage.getSamplesByFamilyId(1)])
        self.assertEqual(None, self.storage.getLibraryInfoForSampleId(2))
        self.assertEqual({"family": "family_3", "version": "3.42"}, self.storage.getLibraryInfoForSampleId(3))

        self.assertEqual(None, self.storage.getLibraryInfoForSampleId(1000))

        self.assertEqual(0, self.storage.getSampleBySha256(64 * "a").sample_id)
        self.assertEqual(None, self.storage.getSampleBySha256(64 * "z"))

        # test modifications
        self.storage.modifySample(3, {"family_name": "changed_family", "version": "new_version", "component": "new_component", "is_library": True})
        self.assertEqual("changed_family", self.storage.getSampleById(3).family)
        self.assertEqual("new_version", self.storage.getSampleById(3).version)
        self.assertEqual("new_component", self.storage.getSampleById(3).component)
        self.assertEqual(True, self.storage.getSampleById(3).is_library)

        # test deletions
        self.assertFalse(self.storage.deleteSample(1000))
        functions_to_be_deleted = self.storage.getFunctionsBySampleId(3)
        function_ids_to_be_deleted = [f.function_id for f in functions_to_be_deleted]
        minhashes_of_deleted_functions = [f.getMinHash(minhash_bits=MinHashConfig.MINHASH_SIGNATURE_BITS) for f in functions_to_be_deleted if f.minhash]
        delete_result = self.storage.deleteSample(3)
        self.assertTrue(delete_result)
        self.assertEqual(None, self.storage.getSampleById(3))
        # functions, minhashes will be cascadically deleted
        self.assertEqual(None, self.storage.getSampleIdByFunctionId(30))
        # no function id should be contained in minhash bands
        for minhash in minhashes_of_deleted_functions:
            candidates = self.storage.getCandidatesForMinHash(minhash)
            self.assertTrue(len(set(candidates).intersection(set(function_ids_to_be_deleted))) == 0)
        new_report_d = self.storage.addSmdaReport(smda_report_d)
        self.assertIsNotNone(new_report_d)
        self.assertEqual(new_report_d.sample_id, 4)
        self.assertTrue(self.storage.isFunctionId(49))

    def testGetSampleBySha256(self):
        self.storage.clearStorage()
        # an empty collection must yield None straight from the lookup, without a count-based emptiness guard
        self.assertEqual(None, self.storage.getSampleBySha256(64 * "0"))
        smda_report = SmdaReport.fromFile(self.example_file_path)
        sample_entry = self.storage.addSmdaReport(smda_report)
        self.assertEqual(sample_entry.sample_id, self.storage.getSampleBySha256(smda_report.sha256).sample_id)
        self.assertEqual(None, self.storage.getSampleBySha256(64 * "0"))

    def testGetPresentSha256s(self):
        self.storage.clearStorage()
        self.assertEqual(set(), self.storage.getPresentSha256s([]))
        smda_report = SmdaReport.fromFile(self.example_file_path)
        self.storage.addSmdaReport(smda_report)
        absent = [f"{index:064x}" for index in range(25)]
        self.assertEqual({smda_report.sha256}, self.storage.getPresentSha256s(absent + [smda_report.sha256, smda_report.sha256, 7]))
        # only what can be a sha256 is looked up: keys this long took one $in query beyond 16 MB
        self.assertEqual(set(), self.storage.getPresentSha256s(["x" * (9 * 1024 * 1024), "y" * (9 * 1024 * 1024), "zz" * 32]))
        if isinstance(self.storage, MongoDbStorage):
            # one query per chunk: 26 values in chunks of 10 take three
            with patch.object(MongoDbStorage, "_PRESENT_SHA256S_CHUNK", 10), patch.object(Collection, "find", autospec=True, side_effect=Collection.find) as find:
                self.assertEqual({smda_report.sha256}, self.storage.getPresentSha256s(absent + [smda_report.sha256]))
            self.assertEqual(3, len([call for call in find.call_args_list if call.args[0].name == "samples"]))

    def testFunctionHandling(self):
        self.storage.clearStorage()
        smda_report_a = SmdaReport.fromFile(self.example_file_path)
        assert smda_report_a is not None
        smda_report_a.sha256 = 64 * "a"
        smda_report_a.family = "family_1"
        smda_report_b = SmdaReport.fromFile(self.example_file_path)
        assert smda_report_b is not None
        smda_report_b.family = "family_1"
        smda_report_b.sha256 = 64 * "b"
        self.storage.addSmdaReport(smda_report_a)
        self.storage.addSmdaReport(smda_report_b)

        self.assertTrue(self.storage.isFunctionId(0))
        self.assertTrue(self.storage.isFunctionId(1))
        self.assertFalse(self.storage.isFunctionId(30))
        functions = self.storage.getFunctionsBySampleId(1)
        self.assertIsNotNone(functions)
        self.assertEqual(list(range(10, 20)), [entry.function_id for entry in functions])

        function = self.storage.getFunctionById(1, with_xcfg=False)
        self.assertIsNone(function.xcfg)
        function = self.storage.getFunctionById(1, with_xcfg=True)
        self.assertEqual(1, function.function_id)
        self.assertNotEqual({}, function.xcfg)
        self.storage.deleteXcfgForSampleId(function.sample_id)
        function = self.storage.getFunctionById(1, with_xcfg=True)
        self.assertEqual({}, function.xcfg)
        function2 = self.storage.getFunctionById(15, with_xcfg=True)
        self.assertNotEqual({}, function2.xcfg)
        self.storage.deleteXcfgData()
        function2 = self.storage.getFunctionById(15, with_xcfg=True)
        self.assertEqual({}, function2.xcfg)

        self.assertIsNone(self.storage.getFunctionById(1000))
        functions = self.storage.getFunctionsBySampleId(1000)
        self.assertIsNone(functions)

        self.storage.deleteXcfgForSampleId(1000)

    def testHashHandling(self):
        storage_config = StorageConfig()
        storage_config.STORAGE_BANDS = {2: 2, 3: 8}
        storage_config.STORAGE_BAND_SEED = 0

        self.storage.clearStorage()
        with open(self.example_file_path) as fjson:
            smda_json = json.load(fjson)
        smda_report_a = SmdaReport.fromDict(smda_json)
        assert smda_report_a is not None
        smda_report_a.sha256 = 64 * "a"
        smda_report_a.family = "family_1"
        smda_report_b = SmdaReport.fromDict(smda_json)
        assert smda_report_b is not None
        smda_report_b.family = "family_1"
        smda_report_b.sha256 = 64 * "b"
        self.storage.addSmdaReport(smda_report_a)
        self.storage.addSmdaReport(smda_report_b)

        # pichash tests
        sample_entry = SampleEntry(smda_report_a, sample_id=1, family_id=1)
        smda_function_356 = smda_report_a.getFunction(356)
        assert smda_function_356 is not None
        function_entry = FunctionEntry(sample_entry, smda_function_356, 1)
        # Will this work?
        initial_pichash = function_entry.pichash
        pichashes = self.storage.getPicHashMatchesByFunctionId(1)
        self.assertTrue(initial_pichash in pichashes)
        family_sample_and_function_ids = self.storage.getMatchesForPicHash(initial_pichash)
        self.assertTrue(self.storage.isPicHash(initial_pichash))
        self.assertEqual(set([(1, 0, 1), (1, 1, 11)]), family_sample_and_function_ids)

        not_a_pichash = 0
        self.assertEqual(set(), self.storage.getMatchesForPicHash(not_a_pichash))

        pichashes_by_function_ids = self.storage.getPicHashMatchesByFunctionIds(list(range(10, 20)))
        pichashes_by_sample_id = self.storage.getPicHashMatchesBySampleId(1)
        self.assertEqual(pichashes_by_function_ids, pichashes_by_sample_id)

        self.assertIsNone(self.storage.getPicHashMatchesBySampleId(1000))
        self.assertIsNone(self.storage.getPicHashMatchesByFunctionId(1000))
        self.assertEqual(pichashes, self.storage.getPicHashMatchesByFunctionIds([1, 1, 1000]))

        # minhash tests
        minhash_a = MinHash(function_id=1, minhash_signature=[0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39], minhash_bits=8)
        minhash_b = MinHash(function_id=3, minhash_signature=[0x30, 0x31, 0x30, 0x33, 0x30, 0x30, 0x30, 0x37, 0x38, 0x39], minhash_bits=8)
        function_entry = self.storage.getFunctionById(1)
        self.assertEqual(b"", function_entry.minhash)
        status = self.storage.addMinHash(minhash_a)
        self.assertTrue(status)
        self.storage.addMinHash(minhash_b)
        function_entry = self.storage.getFunctionById(1)
        minhash_queried = self.storage.getMinHashByFunctionId(1)
        self.assertEqual(minhash_a.getMinHash(), minhash_queried)
        minhash_queried = self.storage.getMinHashByFunctionId(3)
        self.assertEqual(minhash_b.getMinHash(), minhash_queried)

        self.assertFalse(self.storage.addMinHash(MinHash(function_id=1000)))
        self.assertFalse(self.storage.addMinHash(MinHash(function_id=None)))

        self.assertEqual(None, self.storage.getMinHashByFunctionId(1000))

        # minhash band tests
        candidates = self.storage.getCandidatesForMinHash(minhash_a)
        self.assertEqual(set([1, 3]), candidates)

        candidates = self.storage.getCandidatesForMinHashes({1000: minhash_a})
        self.assertEqual({1000: set([1, 3])}, candidates)

        # band rebuild test
        self.storage.rebuildMinhashBandIndex()
        minhash_c = MinHash(function_id=1000, minhash_signature=[0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39], minhash_bits=8)
        candidates_after = self.storage.getCandidatesForMinHashes({1000: minhash_c})
        self.assertEqual(candidates, candidates_after)

    def testRebuildMinhashBandIndexLeavesOutMinHashesOfAnotherLength(self):
        """The rebuild empties every band first, so a stored minhash it cannot band - imports stored
        them at any length - must not end it there, leaving the index empty on every run."""
        self.storage.clearStorage()
        smda_report = SmdaReport.fromFile(self.example_file_path)
        assert smda_report is not None
        self.storage.addSmdaReport(smda_report)
        minhashes = [MinHash(function_id=function_id, minhash_signature=[0x30 + function_id + index for index in range(10)], minhash_bits=8) for function_id in [0, 2, 3, 5]]
        self.storage.addMinHashes(minhashes)
        # stored as an import does, without banding: one too short for the projection, one too long
        odd_entries = []
        for minhash_bytes in (bytes(3), bytes(range(11))):
            function_entry = self.storage.getFunctionById(1)
            assert function_entry is not None
            function_entry.minhash = minhash_bytes
            odd_entries.append(function_entry)
        odd_entries = self.storage.importFunctionEntries(odd_entries)
        assert odd_entries is not None

        self.storage.rebuildMinhashBandIndex()

        for minhash in minhashes:
            self.assertIn(minhash.function_id, self.storage.getCandidatesForMinHash(minhash))
        # the long one shares its first ten entries with this signature, and is not a candidate of it
        candidates = self.storage.getCandidatesForMinHash(MinHash(function_id=1000, minhash_signature=list(range(10)), minhash_bits=8))
        self.assertNotIn(odd_entries[1].function_id, candidates)

    def testMatchingCache(self):
        cache = self.storage.createMatchingCache([])
        self.assertTrue(hasattr(cache, "getMinHashByFunctionId"))
        self.assertTrue(hasattr(cache, "getSampleIdByFunctionId"))

    def testMatchingCacheAllowSelfReturnDoesNotMutateStorage(self):
        self.storage.clearStorage()
        smda_report = SmdaReport.fromFile(self.example_file_path)
        assert smda_report is not None
        self.storage.addSmdaReport(smda_report)

        cache = self.storage.createMatchingCache([0], allow_self_return=True)
        cache_only_entry = self.storage.getFunctionById(0, with_xcfg=True)
        cache_only_entry.sample_id = 999
        cache_only_entry.minhash = b"cache-only-minhash"
        cache.addFunctionEntriesToCache([cache_only_entry])

        self.assertEqual(0, self.storage.getSampleIdByFunctionId(0))
        self.assertNotEqual(b"cache-only-minhash", self.storage.getMinHashByFunctionId(0))
        self.assertEqual(999, cache.getSampleIdByFunctionId(0))
        self.assertEqual(b"cache-only-minhash", cache.getMinHashByFunctionId(0))
        self.assertEqual(set([0]), cache.getFunctionIdsBySampleId(999))

    def testMatchingCacheSupportsQueryFunctions(self):
        self.storage.clearStorage()
        smda_report = SmdaReport.fromFile(self.example_file_path)
        assert smda_report is not None
        query_sample = self.storage.addSmdaReport(smda_report, isQuery=True)
        assert query_sample is not None
        query_function_ids = self.storage.getFunctionIdsBySampleId(query_sample.sample_id)
        assert query_function_ids is not None
        query_function_id = query_function_ids[0]
        query_function = self.storage.getFunctionById(query_function_id)
        assert query_function is not None

        for allow_self_return in (False, True):
            cache = self.storage.createMatchingCache([query_function_id], allow_self_return=allow_self_return)
            self.assertEqual(query_sample.sample_id, cache.getSampleIdByFunctionId(query_function_id))
            self.assertEqual(query_function.minhash, cache.getMinHashByFunctionId(query_function_id))
            self.assertEqual(set([query_function_id]), set(cache.getFunctionIdsBySampleId(query_sample.sample_id)))

    def testMinHashesForQueryFunctionsAreNotBanded(self):
        self.storage.clearStorage()
        smda_report = SmdaReport.fromFile(self.example_file_path)
        query_sample = self.storage.addSmdaReport(smda_report, isQuery=True)
        assert query_sample is not None
        query_function_ids = sorted(self.storage.getFunctionIdsBySampleId(query_sample.sample_id))
        # query functions live in their own collection, keyed by a negative function id
        self.assertTrue(all(function_id < 0 for function_id in query_function_ids))

        single = MinHash(function_id=query_function_ids[0], minhash_signature=[0x30 + index for index in range(10)], minhash_bits=8)
        self.assertTrue(self.storage.addMinHash(single))
        self.assertEqual(single.getMinHash(), self.storage.getMinHashByFunctionId(single.function_id))
        # they are only ever query input, so they must not become candidates for anyone
        self.assertEqual(set(), self.storage.getCandidatesForMinHash(single))

        # the same holds for the bulk path, which additionally skips functions that do not exist
        bulk = MinHash(function_id=query_function_ids[1], minhash_signature=[0x40 + index for index in range(10)], minhash_bits=8)
        unknown = MinHash(function_id=-9999, minhash_signature=[0x50 + index for index in range(10)], minhash_bits=8)
        self.storage.addMinHashes([bulk, unknown])
        self.assertEqual(bulk.getMinHash(), self.storage.getMinHashByFunctionId(bulk.function_id))
        self.assertEqual(set(), self.storage.getCandidatesForMinHash(bulk))
        self.assertIsNone(self.storage.getMinHashByFunctionId(unknown.function_id))
        self.assertFalse(self.storage.addMinHash(unknown))

    def testGetSamplesIsQuery(self):
        self.storage.clearStorage()
        smda_report = SmdaReport.fromFile(self.example_file_path)
        assert smda_report is not None
        query_sample = self.storage.addSmdaReport(smda_report, isQuery=True)
        assert query_sample is not None

        # query samples live in their own collection and must not show up in the regular listing
        self.assertEqual([], self.storage.getSamples(start_index=0, limit=0))
        query_samples = self.storage.getSamples(start_index=0, limit=0, is_query=True)
        self.assertEqual([query_sample.sample_id], [entry.sample_id for entry in query_samples])
        self.assertEqual(query_sample.sample_id, self.storage.getSampleBySha256(smda_report.sha256, is_query=True).sample_id)
        self.assertIsNone(self.storage.getSampleBySha256(smda_report.sha256))

    def testUniqueBlocks(self):
        self.storage.clearStorage()
        smda_report = SmdaReport.fromFile(self.example_file_path)
        assert smda_report is not None
        sample_entry = self.storage.addSmdaReport(smda_report)
        assert sample_entry is not None

        result = self.storage.getUniqueBlocks([sample_entry.sample_id])
        unique_blocks = result["unique_blocks"]
        self.assertTrue(unique_blocks)
        # Worker.getUniqueBlocks reads these off every entry to build the block cover, so both
        # backends have to deliver the same shape (the memory one used to omit three of them)
        for block in unique_blocks.values():
            self.assertEqual({"samples", "length", "function_id", "sample_id", "offset", "instructions", "escaped_sequence", "score"}, set(block.keys()))
        # every block is unique to the only sample in storage
        self.assertEqual(len(unique_blocks), result["statistics"]["unique_blocks_overall"])
        for block in unique_blocks.values():
            self.assertEqual([sample_entry.sample_id], list(block["samples"]))
            # instructions are looked up in the xcfg by block offset - this is where the two
            # backends key their blocks differently (int vs. str after a JSON round trip)
            self.assertTrue(block["instructions"], f"no instructions extracted for block at offset {block['offset']}")

    def testMatchesForPicBlockHash(self):
        self.storage.clearStorage()
        smda_report = SmdaReport.fromFile(self.example_file_path)
        assert smda_report is not None
        sample_entry = self.storage.addSmdaReport(smda_report)
        assert sample_entry is not None

        function_entries = self.storage.getFunctionsBySampleId(sample_entry.sample_id)
        assert function_entries is not None
        picblockhash = next(fe.picblockhashes[0]["hash"] for fe in function_entries if fe.picblockhashes)
        matches = self.storage.getMatchesForPicBlockHash(picblockhash)
        self.assertTrue(matches)
        for match in matches:
            self.assertEqual(4, len(match))
            self.assertEqual(sample_entry.sample_id, match[1])

    def testSubmissionSurvivesAwkwardInstructionBytes(self):
        # #85: submitting a report used to die on a single instruction, because SmdaBasicBlock
        # computed its opcode block hash eagerly and getDetailed() asserted that capstone decodes
        # the stored bytes to exactly one instruction. Both were fixed in SMDA 4.0.0, below the
        # floor declared here, and MCRIT never asks for that hash itself - this pins the boundary
        # so a future SMDA change cannot quietly drag the submission path back into the escaper.
        for label, instruction_bytes, mnemonic, operands in [
            # capstone splits this into `wait` + `fnstcw word ptr [esp]` where SMDA/IDA report one
            ("x87 WAIT prefix", "9bd93c24", "fnstcw", "word ptr [esp]"),
            # bytes capstone cannot decode at all, as a report from another disassembler may carry
            ("undecodable", "0f04", "unknown", ""),
        ]:
            with self.subTest(instruction=label):
                self.storage.clearStorage()
                with open(self.example_file_path) as fjson:
                    smda_json = json.load(fjson)
                function_id = sorted(smda_json["xcfg"])[0]
                block_id = sorted(smda_json["xcfg"][function_id]["blocks"])[0]
                block = smda_json["xcfg"][function_id]["blocks"][block_id]
                block[0] = [block[0][0], instruction_bytes, mnemonic, operands]
                report = SmdaReport.fromDict(smda_json)
                assert report is not None
                report.sha256 = 64 * "e"

                sample_entry = self.storage.addSmdaReport(report)
                self.assertIsNotNone(sample_entry)
                assert sample_entry is not None
                function_entries = self.storage.getFunctionsBySampleId(sample_entry.sample_id)
                self.assertTrue(function_entries)

    def testGetSampleEntriesByIds(self):
        # #111's batch read: one $in per collection instead of one find_one per sample_id
        self.storage.clearStorage()
        report_a, report_b = self._twoReports()
        sample_a = self.storage.addSmdaReport(report_a)
        sample_b = self.storage.addSmdaReport(report_b)
        assert sample_a is not None and sample_b is not None
        query_sample = self.storage.addSmdaReport(report_a, isQuery=True)
        assert query_sample is not None
        self.assertLess(query_sample.sample_id, 0)
        unknown_id = max(sample_a.sample_id, sample_b.sample_id) + 1000
        requested_ids = [sample_a.sample_id, sample_b.sample_id, query_sample.sample_id, unknown_id, sample_a.sample_id]
        entries = self.storage.getSampleEntriesByIds(requested_ids)
        # the unknown id is left out, the duplicate is answered once
        self.assertEqual({sample_a.sample_id, sample_b.sample_id, query_sample.sample_id}, set(entries.keys()))
        self.assertEqual(sample_a.toDict(), entries[sample_a.sample_id].toDict())
        self.assertEqual(sample_b.toDict(), entries[sample_b.sample_id].toDict())
        self.assertEqual(query_sample.toDict(), entries[query_sample.sample_id].toDict())
        self.assertEqual({}, self.storage.getSampleEntriesByIds([]))
        self.assertEqual({}, self.storage.getSampleEntriesByIds([unknown_id]))

    def testGetFamilyEntriesByIds(self):
        self.storage.clearStorage()
        id_a = self.storage.addFamily("family_a")
        id_b = self.storage.addFamily("family_b")
        unknown_id = max(id_a, id_b) + 1000
        entries = self.storage.getFamilyEntriesByIds([id_a, id_b, unknown_id, id_a])
        # the unknown id is left out, the duplicate is answered once
        self.assertEqual({id_a, id_b}, set(entries.keys()))
        self.assertEqual("family_a", entries[id_a].family_name)
        self.assertEqual("family_b", entries[id_b].family_name)
        # batch entries carry no sample list, same as getFamily
        self.assertIsNone(entries[id_a].samples)
        self.assertIsNone(entries[id_b].samples)
        self.assertEqual({}, self.storage.getFamilyEntriesByIds([]))
        self.assertEqual({}, self.storage.getFamilyEntriesByIds([unknown_id]))
        # nor after GET /families/<id> has attached one to what getFamily handed out
        family = self.storage.getFamily(id_a)
        assert family is not None
        family.samples = {}
        self.assertIsNone(self.storage.getFamilyEntriesByIds([id_a])[id_a].samples)
        self.assertNotIn("samples", self.storage.getFamilyEntriesByIds([id_a])[id_a].toDict())

    def testKeptBinariesSurviveTheContentRoundTrip(self):
        """MemoryStorage's whole state travels as getContent/setContent, through JSON - kept
        binaries included, or a restored instance silently loses them (#95)."""
        if self._storage_config.STORAGE_METHOD != StorageFactory.STORAGE_METHOD_MEMORY:
            self.skipTest("content round trip is MemoryStorage's persistence")
        self.storage.clearStorage()
        sample_a, sample_b = self._addTwoSamples()
        payload = b"MZ\x90\x00\xff" * 100
        self.storage.storeSampleBinary(sample_a, payload)
        self.storage.storeSampleBinary(sample_b, payload)
        content = json.loads(json.dumps(self.storage.getContent()))
        self.storage.clearStorage()
        self.storage.setContent(content)
        self.assertEqual(payload, self.storage.getSampleBinary(sample_a))
        self.storage.deleteSample(sample_a)
        self.assertEqual(payload, self.storage.getSampleBinary(sample_b), "the restored binary still lists both samples")

    def testContentSavedBeforeBinariesWereKeptLoads(self):
        if self._storage_config.STORAGE_METHOD != StorageFactory.STORAGE_METHOD_MEMORY:
            self.skipTest("content round trip is MemoryStorage's persistence")
        self.storage.clearStorage()
        content = json.loads(json.dumps(self.storage.getContent()))
        del content["sample_binaries"]
        self.storage.setContent(content)
        self.assertEqual({}, self.storage._sample_binaries)

    def testTheContentLeavesOutTheQuerySampleExtras(self):
        # query samples are not part of the saved content, so their extras must not be either
        if self._storage_config.STORAGE_METHOD != StorageFactory.STORAGE_METHOD_MEMORY:
            self.skipTest("content round trip is MemoryStorage's persistence")
        self.storage.clearStorage()
        report = self._reportWithDataRefs()
        sample_entry = self.storage.addSmdaReport(report)
        query_entry = self.storage.addSmdaReport(report, isQuery=True)
        assert sample_entry is not None and query_entry is not None
        self.assertIsNotNone(self.storage.getSmdaExtras(query_entry.sample_id))
        content = json.loads(json.dumps(self.storage.getContent()))
        self.storage.clearStorage()
        self.storage.setContent(content)
        self.assertIsNotNone(self.storage.getSmdaExtras(sample_entry.sample_id))
        self.assertIsNone(self.storage.getSmdaExtras(query_entry.sample_id))
        self.assertTrue(all(sample_id >= 0 for sample_id in self.storage._smda_extras))

    def testSubstringSearchOnNonStringFieldsAgreesWithMongoDb(self):
        self.storage.clearStorage()
        with open(self.example_file_path) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        self.storage.addSmdaReport(report)

        def search(term):
            cursor = FullSearchCursor(None, [("function_id", True)])
            return sorted(self.storage.findFunctionByString(SearchQueryParser().parse(term), cursor=cursor, max_num_results=1000))

        all_ids = search("function_id:>=0")
        self.assertTrue(all_ids)
        # a number is not text: "?" never finds it, "!?" always does
        self.assertEqual([], search("sample_id:?0"))
        self.assertEqual(all_ids, search("sample_id:!?0"))
        self.assertEqual(all_ids, search("offset:!?zz"))
        # a pichash is searched as the hex digits it is stored as
        function_entry = self.storage.getFunctionById(all_ids[0])
        assert function_entry is not None
        digits = hex(function_entry.pichash)[2:10]
        with_digits = search(f"pichash:?{digits}")
        self.assertIn(function_entry.function_id, with_digits)
        self.assertEqual(sorted(set(all_ids) - set(with_digits)), search(f"pichash:!?{digits}"))
        self.assertEqual([], search("pichash:?zz"))
        self.assertEqual(all_ids, search("pichash:!?zz"))
        # a timestamp is searched as the text it is stored as
        sample_entry = self.storage.getSampleById(function_entry.sample_id)
        assert sample_entry is not None and sample_entry.timestamp is not None
        sample_cursor = FullSearchCursor(None, [("sample_id", True)])
        stamp = sample_entry.timestamp.strftime(TIMESTAMP_FORMAT)[:13]
        self.assertEqual([sample_entry.sample_id], list(self.storage.findSampleByString(SearchQueryParser().parse(f"timestamp:?{stamp}"), cursor=sample_cursor)))
        self.assertEqual([], list(self.storage.findSampleByString(SearchQueryParser().parse(f"timestamp:!?{stamp}"), cursor=sample_cursor)))
        # a list matches when one of its elements does
        self.storage.modifyFamily(sample_entry.family_id, {"actors": ["apt-zz", "other"]})
        family_cursor = FullSearchCursor(None, [("family_id", True)])
        self.assertEqual([sample_entry.family_id], list(self.storage.findFamilyByString(SearchQueryParser().parse("actors:?apt-z"), cursor=family_cursor)))
        self.assertNotIn(sample_entry.family_id, self.storage.findFamilyByString(SearchQueryParser().parse("actors:!?apt-z"), cursor=family_cursor))

    # --- function labels, searched with the qualified field ----

    LABEL = "function_labels.function_label"

    def _storageWithLabelledFunctions(self):
        self.storage.clearStorage()
        with open(self.example_file_path) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        self.storage.addSmdaReport(report)
        function_ids = sorted(entry.function_id for entry in self.storage.getFunctionsBySampleId(0) or [])
        # renamed after being labelled: the term is left in a label only
        self.storage.modifyFunction(function_ids[0], {"function_name": "qz_label_only"}, username="alice")
        self.storage.modifyFunction(function_ids[0], {"function_name": "plain_renamed"}, username="bob")
        # in the name and in the label it was given with it
        self.storage.modifyFunction(function_ids[1], {"function_name": "qz_both"}, username="alice")
        return function_ids

    def _searchFunctionIds(self, term, sort_by="function_id", max_num_results=1000):
        sort_list = [(sort_by, True), ("function_id", True)] if sort_by != "function_id" else [("function_id", True)]
        cursor = FullSearchCursor(None, sort_list)
        return list(self.storage.findFunctionByString(SearchQueryParser().parse(term), cursor=cursor, max_num_results=max_num_results))

    def _otherLabelsOf(self, function_id):
        """The labels other than its name that a plain term finds the function by (#301): derived on
        the fly in memory, stored in the function document on MongoDB."""
        return sorted(self.storage._functions[function_id].getOtherLabels())

    def testPlainFunctionSearchMatchesNameAndOtherLabels(self):
        # a plain term finds a function by its name and by a label its name no longer holds (#301)
        function_ids = self._storageWithLabelledFunctions()
        labelled, named = function_ids[0], function_ids[1]
        self.assertEqual([labelled], self._searchFunctionIds("qz_label_only"))
        self.assertEqual([labelled], self._searchFunctionIds("QZ_LABEL"))
        self.assertEqual([labelled], self._searchFunctionIds("plain_renamed"))
        self.assertEqual([labelled, named], self._searchFunctionIds("qz_"))
        self.assertEqual([labelled, named], self._searchFunctionIds("qz_", sort_by="function_name"))
        self.assertEqual([labelled], self._searchFunctionIds("qz_label_only sample_id:0"))
        self.assertEqual([], self._searchFunctionIds("qz_label_only sample_id:1"))
        self.assertEqual([labelled, named], self._searchFunctionIds("qz_label_only OR qz_both"))
        self.assertEqual([], self._searchFunctionIds("zzzzq"))
        # a qualified name is the name alone
        self.assertEqual([named], self._searchFunctionIds("function_name:?qz_"))
        self.assertEqual(["qz_label_only"], self._otherLabelsOf(labelled))

    def testNegatedPlainTermMatchesNeitherNameNorOtherLabel(self):
        function_ids = self._storageWithLabelledFunctions()
        labelled, named = function_ids[0], function_ids[1]
        all_ids = self._searchFunctionIds("function_id:>=0")
        self.assertEqual([i for i in all_ids if i not in (labelled, named)], self._searchFunctionIds("NOT qz_"))
        # by the other label alone, and by the name alone
        self.assertEqual([i for i in all_ids if i != labelled], self._searchFunctionIds("NOT qz_label_only"))
        self.assertEqual([i for i in all_ids if i != labelled], self._searchFunctionIds("NOT plain_renamed"))
        self.assertEqual(all_ids, self._searchFunctionIds("NOT zzzzq"))
        self.assertEqual([named], self._searchFunctionIds("qz_ NOT label_only"))
        self.assertEqual([named], self._searchFunctionIds("qz_ NOT plain", sort_by="function_name"))

    def testALabelEqualToTheNameIsNoOtherLabel(self):
        function_ids = self._storageWithLabelledFunctions()
        named = function_ids[1]
        # the same name as a label by two users: still the name, not another label
        self.storage.modifyFunction(named, {"function_name": "qz_both"}, username="bob")
        self.assertEqual([], self._otherLabelsOf(named))
        self.assertEqual([named], self._searchFunctionIds("qz_both"))
        # a label given twice is one other label
        self.storage.modifyFunction(function_ids[2], {"function_name": "qz_twice"}, username="alice")
        self.storage.modifyFunction(function_ids[2], {"function_name": "qz_twice"}, username="bob")
        self.storage.modifyFunction(function_ids[2], {"function_name": "qz_now"}, username="alice")
        self.assertEqual(["qz_twice"], self._otherLabelsOf(function_ids[2]))
        self.assertEqual([function_ids[2]], self._searchFunctionIds("qz_twice"))

    def testOtherLabelsFollowRenamesBothWays(self):
        # no write removes a label; renaming to one of its labels takes it out of the other labels
        function_ids = self._storageWithLabelledFunctions()
        function_id = function_ids[2]
        self.storage.modifyFunction(function_id, {"function_name": "qz_first"}, username="alice")
        self.assertEqual([], self._otherLabelsOf(function_id))
        self.storage.modifyFunction(function_id, {"function_name": "qz_second"}, username="alice")
        self.assertEqual(["qz_first"], self._otherLabelsOf(function_id))
        # back to the first name, which carries its label already: the second is the other one now
        self.storage.modifyFunction(function_id, {"function_name": "qz_first"}, username="alice")
        self.assertEqual(["qz_second"], self._otherLabelsOf(function_id))
        self.assertEqual([function_id], self._searchFunctionIds("qz_second"))
        self.assertNotIn(function_id, self._searchFunctionIds("NOT qz_second"))
        # an empty name leaves every label another one
        self.storage.modifyFunction(function_id, {"function_name": ""}, username="alice")
        self.assertEqual(["qz_first", "qz_second"], self._otherLabelsOf(function_id))
        self.assertEqual([function_id], self._searchFunctionIds("qz_first"))
        # a name starting with "$" is a name, not a field path
        self.storage.modifyFunction(function_id, {"function_name": "$function_id"}, username="alice")
        self.assertEqual("$function_id", self.storage.getFunctionById(function_id).function_name)
        self.assertEqual(["qz_first", "qz_second"], self._otherLabelsOf(function_id))

    def testReportLabelsAreFoundByAPlainTerm(self):
        function_ids = self._storageWithLabelledFunctions()
        with open(self.example_file_path) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        # a resubmitted report labels each function with its own name: no other label
        self.storage.updateFunctionLabels(report, "carol")
        by_offset = {entry.offset: entry.function_id for entry in self.storage.getFunctionsBySampleId(0) or []}
        untouched = [function_id for function_id in function_ids[2:] if function_id in by_offset.values()]
        self.assertEqual([[] for _ in untouched], [self._otherLabelsOf(function_id) for function_id in untouched])
        # a report naming a function otherwise gives it another label
        smda_function = next(function for function in report.getFunctions() if by_offset.get(function.offset) == function_ids[3])
        smda_function.function_name = "qz_from_report"
        self.storage.updateFunctionLabels(report, "carol", checked=True)
        self.assertEqual(["qz_from_report"], self._otherLabelsOf(function_ids[3]))
        self.assertEqual([function_ids[3]], self._searchFunctionIds("qz_from_rep"))

    def testImportedLabelledFunctionsAreFoundByAPlainTerm(self):
        function_ids = self._storageWithLabelledFunctions()
        sample_entry = self.storage.getSampleById(0)
        function_entries = {entry.function_id: entry for entry in self.storage.getFunctionsBySampleId(0) or []}
        exported = [FunctionEntry.fromDict(function_entries[function_id].toDict()) for function_id in function_ids]
        unnamed = exported[2]
        unnamed.function_labels = []
        self.storage.clearStorage()
        imported_sample = self.storage.importSampleEntry(sample_entry)
        for entry in exported:
            entry.sample_id = imported_sample.sample_id
        # one at a time and in bulk, the two ways an import stores functions
        self.storage.importFunctionEntry(exported[0])
        self.storage.importFunctionEntries(exported[1:])
        self.assertEqual(["qz_label_only"], self._otherLabelsOf(exported[0].function_id))
        self.assertEqual([exported[0].function_id], self._searchFunctionIds("qz_label_only"))
        # the label an import gives a function by its name is no other label
        self.assertEqual("mcrit-import", unnamed.function_labels[0].username)
        self.assertEqual([], self._otherLabelsOf(unnamed.function_id))
        self.assertEqual([], self._otherLabelsOf(exported[1].function_id))

    def testPlainTermPagesInTheSortOrder(self):
        # functions found by a name and by another label interleave in every sort order
        function_ids = self._storageWithLabelledFunctions()
        labelled, named = function_ids[0], function_ids[1]
        self.storage.modifyFunction(function_ids[2], {"function_name": "qz_a"}, username="alice")
        self.storage.modifyFunction(function_ids[2], {"function_name": "zz_name"}, username="alice")
        self.storage.modifyFunction(function_ids[3], {"function_name": "qz_c"}, username="alice")
        index = MinHashIndex.__new__(MinHashIndex)
        setattr(index, "getStorage", lambda: self.storage)
        index.search_query_parser = SearchQueryParser()
        # by name: plain_renamed (label qz_label_only), qz_both, qz_c, zz_name (label qz_a)
        by_name = [labelled, named, function_ids[3], function_ids[2]]
        for sort_by, is_ascending, expected in (
            ("function_id", True, sorted(by_name)),
            ("function_id", False, sorted(by_name, reverse=True)),
            ("function_name", True, by_name),
            ("function_name", False, by_name[::-1]),
        ):
            with self.subTest(sort_by=sort_by, is_ascending=is_ascending):
                whole = index.getFunctionSearchResults("qz_", sort_by=sort_by, is_ascending=is_ascending)
                self.assertEqual(expected, [int(key) for key in whole["search_results"]])
                pages, cursor = [], None
                while True:
                    page = index.getFunctionSearchResults("qz_", sort_by=sort_by, is_ascending=is_ascending, cursor=cursor, limit=1)
                    pages.extend(int(key) for key in page["search_results"])
                    cursor = page["cursor"]["forward"]
                    if cursor is None:
                        break
                self.assertEqual(expected, pages)
                back = index.getFunctionSearchResults("qz_", sort_by=sort_by, is_ascending=is_ascending, cursor=page["cursor"]["backward"], limit=2)
                self.assertEqual(expected[-3:-1], [int(key) for key in back["search_results"]])

    def _labelSearchPaths(self, term):
        """What each way of answering a label search finds: in memory there is one."""
        return [self._searchFunctionIds(term)]

    def testNegatedAndPlainLabelTermsTogether(self):
        function_ids = self._storageWithLabelledFunctions()
        self.storage.modifyFunction(function_ids[2], {"function_name": "abc_X"}, username="alice")
        self.storage.modifyFunction(function_ids[3], {"function_name": "abc_plain"}, username="alice")
        field = "function_labels.function_label"
        for term, expected in (
            (f"{field}:?abc {field}:!?x", [function_ids[3]]),
            (f"{field}:?ABC NOT {field}:?plain", [function_ids[2]]),
            (f"{field}:?abc {field}:!?zz", function_ids[2:4]),
        ):
            for found in self._labelSearchPaths(term):
                with self.subTest(term=term):
                    self.assertEqual(expected, found)

    def testLabelsAreSearchedByTheFieldsMongoDBStores(self):
        # a label carries its function_id in memory (one read through FunctionEntry.fromDict, as an
        # import gives them), but MongoDB stores none in a label document
        function_ids = self._storageWithLabelledFunctions()
        in_memory = getattr(self.storage, "_functions", {}).get(function_ids[0])
        for label in in_memory.function_labels if in_memory is not None else []:
            label.setFunctionId(function_ids[0])
        self.assertEqual([], self._searchFunctionIds(f"function_labels.function_id:{function_ids[0]}"))
        self.assertEqual([function_ids[0]], self._searchFunctionIds("function_labels.username:bob"))

    def testQualifiedFunctionLabelSearch(self):
        # the labels are addressed by their stored path, as every other field is
        function_ids = self._storageWithLabelledFunctions()
        labelled, named = function_ids[0], function_ids[1]
        all_ids = self._searchFunctionIds("function_id:>=0")
        label = self.LABEL
        # found by a label its name no longer holds, case-insensitively; a function matched by
        # two of its labels is listed once
        self.assertEqual([labelled], self._searchFunctionIds(f"{label}:?LABEL_ONLY"))
        self.assertEqual([labelled, named], self._searchFunctionIds(f"{label}:?qz_"))
        self.assertEqual([named], self._searchFunctionIds(f"{label}:?qz_ function_name:?qz_"))
        self.assertEqual([labelled, named], self._searchFunctionIds(f"{label}:?qz_label OR plain_renamed OR qz_both"))
        self.assertEqual([], self._searchFunctionIds(f"{label}:?zzzzq"))
        self.assertEqual([], self._searchFunctionIds(f"sample_id:1 {label}:?qz_"))
        # "!?" holds where no label holds the term - MongoDB's $not on a list - and so for a
        # function without labels; NOT negates the same way
        self.assertEqual([i for i in all_ids if i not in (labelled, named)], self._searchFunctionIds(f"{label}:!?qz_"))
        self.assertEqual([i for i in all_ids if i != labelled], self._searchFunctionIds(f"NOT {label}:?qz_label"))
        self.assertEqual(all_ids, self._searchFunctionIds(f"{label}:!?zzzzq"))
        # equality and "!=" hold for a list when one element is equal, and when none is
        self.assertEqual([labelled], self._searchFunctionIds(f"{label}:qz_label_only"))
        self.assertEqual([], self._searchFunctionIds(f"{label}:qz_label"))
        self.assertEqual([i for i in all_ids if i != labelled], self._searchFunctionIds(f"{label}:!=qz_label_only"))
        # and any other field of the labels
        self.assertEqual([labelled, named], self._searchFunctionIds("function_labels.username:alice"))
        self.assertEqual([labelled], self._searchFunctionIds("function_labels.username:?BO"))

    def testQualifiedLabelSearchPagesAndSorts(self):
        function_ids = self._storageWithLabelledFunctions()
        labelled, named = function_ids[0], function_ids[1]
        term = f"{self.LABEL}:?qz_"
        # a page of one: the cursor of the first page leads to the second
        index = MinHashIndex.__new__(MinHashIndex)
        setattr(index, "getStorage", lambda: self.storage)
        index.search_query_parser = SearchQueryParser()
        first = index.getFunctionSearchResults(term, limit=1)
        self.assertEqual([labelled], [int(key) for key in first["search_results"]])
        second = index.getFunctionSearchResults(term, cursor=first["cursor"]["forward"], limit=1)
        self.assertEqual([named], [int(key) for key in second["search_results"]])
        self.assertIsNone(second["cursor"]["forward"])
        back = index.getFunctionSearchResults(term, cursor=second["cursor"]["backward"], limit=1)
        self.assertEqual([labelled], [int(key) for key in back["search_results"]])
        # sorted by name: "plain_renamed" before "qz_both", and the other way round descending
        self.assertEqual([labelled, named], self._searchFunctionIds(term, sort_by="function_name"))
        by_name_descending = index.getFunctionSearchResults(term, sort_by="function_name", is_ascending=False)
        self.assertEqual([named, labelled], [int(key) for key in by_name_descending["search_results"]])
        by_name_first = index.getFunctionSearchResults(term, sort_by="function_name", is_ascending=False, limit=1)
        by_name_second = index.getFunctionSearchResults(term, sort_by="function_name", is_ascending=False, cursor=by_name_first["cursor"]["forward"], limit=1)
        self.assertEqual([named, labelled], [int(key) for page in (by_name_first, by_name_second) for key in page["search_results"]])


class MemoryStorageInternalsTest(_MemoryStorageFixture, TestCase):
    """Implementation-specific checks that MongoDbStorageTest must not inherit."""

    def testDeletingSamplesLeavesNoEmptyPicHashBuckets(self):
        report_a, report_b = self._twoReports()
        # zero means no PicHash and must never become a bucket, even after deletion
        next(iter(report_b.xcfg.values())).pic_hash = 0
        sample_a = self.storage.addSmdaReport(report_a)
        sample_b = self.storage.addSmdaReport(report_b)
        assert sample_a is not None and sample_b is not None
        self.assertNotIn(0, self.storage._pichashes)
        self.assertTrue(self.storage.deleteSample(sample_a.sample_id))
        self.assertTrue(all(self.storage._pichashes.values()))
        self.assertNotIn(0, self.storage._pichashes)
        self.assertTrue(self.storage.deleteSample(sample_b.sample_id))
        self.assertEqual({}, self.storage._pichashes)
        self.assertFalse(self.storage.isPicHash(0))

    def testRebuildMinhashBandIndexDecodesOneBatchAtATime(self):
        report = SmdaReport.fromFile(self.example_file_path)
        assert report is not None
        self.storage.addSmdaReport(report)
        minhashes = [MinHash(function_id=function_id, minhash_signature=[0x30 + function_id + index for index in range(10)], minhash_bits=8) for function_id in [0, 2, 3, 5, 7]]
        self.storage.addMinHashes(minhashes)
        self.storage._minhash_config.MINHASH_BAND_REBUILD_WORK_PACKAGE_SIZE = 2
        events = []
        original_decode = FunctionEntry.getMinHash
        original_insert = self.storage._addMinHashToBands

        def decode(entry, bits):
            events.append("decode")
            return original_decode(entry, bits)

        def insert(minhash):
            events.append("insert")
            return original_insert(minhash)

        with patch.object(FunctionEntry, "getMinHash", decode), patch.object(self.storage, "_addMinHashToBands", insert):
            self.assertEqual(5, self.storage.rebuildMinhashBandIndex())
        # The first insert must happen before a third signature is decoded.
        self.assertEqual(["decode", "decode", "insert"], events[:3])
        self.assertEqual(5, events.count("decode"))
        self.assertEqual(5, events.count("insert"))
        for minhash in minhashes:
            self.assertIn(minhash.function_id, self.storage.getCandidatesForMinHash(minhash))


@pytest.mark.mongo
class MongoDbStorageTest(MemoryStorageTest):
    def setUp(self):
        self._storage_config = buildMongoStorageConfig("test_mongodbstorage_mcrit")
        self._storage_config.STORAGE_DROP_DISASSEMBLY = False
        mcrit_config = McritConfig()
        mcrit_config.STORAGE_CONFIG = self._storage_config
        mcrit_config.MINHASH_CONFIG = MinHashConfig()
        mcrit_config.MINHASH_CONFIG.MINHASH_SIGNATURE_LENGTH = 10
        mcrit_config.MINHASH_CONFIG.MINHASH_SIGNATURE_BITS = 8
        mcrit_config.SHINGLER_CONFIG = ShinglerConfig()
        mcrit_config.QUEUE_CONFIG = QueueConfig()
        self.storage = StorageFactory.getStorage(mcrit_config)
        # get example_file_path
        THIS_FILE_PATH = str(os.path.abspath(__file__))
        PROJECT_ROOT = str(os.path.abspath(os.sep.join([THIS_FILE_PATH, "..", ".."])))
        self.example_file_path = os.sep.join([PROJECT_ROOT, "tests", "example_report.smda"])

    def testAFailedFamilyCountWhoseFunctionsCannotBeRemovedKeepsTheCountedFamiliesRaised(self):
        # the second family's counter fails, and so does removing the functions: they stay stored, so
        # the first family stays raised for the discard to take its functions off once - taken back
        # here as well, the discard took them off a second time. The second family never counted
        # its functions, which the discard cannot tell, so only the first is checked. The pichash
        # counts were taken back from functions that stay stored, which only a rebuild sets right
        self.storage.clearStorage()
        source, other_family_id = self._storeASampleAndAnotherFamily()
        family_before = self._familyCounters()[source.family_id]
        imported, function_entries = self._importTwoSampleEntries(source, other_family_id)

        with self._failingForFamily(other_family_id), patch.object(self.storage, "_discardFunctions", side_effect=RuntimeError("connection lost")):
            with self.assertRaisesRegex(RuntimeError, "connection lost"):
                self.storage.importFunctionEntries(function_entries)
        self.assertFalse(self.storage.isPicHashCountIndexComplete())
        for imported_entry in imported:
            self.storage.discardImportedSample(imported_entry)

        self.assertEqual(family_before, self._familyCounters()[source.family_id])
        self.assertEqual([source.sample_id], self.storage.getSampleIds())
        self.storage.rebuildPicHashCountIndex()
        self.assertEqual(10, len(self._picHashCountDocuments()))

    def testAFailedPicHashCountLeavesEveryFamilyAsItWasAfterTheDiscard(self):
        # the counting fails after the insert, before any family counter is raised: functions left
        # stored would be taken off their families by the discard, which never counted them. Memory
        # storage has no such step, it counts each family before storing the function
        self.storage.clearStorage()
        source, other_family_id = self._storeASampleAndAnotherFamily()
        families_before = self._familyCounters()
        imported, function_entries = self._importTwoSampleEntries(source, other_family_id)

        with patch.object(self.storage, "_addToPicHashCounts", side_effect=RuntimeError("counting failed")):
            with self.assertRaisesRegex(RuntimeError, "counting failed"):
                self.storage.importFunctionEntries(function_entries)
        self.assertFalse(self.storage.isPicHashCountIndexComplete())
        for imported_entry in imported:
            self.assertEqual([], self.storage.getFunctionIdsBySampleId(imported_entry.sample_id))
            self.storage.discardImportedSample(imported_entry)

        self.assertEqual(families_before, self._familyCounters())
        self.assertEqual([source.sample_id], self.storage.getSampleIds())
        self.storage.rebuildPicHashCountIndex()
        self.assertEqual(10, len(self._picHashCountDocuments()))

    def testAFailedPicHashCountWhoseFunctionsCannotBeRemovedRaisesTheCountError(self):
        # removing the functions fails as well: logged, and the error that failed the import is the
        # one raised
        self.storage.clearStorage()
        source, other_family_id = self._storeASampleAndAnotherFamily()
        _, function_entries = self._importTwoSampleEntries(source, other_family_id)

        with (
            patch.object(self.storage, "_addToPicHashCounts", side_effect=RuntimeError("counting failed")),
            patch.object(self.storage, "_discardFunctions", side_effect=RuntimeError("removing failed")),
        ):
            with self.assertRaisesRegex(RuntimeError, "counting failed"):
                self.storage.importFunctionEntries(function_entries)
        self.assertFalse(self.storage.isPicHashCountIndexComplete())

    def testASampleStoredBeforeSha256VerifiedReadsAsUnknown(self):
        self.storage.clearStorage()
        report_a, _ = self._twoReports()
        sample_entry = self.storage.addSmdaReport(report_a)
        assert sample_entry is not None
        self.storage._getDb().samples.update_one({"sample_id": sample_entry.sample_id}, {"$unset": {"sha256_verified": ""}})
        stored = self.storage.getSampleById(sample_entry.sample_id)
        assert stored is not None
        self.assertIsNone(stored.sha256_verified)
        self.assertIsNone(stored.toDict()["sha256_verified"])

    def testAStrayExtrasChunkDoesNotBlockStoringTheExtras(self):
        # a chunk an interrupted store left behind under the same id must not cause a duplicate key
        self.storage.clearStorage()
        report = self._reportWithDataRefs()
        sample_id = self.storage._useCounter("samples") + 1
        self.storage._getDb().smda_extras.insert_one({"sample_id": sample_id, "chunk": 0, "num_chunks": 3, "_extras": "stale"})
        sample_entry = self.storage.addSmdaReport(report)
        assert sample_entry is not None
        self.assertEqual(sample_id, sample_entry.sample_id)
        self.assertEqual(SampleEntry.smdaExtrasOf(report), self.storage.getSmdaExtras(sample_id))
        rebuilt = self.storage.getSmdaReportForSample(sample_id)
        assert rebuilt is not None
        self.assertTrue(rebuilt.complete)
        self.assertEqual(report.toDict(), rebuilt.smda_report.toDict())

    def testOrphanedQueryDataIsDeletedAndReferencedDataKept(self):
        # #68: query functions whose sample is gone, and query disassembly whose function is gone
        self.storage.clearStorage()
        db = self.storage._getDb()
        report = SmdaReport.fromFile(self.example_file_path)
        query_entry = self.storage.addSmdaReport(report, isQuery=True)
        assert query_entry is not None
        num_functions = db.query_functions.count_documents({})
        db.query_functions.insert_many([{"function_id": -1000, "sample_id": -999}, {"function_id": -1001, "sample_id": -999}])
        db.query_xcfg.insert_many([{"_id": -1000, "_xcfg": "{}"}, {"_id": -500, "_xcfg": "{}"}])
        self.assertEqual({"query_functions": 2, "query_xcfg": 2}, self.storage.deleteOrphanedQueryData())
        self.assertEqual(num_functions, db.query_functions.count_documents({}))
        self.assertEqual(num_functions, db.query_xcfg.count_documents({}))
        self.assertEqual({"query_functions": 0, "query_xcfg": 0}, self.storage.deleteOrphanedQueryData())
        # many ids: batches, not one command
        db.query_functions.insert_many([{"function_id": -20000 - i, "sample_id": -777} for i in range(12000)])
        db.query_samples.insert_one({"sample_id": -777, "sha256": 64 * "f"})
        db.query_samples.delete_one({"sample_id": -777})
        self.assertEqual(12000, self.storage.deleteOrphanedQueryData()["query_functions"])

    def testOrphanedDisassemblyIsCollectedOnceNoQueryFunctionRemains(self):
        """#68 follow-up: the boundary is taken from the newest query function, so an empty
        query_functions used to return early and leave the disassembly behind forever.

        addSmdaReport writes the disassembly before the functions, so an insert interrupted
        between the two leaves exactly this, and deleting the queries around it empties the
        collection the boundary came from."""
        self.storage.clearStorage()
        db = self.storage._getDb()
        db.query_xcfg.insert_many([{"_id": -1, "_xcfg": "{}"}, {"_id": -2, "_xcfg": "{}"}])
        self.assertEqual({"query_functions": 0, "query_xcfg": 2}, self.storage.deleteOrphanedQueryData())
        self.assertEqual(0, db.query_xcfg.count_documents({}))

    def testOrphanedDisassemblyIsKeptWhileAQuerySampleExists(self):
        """The other half of the same case: a query sample is written before its disassembly,
        so one that exists without all of its functions is the evidence that an insert may be in
        flight and the blobs about to be deleted may be its. A sample written before samples
        recorded their function count is taken as possibly in flight."""
        self.storage.clearStorage()
        db = self.storage._getDb()
        db.query_samples.insert_one({"sample_id": -1, "sha256": 64 * "a"})
        db.query_xcfg.insert_one({"_id": -1, "_xcfg": "{}"})
        self.assertEqual({"query_functions": 0, "query_xcfg": 0}, self.storage.deleteOrphanedQueryData())
        self.assertEqual(1, db.query_xcfg.count_documents({}))

    def testOrphanedQueryFunctionsAreJudgedInBatchesOfSamples(self):
        """More distinct sample ids than one batch holds. The sample ids used to come from two
        unbounded distinct() calls, each of which answers with a single document and fails past
        MongoDB's 16 MiB limit; they come from an aggregation cursor now, so this walks several
        batches rather than one command."""
        self.storage.clearStorage()
        db = self.storage._getDb()
        batch_size = self.storage._ORPHAN_BATCH_SIZE
        num_orphans = 2 * batch_size + 17
        db.query_functions.insert_many([{"function_id": -1 - i, "sample_id": -1 - i} for i in range(num_orphans)])
        # one sample that does exist: its function must survive every batch it lands in
        kept_sample_id = -1 - (batch_size + 3)
        db.query_samples.insert_one({"sample_id": kept_sample_id, "sha256": 64 * "b"})
        self.assertEqual(num_orphans - 1, self.storage.deleteOrphanedQueryData()["query_functions"])
        self.assertEqual([kept_sample_id], [document["sample_id"] for document in db.query_functions.find({}, {"sample_id": 1, "_id": 0})])

    def _queryInFlight(self, sample_id, function_ids, inserted):
        """A query insert as addSmdaReport performs it - sample, then every function's disassembly,
        then the functions - stopped after `inserted` functions."""
        db = self.storage._getDb()
        db.query_samples.insert_one({"sample_id": sample_id, "sha256": 64 * "c", "num_query_functions": len(function_ids)})
        db.query_xcfg.insert_many([{"_id": function_id, "_xcfg": "{}"} for function_id in function_ids])
        if inserted:
            db.query_functions.insert_many([{"function_id": function_id, "sample_id": sample_id} for function_id in function_ids[:inserted]])

    def testTheDisassemblyOfAQueryStillBeingInsertedIsKept(self):
        """Two queries inserted concurrently finish out of order: the second one's functions are
        in, while the first, holding the older ids, has written its disassembly and not yet its
        functions. Judging against the newest function would take the first one's disassembly
        for an orphan and delete it under the insert still writing it."""
        self.storage.clearStorage()
        db = self.storage._getDb()
        self._queryInFlight(-1, [-1, -2, -3], inserted=1)
        self._queryInFlight(-2, [-4, -5], inserted=2)
        self.assertEqual({"query_functions": 0, "query_xcfg": 0}, self.storage.deleteOrphanedQueryData())
        self.assertEqual([-5, -4, -3, -2, -1], sorted(document["_id"] for document in db.query_xcfg.find({}, {"_id": 1})))
        # once the first insert has finished, there is nothing to collect either
        db.query_functions.insert_many([{"function_id": function_id, "sample_id": -1} for function_id in (-2, -3)])
        self.assertEqual({"query_functions": 0, "query_xcfg": 0}, self.storage.deleteOrphanedQueryData())
        self.assertEqual(5, db.query_xcfg.count_documents({}))

    def testTheDisassemblyAnInterruptedQueryInsertLeftIsCollectedWithItsSample(self):
        """An insert that died between the disassembly and the functions leaves a sample that
        never completes. Its disassembly waits while the sample exists, and goes in the run that
        deletes the sample, which only reaches the disassembly of functions that exist."""
        self.storage.clearStorage()
        db = self.storage._getDb()
        report = SmdaReport.fromFile(self.example_file_path)
        assert report is not None
        query_entry = self.storage.addSmdaReport(report, isQuery=True)
        assert query_entry is not None
        self.assertEqual(report.num_functions, db.query_samples.find_one({"sample_id": query_entry.sample_id})["num_query_functions"])
        function_ids = sorted(document["function_id"] for document in db.query_functions.find({}, {"function_id": 1}))
        self.assertGreater(len(function_ids), 2)
        # the functions written last never were
        never_written = function_ids[: len(function_ids) // 2]
        db.query_functions.delete_many({"function_id": {"$in": never_written}})
        self.assertEqual({"query_functions": 0, "query_xcfg": 0}, self.storage.deleteOrphanedQueryData())
        self.assertEqual(len(function_ids), db.query_xcfg.count_documents({}))
        self.storage.deleteSample(query_entry.sample_id)
        self.assertEqual(len(never_written), db.query_xcfg.count_documents({}))
        self.assertEqual({"query_functions": 0, "query_xcfg": len(never_written)}, self.storage.deleteOrphanedQueryData())
        self.assertEqual(0, db.query_xcfg.count_documents({}))

    def testCompactingTheQueryCollectionsAnswersPerCollection(self):
        self.storage.clearStorage()
        outcome = self.storage.compactQueryCollections()
        self.assertEqual({"query_samples", "query_functions", "query_xcfg", "query_smda_extras"}, set(outcome))
        for collection, result in outcome.items():
            self.assertIn("ok", result, collection)

    def testCompactingReachesTheQueueGridFsOnlyWhereItSharesTheDatabase(self):
        """The cleanup deletes query jobs and so their results in the queue's GridFS: those are
        compacted when the queue keeps its data in this database, and left alone when not."""
        self.storage.clearStorage()
        db = self.storage._getDb()
        shared = QueueConfig()
        shared.QUEUE_SERVER, shared.QUEUE_PORT = self._storage_config.STORAGE_SERVER, self._storage_config.STORAGE_PORT
        shared.QUEUE_MONGODB_DBNAME = self._storage_config.STORAGE_MONGODB_DBNAME
        separate = QueueConfig()
        separate.QUEUE_SERVER, separate.QUEUE_PORT = shared.QUEUE_SERVER, shared.QUEUE_PORT
        separate.QUEUE_MONGODB_DBNAME = shared.QUEUE_MONGODB_DBNAME + "_queue"
        for queue_config, expected in (
            (shared, ["query_samples", "query_functions", "query_xcfg", "query_smda_extras", "fs.files", "fs.chunks"]),
            (separate, ["query_samples", "query_functions", "query_xcfg", "query_smda_extras"]),
        ):
            with self.subTest(queue_db=queue_config.QUEUE_MONGODB_DBNAME):
                self.storage._config.QUEUE_CONFIG = queue_config
                with patch.object(type(db), "command", autospec=True, return_value={"ok": 1.0, "bytesFreed": 0}) as command:
                    self.storage.compactQueryCollections()
                self.assertEqual(expected, [call.args[2] for call in command.call_args_list if call.args[1] == "compact"])

    def testAnOversizedDisassemblyBlobIsDroppedAndTheFunctionKept(self):
        # #42: MongoDB refuses a document over 16 MiB; the whole batch used to fail as
        # "Database insert failed." with nothing saying which document, and the sample was lost
        self.storage.clearStorage()
        db = self.storage._getDb()
        huge = "x" * (16 * 1024 * 1024 + 1)
        with patch("mcrit.storage.MongoDbStorage.LOGGER") as logger:
            self.storage._insertXcfgDocuments([{"function_id": 5, "_xcfg": huge}, {"function_id": 6, "_xcfg": "{}"}])
        self.assertIn("Dropping the disassembly of %d function(s)", logger.warning.call_args.args[0])
        self.assertEqual(1, logger.warning.call_args.args[1])
        self.assertEqual([6], [document["_id"] for document in db.xcfg.find({}, {"_id": 1})])
        error = db.error.find_one({}, sort=[("ts", -1)])
        assert error is not None
        self.assertIn("exceed the 16 MiB limit", error["error_msg"])
        self.assertEqual(5, error["error_details"]["oversized"][0]["document"]["_id"])
        self.assertGreater(error["error_details"]["oversized"][0]["bytes"], 16 * 1024 * 1024)
        self.assertTrue(error["error_details"]["dropped"])

    def testAnOversizedFunctionDocumentFailsNamingItself(self):
        self.storage.clearStorage()
        huge = "x" * (16 * 1024 * 1024 + 1)
        with self.assertRaises(ValueError) as raised:
            self.storage._dbInsertMany("functions", [{"function_id": 8, "sample_id": 1}, {"function_id": 9, "sample_id": 1, "blob": huge}, {"function_id": 10, "sample_id": 1}])
        self.assertIn("16 MiB", str(raised.exception))
        self.assertIn("'function_id': 9", str(raised.exception))
        self.assertNotIn("'function_id': 10", str(raised.exception))
        # the ordered insert stopped at the oversized document
        self.assertEqual([8], [d["function_id"] for d in self.storage._getDb().functions.find({}, {"function_id": 1})])

    def testAnOversizedBlobInTheMiddleKeepsTheOthers(self):
        self.storage.clearStorage()
        huge = "x" * (16 * 1024 * 1024 + 1)
        with patch("mcrit.storage.MongoDbStorage.LOGGER"):
            inserted = self.storage._insertXcfgDocuments(
                [
                    {"function_id": 1, "_xcfg": "{}"},
                    {"function_id": 2, "_xcfg": huge},
                    {"function_id": 3, "_xcfg": "{}"},
                    {"function_id": 4, "_xcfg": huge},
                    {"function_id": 5, "_xcfg": "{}"},
                ]
            )
        self.assertIsNone(inserted)
        self.assertEqual([1, 3, 5], sorted(document["_id"] for document in self.storage._getDb().xcfg.find({}, {"_id": 1})))

    def _driftFamilyCounters(self, family_id, num_samples, num_functions):
        self.storage._getDb().families.update_one({"family_id": family_id}, {"$set": {"num_samples": num_samples, "num_functions": num_functions}})

    def _nameFamilyInStorage(self, family_id, family_name):
        # a name held twice, as a database from before family names were unique (#299) can hold one:
        # it cannot get the unique index
        families = self.storage._getDb().families
        families.drop_index("family_name_1")
        families.create_index("family_name")
        families.update_one({"family_id": family_id}, {"$set": {"family_name": family_name}})

    def _removeFamilyEntry(self, family_id):
        self.storage._getDb().families.delete_one({"family_id": family_id})

    def testRecomputeCreatesTheFamilyDocumentSamplesReferenceWithoutOne(self):
        # the family_id 1908 case of #151: samples carry an id that no family document describes
        self.storage.clearStorage()
        report_a, _ = self._twoReports()
        sample_a = self.storage.addSmdaReport(report_a)
        assert sample_a is not None
        db = self.storage._getDb()
        db.families.delete_one({"family_id": sample_a.family_id})
        report = self.storage.recomputeFamilyStats()
        self.assertEqual(1, report["num_families_created"])
        self.assertEqual("family_1", self.storage.getFamily(sample_a.family_id).family_name)
        self.assertEqual({"num_samples": 1, "num_functions": 10, "num_library_samples": 0}, self._storedFamilyCounts(sample_a.family_id))

    def testAnEnsuredFamilyIdIsNeverHandedOutAgain(self):
        # an imported family id at or beyond the counter would otherwise be re-issued by addFamily
        self.storage.clearStorage()
        report_a, _ = self._twoReports()
        self.storage.importSampleEntry(SampleEntry(report_a, sample_id=0, family_id=5))
        self.assertGreater(self.storage.addFamily("after_import"), 5)
        self.assertEqual(1, self.storage._getDb().families.count_documents({"family_id": 5}))

    def testAMoveIsCountedOnlyByTheRequestThatPerformsIt(self):
        # of two identical concurrent moves only one changes the sample; the other must not
        # touch the counters (modelled by the second call seeing the sample already moved)
        self.storage.clearStorage()
        report_a, _ = self._twoReports()
        sample_a = self.storage.addSmdaReport(report_a)
        assert sample_a is not None
        family_1 = sample_a.family_id
        self.storage.modifySample(sample_a.sample_id, {"family_name": "family_moved"})
        family_moved = self.storage.getFamilyId("family_moved")
        self.assertEqual(self._actualFamilyCounts(family_moved), self._storedFamilyCounts(family_moved))
        # the sample document is already in family_moved: a stale request for the same move
        db = self.storage._getDb()
        db.samples.update_one({"sample_id": sample_a.sample_id}, {"$set": {"family_id": family_1, "family": "family_1"}})
        db.samples.update_one({"sample_id": sample_a.sample_id}, {"$set": {"family_id": family_moved, "family": "family_moved"}})
        self.storage.modifySample(sample_a.sample_id, {"family_name": "family_moved"})
        self.assertEqual(self._actualFamilyCounts(family_moved), self._storedFamilyCounts(family_moved))

    def testImportingASampleEnsuresItsFamilyDocument(self):
        self.storage.clearStorage()
        report_a, _ = self._twoReports()
        sample_entry = SampleEntry(report_a, sample_id=0, family_id=77)
        self.storage.importSampleEntry(sample_entry)
        family = self.storage.getFamily(77)
        assert family is not None
        self.assertEqual("family_1", family.family_name)
        self.assertEqual(1, family.num_samples)
        # its functions count once they are imported, not by what its statistics state
        self.assertEqual(0, family.num_functions)

    def testAStatsUpdateAgainstAMissingFamilyIsLogged(self):
        self.storage.clearStorage()
        with patch("mcrit.storage.MongoDbStorage.LOGGER") as logger:
            self.storage._updateFamilyStats(4242, 1, 10, 0)
        self.assertIn("has no document", logger.warning.call_args.args[0])
        self.assertEqual(4242, logger.warning.call_args.args[1])

    def _numStoredBinaries(self):
        db = self.storage._getDb()
        num_files = db["sample_binaries.files"].count_documents({})
        # every file's chunks and no others: a leak would show up here even when the files agree
        chunk_owners = set(db["sample_binaries.chunks"].distinct("files_id"))
        self.assertEqual({document["_id"] for document in db["sample_binaries.files"].find({}, {"_id": 1})}, chunk_owners)
        return num_files

    def testAStoredBinaryIsKeyedBySha256AndListsItsSamples(self):
        self.storage.clearStorage()
        sample_a, sample_b = self._addTwoSamples()
        payload = b"MZ" + bytes(range(256)) * 2000
        self.storage.storeSampleBinary(sample_a, payload)
        self.storage.storeSampleBinary(sample_b, payload)
        stored = list(self.storage._getDb()["sample_binaries.files"].find({}))
        self.assertEqual(1, len(stored))
        self.assertEqual(hashlib.sha256(payload).hexdigest(), stored[0]["metadata"]["sha256"])
        self.assertEqual([sample_a, sample_b], stored[0]["metadata"]["sample_ids"])
        self.assertEqual(len(payload), stored[0]["length"])

    def testLosingTheRaceToStoreTheSameBytesLinksToTheWinnerAndLeavesNoChunks(self):
        """Two submissions of the same bytes: the one whose put is refused by the unique sha256
        index must drop the chunks GridFS already wrote for it, and link to the other's file."""
        self.storage.clearStorage()
        sample_a, sample_b = self._addTwoSamples()
        payload = b"MZ" + bytes(range(256)) * 2000
        self.storage.storeSampleBinary(sample_b, payload)
        real_link = self.storage._linkBinaryFile
        calls = []

        def link_missing_the_winner_once(sha256, sample_id):
            calls.append(sample_id)
            return False if len(calls) == 1 else real_link(sha256, sample_id)

        with patch.object(self.storage, "_linkBinaryFile", side_effect=link_missing_the_winner_once):
            self.assertTrue(self.storage.storeSampleBinary(sample_a, payload))
        self.assertEqual(2, len(calls), "linked again after the refused put")
        self.assertEqual(1, self._numStoredBinaries())
        self.assertEqual(payload, self.storage.getSampleBinary(sample_a))

    def testASubmissionRacingTheDeletionOfItsBytesStoresAFreshCopy(self):
        """A file whose last sample is taken off it is retired (its sha256 cleared) before it is
        deleted. A submission of the same bytes arriving in between must store a fresh copy: had
        it linked to the file about to be deleted, its sample would be left without a binary."""
        self.storage.clearStorage()
        sample_a, sample_b = self._addTwoSamples()
        payload = b"MZ" + bytes(range(256)) * 2000
        self.storage.storeSampleBinary(sample_a, payload)
        real_bucket = self.storage._getBinaries()

        class BucketWithASubmissionBeforeDelete:
            def __init__(self, storage):
                self.storage = storage
                self.raced = False

            def __getattr__(self, name):
                return getattr(real_bucket, name)

            def delete(self, file_id):
                if not self.raced:
                    self.raced = True
                    # the other submission, landing between the retirement and the deletion
                    with patch.object(self.storage, "_getBinaries", return_value=real_bucket):
                        self.storage.storeSampleBinary(sample_b, payload)
                real_bucket.delete(file_id)

        racing_bucket = BucketWithASubmissionBeforeDelete(self.storage)
        with patch.object(self.storage, "_getBinaries", return_value=racing_bucket):
            self.storage.deleteSampleBinary(sample_a)
        self.assertTrue(racing_bucket.raced)
        self.assertFalse(self.storage.hasSampleBinary(sample_a))
        self.assertEqual(payload, self.storage.getSampleBinary(sample_b))
        self.assertEqual(1, self._numStoredBinaries())

    def testABinaryStoredForASampleDeletedMeanwhileIsNotLeftBehind(self):
        self.storage.clearStorage()
        sample_a, _ = self._addTwoSamples()
        # the sample exists when the store starts and is gone by the time it has linked the file
        with patch.object(self.storage, "isSampleId", side_effect=[True, False, False]):
            self.assertFalse(self.storage.storeSampleBinary(sample_a, b"MZ late"))
        self.assertEqual(0, self._numStoredBinaries())

    def testTheLeftoversOfAnInterruptedReleaseOrPutAreDeleted(self):
        """#80: a release that died after taking its sample off, or after retiring the file, and a
        put() that died before writing the file document; chunks young enough to be a put() still
        running stay, and so does a file storeSampleBinary did not write."""
        self.storage.clearStorage()
        db = self.storage._getDb()
        sample_a, _ = self._addTwoSamples()
        self.storage.storeSampleBinary(sample_a, b"MZ kept")
        bucket = self.storage._getBinaries()
        bucket.put(b"MZ emptied", metadata={"sha256": hashlib.sha256(b"MZ emptied").hexdigest(), "sample_ids": [], "size": 10})
        bucket.put(b"MZ retired", metadata={"sha256": None, "sample_ids": [], "size": 10})
        foreign = bucket.put(b"MZ foreign", metadata={"source": "elsewhere"})
        old_chunks, fresh_chunks = ObjectId.from_datetime(datetime.now(UTC) - timedelta(days=2)), ObjectId()
        db["sample_binaries.chunks"].insert_many(
            [{"files_id": old_chunks, "n": 0, "data": b"x"}, {"files_id": old_chunks, "n": 1, "data": b"x"}, {"files_id": fresh_chunks, "n": 0, "data": b"x"}]
        )
        leftovers = {"binaries": 2, "stale_sample_ids": 0, "chunk_files": 1}
        self.assertEqual({"dry_run": True, **leftovers}, self.storage.deleteOrphanedSampleBinaries(dry_run=True))
        self.assertEqual((4, 7), (db["sample_binaries.files"].count_documents({}), db["sample_binaries.chunks"].count_documents({})))
        self.assertEqual({"dry_run": False, **leftovers}, self.storage.deleteOrphanedSampleBinaries())
        self.assertEqual(b"MZ kept", self.storage.getSampleBinary(sample_a))
        self.assertIsNotNone(db["sample_binaries.files"].find_one({"_id": foreign}))
        self.assertEqual(2, db["sample_binaries.files"].count_documents({}))
        self.assertEqual(0, db["sample_binaries.chunks"].count_documents({"files_id": old_chunks}))
        self.assertEqual(1, db["sample_binaries.chunks"].count_documents({"files_id": fresh_chunks}))

    def testASampleSubmittedDuringTheSweepKeepsItsBinary(self):
        """The samples a file names are looked up after the files are read, never taken from before:
        a sample is written before its binary, so one named by a file read is found."""
        self.storage.clearStorage()
        with open(self.example_file_path) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        payload = b"MZ" + bytes(range(256)) * 2000
        real_files = self.storage._getBinaryFiles()
        storage = self.storage
        submitted = []

        class ScanAfterSubmission:
            def __getattr__(inner, name):
                return getattr(real_files, name)

            def find(inner, *args, **kwargs):
                if not submitted:
                    # what Worker.addBinarySample does for a new sample: the sample first, then its binary
                    sample_entry = storage.addSmdaReport(report)
                    assert sample_entry is not None
                    submitted.append(sample_entry.sample_id)
                    storage.storeSampleBinary(sample_entry.sample_id, payload)
                return real_files.find(*args, **kwargs)

        with patch.object(self.storage, "_getBinaryFiles", return_value=ScanAfterSubmission()):
            self.assertEqual(0, self.storage.deleteOrphanedSampleBinaries()["binaries"])
        self.assertEqual(payload, self.storage.getSampleBinary(submitted[0]))

    def testASubmissionOfTheSameBytesDuringTheSweepKeepsTheBinary(self):
        """Between reading a binary whose samples are gone and deleting it, a submission of the same
        bytes can link its sample to it: the binary is retired only while no sample is on it, and
        one retired already is no longer linked to, so the submission stores a fresh copy."""
        payload = b"MZ" + bytes(range(256)) * 2000
        for race in ("before the retirement", "between retirement and deletion"):
            with self.subTest(race=race):
                self.storage.clearStorage()
                sample_a, sample_b = self._addTwoSamples()
                self.storage.storeSampleBinary(sample_a, payload)
                self._deleteSampleButNotItsBinary(sample_a)
                retire, real_bucket = self.storage._retireAndDeleteOrphanedBinary, self.storage._getBinaries()
                storage = self.storage

                def submit_then_retire(file_id, stale_sample_ids):
                    storage.storeSampleBinary(sample_b, payload)
                    return retire(file_id, stale_sample_ids)

                class BucketWithASubmissionBeforeDelete:
                    def __getattr__(inner, name):
                        return getattr(real_bucket, name)

                    def delete(inner, file_id):
                        with patch.object(storage, "_getBinaries", return_value=real_bucket):
                            storage.storeSampleBinary(sample_b, payload)
                        real_bucket.delete(file_id)

                if race == "before the retirement":
                    racing = patch.object(self.storage, "_retireAndDeleteOrphanedBinary", side_effect=submit_then_retire)
                    expected = {"binaries": 0, "stale_sample_ids": 1}
                else:
                    racing = patch.object(self.storage, "_getBinaries", return_value=BucketWithASubmissionBeforeDelete())
                    expected = {"binaries": 1, "stale_sample_ids": 0}
                with racing:
                    report = self.storage.deleteOrphanedSampleBinaries()
                self.assertEqual(expected, {key: report[key] for key in expected})
                self.assertEqual(payload, self.storage.getSampleBinary(sample_b))
                self.assertEqual([sample_b], self.storage._getBinaryFiles().find_one({})["metadata"]["sample_ids"])
                self.assertEqual(1, self._numStoredBinaries())

    def testChunksWhoseBinaryAppearsMeanwhileAreKept(self):
        # an old ObjectId, so that only the check right before deleting can keep these chunks
        self.storage.clearStorage()
        db = self.storage._getDb()
        sample_a, _ = self._addTwoSamples()
        self.storage.storeSampleBinary(sample_a, b"MZ")
        files_id = ObjectId.from_datetime(datetime.now(UTC) - timedelta(days=2))
        db["sample_binaries.chunks"].insert_one({"files_id": files_id, "n": 0, "data": b"x"})
        batch = self.storage._deleteOrphanedBinaryBatch

        def document_arrives(*args):
            db["sample_binaries.files"].insert_one({"_id": files_id, "length": 1, "chunkSize": 261120, "metadata": {"source": "elsewhere"}})
            return batch(*args)

        with patch.object(self.storage, "_deleteOrphanedBinaryBatch", side_effect=document_arrives):
            self.assertEqual(0, self.storage.deleteOrphanedSampleBinaries()["chunk_files"])
        self.assertEqual(1, db["sample_binaries.chunks"].count_documents({"files_id": files_id}))

    def _storeBinaryForIds(self, payload, sample_ids):
        self.storage._getBinaries().put(payload, metadata={"sha256": hashlib.sha256(payload).hexdigest(), "sample_ids": list(sample_ids), "size": len(payload)})

    def testABinaryStoredUnderASampleIdWrittenAsADoubleIsKept(self):
        """#80: a sample_id written back as a double (an edit in mongosh, say) is read as one, since
        SampleEntry.fromDict keeps the type, so the binary stored for the sample names it as 5.0;
        the sweep took that for gone and deleted the binary of a sample that exists. An id that is
        no number at all, such as a dict, cannot even go in a set, and is left alone."""
        self.storage.clearStorage()
        db = self.storage._getDb()
        sample_a, _ = self._addTwoSamples()
        db.samples.update_one({"sample_id": sample_a}, {"$set": {"sample_id": float(sample_a)}})
        sample_entry = self.storage.getSampleById(sample_a)
        assert sample_entry is not None
        self.assertTrue(self.storage.storeSampleBinary(sample_entry.sample_id, b"MZ double"))
        self.assertIsInstance(db["sample_binaries.files"].find_one({})["metadata"]["sample_ids"][0], float)
        self._storeBinaryForIds(b"MZ dict", [{"sample_id": 4242}])
        nothing = {"binaries": 0, "stale_sample_ids": 0, "chunk_files": 0}
        self.assertEqual({"dry_run": True, **nothing}, self.storage.deleteOrphanedSampleBinaries(dry_run=True))
        self.assertEqual({"dry_run": False, **nothing}, self.storage.deleteOrphanedSampleBinaries())
        self.assertEqual(b"MZ double", self.storage.getSampleBinary(sample_a))
        self.assertEqual(2, self._numStoredBinaries())

    def testABinaryWhoseLastSampleIsDeletedDuringTheSweepGoesWithIt(self):
        """A binary naming a gone sample and one that exists when it is read: the other is deleted
        before the sweep takes the gone one off, and its release, seeing that one still on the file,
        keeps it. The sweep's update then leaves no sample on it, and the sweep deletes it there,
        rather than leaving it under its hash until the next sweep."""
        self.storage.clearStorage()
        sample_a, sample_b = self._addTwoSamples()
        payload = b"MZ" + bytes(range(256)) * 2000
        self.storage.storeSampleBinary(sample_a, payload)
        self.storage.storeSampleBinary(sample_b, payload)
        self._deleteSampleButNotItsBinary(sample_a)
        look_up, storage = self.storage._existingSampleIds, self.storage

        def look_up_then_delete_b(sample_ids):
            existing = look_up(sample_ids)
            storage.deleteSample(sample_b)
            return existing

        with patch.object(self.storage, "_existingSampleIds", side_effect=look_up_then_delete_b):
            report = self.storage.deleteOrphanedSampleBinaries()
        self.assertEqual({"dry_run": False, "binaries": 1, "stale_sample_ids": 0, "chunk_files": 0}, report)
        self.assertEqual(0, self._numStoredBinaries())

    def testASampleLinkedBetweenTheReadAndTheUpdateStaysOnTheBinary(self):
        """Only the ids found gone come off a binary that stays: writing back the ids read less the
        gone ones would drop a sample that a submission of the same bytes linked in between, and
        leave that sample without its binary."""
        self.storage.clearStorage()
        sample_a, sample_b = self._addTwoSamples()
        sample_c = self._addSample(64 * "c")
        payload = b"MZ" + bytes(range(256)) * 2000
        self.storage.storeSampleBinary(sample_a, payload)
        self.storage.storeSampleBinary(sample_b, payload)
        self._deleteSampleButNotItsBinary(sample_a)
        look_up, storage = self.storage._existingSampleIds, self.storage

        def look_up_then_link_c(sample_ids):
            existing = look_up(sample_ids)
            storage.storeSampleBinary(sample_c, payload)
            return existing

        with patch.object(self.storage, "_existingSampleIds", side_effect=look_up_then_link_c):
            report = self.storage.deleteOrphanedSampleBinaries()
        self.assertEqual({"dry_run": False, "binaries": 0, "stale_sample_ids": 1, "chunk_files": 0}, report)
        self.assertEqual([sample_b, sample_c], self.storage._getBinaryFiles().find_one({})["metadata"]["sample_ids"])
        self.assertEqual(payload, self.storage.getSampleBinary(sample_c))
        self.assertEqual(1, self._numStoredBinaries())

    def _numBandEntries(self):
        db = self.storage._getDb()
        return sum(len(d.get("function_ids", [])) for band_id in range(self.storage._storage_config.STORAGE_NUM_BANDS) for d in db["band_%d" % band_id].find({}))

    def _createSecondStorage(self):
        mcrit_config = McritConfig()
        mcrit_config.STORAGE_CONFIG = self._storage_config
        mcrit_config.MINHASH_CONFIG = MinHashConfig()
        mcrit_config.SHINGLER_CONFIG = ShinglerConfig()
        mcrit_config.QUEUE_CONFIG = QueueConfig()
        return StorageFactory.getStorage(mcrit_config)

    # --- substring search on function_name over the distinct names (fkie-cad/mcritweb#76) ----

    def _storageWithNamedFunctions(self):
        self.storage.clearStorage()
        with open(self.example_file_path) as fjson:
            smda_report = SmdaReport.fromDict(json.load(fjson))
        self.storage.addSmdaReport(smda_report)
        function_ids = sorted(entry.function_id for entry in self.storage.getFunctionsBySampleId(0))
        names = ["qz_alpha", "QZ_Alphabet", "kryptos_config", "KryptosConfig", "sub_401000"]
        for function_id, name in zip(function_ids, names):
            self.storage._getDb().functions.update_one({"function_id": function_id}, {"$set": {"function_name": name}})
        return dict(zip(names, function_ids))

    def _searchFunctionNames(self, term, sort_by="function_id", is_ascending=True):
        parsed = SearchQueryParser().parse(term)
        cursor = FullSearchCursor(None, [(sort_by, is_ascending), ("function_id", True)] if sort_by != "function_id" else [("function_id", is_ascending)])
        return [entry.function_name for entry in self.storage.findFunctionByString(parsed, cursor=cursor, max_num_results=100).values()]

    def testSubstringSearchOnFunctionNamesUsesTheDistinctNames(self):
        by_name = self._storageWithNamedFunctions()
        self.assertEqual(["qz_alpha", "QZ_Alphabet"], self._searchFunctionNames("qz_alph"))
        self.assertEqual(["kryptos_config", "KryptosConfig"], self._searchFunctionNames("KRYPTOS"))
        self.assertEqual(["QZ_Alphabet", "qz_alpha"], self._searchFunctionNames("qz_alph", is_ascending=False))
        self.assertEqual([], self._searchFunctionNames("zzzzq"))
        # the query MongoDB gets is an $in of the matching names, not a regex
        query = self.storage._get_search_query(["function_name"], SearchQueryParser().parse("qz_alph"), None, distinct_fields={"function_name": "functions"})
        self.assertEqual({"function_name": {"$in": ["QZ_Alphabet", "qz_alpha"]}}, {k: {op: sorted(v) for op, v in c.items()} for k, c in query.items()})
        self.assertEqual([entry.function_id for entry in self.storage.findFunctionByString(SearchQueryParser().parse("zzzzq")).values()], [])
        self.assertEqual(sorted(by_name.values())[:2], sorted(entry.function_id for entry in self.storage.findFunctionByString(SearchQueryParser().parse("qz_alph")).values()))

    def testSubstringSearchFallsBackToTheRegexAboveTheCap(self):
        self._storageWithNamedFunctions()
        original_cap = MongoDbStorage._DISTINCT_VALUES_CAP
        try:
            MongoDbStorage._DISTINCT_VALUES_CAP = 2
            self.assertIsNone(self.storage._getDistinctValues("functions", "function_name"))
            query = self.storage._get_search_query(["function_name"], SearchQueryParser().parse("qz_alph"), None, distinct_fields={"function_name": "functions"})
            self.assertTrue(hasattr(query["function_name"], "search"))
            # same answers either way
            self.assertEqual(["qz_alpha", "QZ_Alphabet"], self._searchFunctionNames("qz_alph"))
            self.assertEqual([], self._searchFunctionNames("zzzzq"))
            self.assertEqual(["kryptos_config", "KryptosConfig"], self._searchFunctionNames("KRYPTOS"))
        finally:
            MongoDbStorage._DISTINCT_VALUES_CAP = original_cap

    def testSubstringSearchFallsBackToTheRegexAboveTheByteCap(self):
        # thousands of long mangled symbols stay under the count cap but would not fit one $in
        self._storageWithNamedFunctions()
        original_cap = MongoDbStorage._DISTINCT_VALUES_MAX_BYTES
        try:
            MongoDbStorage._DISTINCT_VALUES_MAX_BYTES = 16
            self.assertIsNone(self.storage._getDistinctValues("functions", "function_name"))
            query = self.storage._get_search_query(["function_name"], SearchQueryParser().parse("qz_alph"), None, distinct_fields={"function_name": "functions"})
            self.assertTrue(hasattr(query["function_name"], "search"))
            self.assertEqual(["qz_alpha", "QZ_Alphabet"], self._searchFunctionNames("qz_alph"))
        finally:
            MongoDbStorage._DISTINCT_VALUES_MAX_BYTES = original_cap

    def testSubstringSearchCombinesWithOtherConditionsAndNegation(self):
        self._storageWithNamedFunctions()
        self.assertEqual(["qz_alpha", "QZ_Alphabet"], self._searchFunctionNames("sample_id:0 qz_alph"))
        self.assertEqual([], self._searchFunctionNames("sample_id:1 qz_alph"))
        excluded = self._searchFunctionNames("function_name:!?qz_alph")
        self.assertNotIn("qz_alpha", excluded)
        self.assertNotIn("QZ_Alphabet", excluded)
        self.assertIn("kryptos_config", excluded)
        self.assertEqual(len(self.storage.getFunctionsBySampleId(0)) - 2, len(excluded))

    def testTheOverCapVerdictIsCachedAcrossSearches(self):
        # on a corpus past the cap the capped scan costs ~0.9 s and always gives the same answer,
        # so it runs once, not on every search
        self._storageWithNamedFunctions()
        original_cap = MongoDbStorage._DISTINCT_VALUES_CAP
        try:
            MongoDbStorage._DISTINCT_VALUES_CAP = 2
            functions = self.storage._getDb().functions
            with patch.object(type(functions), "aggregate", autospec=True, side_effect=type(functions).aggregate) as scan:
                self.assertEqual(["qz_alpha", "QZ_Alphabet"], self._searchFunctionNames("qz_alph"))
                self.assertEqual(["kryptos_config", "KryptosConfig"], self._searchFunctionNames("KRYPTOS"))
                self.assertEqual(1, scan.call_count)
        finally:
            MongoDbStorage._DISTINCT_VALUES_CAP = original_cap

    def testDistinctValuesAreListedOnlyForSubstringSearches(self):
        self._storageWithNamedFunctions()
        with patch.object(self.storage, "_getDistinctValues", wraps=self.storage._getDistinctValues) as listing:
            self.storage.findFunctionByString(SearchQueryParser().parse("sample_id:0"))
            self.assertEqual(0, listing.call_count)
            self.storage.findFunctionByString(SearchQueryParser().parse("function_name:qz_alpha"))
            self.assertEqual(0, listing.call_count)
            self.storage.findFunctionByString(SearchQueryParser().parse("function_labels.function_label:qz_alpha"))
            self.assertEqual(0, listing.call_count)
            # a negated label condition is answered by the regex: a $nin examines every document as well
            self.storage.findFunctionByString(SearchQueryParser().parse("function_labels.function_label:!?qz_alph"))
            self.storage.findFunctionByString(SearchQueryParser().parse("NOT function_labels.function_label:?qz_alph"))
            self.assertEqual(0, listing.call_count)
            # a plain term lists the names and the labels that differ from them (#301), never all labels
            plain_term = [("functions", "function_name"), ("functions", OTHER_LABELS_FIELD)]
            self.storage.findFunctionByString(SearchQueryParser().parse("qz_alph"))
            self.assertEqual(plain_term, [call.args[:2] for call in listing.call_args_list])
            # a label term is listed for only when the probe of the sort order finds no page
            cursor = FullSearchCursor(None, [("function_id", True)])
            with patch.object(self.storage, "_probeFunctionSearch", return_value=[]) as probing:
                self.storage.findFunctionByString(SearchQueryParser().parse("function_labels.function_label:?qz_alph"), cursor=cursor)
                self.assertEqual(1, probing.call_count)
                self.assertEqual(2, listing.call_count)
                # with a condition on another field the search is the query it always was: no probe, no listing
                self.storage.findFunctionByString(SearchQueryParser().parse("sample_id:0 function_labels.function_label:?qz_alph"), cursor=cursor)
                self.storage.findFunctionByString(SearchQueryParser().parse("qz_alph function_labels.function_label:?qz_alph"), cursor=cursor)
                self.assertEqual(1, probing.call_count)
                self.assertEqual(plain_term * 2, [call.args[:2] for call in listing.call_args_list])
            with patch.object(self.storage, "_probeFunctionSearch", return_value=None):
                self.storage.findFunctionByString(SearchQueryParser().parse("function_labels.function_label:?qz_alph"), cursor=cursor)
            self.assertEqual(("functions", "function_labels.function_label"), listing.call_args_list[-1].args[:2])
            self.assertEqual(5, listing.call_count)

    def _labelQuery(self, term):
        field = "function_labels.function_label"
        return self.storage._get_search_query(["function_name"], SearchQueryParser().parse(term), None, distinct_fields={"function_name": "functions", field: "functions"})

    def testPlainTermIsTheNameAndTheOtherLabels(self):
        self._storageWithLabelledFunctions()
        with (
            patch.object(self.storage, "_resolve_search_tree", wraps=self.storage._resolve_search_tree) as resolving,
            patch.object(self.storage, "_list_known_values", wraps=self.storage._list_known_values) as listing,
            patch.object(self.storage, "_probeFunctionSearch", wraps=self.storage._probeFunctionSearch) as probing,
        ):
            self.storage.findFunctionByString(SearchQueryParser().parse("qz_"), cursor=FullSearchCursor(None, [("function_id", True)]))
        self.assertEqual([["function_name", OTHER_LABELS_FIELD]], list({tuple(call.args[0]): call.args[0] for call in resolving.call_args_list}.values()))
        # both fields are listed once for the two queries, and the labels never are
        self.assertEqual([{"function_name": "functions", OTHER_LABELS_FIELD: "functions"}], [call.args[1] for call in listing.call_args_list])
        self.assertEqual(0, probing.call_count)
        self.assertEqual({"function_name": {"$in": ["qz_both"]}}, self._labelQuery("qz_"))

    def testLabelSearchIsAnsweredFromTheIndex(self):
        function_ids = self._storageWithLabelledFunctions()
        functions = self.storage._getDb().functions
        label_index = [info for info in functions.index_information().values() if info["key"] == [("function_labels.function_label", 1)]]
        self.assertEqual(1, len(label_index))
        self.assertTrue(label_index[0].get("sparse"))
        substring = self._labelQuery("function_labels.function_label:?qz_")
        self.assertEqual(["function_labels.function_label"], list(substring))
        self.assertEqual(["qz_both", "qz_label_only"], sorted(substring["function_labels.function_label"]["$in"]))
        self.assertEqual("qz_", substring["function_labels.function_label"]["$regex"].pattern)
        exact = self._labelQuery("function_labels.function_label:qz_both")
        self.assertEqual({"function_labels.function_label": "qz_both"}, exact)
        for query in (substring, exact):
            for sort_list in ([("function_id", 1)], [("function_name", -1), ("function_id", -1)]):
                plan = str(functions.find(query, sort=sort_list, limit=101).explain()["queryPlanner"]["winningPlan"])
                self.assertNotIn("COLLSCAN", plan)
                self.assertIn("function_labels.function_label_1", plan)
        self.assertEqual(function_ids[:2], self._searchFunctionIds("function_labels.function_label:?qz_"))

    def testLabelProbeAndListingAnswerTheSamePages(self):
        # a "?" on the labels is answered by the probe (the regex) or, when that runs out of time, through
        # the listed labels; either way the pages are the same, in the same order
        self._storageWithLabelledFunctions()
        index = MinHashIndex.__new__(MinHashIndex)
        setattr(index, "getStorage", lambda: self.storage)
        index.search_query_parser = SearchQueryParser()

        def pages(term, sort_by, is_ascending):
            answered, cursor = [], None
            while True:
                page = index.getFunctionSearchResults(term, sort_by=sort_by, is_ascending=is_ascending, cursor=cursor, limit=1)
                answered.append(list(page["search_results"]))
                cursor = page["cursor"]["forward"]
                if cursor is None:
                    return answered

        for term in (
            "function_labels.function_label:?qz_",
            "function_labels.function_label:?LABEL_ON",
            "function_labels.function_label:?qz_b OR function_labels.function_label:plain_renamed",
        ):
            for sort_by, is_ascending in (("function_id", True), ("function_id", False), ("function_name", False), ("offset", True)):
                with self.subTest(term=term, sort_by=sort_by, is_ascending=is_ascending):
                    with patch.object(self.storage, "_list_known_values", wraps=self.storage._list_known_values) as listing:
                        probed = pages(term, sort_by, is_ascending)
                        self.assertNotIn({"function_labels.function_label": "functions"}, [call.args[1] for call in listing.call_args_list])
                    with patch.object(self.storage, "_probeFunctionSearch", return_value=None):
                        listed = pages(term, sort_by, is_ascending)
                    self.assertTrue(probed[0])
                    self.assertEqual(probed, listed)

    def _otherLabelsOf(self, function_id):
        document = self.storage._getDb().functions.find_one({"function_id": function_id})
        assert document is not None
        return sorted(document.get(OTHER_LABELS_FIELD, []))

    def _undoOtherLabels(self):
        """The database as it was before #301: no function carries the field, nothing vouches for it."""
        self.storage._getDb().functions.update_many({}, {"$unset": {OTHER_LABELS_FIELD: ""}})
        self.storage._setOtherLabelsComplete(False)
        # written past the storage, so what it does itself after such a write
        self.storage._bumpOtherLabelsVersion()
        # and no start has found it due yet, in this run or an earlier one on the same database
        self.storage._getDb().settings.update_one({}, {"$unset": {MongoDbStorage._OTHER_LABELS_DUE_SETTING: ""}})
        MongoDbStorage._other_labels_due_since.clear()
        self.addCleanup(MongoDbStorage._other_labels_due_since.clear)

    def testDiscardingFunctionsSurvivesAFailedLabelsVersionBump(self):
        """The functions are gone either way; an import rolling back must not read the bump's
        failure as their removal having failed, which leaves its families counted too high."""
        function_ids = self._storageWithLabelledFunctions()
        with patch.object(self.storage, "_bumpOtherLabelsVersion", side_effect=OperationFailure("settings write refused")):
            self.storage._discardFunctions(function_ids[:2])
        self.assertEqual(0, self.storage._getDb().functions.count_documents({"function_id": {"$in": function_ids[:2]}}))

    def testOtherLabelsAreStoredButNeverReturned(self):
        function_ids = self._storageWithLabelledFunctions()
        labelled, named = function_ids[0], function_ids[1]
        functions = self.storage._getDb().functions
        self.assertEqual(["qz_label_only"], functions.find_one({"function_id": labelled})[OTHER_LABELS_FIELD])
        # absent rather than empty, so that the sparse index holds only the functions that have some
        self.assertNotIn(OTHER_LABELS_FIELD, functions.find_one({"function_id": named}))
        self.assertEqual([labelled], [document["function_id"] for document in functions.find({}, {"function_id": 1}).hint([(OTHER_LABELS_FIELD, 1)])])
        index = MinHashIndex.__new__(MinHashIndex)
        setattr(index, "getStorage", lambda: self.storage)
        index.search_query_parser = SearchQueryParser()
        found = index.getFunctionSearchResults("qz_")
        self.assertIn(labelled, found["search_results"])
        outputs = [
            found,
            self.storage.getFunctionById(labelled).toDict(),
            [entry.toDict() for entry in self.storage.getFunctionsBySampleId(0) or []],
            [entry.toDict() for entry in self.storage.getFunctions(0, 100)],
            index.getFunctionSearchResults("qz_", sort_by="function_name"),
            index.getFunctionSearchResults("function_labels.function_label:?qz_"),
        ]
        for output in outputs:
            self.assertNotIn(OTHER_LABELS_FIELD, json.dumps(output, default=str))

    def testPlainTermSearchesTheFunctionsWithOtherLabelsApart(self):
        # the functions whose other labels the term cannot match are searched by the name query as
        # before, so a sort by name keeps its walk of the (function_name, function_id) index; those
        # with a matching other label are read through the sparse index, their sort keys first
        function_ids = self._storageWithLabelledFunctions()
        labelled, named = function_ids[0], function_ids[1]
        self.storage.modifyFunction(function_ids[2], {"function_name": "zz_first"}, username="alice")
        self.storage.modifyFunction(function_ids[2], {"function_name": "zz_second"}, username="alice")
        cursor = FullSearchCursor(None, [("function_name", False), ("function_id", False)])
        functions = self.storage._getDb().functions

        def as_lists(value):
            # the transpiler builds $and / $or of tuples, which pymongo sends as arrays
            if isinstance(value, dict):
                return {key: as_lists(item) for key, item in value.items()}
            return [as_lists(item) for item in value] if isinstance(value, (list, tuple)) else value

        def search(term):
            with patch.object(functions.__class__, "find", autospec=True, side_effect=functions.__class__.find) as finding:
                found = list(self.storage.findFunctionByString(SearchQueryParser().parse(term), cursor=cursor))
            calls = [call for call in finding.call_args_list if call.args[0].name == "functions"]
            return found, [(as_lists(call.args[1]), as_lists(call.args[2]), as_lists(call.kwargs.get("hint"))) for call in calls]

        found, queries = search("qz_")
        self.assertEqual([named, labelled], found)
        projection = MongoDbStorage._FUNCTION_SEARCH_PROJECTION
        keys = {"_id": 0, "function_id": 1, "function_name": 1}
        regex = re.compile("qz_", re.IGNORECASE)
        self.assertEqual(
            [
                ({"$and": [{"function_name": {"$in": ["qz_both"]}}, {OTHER_LABELS_FIELD: {"$nin": ["qz_label_only"]}}]}, projection, None),
                (
                    {
                        "$and": [
                            {"$or": [{"function_name": regex}, {OTHER_LABELS_FIELD: {"$in": ["qz_label_only"], "$regex": regex}}]},
                            {OTHER_LABELS_FIELD: {"$in": ["qz_label_only"]}},
                        ]
                    },
                    keys,
                    [[OTHER_LABELS_FIELD, 1]],
                ),
                ({"function_id": {"$in": [labelled]}}, projection, None),
            ],
            queries,
        )
        plan = str(functions.find(queries[0][0], sort=[("function_name", -1), ("function_id", -1)], limit=101).explain()["queryPlanner"]["winningPlan"])
        self.assertIn("function_name_1_function_id_1", plan)
        self.assertNotIn("SORT'", plan)
        # a negated term takes out what its other labels match the same way
        found, queries = search("NOT qz_ sample_id:0")
        self.assertNotIn(labelled, found)
        self.assertIn(function_ids[2], found)
        self.assertEqual({OTHER_LABELS_FIELD: {"$nin": ["qz_label_only"]}}, queries[0][0]["$and"][-1])
        # a term no other label matches is the name query alone
        found, queries = search("zz_second")
        self.assertEqual([function_ids[2]], found)
        self.assertEqual([({"function_name": {"$in": ["zz_second"]}}, projection, None)], queries)
        # and so is every term without any other labels in the database
        self._undoOtherLabels()
        found, queries = search("qz_")
        self.assertEqual([named], found)
        self.assertEqual([({"function_name": {"$in": ["qz_both"]}}, projection, None)], queries)
        # a condition on the field that is no substring one reads every function with other labels
        # (the label carol gives derives the field anew), and nothing else where it cannot hold
        self.storage.modifyFunction(labelled, {"function_name": "plain_renamed"}, username="carol")
        found, queries = search(f"{OTHER_LABELS_FIELD}:qz_label_only")
        self.assertEqual([labelled], found)
        self.assertEqual({OTHER_LABELS_FIELD: {"$exists": True}}, queries[0][0]["$and"][-1])
        found, queries = search(f"{OTHER_LABELS_FIELD}:!=qz_label_only qz_")
        self.assertEqual([named], found)
        self.assertEqual({OTHER_LABELS_FIELD: {"$exists": False}}, queries[0][0]["$and"][-1])
        self.assertEqual({OTHER_LABELS_FIELD: {"$exists": True}}, queries[1][0]["$and"][-1])

    def _otherLabelListings(self, storage, *terms):
        """How often searching the terms lists the other labels on the server."""
        with patch.object(storage, "_scanDistinctValues", wraps=storage._scanDistinctValues) as listing:
            for term in terms:
                storage.findFunctionByString(SearchQueryParser().parse(term), cursor=FullSearchCursor(None, [("function_id", True)]))
        return [call.args[1] for call in listing.call_args_list].count(OTHER_LABELS_FIELD)

    def testOtherLabelsAreListedOncePerChange(self):
        function_ids = self._storageWithLabelledFunctions()
        labelled = function_ids[0]
        self._otherLabelListings(self.storage, "qz_")
        # without a write in between, a search reads the version alone, plain or negated
        self.assertEqual(0, self._otherLabelListings(self.storage, "qz_", "NOT qz_", "zzzzq"))
        # every write that can change the other labels has the next search list them, once
        exported = FunctionEntry.fromDict(self.storage.getFunctionById(labelled).toDict())
        with open(self.example_file_path) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        renamed_in_report = next(function for function in report.getFunctions() if function.offset == self.storage.getFunctionById(function_ids[3]).offset)
        renamed_in_report.function_name = "qz_from_report"
        for write in (
            lambda: self.storage.modifyFunction(function_ids[2], {"function_name": "qz_renamed"}, username="alice"),
            lambda: self.storage.updateFunctionLabels(report, "carol", checked=True),
            lambda: self.storage.importFunctionEntries([exported]),
        ):
            write()
            self.assertEqual(1, self._otherLabelListings(self.storage, "qz_", "qz_label", "NOT qz_"))
        self.assertEqual([labelled, exported.function_id], self._searchFunctionIds("qz_label_only"))
        self.storage.deleteSample(0)
        self.assertEqual(1, self._otherLabelListings(self.storage, "qz_", "qz_label", "NOT qz_"))
        self.assertEqual([], self._searchFunctionIds("qz_label_only"))
        # an insert of functions without other labels leaves them as they were
        self.storage.addSmdaReport(report)
        self.assertEqual(0, self._otherLabelListings(self.storage, "qz_"))

    def testAnotherProcessSeesTheOtherLabelsChange(self):
        function_ids = self._storageWithLabelledFunctions()
        other = self._createSecondStorage()
        self._otherLabelListings(other, "qz_")
        self.assertEqual(0, self._otherLabelListings(other, "qz_"))
        self.storage.modifyFunction(function_ids[2], {"function_name": "qz_elsewhere"}, username="alice")
        self.storage.modifyFunction(function_ids[2], {"function_name": "zz_now"}, username="alice")
        self.assertEqual(1, self._otherLabelListings(other, "qz_else"))
        found = other.findFunctionByString(SearchQueryParser().parse("qz_elsewhere"), cursor=FullSearchCursor(None, [("function_id", True)]))
        self.assertEqual([function_ids[2]], list(found))

    def testOtherLabelsNotListedAreListedAgainAfterAWhile(self):
        function_ids = self._storageWithLabelledFunctions()
        labelled, named = function_ids[0], function_ids[1]
        self.storage.modifyFunction(function_ids[2], {"function_name": "qz_x"}, username="alice")
        scan = self.storage._scanDistinctValues

        def too_slow(collection, field, max_time_ms):
            if field == OTHER_LABELS_FIELD:
                raise ExecutionTimeout("operation exceeded time limit")
            return scan(collection, field, max_time_ms)

        with patch.object(self.storage, "_scanDistinctValues", side_effect=too_slow):
            self.assertEqual([labelled, named, function_ids[2]], self._searchFunctionIds("qz_"))
        self.assertIsNotNone(self.storage._other_labels_unlisted_since)
        # the search goes on without them, and does not list them again, nor read the version, even
        # after a write: each try may cost the whole time limit
        self.storage.modifyFunction(function_ids[4], {"function_name": "qz_w"}, username="alice")
        with patch.object(self.storage, "_otherLabelsVersion", wraps=self.storage._otherLabelsVersion) as version_reads:
            self.assertEqual(0, self._otherLabelListings(self.storage, "qz_"))
        self.assertEqual(0, version_reads.call_count)
        self.assertEqual([labelled], self._searchFunctionIds("qz_label_only"))
        # more of them than a search may test are not kept either
        with patch.object(MongoSearchTranspiler, "_MAX_VALUE_TESTS", 0), patch.object(MongoDbStorage, "_OVER_CAP_TTL", 0):
            self.assertEqual(1, self._otherLabelListings(self.storage, "qz_"))
        self.assertIsNone(self.storage._other_labels_listing)
        # until a while has passed
        with patch.object(MongoDbStorage, "_OVER_CAP_TTL", 0):
            self.assertEqual(1, self._otherLabelListings(self.storage, "qz_"))
        self.assertEqual(["qz_label_only"], self.storage._other_labels_listing[1])
        # their size alone is no reason not to list them: the matches of a search are capped
        with patch.object(MongoDbStorage, "_DISTINCT_VALUES_MAX_BYTES", 5):
            self.storage.modifyFunction(function_ids[3], {"function_name": "qz_y"}, username="alice")
            self.assertEqual(1, self._otherLabelListings(self.storage, "qz_"))
            self.assertIsNotNone(self.storage._other_labels_listing[1])
            self.assertEqual([labelled, named, function_ids[2], function_ids[3], function_ids[4]], self._searchFunctionIds("qz_"))
            self.assertEqual([labelled], self._searchFunctionIds("qz_label_only"))

    def _otherLabelMatchings(self, *terms):
        """The terms whose other labels searching the terms tested anew, and the pages found."""
        scan = MongoDbStorage._scanOtherLabelsMatchingTerm
        with patch.object(MongoDbStorage, "_scanOtherLabelsMatchingTerm", wraps=scan) as matching:
            pages = [self._searchFunctionIds(term) for term in terms]
        return [call.args[0] for call in matching.call_args_list], pages

    def testRepeatedTermsAreNotMatchedAgainstTheOtherLabels(self):
        function_ids = self._storageWithLabelledFunctions()
        labelled, named = function_ids[0], function_ids[1]
        self.assertEqual((["qz_"], [[labelled, named]]), self._otherLabelMatchings("qz_"))
        # the same term in any case, negated or beside a new one: only the new one is tested
        self.assertEqual(([], [[labelled, named], [labelled, named]]), self._otherLabelMatchings("qz_", "QZ_"))
        scanned, pages = self._otherLabelMatchings("NOT qz_", "qz_ OR zzzzq", "zzzzq")
        self.assertEqual(["zzzzq"], scanned)
        self.assertEqual([[labelled, named], []], pages[1:])
        self.assertNotIn(labelled, pages[0])

    def testOtherLabelsChangedAreMatchedAgain(self):
        function_ids = self._storageWithLabelledFunctions()
        labelled, named = function_ids[0], function_ids[1]
        self._otherLabelMatchings("qz_", "qz_label")
        self.storage.modifyFunction(function_ids[2], {"function_name": "qz_moved"}, username="alice")
        self.storage.modifyFunction(function_ids[2], {"function_name": "zz_now"}, username="alice")
        # every term held is tested again, against the new listing
        self.assertEqual((["qz_", "qz_label"], [[labelled, named, function_ids[2]], [labelled]]), self._otherLabelMatchings("qz_", "qz_label"))
        self.assertEqual(([], [[labelled, named, function_ids[2]]]), self._otherLabelMatchings("qz_"))
        # a change made by another process as well
        self._createSecondStorage().modifyFunction(function_ids[3], {"function_name": "qz_elsewhere"}, username="bob")
        self.assertEqual(["qz_"], self._otherLabelMatchings("qz_")[0])

    def testTermMatchesAreSharedSafelyAcrossThreads(self):
        self._storageWithLabelledFunctions()
        expected = {term: self._searchFunctionIds(term) for term in ("qz_", "qz_label")}
        found, errors = {}, []

        def search(term):
            try:
                found[term] = self._searchFunctionIds(term)
            except Exception as error:
                errors.append(error)

        threads = []
        # set once the other thread has evicted this one's entry, or waits for the lock to do so
        progressed = threading.Event()

        def search_aside(term):
            search(term)
            progressed.set()

        class SignallingLock:
            def __init__(self, lock):
                self._lock = lock

            def __enter__(self):
                if threads and threading.current_thread() is threads[0]:
                    progressed.set()
                return self._lock.__enter__()

            def __exit__(self, *exc_info):
                return self._lock.__exit__(*exc_info)

        class Interleaved(OrderedDict):
            def get(self, key, default=None):
                kept = OrderedDict.get(self, key, default)
                if key == "qz_" and kept is not None and not threads:
                    # another request thread searches between this one's lookup and its use of it:
                    # with the lock it waits for this one to be done, without it it evicts the entry
                    threads.append(threading.Thread(target=search_aside, args=("qz_label",)))
                    threads[0].start()
                    progressed.wait(timeout=30)
                return kept

        with patch.object(MongoDbStorage, "_OTHER_LABEL_MATCHES_MAX", 1):
            # the one term kept is the one this thread finds, which the other one's evicts
            self.storage._other_label_matches = Interleaved()
            self.storage._other_label_matches_lock = SignallingLock(getattr(self.storage, "_other_label_matches_lock", threading.Lock()))
            self._searchFunctionIds("qz_")
            search("qz_")
            threads[0].join()
        self.assertEqual([], errors)
        self.assertEqual(expected, found)

    def testMatchesOfAReplacedListingAreNotKept(self):
        function_ids = self._storageWithLabelledFunctions()
        scan = MongoDbStorage._scanOtherLabelsMatchingTerm

        def renamed_meanwhile(term, values):
            if term == "qz_":
                # another thread's write and search replace the listing while this one tests it
                self.storage.modifyFunction(function_ids[2], {"function_name": "qz_meanwhile"}, username="alice")
                self.storage.modifyFunction(function_ids[2], {"function_name": "zz_now"}, username="alice")
                self._searchFunctionIds("zzzzq")
            return scan(term, values)

        with patch.object(MongoDbStorage, "_scanOtherLabelsMatchingTerm", side_effect=renamed_meanwhile):
            self._searchFunctionIds("qz_")
        self.assertNotIn("qz_", self.storage._other_label_matches)
        self.assertIn(function_ids[2], self._searchFunctionIds("qz_"))

    def testTheMatchesOfAtMostSoManyTermsAreKept(self):
        self._storageWithLabelledFunctions()
        with patch.object(MongoDbStorage, "_OTHER_LABEL_MATCHES_MAX", 2):
            self.assertEqual(["qa", "qb", "qc"], self._otherLabelMatchings("qa", "qb", "qc")[0])
            self.assertEqual(2, len(self.storage._other_label_matches))
            # the least recently used goes first: qa returning drops qb, which drops qa as qc was used
            # since, and qd drops qc
            self.assertEqual(["qa", "qb", "qd"], self._otherLabelMatchings("qa", "qc", "qb", "qd", "qb")[0])
            self.assertEqual(["qd", "qb"], list(self.storage._other_label_matches))

    def testStartupDerivesOtherLabelsOfAnUpgradedDatabase(self):
        function_ids = self._storageWithLabelledFunctions()
        self._undoOtherLabels()
        # until then, a plain term finds a function by its name alone
        self.assertEqual([], self._searchFunctionIds("qz_label_only"))
        with patch.object(MongoDbStorage, "_OTHER_LABELS_STARTUP_MAX", 1):
            self._createSecondStorage()._getDb()
        # too many labelled functions for a startup: left to the migration
        self.assertFalse(self.storage.isOtherLabelsComplete())
        self.assertEqual([], self._otherLabelsOf(function_ids[0]))
        # that verdict stands for a while; once it is over, the next start fills the field
        with patch.object(MongoDbStorage, "_OVER_CAP_TTL", 0):
            self._createSecondStorage()._getDb()
        self.assertTrue(self.storage.isOtherLabelsComplete())
        self.assertEqual(["qz_label_only"], self._otherLabelsOf(function_ids[0]))
        self.assertEqual([function_ids[0]], self._searchFunctionIds("qz_label_only"))
        # a database without functions is complete from the start
        self.storage.clearStorage()
        self.assertTrue(self.storage.isOtherLabelsComplete())

    def testAFailedStartupFillLeavesTheRestOfTheSetup(self):
        self._storageWithLabelledFunctions()
        self._undoOtherLabels()
        db = self.storage._getDb()
        # an index the setup creates after the place the fill had
        db.logs.drop_index("username_1")
        update_many = Collection.update_many
        fills = []

        def failing(collection, filter, update, *args, **kwargs):
            if isinstance(update, list):
                fills.append(filter)
                raise WriteError("BSONObj size: 16793600 is invalid", 10334)
            return update_many(collection, filter, update, *args, **kwargs)

        # the logger patched rather than assertLogs, as this module disables logging
        with patch.object(Collection, "update_many", failing), patch.object(mongo_db_storage_module, "LOGGER") as logger:
            other = self._createSecondStorage()
            other._getDb()
            # nor does a job SpawningWorker starts, a process of its own, try again for a while
            MongoDbStorage._other_labels_due_since.clear()
            self._createSecondStorage()._getDb()
        self.assertEqual(1, len(fills))
        self.assertEqual(1, logger.error.call_count)
        self.assertIn("migrate_other_labels --mode apply", logger.error.call_args.args[0])
        self.assertIsNotNone(other.getFamily(0))
        self.assertIn("username_1", db.logs.index_information())
        self.assertFalse(self.storage.isOtherLabelsComplete())
        # left for a later start
        with patch.object(MongoDbStorage, "_OVER_CAP_TTL", 0):
            self._createSecondStorage()._getDb()
        self.assertTrue(self.storage.isOtherLabelsComplete())

    def testAMigrationDueIsCountedAndSaidOnceAWhile(self):
        self._storageWithLabelledFunctions()
        self._undoOtherLabels()
        labelled = {"function_labels.function_label": {"$exists": True}}
        with patch.object(MongoDbStorage, "_OTHER_LABELS_STARTUP_MAX", 1), patch.dict(MongoDbStorage._other_labels_due_since, clear=True):
            with patch.object(Collection, "count_documents", autospec=True, side_effect=Collection.count_documents) as counts:
                with patch.object(mongo_db_storage_module, "LOGGER") as logger:
                    for _ in range(3):
                        self._createSecondStorage()._getDb()
                    # a job SpawningWorker starts: a process of its own, which the settings tell
                    MongoDbStorage._other_labels_due_since.clear()
                    self._createSecondStorage()._getDb()
            self.assertEqual(1, [call.args[1] for call in counts.call_args_list].count(labelled))
            self.assertEqual(1, sum("migrate_other_labels" in call.args[0] for call in logger.warning.call_args_list))
        self.assertFalse(self.storage.isOtherLabelsComplete())

    def testMigrationPassesOverAFunctionItCannotUpdate(self):
        from mcrit.migrations import migrate_other_labels

        function_ids = self._storageWithLabelledFunctions()
        for function_id, names in ((function_ids[2], ("qz_two_a", "qz_two_b")), (function_ids[3], ("qz_three_a", "qz_three_b"))):
            for name in names:
                self.storage.modifyFunction(function_id, {"function_name": name}, username="alice")
        db = self.storage._getDb()
        self._undoOtherLabels()
        bulk_write = Collection.bulk_write

        def too_large(collection, requests, *args, **kwargs):
            # the write MongoDB refuses for a document that would grow past 16 MiB
            ids = [request._filter["function_id"] for request in requests]
            if function_ids[2] not in ids:
                return bulk_write(collection, requests, *args, **kwargs)
            index = ids.index(function_ids[2])
            if len(requests) > 1:
                bulk_write(collection, requests[:index] + requests[index + 1 :], *args, **kwargs)
            raise BulkWriteError({"writeErrors": [{"index": index, "code": 10334, "errmsg": "BSONObj size: 16793600 is invalid"}]})

        server, port = getTestMongoServerAndPort()
        arguments = ["--mode", "apply", "--host", server, "--port", str(port), "--db", db.name]
        with patch.object(Collection, "bulk_write", too_large):
            first = migrate_other_labels.migrate(db, "apply", batch_size=2)
            self.assertEqual((4, 2, False, 1, [function_ids[2]]), (first["examined"], first["changed"], first["complete"], first["failed"], first["failed_function_ids"]))
            self.assertEqual(["qz_three_a"], self._otherLabelsOf(function_ids[3]))
            self.assertFalse(self.storage.isOtherLabelsComplete())
            # a re-run gets past it as well, and exits 1
            self.assertNotIn(migrate_other_labels.STATE_COLLECTION, db.list_collection_names())
            self.assertEqual(1, migrate_other_labels.main(arguments))
        self.assertEqual(0, migrate_other_labels.main(arguments))
        self.assertTrue(self.storage.isOtherLabelsComplete())
        self.assertEqual(["qz_two_a"], self._otherLabelsOf(function_ids[2]))

    def testMigrationMeetingWriteConcernErrorsIsNotComplete(self):
        from mcrit.migrations import migrate_other_labels

        self._storageWithLabelledFunctions()
        db = self.storage._getDb()
        self._undoOtherLabels()
        bulk_write = Collection.bulk_write

        def not_replicated(collection, requests, *args, **kwargs):
            bulk_write(collection, requests, *args, **kwargs)
            raise BulkWriteError({"writeErrors": [], "writeConcernErrors": [{"code": 64, "errmsg": "waiting for replication timed out"}]})

        with patch.object(Collection, "bulk_write", not_replicated):
            result = migrate_other_labels.migrate(db, "apply")
        self.assertEqual((False, 0, 1), (result["complete"], result["failed"], result["write_concern_errors"]))
        self.assertFalse(self.storage.isOtherLabelsComplete())

    def testMigrateOtherLabels(self):
        from mcrit.migrations import migrate_other_labels

        function_ids = self._storageWithLabelledFunctions()
        for function_id, names in ((function_ids[2], ("qz_two_a", "qz_two_b")), (function_ids[3], ("qz_three_a", "qz_three_b"))):
            for name in names:
                self.storage.modifyFunction(function_id, {"function_name": name}, username="alice")
        expected = {function_ids[0]: ["qz_label_only"], function_ids[2]: ["qz_two_a"], function_ids[3]: ["qz_three_a"]}
        db = self.storage._getDb()
        self._undoOtherLabels()
        # a stray field on a function without labels is reported, and left alone
        db.functions.update_one({"function_id": function_ids[4]}, {"$set": {OTHER_LABELS_FIELD: ["stray"]}})
        verified = migrate_other_labels.verify(db, batch_size=2)
        self.assertEqual((4, 3, 1, False), (verified["examined"], verified["differing"], verified["stray"], verified["complete"]))
        self.assertEqual(4, len(verified["problems"]))
        db.functions.update_one({"function_id": function_ids[4]}, {"$unset": {OTHER_LABELS_FIELD: ""}})
        # a dry run counts and writes nothing
        dry_run = migrate_other_labels.migrate(db, "dry-run", batch_size=2)
        self.assertEqual((4, 3, False), (dry_run["examined"], dry_run["changed"], dry_run["complete"]))
        self.assertEqual(0, db.functions.count_documents({OTHER_LABELS_FIELD: {"$exists": True}}))
        self.assertNotIn(migrate_other_labels.STATE_COLLECTION, db.list_collection_names())
        # stopped after the first batch, it resumes where it stopped
        partial = migrate_other_labels.migrate(db, "apply", batch_size=2, limit=1)
        # (the labelled functions in id order: the renamed one, the one labelled by its name only, ...)
        self.assertEqual((2, 1, False), (partial["examined"], partial["changed"], partial["complete"]))
        self.assertEqual({function_ids[0]: ["qz_label_only"]}, {i: self._otherLabelsOf(i) for i in expected if self._otherLabelsOf(i)})
        self.assertFalse(self.storage.isOtherLabelsComplete())
        self.assertEqual(function_ids[1], db[migrate_other_labels.STATE_COLLECTION].find_one({})["last_function_id"])
        version = self.storage._otherLabelsVersion()
        resumed = migrate_other_labels.migrate(db, "apply", batch_size=2)
        self.assertGreater(self.storage._otherLabelsVersion(), version)
        self.assertEqual((2, 2, True), (resumed["examined"], resumed["changed"], resumed["complete"]))
        self.assertEqual(expected, {i: self._otherLabelsOf(i) for i in expected})
        self.assertTrue(self.storage.isOtherLabelsComplete())
        self.assertNotIn(migrate_other_labels.STATE_COLLECTION, db.list_collection_names())
        self.assertEqual([function_ids[3]], self._searchFunctionIds("qz_three_a"))
        # verified clean, through the command line as well
        self.assertEqual([], migrate_other_labels.verify(db)["problems"])
        server, port = getTestMongoServerAndPort()
        arguments = ["--host", server, "--port", str(port), "--db", db.name]
        self.assertEqual(0, migrate_other_labels.main(["--mode", "verify", *arguments]))
        # a re-run repairs what a write that did not keep the field (an older MCRIT's) left behind
        db.functions.update_one({"function_id": function_ids[0]}, {"$unset": {OTHER_LABELS_FIELD: ""}})
        self.assertEqual(1, migrate_other_labels.main(["--mode", "verify", *arguments]))
        rerun = migrate_other_labels.migrate(db, "apply")
        self.assertEqual((4, 1, True), (rerun["examined"], rerun["changed"], rerun["complete"]))
        self.assertEqual(["qz_label_only"], self._otherLabelsOf(function_ids[0]))
        # progress left behind by a run stopped early goes with the functions it was for
        migrate_other_labels.migrate(db, "apply", batch_size=1, limit=1)
        self.assertIn(migrate_other_labels.STATE_COLLECTION, db.list_collection_names())
        self.storage.clearStorage()
        self.assertNotIn(migrate_other_labels.STATE_COLLECTION, db.list_collection_names())

    def _labelSearchPaths(self, term):
        # the regex alone, as the probe asks it, and the search through the listed labels
        with patch.object(self.storage, "_list_known_values", return_value={}):
            as_regex = self._searchFunctionIds(term)
        with patch.object(self.storage, "_probeFunctionSearch", return_value=None):
            listed = self._searchFunctionIds(term)
        return [as_regex, listed]

    def testNegatedLabelTermKeepsMongoDBsCaseFolding(self):
        # Python's re finds "i" in "abc_İ", MongoDB's regex does not: a negated label term stays the
        # regex, so the listing excludes what the probe excludes
        function_ids = self._storageWithLabelledFunctions()
        self.storage.modifyFunction(function_ids[2], {"function_name": "abc_İ"}, username="alice")
        self.storage.modifyFunction(function_ids[3], {"function_name": "abc_plain"}, username="alice")
        field = "function_labels.function_label"
        functions = self.storage._getDb().functions
        in_mongodb = sorted(
            document["function_id"] for document in functions.find({"$and": [{field: re.compile("abc", re.IGNORECASE)}, {field: {"$not": re.compile("i", re.IGNORECASE)}}]})
        )
        self.assertEqual([function_ids[2]], in_mongodb)
        for term in (f"{field}:?abc {field}:!?i", f"{field}:?abc NOT {field}:?i"):
            for found in self._labelSearchPaths(term):
                with self.subTest(term=term):
                    self.assertEqual(in_mongodb, found)

    def testTooManyTermsForTheLabelsSkipTheListing(self):
        # testing every term against every label would cost more than the regex: the search is the
        # regex, and the next one does not list the labels again just to find that out
        function_ids = self._storageWithLabelledFunctions()
        field = "function_labels.function_label"
        functions = self.storage._getDb().functions
        labels = functions.distinct(field)
        two_terms = f"{field}:?qz_ OR {field}:?renamed"
        for fillers, term, listings in ((300_000, two_terms, 1), (500_001, f"{field}:?qz_", 1), (300_000, f"{field}:?qz_", 2)):
            with self.subTest(fillers=fillers, term=term):
                self.storage._distinct_count_since.clear()
                many = labels + ["filler_%06d" % i for i in range(fillers)]
                with (
                    patch.object(type(functions), "distinct", autospec=True, return_value=many) as listing,
                    patch.object(self.storage, "_probeFunctionSearch", return_value=None),
                ):
                    for _ in range(2):
                        self.assertEqual(function_ids[:2], self._searchFunctionIds(term))
                self.assertEqual(listings, listing.call_count)
        self.storage._distinct_count_since.clear()

    def testAListingTooSlowForTheLimitLeavesTheQueryHalfOfIt(self):
        # On a simulated clock: a 300 ms limit, a probe that runs out after its 50 ms and a distinct
        # that takes as long as MongoDB lets it. The listing gets half of the 250 ms left, the regex
        # the other half, and the next search does not list the labels again.
        function_ids = self._storageWithLabelledFunctions()
        field = "function_labels.function_label"
        functions = self.storage._getDb().functions
        self.storage._over_cap_since.clear()
        clock = [1000.0]

        def probe_runs_out(*args, **kwargs):
            clock[0] += MongoDbStorage._LABEL_PROBE_TIME_MS / 1000
            return None

        def waits_out_its_limit(collection, *args, **kwargs):
            clock[0] += kwargs["maxTimeMS"] / 1000
            raise ExecutionTimeout("operation exceeded time limit")

        real_find = type(functions).find
        query_ms = []

        def find(collection, *args, **kwargs):
            query_ms.append(kwargs["max_time_ms"])
            return real_find(collection, *args, **kwargs)

        with (
            patch.object(self.storage._storage_config, "STORAGE_MONGODB_SEARCH_MAX_TIME_MS", 300),
            patch.object(mongo_db_storage_module, "time", types.SimpleNamespace(monotonic=lambda: clock[0])),
            patch.object(self.storage, "_probeFunctionSearch", side_effect=probe_runs_out),
            patch.object(type(functions), "distinct", autospec=True, side_effect=waits_out_its_limit) as listing,
            patch.object(type(functions), "find", autospec=True, side_effect=find),
        ):
            self.assertEqual(function_ids[:2], self._searchFunctionIds(f"{field}:?qz_"))
            self.assertEqual([125], [call.kwargs["maxTimeMS"] for call in listing.call_args_list])
            self.assertEqual([125], query_ms)
            self.assertEqual(function_ids[:2], self._searchFunctionIds(f"{field}:?qz_"))
            self.assertEqual(1, listing.call_count)
        self.storage._over_cap_since.clear()

    def testLabelProbeHasAFixedLimit(self):
        self._storageWithLabelledFunctions()
        functions = self.storage._getDb().functions
        query = self._labelQuery("function_labels.function_label:?qz_")
        sort_list = [("function_id", 1)]
        self.storage._over_cap_since.clear()
        with patch.object(type(functions), "find", autospec=True, side_effect=type(functions).find) as finding:
            self.assertIsNotNone(self.storage._probeFunctionSearch(query, sort_list, 10, 30000))
            self.assertEqual(MongoDbStorage._LABEL_PROBE_TIME_MS, finding.call_args.kwargs["max_time_ms"])
            self.assertEqual([("function_id", 1)], finding.call_args.kwargs["hint"])
            # no room under the search's own limit
            self.assertIsNone(self.storage._probeFunctionSearch(query, sort_list, 10, MongoDbStorage._LABEL_PROBE_TIME_MS))
            # over the cap the search is the regex anyway: nothing to probe for
            self.storage._over_cap_since[("functions", "function_labels.function_label")] = time.monotonic()
            self.assertIsNone(self.storage._probeFunctionSearch(query, sort_list, 10, 30000))
            self.assertEqual(1, finding.call_count)
        self.storage._over_cap_since.clear()

    def testLabelsAreListedOncePerSearch(self):
        function_ids = self._storageWithLabelledFunctions()
        functions = self.storage._getDb().functions
        term = " OR ".join(["function_labels.function_label:?qz_", "function_labels.function_label:?renamed", "function_labels.function_label:?qz_"])
        with (
            patch.object(type(functions), "distinct", autospec=True, side_effect=type(functions).distinct) as listing,
            patch.object(self.storage, "_probeFunctionSearch", return_value=None),
        ):
            self.assertEqual(function_ids[:2], self._searchFunctionIds(term))
        self.assertEqual(1, listing.call_count)

    def testTheValueListsOfOneQueryShareItsByteBudget(self):
        # hundreds of terms that each fit an $in would add up past MongoDB's 16 MiB: what one query
        # lists stays within _DISTINCT_VALUES_MAX_BYTES, and a repeated condition is transpiled once
        function_ids = self._storageWithLabelledFunctions()
        field = "function_labels.function_label"
        original_cap = MongoDbStorage._DISTINCT_VALUES_MAX_BYTES
        try:
            # "qz_both" and "qz_label_only" fill it
            MongoDbStorage._DISTINCT_VALUES_MAX_BYTES = 20
            term = " OR ".join([f"{field}:?qz_", f"{field}:?qz_", f"{field}:?both"])
            query = self._labelQuery(term)
            self.assertEqual(2, len(query["$or"]))
            self.assertEqual(["qz_both", "qz_label_only"], sorted(query["$or"][0][field]["$in"]))
            self.assertTrue(hasattr(query["$or"][1][field], "search"))
            # a search does not mix them: an $or of listed and unlisted terms would scan the label
            # index once per regex, so it is the regex throughout
            functions = self.storage._getDb().functions
            with (
                patch.object(type(functions), "find", autospec=True, side_effect=type(functions).find) as finding,
                patch.object(self.storage, "_probeFunctionSearch", return_value=None),
            ):
                self.assertEqual(function_ids[:2], self._searchFunctionIds(term))
            self.assertNotIn("$in", str(finding.call_args.args[1]))
            # the names as well
            MongoDbStorage._DISTINCT_VALUES_MAX_BYTES = len("qz_both")
            tree = self.storage._resolve_search_tree(["function_name"], SearchQueryParser().parse("qz_b OR qz_bo"), None)
            names = MongoSearchTranspiler({"function_name": ["qz_both", "other"]}).visit(tree)
            self.assertEqual(["qz_both"], names["$or"][0]["function_name"]["$in"])
            self.assertTrue(hasattr(names["$or"][1]["function_name"], "search"))
        finally:
            MongoDbStorage._DISTINCT_VALUES_MAX_BYTES = original_cap

    def testLabelListingKeepsMongoDBsCaseFolding(self):
        # Python's re folds the dotted capital I to "i", MongoDB's regex does not; the listed labels
        # are a superset the $regex beside them narrows to exactly what the probe finds
        function_ids = self._storageWithLabelledFunctions()
        for function_id, label in zip(function_ids[2:], ["İstanbul", "Kelvin", "ıtem", "straße"]):
            self.storage.modifyFunction(function_id, {"function_name": label}, username="alice")
        functions = self.storage._getDb().functions
        field = "function_labels.function_label"
        for term in ("i", "I", "İ", "ı", "k", "K", "ss", "ß", "stanbul"):
            with self.subTest(term=term):
                in_mongodb = sorted(document["function_id"] for document in functions.find({field: re.compile(re.escape(term), re.IGNORECASE)}))
                self.assertEqual(in_mongodb, self._searchFunctionIds(f"{field}:?{term}"))
                with patch.object(self.storage, "_probeFunctionSearch", return_value=None):
                    self.assertEqual(in_mongodb, self._searchFunctionIds(f"{field}:?{term}"))
        query = self._labelQuery(f"{field}:?i")
        self.assertIn("İstanbul", query[field]["$in"])
        plan = str(functions.find(query, sort=[("function_id", 1)], limit=101).explain()["queryPlanner"]["winningPlan"])
        self.assertIn("IXSCAN", plan)
        self.assertIn("function_labels.function_label_1", plan)

    def testFunctionSearchLeavesAnInlineXcfgOnTheServer(self):
        # a corpus migrate_xcfg_split has not run on still carries the disassembly in the function
        # document; a search answers as on a migrated one, without it
        function_ids = self._storageWithLabelledFunctions()
        functions = self.storage._getDb().functions
        functions.update_one({"function_id": function_ids[0]}, {"$set": {"_xcfg": json.dumps({"blocks": {"0": [[0, 1, "nop", ""]] * 1000}})}})
        found = self.storage.findFunctionByString(SearchQueryParser().parse("plain_renamed"), cursor=FullSearchCursor(None, [("function_id", True)]))
        self.assertEqual([function_ids[0]], list(found))
        self.assertIsNone(found[function_ids[0]].xcfg)
        migrated = self.storage.findFunctionByString(SearchQueryParser().parse("qz_both"), cursor=FullSearchCursor(None, [("function_id", True)]))
        self.assertIsNone(migrated[function_ids[1]].xcfg)

    def testLabelsAreListedPastTheCountCap(self):
        # a regex on the multikey label index fetches every labelled function, so the labels are listed
        # however many there are; only the matching ones have to fit the $in
        function_ids = self._storageWithLabelledFunctions()
        original_cap = MongoDbStorage._DISTINCT_VALUES_CAP
        try:
            MongoDbStorage._DISTINCT_VALUES_CAP = 1
            self.assertIsNone(self.storage._getDistinctValues("functions", "function_name"))
            labels = self.storage._getDistinctValues("functions", "function_labels.function_label")
            assert labels is not None
            self.assertEqual(["plain_renamed", "qz_both", "qz_label_only"], sorted(label for label in labels if isinstance(label, str)))
            self.assertEqual(function_ids[:2], self._searchFunctionIds("function_labels.function_label:?qz_"))
        finally:
            MongoDbStorage._DISTINCT_VALUES_CAP = original_cap

    def testMatchingLabelsPastTheByteCapFallBackToTheRegex(self):
        function_ids = self._storageWithLabelledFunctions()
        original_cap = MongoDbStorage._DISTINCT_VALUES_MAX_BYTES
        try:
            # "qz_both" fits, "qz_both" and "qz_label_only" together do not
            MongoDbStorage._DISTINCT_VALUES_MAX_BYTES = 10
            query = self._labelQuery("function_labels.function_label:?qz_")
            self.assertTrue(hasattr(query["function_labels.function_label"], "search"))
            query = self._labelQuery("function_labels.function_label:?qz_b")
            self.assertEqual(["qz_both"], query["function_labels.function_label"]["$in"])
            # same answers either way
            self.assertEqual(function_ids[:2], self._searchFunctionIds("function_labels.function_label:?qz_"))
            self.assertEqual([function_ids[1]], self._searchFunctionIds("function_labels.function_label:?qz_b"))
            self.assertNotIn(function_ids[0], self._searchFunctionIds("function_labels.function_label:!?qz_"))
        finally:
            MongoDbStorage._DISTINCT_VALUES_MAX_BYTES = original_cap

    def testLabelsPastWhatDistinctAnswersFallBackToTheRegex(self):
        function_ids = self._storageWithLabelledFunctions()
        functions = self.storage._getDb().functions

        def too_big(*args, **kwargs):
            raise OperationFailure("Executor error during distinct command :: caused by :: distinct too big, 16mb cap", code=17217)

        with patch.object(type(functions), "distinct", autospec=True, side_effect=too_big) as listing:
            query = self._labelQuery("function_labels.function_label:?qz_")
            self.assertTrue(hasattr(query["function_labels.function_label"], "search"))
            self.assertEqual(function_ids[:2], self._searchFunctionIds("function_labels.function_label:?qz_"))
            self.assertEqual([function_ids[0]], self._searchFunctionIds("function_labels.function_label:?label_only"))
            # remembered like any other verdict over the cap
            self.assertEqual(1, listing.call_count)

    def testCounterInitIsIdempotent(self):
        # constructing storage repeatedly against the same database must not add counter documents (#105)
        self.storage.clearStorage()
        second_storage = self._createSecondStorage()
        second_storage._getDb()
        counters = self.storage._getDb().counters
        for name in ["query_samples", "query_functions"]:
            self.assertEqual(1, counters.count_documents({"name": name}))

    def testCounterDuplicateCleanupAndUniqueIndex(self):
        self.storage.clearStorage()
        counters = self.storage._getDb().counters
        # recreate the pre-fix state: non-unique index, one real counter and several {value: 1} duplicates (#105)
        counters.drop()
        counters.create_index("name")
        counters.insert_one({"name": "query_samples", "value": 242})
        counters.insert_many([{"name": "query_samples", "value": 1} for _ in range(5)])
        counters.insert_one({"name": "query_functions", "value": 77})
        counters.insert_many([{"name": "query_functions", "value": 1} for _ in range(5)])
        second_storage = self._createSecondStorage()
        second_storage._getDb()
        # only the highest-valued document survives per name and the index is unique afterwards
        self.assertEqual(1, counters.count_documents({"name": "query_samples"}))
        self.assertEqual(242, counters.find_one({"name": "query_samples"})["value"])
        self.assertEqual(1, counters.count_documents({"name": "query_functions"}))
        self.assertEqual(77, counters.find_one({"name": "query_functions"})["value"])
        self.assertTrue(counters.index_information()["name_1"].get("unique", False))
        # counter increments continue from the real value
        self.assertEqual(242, self.storage._useCounter("query_samples"))
        self.assertEqual(243, counters.find_one({"name": "query_samples"})["value"])

    def testCounterDuplicateCleanupCoversEveryName(self):
        # the unique index is built over the whole collection, so the cleanup has to be too: duplicates under any
        # other counter name (all of them are written by name-only upserts, and mongoqueue's "job" counter shares
        # this collection) would otherwise fail the index build and take storage initialisation down with it (#105)
        self.storage.clearStorage()
        counters = self.storage._getDb().counters
        counters.drop()
        counters.create_index("name")
        counters.insert_one({"name": "functions", "value": 500})
        counters.insert_many([{"name": "functions", "value": 1} for _ in range(3)])
        counters.insert_one({"name": "job", "value": 17})
        counters.insert_one({"name": "job", "value": 1})
        second_storage = self._createSecondStorage()
        # initialisation has to succeed rather than raise DuplicateKeyError while building the unique index
        second_storage._getDb()
        self.assertEqual(1, counters.count_documents({"name": "functions"}))
        self.assertEqual(500, counters.find_one({"name": "functions"})["value"])
        self.assertEqual(1, counters.count_documents({"name": "job"}))
        self.assertEqual(17, counters.find_one({"name": "job"})["value"])
        self.assertTrue(counters.index_information()["name_1"].get("unique", False))

    ##### picblockhash inverted index #####

    def _twoIdenticalSamples(self):
        """Two samples built from the same report, so they carry exactly the same block hashes."""
        with open(self.example_file_path) as fjson:
            smda_json = json.load(fjson)
        report_a = SmdaReport.fromDict(smda_json)
        report_b = SmdaReport.fromDict(smda_json)
        assert report_a is not None and report_b is not None
        report_a.sha256 = 64 * "a"
        report_b.sha256 = 64 * "b"
        return self.storage.addSmdaReport(report_a), self.storage.addSmdaReport(report_b)

    def testPicBlockHashIndexAgreesWithTheScan(self):
        # the whole point of the index: it must answer exactly what reading every function answers
        self.storage.clearStorage()
        entry_a, entry_b = self._twoIdenticalSamples()
        for sample_ids in ([entry_a.sample_id], [entry_a.sample_id, entry_b.sample_id]):
            self.assertTrue(self.storage._isPicBlockHashIndexComplete())
            from_index = set(self.storage.getUniqueBlocks(sample_ids)["unique_blocks"])
            self.storage._setPicBlockHashIndexComplete(False)
            from_scan = set(self.storage.getUniqueBlocks(sample_ids)["unique_blocks"])
            self.storage._setPicBlockHashIndexComplete(True)
            self.assertEqual(from_scan, from_index, f"index and scan disagree for {sample_ids}")

    def testPicBlockHashIndexIsMaintainedOnAddAndDelete(self):
        self.storage.clearStorage()
        entry_a, entry_b = self._twoIdenticalSamples()
        index = self.storage._getDb()[self.storage._PICBLOCKHASH_INDEX_COLLECTION]
        # both samples hold every block, so nothing is unique to either
        self.assertEqual({}, self.storage.getUniqueBlocks([entry_a.sample_id])["unique_blocks"])
        self.assertTrue(index.count_documents({"sample_ids": entry_b.sample_id}) > 0)
        # deleting one hands every block back to the other
        self.storage.deleteSample(entry_b.sample_id)
        self.assertEqual(0, index.count_documents({"sample_ids": entry_b.sample_id}))
        self.assertTrue(self.storage.getUniqueBlocks([entry_a.sample_id])["unique_blocks"])
        # and the delete leaves no emptied posting lists behind (the #149 residue)
        self.assertEqual(0, index.count_documents({"sample_ids": []}))
        # removing the last holder removes the documents themselves
        self.storage.deleteSample(entry_a.sample_id)
        self.assertEqual(0, index.count_documents({}))

    def testRebuildPicBlockHashIndexReproducesIncrementalState(self):
        # the rebuild is the repair path, so it has to land on what the write hooks built
        self.storage.clearStorage()
        self._twoIdenticalSamples()
        index = self.storage._getDb()[self.storage._PICBLOCKHASH_INDEX_COLLECTION]
        incremental = {d["_id"]: sorted(d["sample_ids"]) for d in index.find({})}
        self.assertTrue(incremental)
        num_hashes = self.storage.rebuildPicBlockHashIndex()
        rebuilt = {d["_id"]: sorted(d["sample_ids"]) for d in index.find({})}
        self.assertEqual(incremental, rebuilt)
        self.assertEqual(len(incremental), num_hashes)

    def testFamilyReassignmentLeavesPicBlockHashIndexAlone(self):
        # the index carries no family_id, so a relabel cannot invalidate it - pinned so that a
        # future change which adds family_id here has to confront this test first
        self.storage.clearStorage()
        entry_a, _ = self._twoIdenticalSamples()
        index = self.storage._getDb()[self.storage._PICBLOCKHASH_INDEX_COLLECTION]
        before = {d["_id"]: sorted(d["sample_ids"]) for d in index.find({})}
        self.storage.modifySample(entry_a.sample_id, {"family_name": "a_different_family"})
        after = {d["_id"]: sorted(d["sample_ids"]) for d in index.find({})}
        self.assertEqual(before, after)

    def testPicBlockHashIndexIsNotWrittenWhileIncomplete(self):
        # an index nothing trusts is not worth maintaining, and half-maintaining it would make the
        # eventual rebuild look unnecessary
        self.storage.clearStorage()
        self.storage._setPicBlockHashIndexComplete(False)
        self._twoIdenticalSamples()
        index = self.storage._getDb()[self.storage._PICBLOCKHASH_INDEX_COLLECTION]
        self.assertEqual(0, index.count_documents({}))
        # ... and the rebuild recovers it
        self.storage.rebuildPicBlockHashIndex()
        self.assertTrue(self.storage._isPicBlockHashIndexComplete())
        self.assertTrue(index.count_documents({}) > 0)

    def testStorageInitializationCreatesIndexes(self):
        expected_indexed_fields = {
            "samples": {"sample_id", "sha256", "family_id"},
            "families": {"family_id", "family_name"},
            "functions": {"function_id", "sample_id", "family_id", "function_name", "_pichash", "_picblockhashes.hash"},
            "query_samples": {"sample_id", "sha256"},
        }
        for collection, expected_fields in expected_indexed_fields.items():
            index_information = self.storage._getDb()[collection].index_information()
            indexed_fields = set(key for index in index_information.values() for key, _direction in index["key"])
            self.assertTrue(expected_fields.issubset(indexed_fields), f"missing indexes on {collection}: {expected_fields - indexed_fields}")

    def testStorageDoesNotIndexPicBlockHashOffset(self):
        # No query filters or sorts on "_picblockhashes.offset" - getMatchesForPicBlockHash only
        # projects it, which an index cannot serve. Pinned so the index is not reintroduced by
        # symmetry with "_picblockhashes.hash", which is filtered on and does need one.
        index_information = self.storage._getDb()["functions"].index_information()
        indexed_fields = set(key for index in index_information.values() for key, _direction in index["key"])
        self.assertNotIn("_picblockhashes.offset", indexed_fields)

    def testGetSampleBySha256ForQuerySamples(self):
        self.storage.clearStorage()
        self.assertEqual(None, self.storage.getSampleBySha256(64 * "0", is_query=True))
        smda_report = SmdaReport.fromFile(self.example_file_path)
        query_entry = self.storage.addSmdaReport(smda_report, isQuery=True)
        self.assertEqual(query_entry.sample_id, self.storage.getSampleBySha256(smda_report.sha256, is_query=True).sample_id)
        # the regular sample collection must remain unaffected
        self.assertEqual(None, self.storage.getSampleBySha256(smda_report.sha256))

    def testRebuildMinhashBandIndexMatchesIncrementalBands(self):
        self.storage.clearStorage()
        smda_report = SmdaReport.fromFile(self.example_file_path)
        self.storage.addSmdaReport(smda_report)
        # give a subset of the 10 functions minhashes, leave the others unhashed
        minhashes = [MinHash(function_id=function_id, minhash_signature=[0x30 + function_id + index for index in range(10)], minhash_bits=8) for function_id in [0, 2, 3, 5, 7, 8]]
        self.storage.addMinHashes(minhashes)
        band_collections = ["band_%d" % band_id for band_id in range(self._storage_config.STORAGE_NUM_BANDS)]

        def dumpBands():
            return {
                collection: sorted((document["band_hash"], sorted(document["function_ids"])) for document in self.storage._getDb()[collection].find({}, {"_id": 0}))
                for collection in band_collections
            }

        bands_before = dumpBands()
        # a batch size of 2 forces the rebuild through multiple keyset pages
        self.storage._minhash_config.MINHASH_BAND_REBUILD_WORK_PACKAGE_SIZE = 2
        rebuild_result = self.storage.rebuildMinhashBandIndex()
        self.assertEqual(len(minhashes), rebuild_result["minhash_functions_indexed"])
        self.assertEqual(bands_before, dumpBands())

    def testAddingMinHashesLooksUpTheirFunctionsInSlices(self):
        # one $in over every function id of a large import exceeds MongoDB's 16 MB document limit
        self.storage.addSmdaReport(SmdaReport.fromFile(self.example_file_path))
        stored_ids = [0, 2, 3, 5, 7]
        # one id no function carries, between slices, is skipped as before
        minhashes = [MinHash(function_id=function_id, minhash_signature=[function_id] * 10, minhash_bits=8) for function_id in stored_ids[:3] + [10**6] + stored_ids[3:]]
        distinct = Collection.distinct
        looked_up = []

        def recording(collection, key, query, *args, **kwargs):
            if collection.name == "functions" and key == "function_id":
                looked_up.append(list(query["function_id"]["$in"]))
            return distinct(collection, key, query, *args, **kwargs)

        with patch.object(MongoDbStorage, "_MINHASH_UPDATE_BATCH", 2), patch.object(Collection, "distinct", autospec=True, side_effect=recording):
            self.storage.addMinHashes(minhashes)
        self.assertEqual([[0, 2], [3, 10**6], [5, 7]], looked_up)
        database = self.storage._getDb()
        with_minhash = sorted(document["function_id"] for document in database.functions.find({"minhash": {"$type": "string", "$ne": ""}}, {"_id": 0, "function_id": 1}))
        self.assertEqual(stored_ids, with_minhash)

    def testAddingMinHashesInSlicesWritesWhatOneBatchWrites(self):
        # addMinHashes bands one band at a time and writes its updates in slices, so that banding an
        # import does not hold every band's postings at once; posting order and df come out the same
        def addAndDump(batch_size):
            self.storage.clearStorage()
            self.storage.addSmdaReport(SmdaReport.fromFile(self.example_file_path))
            # functions 2 and 3 share their signature, and with it every band hash
            signatures = {0: [1] * 10, 2: [7] * 10, 3: [7] * 10, 5: list(range(10)), 7: [7] * 9 + [8], 8: [0x30] * 10}
            minhashes = [MinHash(function_id=function_id, minhash_signature=signature, minhash_bits=8) for function_id, signature in signatures.items()]
            with patch.object(MongoDbStorage, "_MINHASH_UPDATE_BATCH", batch_size):
                self.storage.addMinHashes(minhashes)
            database = self.storage._getDb()
            bands = {
                band_id: sorted((document["band_hash"], document["function_ids"], document["df"]) for document in database["band_%d" % band_id].find({}, {"_id": 0}))
                for band_id in range(self._storage_config.STORAGE_NUM_BANDS)
            }
            functions = sorted((document["function_id"], document["minhash"]) for document in database.functions.find({}, {"_id": 0, "function_id": 1, "minhash": 1}))
            return bands, functions

        whole = addAndDump(10000)
        self.assertTrue(all(any(function_ids[:2] == [2, 3] for _, function_ids, _ in band) for band in whole[0].values()))
        self.assertEqual(whole, addAndDump(1))

    def testRebuildMinhashBandIndexLeavesOutAFunctionWithoutMinhashField(self):
        """a function document without the field (an upsert racing a deletion) has nothing to band"""
        self._storageWithBandedSample()
        self.storage._getDb().functions.update_one({"function_id": 1}, {"$unset": {"minhash": ""}})
        rebuild_result = self.storage.rebuildMinhashBandIndex()
        self.assertEqual(6, rebuild_result["minhash_functions_indexed"])

    def _storageWithBandedSample(self):
        self.storage.clearStorage()
        smda_report = SmdaReport.fromFile(self.example_file_path)
        sample_entry = self.storage.addSmdaReport(smda_report)
        minhashes = [MinHash(function_id=function_id, minhash_signature=[0x30 + function_id + index for index in range(10)], minhash_bits=8) for function_id in [0, 2, 3, 5, 7, 8]]
        self.storage.addMinHashes(minhashes)
        return sample_entry, ["band_%d" % band_id for band_id in range(self.storage._storage_config.STORAGE_NUM_BANDS)]

    def testDeleteSampleLeavesNoEmptyBandDocuments(self):
        # #149: a pull that empties a posting list removes the document, and a pull on a
        # band hash without a document does not create one
        sample_entry, band_collections = self._storageWithBandedSample()
        db = self.storage._getDb()
        self.assertGreater(sum(db[c].count_documents({}) for c in band_collections), 0)
        self.storage.deleteSample(sample_entry.sample_id)
        for collection in band_collections:
            self.assertEqual(0, db[collection].count_documents({}), collection)
        # the same pull again, against an index that no longer holds the hashes: nothing appears
        self.storage._updateBands({0: {12345: [1, 2]}, 1: {67890: [3]}}, method="pull")
        self.assertEqual(0, db.band_0.count_documents({}))
        self.assertEqual(0, db.band_1.count_documents({}))

    def testPullingKeepsTheOtherMembersOfABand(self):
        self.storage.clearStorage()
        db = self.storage._getDb()
        db.band_0.insert_one({"band_hash": 4242, "function_ids": [1, 2, 3]})
        db.band_0.insert_one({"band_hash": 4343, "function_ids": [1]})
        self.storage._updateBands({0: {4242: [1], 4343: [1]}}, method="pull")
        self.assertEqual([2, 3], db.band_0.find_one({"band_hash": 4242})["function_ids"])
        self.assertIsNone(db.band_0.find_one({"band_hash": 4343}))

    def testPurgeEmptyBandDocumentsRemovesOnlyTheTombstones(self):
        self.storage.clearStorage()
        db = self.storage._getDb()
        db.band_0.insert_many([{"band_hash": 1, "function_ids": []}, {"band_hash": 2}, {"band_hash": 3, "function_ids": [7]}])
        db.band_1.insert_one({"band_hash": 9, "function_ids": []})
        self.assertEqual(3, self.storage.purgeEmptyBandDocuments())
        self.assertEqual([3], [d["band_hash"] for d in db.band_0.find({}, {"band_hash": 1})])
        self.assertEqual(0, db.band_1.count_documents({}))


@pytest.mark.mongo
class MongoDbXcfgSplitTest(TestCase):
    """The disassembly split (#137): `_xcfg` lives in its own collection keyed by function id,
    and every reader that carried it before must still hand callers the same shape."""

    @classmethod
    def setUpClass(cls):
        cls.example_file_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "example_report.smda")

    def setUp(self):
        config = McritConfig()
        config.STORAGE_CONFIG = buildMongoStorageConfig("test_xcfg_split_mcrit")
        config.MINHASH_CONFIG = MinHashConfig()
        config.SHINGLER_CONFIG = ShinglerConfig()
        self.storage = StorageFactory.getStorage(config)
        self.storage.clearStorage()
        report = SmdaReport.fromFile(self.example_file_path)
        report.family = "xcfg_split"
        self.sample_entry = self.storage.addSmdaReport(report)

    def testBlobsLiveOutsideTheFunctionDocuments(self):
        db = self.storage._getDb()
        self.assertEqual(db.functions.count_documents({}), db.xcfg.count_documents({}))
        for function_document in db.functions.find({}, {"_id": 0}):
            self.assertNotIn("_xcfg", function_document)
        # keyed by function id, so no secondary index is needed for the lookup
        self.assertEqual(
            sorted(document["_id"] for document in db.xcfg.find({}, {"_id": 1})),
            sorted(document["function_id"] for document in db.functions.find({}, {"function_id": 1, "_id": 0})),
        )

    def testReadersThatCarriedTheBlobStillDo(self):
        functions = self.storage.getFunctionsBySampleId(self.sample_entry.sample_id)
        self.assertTrue(functions)
        # feeds Worker.calculateMinHashes and the code-reference extraction in match reports
        self.assertTrue(all(entry.xcfg for entry in functions))
        unhashed = self.storage.getUnhashedFunctions()
        self.assertTrue(unhashed)
        self.assertTrue(all(entry.xcfg for entry in unhashed))
        paged = self.storage.getFunctions(0, 5)
        self.assertTrue(paged)
        self.assertTrue(all(entry.xcfg for entry in paged))

    def testWithXcfgFlagStillGatesTheBlob(self):
        function_id = self.storage.getFunctionsBySampleId(self.sample_entry.sample_id)[0].function_id
        self.assertIsNone(self.storage.getFunctionById(function_id).xcfg)
        self.assertNotEqual({}, self.storage.getFunctionById(function_id, with_xcfg=True).xcfg)

    def testHasInlineXcfgRemainingTracksTheSplitState(self):
        # False on the split shape, True once blobs sit inline again - this is the /status
        # signal for a half-migrated instance, so both transitions must be reported
        self.assertFalse(self.storage.hasInlineXcfgRemaining())
        self._revertToInlineBlobs()
        self.assertTrue(self.storage.hasInlineXcfgRemaining())

    def testFinishedInplaceMarkerDecidesWithoutScanning(self):
        # the terminal marker migrate_xcfg_split writes on completion is authoritative for
        # "migrated" and must win over the bounded probe (which could not prove a negative here)
        db = self.storage._getDb()
        self._revertToInlineBlobs()
        db.c1_migration_state.insert_one({"_id": "inplace:functions:xcfg", "finished_at": "2026-08-24T00:00:00+00:00"})
        try:
            self.assertFalse(self.storage.hasInlineXcfgRemaining())
        finally:
            db.c1_migration_state.drop()

    def testCopyModeMarkerDoesNotDecide(self):
        # a rehearsal copy completing says nothing about this instance's functions collection -
        # only an inplace completion is authoritative for "no inline blobs remain"
        db = self.storage._getDb()
        self._revertToInlineBlobs()
        db.c1_migration_state.insert_one({"_id": "copy:functions:xcfg", "finished_at": "2026-08-24T00:00:00+00:00"})
        try:
            self.assertTrue(self.storage.hasInlineXcfgRemaining())
        finally:
            db.c1_migration_state.drop()

    def testStatusSurfacesTheInlineXcfgSignal(self):
        mcrit_config = McritConfig()
        mcrit_config.STORAGE_CONFIG = buildMongoStorageConfig("test_xcfg_split_mcrit")
        status = MinHashIndex(mcrit_config).getStatus(with_pichash=False)["status"]
        self.assertFalse(status["inline_xcfg_remaining"])
        self._revertToInlineBlobs()
        status = MinHashIndex(mcrit_config).getStatus(with_pichash=False)["status"]
        self.assertTrue(status["inline_xcfg_remaining"])

    def _revertToInlineBlobs(self):
        """Rewind a sample into the pre-split shape: blobs back inside the function documents,
        blob collection gone. This is exactly what an instance looks like between deploying the
        split code and finishing migrate_xcfg_split."""
        db = self.storage._getDb()
        for blob_document in db.xcfg.find({}):
            db.functions.update_one({"function_id": blob_document["_id"]}, {"$set": {"_xcfg": blob_document["_xcfg"]}})
        db.xcfg.drop()

    def testReadersFallBackToInlineBlobsBeforeMigration(self):
        """This code ships before the migration runs, so readers must serve inline `_xcfg`
        instead of reporting empty disassembly - calculateMinHashes and match reports would
        otherwise silently compute from nothing on an un-migrated instance."""
        self._revertToInlineBlobs()
        db = self.storage._getDb()
        self.assertGreater(db.functions.count_documents({"_xcfg": {"$exists": True}}), 0)
        functions = self.storage.getFunctionsBySampleId(self.sample_entry.sample_id)
        self.assertTrue(all(entry.xcfg for entry in functions))
        function_id = functions[0].function_id
        self.assertNotEqual({}, self.storage.getFunctionById(function_id, with_xcfg=True).xcfg)
        unhashed = self.storage.getUnhashedFunctions()
        self.assertTrue(unhashed)
        self.assertTrue(all(entry.xcfg for entry in unhashed))

    def testBlobWinsOverStaleInlineCopy(self):
        """Once a blob exists it is the source of truth; a leftover inline copy (e.g. after a
        rollback to the pre-$unset state) must not shadow it."""
        db = self.storage._getDb()
        function_id = self.storage.getFunctionsBySampleId(self.sample_entry.sample_id)[0].function_id
        fresh = self.storage.getFunctionById(function_id, with_xcfg=True).xcfg
        db.functions.update_one({"function_id": function_id}, {"$set": {"_xcfg": "{}"}})
        served = self.storage.getFunctionById(function_id, with_xcfg=True).xcfg
        self.assertEqual(fresh, served)

    def testDroppedDisassemblyReadsAsEmptyDictNotNone(self):
        # None means "not requested", {} means "dropped" - the distinction the pre-split code
        # preserved by blanking the field in place instead of removing it
        function_id = self.storage.getFunctionsBySampleId(self.sample_entry.sample_id)[0].function_id
        self.storage.deleteXcfgForSampleId(self.sample_entry.sample_id)
        self.assertEqual(0, self.storage._getDb().xcfg.count_documents({}))
        self.assertEqual({}, self.storage.getFunctionById(function_id, with_xcfg=True).xcfg)

    def testDeleteXcfgDataDropsTheCollection(self):
        self.assertGreater(self.storage._getDb().xcfg.count_documents({}), 0)
        self.storage.deleteXcfgData()
        self.assertEqual(0, self.storage._getDb().xcfg.count_documents({}))

    def testDeleteSampleTakesItsBlobsWithIt(self):
        self.assertGreater(self.storage._getDb().xcfg.count_documents({}), 0)
        self.storage.deleteSample(self.sample_entry.sample_id)
        self.assertEqual(0, self.storage._getDb().functions.count_documents({}))
        self.assertEqual(0, self.storage._getDb().xcfg.count_documents({}))

    def testQueryFunctionsUseTheirOwnBlobCollection(self):
        report = SmdaReport.fromFile(self.example_file_path)
        report.sha256 = 64 * "e"
        query_entry = self.storage.addSmdaReport(report, isQuery=True)
        db = self.storage._getDb()
        self.assertGreater(db.query_xcfg.count_documents({}), 0)
        self.assertTrue(all(document["_id"] < 0 for document in db.query_xcfg.find({}, {"_id": 1})))
        query_function_id = self.storage.getFunctionsBySampleId(query_entry.sample_id)[0].function_id
        self.assertNotEqual({}, self.storage.getFunctionById(query_function_id, with_xcfg=True).xcfg)
        self.storage.deleteSample(query_entry.sample_id)
        self.assertEqual(0, db.query_xcfg.count_documents({}))


if __name__ == "__main__":
    main()
