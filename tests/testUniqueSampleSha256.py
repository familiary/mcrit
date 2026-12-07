"""Two submissions of one binary at the same moment store it once. Both used to pass the sha256 lookup
before either inserted, and both stored the sample: samples.sha256 is unique now, and the later insert
is answered as the sample that existed - by the storage, the index and the worker alike."""

import json
import logging
import os
import threading
import unittest
from unittest.mock import patch

import pymongo
import pytest
from pymongo.errors import DuplicateKeyError
from smda.common.SmdaReport import SmdaReport

from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.queue.QueueFactory import QueueFactory
from mcrit.storage.MongoDbStorage import MongoDbStorage
from mcrit.storage.SampleEntry import SampleEntry
from mcrit.Worker import Worker

from .context import getTestMongoServerAndPort
from .testImportRollback import EXAMPLE_REPORT, mongo_config

logging.disable(logging.CRITICAL)

SHA256 = "ef" * 32


def load_report(family="", sha256=SHA256):
    with open(EXAMPLE_REPORT) as fjson:
        report = SmdaReport.fromDict(json.load(fjson))
    assert report is not None
    report.family = family
    report.sha256 = sha256
    return report


def lookup_missing_once(storage):
    """getSampleBySha256 of storage, answering None the first time: the lookup ran before another
    writer stored the same binary"""
    lookup = storage.getSampleBySha256
    calls = []

    def first_miss(sha256):
        calls.append(sha256)
        return None if len(calls) == 1 else lookup(sha256)

    return patch.object(storage, "getSampleBySha256", side_effect=first_miss)


@pytest.mark.mongo
class UniqueSampleSha256Test(unittest.TestCase):
    DB_NAME = f"test_unique_sample_sha256_{os.getpid()}"

    def _config(self):
        return mongo_config(self.DB_NAME)

    def setUp(self):
        server, port = getTestMongoServerAndPort()
        self.client = pymongo.MongoClient(server, int(port))
        self.client.drop_database(self.DB_NAME)
        self.index = MinHashIndex(self._config())
        self.storage = self.index.getStorage()
        self.samples = self.storage._getDb().samples

    def tearDown(self):
        self.client.drop_database(self.DB_NAME)
        self.client.close()

    def _storeAsAnotherWriter(self, family="win.winner"):
        other_writer = MongoDbStorage(self._config())
        sample_entry = other_writer.addSmdaReport(load_report(family=family))
        assert sample_entry is not None
        return sample_entry

    def testSampleSha256IsUniqueOnAFreshDatabase(self):
        self.assertTrue(self.samples.index_information()["sha256_1"].get("unique"))
        self._storeAsAnotherWriter()
        with self.assertRaises(DuplicateKeyError):
            self.samples.insert_one({"sample_id": 999, "sha256": SHA256})

    def testStorageRefusesASampleAnotherWriterStoredSinceItsLookup(self):
        stored = self._storeAsAnotherWriter()
        num_functions = self.storage._getDb().functions.count_documents({})
        with lookup_missing_once(self.storage):
            self.assertIsNone(self.storage.addSmdaReport(load_report(family="win.loser")))
        self.assertEqual(1, self.samples.count_documents({"sha256": SHA256}))
        # nothing of the refused sample was written: no functions, and the family it created is gone
        self.assertEqual(num_functions, self.storage._getDb().functions.count_documents({}))
        self.assertIsNone(self.storage.getFamilyId("win.loser"))
        self.assertEqual(stored.family_id, self.storage.getFamilyId("win.winner"))
        self.assertEqual(1, self.storage.getFamily(stored.family_id).num_samples)

    def testRefusedSampleKeepsAFamilyItDidNotCreate(self):
        stored = self._storeAsAnotherWriter(family="win.shared")
        with lookup_missing_once(self.storage):
            self.assertIsNone(self.storage.addSmdaReport(load_report(family="win.shared")))
        self.assertEqual(stored.family_id, self.storage.getFamilyId("win.shared"))
        self.assertEqual(1, self.storage.getFamily(stored.family_id).num_samples)

    def testIndexAnswersTheLaterSubmissionAsTheSampleThatExisted(self):
        stored = self._storeAsAnotherWriter()
        with lookup_missing_once(self.storage):
            result = self.index.addReport(load_report(), calculate_hashes=False)
        self.assertTrue(result["existed"])
        self.assertEqual(stored.sample_id, result["sample_info"]["sample_id"])
        self.assertEqual(1, self.samples.count_documents({"sha256": SHA256}))

    def testWorkerAnswersTheLaterSubmissionWithTheStoredSample(self):
        stored = self._storeAsAnotherWriter()
        queue = QueueFactory().getQueue(self._config(), storage=self.storage)
        worker = Worker(queue=queue, config=self._config(), storage=self.storage)
        with lookup_missing_once(self.storage), patch.object(worker, "updateMinHashesForSample") as hashing:
            sample_entry = worker._addReport(load_report())
        assert sample_entry is not None
        self.assertEqual(stored.sample_id, sample_entry.sample_id)
        hashing.assert_not_called()
        self.assertEqual(1, self.samples.count_documents({"sha256": SHA256}))

    def testImportSkipsASampleAnotherWriterStoredSinceItsLookup(self):
        stored = self._storeAsAnotherWriter()
        sample_entry = SampleEntry.fromDict({**stored.toDict(), "sample_id": 12345})
        with lookup_missing_once(self.storage):
            self.assertIsNone(self.storage.importSampleEntry(sample_entry))
        self.assertEqual(1, self.samples.count_documents({"sha256": SHA256}))

    def testOfConcurrentWritersStoringOneBinaryOnlyOneStoresIt(self):
        storages = [MongoDbStorage(self._config()) for _ in range(6)]
        results = []
        barrier = threading.Barrier(len(storages))

        def add(storage):
            report = load_report(family="win.concurrent")
            barrier.wait()
            results.append(storage.addSmdaReport(report))

        threads = [threading.Thread(target=add, args=(storage,)) for storage in storages]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        stored = [sample_entry for sample_entry in results if sample_entry is not None]
        self.assertEqual(1, len(stored))
        self.assertEqual(1, self.samples.count_documents({"sha256": SHA256}))
        self.assertEqual(stored[0].statistics["num_functions"], self.storage._getDb().functions.count_documents({"sample_id": stored[0].sample_id}))
        self.assertEqual(self.storage._getDb().functions.count_documents({}), self.storage._getDb().functions.count_documents({"sample_id": stored[0].sample_id}))
        self.assertEqual(1, self.storage._getDb().families.count_documents({"family_name": "win.concurrent"}))

    def testDatabaseHoldingADuplicateKeepsWorkingWithoutTheIndex(self):
        # as an older instance left it: the index without the constraint, and one binary stored twice
        stored = self._storeAsAnotherWriter()
        self.samples.drop_index("sha256_1")
        self.samples.create_index("sha256")
        self.samples.insert_one({**self.samples.find_one({"sample_id": stored.sample_id}, {"_id": 0}), "sample_id": 999})
        logging.disable(logging.NOTSET)
        try:
            with self.assertLogs("mcrit.storage.MongoDbStorage", level="ERROR") as logs:
                MongoDbStorage(self._config())._getDb()
        finally:
            logging.disable(logging.CRITICAL)
        self.assertEqual(1, len(logs.records))
        self.assertIn(SHA256, logs.output[0])
        self.assertIn("999", logs.output[0])
        self.assertFalse(self.samples.index_information()["sha256_1"].get("unique"))
        # nothing is deleted, and other samples are still stored
        self.assertEqual(2, self.samples.count_documents({"sha256": SHA256}))
        storage = MongoDbStorage(self._config())
        self.assertIsNotNone(storage.addSmdaReport(load_report(sha256="aa" * 32)))
        # once the duplicate is gone, the next start creates the index
        self.samples.delete_one({"sample_id": 999})
        MongoDbStorage(self._config())._getDb()
        self.assertTrue(self.samples.index_information()["sha256_1"].get("unique"))


if __name__ == "__main__":
    unittest.main()
