"""Band lookups and band writes run over STORAGE_BAND_THREADS threads, with the serial loop's results (#328).

Each band is its own collection, so the 20 lookups of a candidate query and the 20 bulk writes of
an index update are independent round trips. Running them side by side must not change what comes
back: the same candidates in the same order, the same skip counts, the same band documents.
"""

import json
import os
import unittest
from unittest import mock

import pytest
from smda.common.SmdaReport import SmdaReport

from mcrit.config.McritConfig import McritConfig
from mcrit.config.MinHashConfig import MinHashConfig
from mcrit.config.QueueConfig import QueueConfig
from mcrit.config.ShinglerConfig import ShinglerConfig
from mcrit.config.StorageConfig import StorageConfig
from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.queue.QueueFactory import QueueFactory
from mcrit.storage import MongoDbStorage as mongo_storage_module
from mcrit.storage.StorageFactory import StorageFactory
from mcrit.storage.StorageInterface import BandDfSkips

from .context import getTestMongoServerAndPort

THIS_FILE_PATH = str(os.path.abspath(__file__))
PROJECT_ROOT = str(os.path.abspath(os.sep.join([THIS_FILE_PATH, "..", ".."])))
REPORTS = ("example_report.smda", "example_report_2.smda", "example_report_3.smda")
# per process, so concurrent runs against one test server never share a database
DB_NAME = "test_band_threads_%d" % os.getpid()


def loadReport(name):
    with open(os.sep.join([PROJECT_ROOT, "tests", name])) as handle:
        return SmdaReport.fromDict(json.load(handle))


def skipState(skips):
    """Everything a BandDfSkips holds, per-function counts and their order included."""
    return (
        skips.band_lookups,
        skips.band_lookups_skipped,
        skips.postings_skipped,
        list(skips._bands_per_function.items()),
        list(skips._skipped_per_function.items()),
        skips.unmeasured_reason,
    )


class StorageBandThreadsConfigTest(unittest.TestCase):
    def testUnsetDerivesFromTheCpuCount(self):
        for cpu_count, expected in ((None, 1), (1, 1), (2, 1), (4, 2), (8, 4), (64, 4)):
            with mock.patch("mcrit.config.StorageConfig.os.cpu_count", return_value=cpu_count):
                self.assertEqual(expected, StorageConfig(STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MEMORY).STORAGE_BAND_THREADS, cpu_count)

    def testAnExplicitValueIsKept(self):
        for threads in (1, 7, 32):
            self.assertEqual(threads, StorageConfig(STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MEMORY, STORAGE_BAND_THREADS=threads).STORAGE_BAND_THREADS)


@pytest.mark.mongo
class MongoBandThreadsTest(unittest.TestCase):
    def _build(self, db_name=DB_NAME, band_threads=1, bucket_size=0):
        server, port = getTestMongoServerAndPort()
        config = McritConfig()
        # new objects, not edits: McritConfig holds its sub-configs as class attributes
        config.STORAGE_CONFIG = StorageConfig(
            STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MONGODB,
            STORAGE_SERVER=server,
            STORAGE_PORT=port,
            STORAGE_MONGODB_DBNAME=db_name,
            STORAGE_BAND_BUCKET_SIZE=bucket_size,
            STORAGE_BAND_THREADS=band_threads,
        )
        config.MINHASH_CONFIG = MinHashConfig(MINHASH_POOL_INDEXING=False, MINHASH_POOL_MATCHING=False)
        config.SHINGLER_CONFIG = ShinglerConfig()
        config.QUEUE_CONFIG = QueueConfig(QUEUE_METHOD=QueueFactory.QUEUE_METHOD_FAKE, QUEUE_MONGODB_DBNAME=db_name + "_queue")
        index = MinHashIndex(config=config)
        storage = index._storage
        storage.clearStorage()
        self.db_names.append(db_name)
        worker = index.queue._worker
        sample_ids = []
        # the first report twice more, so every band hash of its functions has a df of at least 3
        # and a cutoff of 1 or 2 skips some of them
        for copy_number, name in enumerate(REPORTS + (REPORTS[0], REPORTS[0])):
            report = loadReport(name)
            if copy_number >= len(REPORTS):
                report.sha256 = "%064x" % (300 + copy_number)
            entry = storage.addSmdaReport(report)
            worker.updateMinHashesForSample(entry.sample_id)
            sample_ids.append(entry.sample_id)
        bits = config.MINHASH_CONFIG.MINHASH_SIGNATURE_BITS
        minhashes = {entry.function_id: entry.getMinHash(minhash_bits=bits) for entry in storage.getFunctionsBySampleId(sample_ids[0]) if entry.minhash}
        return storage, minhashes

    def setUp(self):
        self.db_names = []
        self.storage, self.minhashes = self._build()

    def tearDown(self):
        client = self.storage._getDb().client
        for db_name in self.db_names:
            client.drop_database(db_name)
            client.drop_database(db_name + "_queue")

    def _bandDocuments(self, storage):
        """Every band document, as stored: posting lists in their stored order."""
        documents = []
        for band_number in range(storage._storage_config.STORAGE_NUM_BANDS):
            collection = storage._getDb()["band_%d" % band_number]
            documents.append(sorted((document for document in collection.find({}, {"_id": 0})), key=lambda document: (document["band_hash"], document.get("bucket") or 0)))
        return documents

    def _lookups(self, storage, threads, cutoff, band_matches_required, accumulation):
        skips = BandDfSkips()
        array_skips = BandDfSkips()
        with (
            mock.patch.object(storage._storage_config, "STORAGE_BAND_THREADS", threads),
            mock.patch.object(storage._storage_config, "STORAGE_CANDIDATE_ACCUMULATION", accumulation),
        ):
            candidates = storage.getCandidatesForMinHashes(self.minhashes, band_matches_required=band_matches_required, band_df_cutoff=cutoff, skips=skips)
            # the shortlist's stage 1 asks for arrays
            arrays = storage.getCandidateArraysForMinHashes(self.minhashes, band_matches_required=band_matches_required, band_df_cutoff=cutoff, skips=array_skips)
        return (
            list(candidates.items()),
            [(function_id, array.dtype.str, array.tolist()) for function_id, array in arrays.items()],
            skipState(skips),
            skipState(array_skips),
        )

    def _assertLookupsMatchTheSerialPath(self, storage):
        # every band hash of the query has a df of at least 3: a cutoff of 2 skips all of them, one
        # of 3 skips some and admits the rest
        candidates_and_skips = False
        for cutoff in (0, 2, 3):
            for band_matches_required in (1, 2):
                for accumulation in ("dict", "numpy"):
                    serial = self._lookups(storage, 1, cutoff, band_matches_required, accumulation)
                    candidates_and_skips = candidates_and_skips or bool(serial[0] and serial[2][1])
                    for threads in (2, 4, 20):
                        self.assertEqual(
                            serial, self._lookups(storage, threads, cutoff, band_matches_required, accumulation), (cutoff, band_matches_required, accumulation, threads)
                        )
        self.assertTrue(candidates_and_skips, "the fixture must give candidates beside skipped band hashes")

    def testThreadedLookupsGiveTheSerialCandidatesAndSkips(self):
        self._assertLookupsMatchTheSerialPath(self.storage)

    def testThreadedLookupsGiveTheSerialCandidatesAndSkipsUnderBucketing(self):
        storage, _ = self._build(db_name=DB_NAME + "_bucketed", bucket_size=3)
        self.assertGreater(storage._getDb()["band_0"].count_documents({"bucket": {"$gt": 0}}), 0, "the fixture must spill")
        self._assertLookupsMatchTheSerialPath(storage)

    def testThreadedLookupsWithoutTheDfIndexReportTheSameUnmeasuredSkips(self):
        self.storage._setBandDfIndexComplete(False)
        serial = self._lookups(self.storage, 1, 1, 1, "numpy")
        self.assertEqual("band_df_index_incomplete", serial[2][-1])
        self.assertEqual(serial, self._lookups(self.storage, 4, 1, 1, "numpy"))

    def testThreadedWritesStoreTheSerialBandDocuments(self):
        for bucket_size in (0, 2):
            serial, _ = self._build(db_name="%s_write1_%d" % (DB_NAME, bucket_size), band_threads=1, bucket_size=bucket_size)
            threaded, _ = self._build(db_name="%s_write4_%d" % (DB_NAME, bucket_size), band_threads=4, bucket_size=bucket_size)
            serial_documents = self._bandDocuments(serial)
            self.assertTrue(all(serial_documents))
            self.assertEqual(serial_documents, self._bandDocuments(threaded), bucket_size)

    def testOneThreadRunsTheBandsInOrderWithoutAPool(self):
        looked_up = []
        lookup_hits = self.storage._bandLookupHits

        def spy(band_number, *args, **kwargs):
            looked_up.append(band_number)
            return lookup_hits(band_number, *args, **kwargs)

        with (
            mock.patch.object(self.storage._storage_config, "STORAGE_BAND_THREADS", 1),
            mock.patch.object(mongo_storage_module, "ThreadPoolExecutor", side_effect=AssertionError("no pool at 1 thread")),
            mock.patch.object(self.storage, "_bandLookupHits", side_effect=spy),
        ):
            self.storage.getCandidatesForMinHashes(self.minhashes, band_df_cutoff=1, skips=BandDfSkips())
            self.storage._addMinHashesToBands(list(self.minhashes.values()))
        self.assertEqual(list(range(self.storage._storage_config.STORAGE_NUM_BANDS)), looked_up)

    def testThreadsAreCappedByTheBandCount(self):
        num_bands = self.storage._storage_config.STORAGE_NUM_BANDS
        with mock.patch.object(mongo_storage_module, "ThreadPoolExecutor", wraps=mongo_storage_module.ThreadPoolExecutor) as pool:
            for threads in (3, 100):
                with mock.patch.object(self.storage._storage_config, "STORAGE_BAND_THREADS", threads):
                    self.storage.getCandidatesForMinHashes(self.minhashes)
        self.assertEqual([3, num_bands], [call.kwargs["max_workers"] for call in pool.call_args_list])

    def testAFailingBandFailsTheLookup(self):
        lookup_hits = self.storage._bandLookupHits

        def failing(band_number, *args, **kwargs):
            if band_number == 3:
                raise RuntimeError("band 3")
            return lookup_hits(band_number, *args, **kwargs)

        for threads in (1, 4):
            with (
                mock.patch.object(self.storage._storage_config, "STORAGE_BAND_THREADS", threads),
                mock.patch.object(self.storage, "_bandLookupHits", side_effect=failing),
            ):
                with self.assertRaisesRegex(RuntimeError, "band 3"):
                    self.storage.getCandidatesForMinHashes(self.minhashes)


if __name__ == "__main__":
    unittest.main()
