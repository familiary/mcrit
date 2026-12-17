"""Where Worker.calculateMinHashes hashes (#328): in its own process below
MINHASH_POOL_INDEXING_MIN_FUNCTIONS and always for a query, otherwise in one process pool per worker,
started on first use and kept until the worker ends. Every path gives the same minhashes."""

import json
import os
import unittest
from copy import deepcopy
from unittest.mock import patch

from smda.common.SmdaReport import SmdaReport

from mcrit.index.MinHashIndex import MinHashIndex

from .context import config

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
# Intel, and the other architectures, whose escapers differ
REPORTS = [
    os.path.join(TESTS_DIR, "example_report.smda"),
    os.path.join(TESTS_DIR, "fixtures", "crossarch_aarch64_a.smda"),
    os.path.join(TESTS_DIR, "fixtures", "crossarch_cil_a.smda"),
    os.path.join(TESTS_DIR, "fixtures", "crossarch_dalvik_a.smda"),
]


class RecordingProgressReporter:
    def __init__(self, fail_on_step=False):
        self.total = None
        self.steps = 0
        self.fail_on_step = fail_on_step

    def has_total_set(self):
        return self.total is not None

    def set_total(self, total):
        self.total = total

    def step(self):
        if self.fail_on_step:
            raise RuntimeError("job stopped")
        self.steps += 1


def noPoolExpected(*args, **kwargs):
    raise AssertionError("a process pool was started")


class HashingPoolTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report_dicts = {}
        for path in REPORTS:
            with open(path) as handle:
                cls.report_dicts[path] = json.load(handle)

    def setUp(self):
        self.index = MinHashIndex(config=deepcopy(config))
        self.storage = self.index._storage
        self.storage.clearStorage()
        self.worker = self.index.queue._worker
        self.addCleanup(self.worker.shutdownHashingPool, terminate=True)
        # patched rather than set: the config objects are shared class attributes of McritConfig
        for name, value in (("MINHASH_POOL_INDEXING", True), ("MINHASH_POOL_INDEXING_MIN_FUNCTIONS", 5000)):
            patcher = patch.object(self.worker._minhash_config, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        # two pool processes are enough to see the packing, and start faster than one per core
        patcher = patch("mcrit.Worker.cpu_count", return_value=2)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _entries(self, path=REPORTS[0]):
        sample_entry = self.storage.addSmdaReport(SmdaReport.fromDict(self.report_dicts[path]))
        return self.storage.getFunctionsBySampleId(sample_entry.sample_id)

    def _poolFrom(self, num_functions):
        return patch.object(self.worker._minhash_config, "MINHASH_POOL_INDEXING_MIN_FUNCTIONS", num_functions)

    @staticmethod
    def _signatures(minhashes):
        return sorted((minhash.function_id, minhash.getMinHash()) for minhash in minhashes)

    def test_a_batch_below_the_threshold_hashes_in_process(self):
        entries = self._entries()
        with patch("mcrit.Worker.create_process_pool", side_effect=noPoolExpected):
            minhashes = self.worker.calculateMinHashes(entries)
            # and one function short of the threshold
            with self._poolFrom(len(minhashes) + 1):
                self.assertEqual(self._signatures(minhashes), self._signatures(self.worker.calculateMinHashes(entries)))
        self.assertTrue(minhashes)
        self.assertIsNone(self.worker._hashing_pool)

    def test_pool_indexing_off_never_pools(self):
        entries = self._entries()
        with self._poolFrom(0), patch.object(self.worker._minhash_config, "MINHASH_POOL_INDEXING", False):
            with patch("mcrit.Worker.create_process_pool", side_effect=noPoolExpected):
                self.assertTrue(self.worker.calculateMinHashes(entries))
        self.assertIsNone(self.worker._hashing_pool)

    def test_a_query_hashes_in_process(self):
        report_dict = self.report_dicts[REPORTS[0]]
        self.storage.addSmdaReport(SmdaReport.fromDict(report_dict))
        self.worker.updateMinHashes(None)
        with self._poolFrom(0), patch("mcrit.Worker.create_process_pool", side_effect=noPoolExpected):
            result = self.worker.getMatchesForSmdaReport(report_dict)
        self.assertTrue(result)
        self.assertIsNone(self.worker._hashing_pool)

    def test_pooled_minhashes_equal_in_process_ones_and_one_pool_serves_every_call(self):
        pools = set()
        with self._poolFrom(0):
            for path in REPORTS:
                with self.subTest(report=os.path.basename(path)):
                    entries = self._entries(path)
                    in_process = self.worker.calculateMinHashes(entries, allow_pool=False)
                    self.assertTrue(in_process)
                    progress = RecordingProgressReporter()
                    pooled = self.worker.calculateMinHashes(entries, progress_reporter=progress)
                    self.assertEqual(self._signatures(in_process), self._signatures(pooled))
                    # one pack per pool process
                    self.assertEqual((2, 2), (progress.total, progress.steps))
                    pools.add(id(self.worker._hashing_pool[0]))
        self.assertEqual(1, len(pools))
        processes = list(self.worker._hashing_pool[0]._pool)
        # a worker that ends stops its pool
        with self.worker:
            pass
        self.assertIsNone(self.worker._hashing_pool)
        self.assertFalse(any(process.is_alive() for process in processes))

    def test_a_pooled_call_that_is_stopped_stops_the_pool(self):
        entries = self._entries()
        with self._poolFrom(0), self.assertRaisesRegex(RuntimeError, "job stopped"):
            self.worker.calculateMinHashes(entries, progress_reporter=RecordingProgressReporter(fail_on_step=True))
        self.assertIsNone(self.worker._hashing_pool)
        # and the next call starts a new one
        with self._poolFrom(0):
            self.assertTrue(self.worker.calculateMinHashes(entries))
        self.assertIsNotNone(self.worker._hashing_pool)


if __name__ == "__main__":
    unittest.main()
