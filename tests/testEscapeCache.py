"""EscapedBlockShingler escapes each instruction once per function, and keeps Intel escapes by
(escaper, mnemonic, operands) in a bounded per-process cache (#328). Neither may change a minhash."""

import os
import unittest
from unittest.mock import patch

from smda.common.SmdaReport import SmdaReport
from smda.intel.IntelInstructionEscaper import IntelInstructionEscaper

from mcrit.minhash.MinHasher import MinHasher

from .context import config

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
FIXTURES_DIR = os.path.join(TESTS_DIR, "fixtures")
# every SMDA report in the repository: Intel 32 and 64 bit, and the cross-architecture fixtures
REPORTS = sorted(
    [os.path.join(TESTS_DIR, name) for name in os.listdir(TESTS_DIR) if name.endswith(".smda")]
    + [os.path.join(FIXTURES_DIR, name) for name in os.listdir(FIXTURES_DIR) if name.endswith(".smda")]
)


class EscapeCacheTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.minhasher = MinHasher(config.MINHASH_CONFIG, config.SHINGLER_CONFIG)
        cls.shingler = next(shingler for shingler in cls.minhasher._shinglers if shingler.getName() == "EscapedBlockShingler")
        # the class the shingler loader imported, whose cache the shinglers share
        cls.shingler_class = type(cls.shingler)
        cls.reports = {}
        for path in REPORTS:
            report = SmdaReport.fromFile(path)
            functions = [(index, function) for index, function in enumerate(report.getFunctions()) if cls.minhasher.isMinHashableFunction(function)]
            cls.reports[os.path.basename(path)] = (report.architecture, functions)

    def setUp(self):
        self.shingler_class._escape_cache.clear()
        self.addCleanup(self.shingler_class._escape_cache.clear)

    def _cacheSize(self, size):
        return patch.object(self.shingler_class, "ESCAPE_CACHE_SIZE", size)

    def _signatures(self, functions):
        return [(minhash.function_id, minhash.getMinHash()) for minhash in self.minhasher.calculateMinHashesFromStorage(functions)]

    def _shingles(self, functions):
        return [self.shingler._generateByteSequences(function) for _, function in functions]

    def test_every_fixture_hashes_the_same_with_the_cache_on_and_off(self):
        architectures = set()
        for name, (architecture, functions) in self.reports.items():
            with self.subTest(report=name):
                self.assertTrue(functions)
                architectures.add(architecture)
                with self._cacheSize(0):
                    uncached = self._signatures(functions), self._shingles(functions)
                # once filling the cache, once reading from it
                filled = self._signatures(functions), self._shingles(functions)
                cached = self._signatures(functions), self._shingles(functions)
                self.assertEqual(uncached, filled)
                self.assertEqual(uncached, cached)
        self.assertLessEqual({"intel", "aarch64", "cil", "dalvik"}, architectures)

    def test_an_intel_instruction_is_escaped_once_per_distinct_text(self):
        _, functions = self.reports["example_report.smda"]
        instructions = [ins for _, function in functions for ins in function.getInstructions()]
        distinct = {(ins.mnemonic, ins.operands) for ins in instructions}
        self.assertLess(len(distinct), len(instructions))
        escape = IntelInstructionEscaper.escapeOperands
        with patch.object(IntelInstructionEscaper, "escapeOperands", side_effect=escape) as escaped:
            with self._cacheSize(0):
                self._shingles(functions)
            # without the cache, once per instruction and no longer once for its block and once for the function
            self.assertEqual(len(instructions), escaped.call_count)
            escaped.reset_mock()
            self._shingles(functions)
            self.assertEqual(len(distinct), escaped.call_count)
            escaped.reset_mock()
            self._shingles(functions)
            self.assertEqual(0, escaped.call_count)
        self.assertEqual(len(distinct), len(self.shingler_class._escape_cache))

    def test_the_other_architectures_are_not_cached(self):
        for name, (architecture, functions) in self.reports.items():
            if architecture != "intel":
                self._shingles(functions)
        self.assertEqual({}, self.shingler_class._escape_cache)

    def test_the_cache_stays_within_its_size(self):
        _, functions = self.reports["example_report.smda"]
        with self._cacheSize(0):
            uncached = self._shingles(functions)
        with self._cacheSize(50):
            self.assertEqual(uncached, self._shingles(functions))
            self.assertLessEqual(len(self.shingler_class._escape_cache), 50)
            self.assertTrue(self.shingler_class._escape_cache)


if __name__ == "__main__":
    unittest.main()
