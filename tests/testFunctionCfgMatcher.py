import unittest
from types import SimpleNamespace

from mcrit.matchers.FunctionCfgMatcher import FunctionCfgMatcher


def _function(blocks):
    """a stand-in for a SmdaFunction, from {offset: [(mnemonic, escaped operands), ...]}"""

    def instruction(mnemonic, operands):
        return SimpleNamespace(mnemonic=mnemonic, getEscapedOperands=lambda escaper: operands)

    entries = [SimpleNamespace(offset=offset, getInstructions=lambda ins=ins: [instruction(*i) for i in ins]) for offset, ins in blocks.items()]
    return SimpleNamespace(getBlocks=lambda: entries)


class FunctionCfgMatcherTest(unittest.TestCase):
    SAMPLE = SimpleNamespace(architecture="intel", base_addr=0, binary_size=0x10000)
    MOVES = [("mov", "REG, REG"), ("add", "REG, CONST"), ("cmp", "REG, REG")]
    CALLS = [("push", "REG"), ("call", "PTR"), ("test", "REG, REG")]

    def test_similar_blocks_are_colored_wherever_the_functions_lie(self):
        function_a = _function({0x1000: [*self.MOVES, ("jne", "PTR")], 0x1010: [*self.CALLS, ("pop", "REG")]})
        for offsets_b in ((0x5000, 0x5010), (0x1000, 0x1010), (0x1010, 0x1020)):
            with self.subTest(offsets_b=offsets_b):
                function_b = _function({offsets_b[0]: [*self.MOVES, ("je", "PTR")], offsets_b[1]: [*self.CALLS, ("leave", "")]})
                matcher = FunctionCfgMatcher(self.SAMPLE, function_a, self.SAMPLE, function_b)
                colors = matcher.getLevenshteinMatches({"a": [0x1000, 0x1010], "b": list(offsets_b)})
                color = matcher.match_colors[1]
                self.assertEqual({"Node0x1000": color, "Node0x1010": color}, colors["a"])
                self.assertEqual({f"Node0x{offset:x}": color for offset in offsets_b}, colors["b"])

    def test_a_block_is_paired_once(self):
        function_a = _function({0x1000: [*self.MOVES, ("jne", "PTR")], 0x1010: [*self.MOVES, ("jg", "PTR")]})
        function_b = _function({0x1000: [*self.MOVES, ("je", "PTR")]})
        colors = FunctionCfgMatcher(self.SAMPLE, function_a, self.SAMPLE, function_b).getLevenshteinMatches({"a": [0x1000, 0x1010], "b": [0x1000]})
        self.assertEqual((1, 1), (len(colors["a"]), len(colors["b"])))


if __name__ == "__main__":
    unittest.main()
