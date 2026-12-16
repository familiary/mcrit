#!/usr/bin/env python3

from collections import Counter
from typing import Dict, Tuple

from AbstractShingler import AbstractShingler
from smda.intel.IntelInstructionEscaper import IntelInstructionEscaper


class EscapedBlockShingler(AbstractShingler):
    """Build a histogram of all mnemonic groups in the function and hash that."""

    # Escaping is most of the time hashing takes, and an instruction text recurs: bash's 228,095
    # instructions hold 68,733 distinct ones. Intel's escaper reads only an instruction's mnemonic and
    # operands, so its escapes are kept here by (escaper, mnemonic, operands), at most this many (about
    # 265 bytes each) before they are dropped and collected anew; 0 turns the cache off. AArch64's reads
    # the instruction's bytes through capstone, and the other architectures escape every instruction too.
    ESCAPE_CACHE_SIZE = 2**17
    # one per process, on the class rather than the instance: a MinHasher, its shinglers included, is
    # pickled to the hashing pool with every pack, and would carry the cache along
    _escape_cache: Dict[Tuple[type, str, str], str] = {}

    def __init__(self, config, weight=1):
        super().__init__(__class__.__name__)
        self._config = config
        self._weight = weight

    def _escapeInstruction(self, instruction):
        escaper = instruction.smda_function._escaper
        if escaper is not IntelInstructionEscaper or not self.ESCAPE_CACHE_SIZE:
            return instruction.getMnemonicGroup(escaper) + " " + instruction.getEscapedOperands(escaper)
        cache = EscapedBlockShingler._escape_cache
        key = (escaper, instruction.mnemonic, instruction.operands)
        escaped = cache.get(key)
        if escaped is None:
            escaped = instruction.getMnemonicGroup(escaper) + " " + instruction.getEscapedOperands(escaper)
            if len(cache) >= self.ESCAPE_CACHE_SIZE:
                cache.clear()
            cache[key] = escaped
        return escaped

    def _maskInstructions(self, instructions, ngram_size=3):
        return self._maskEscapedInstructions([self._escapeInstruction(ins) for ins in instructions], ngram_size=ngram_size)

    def _maskEscapedInstructions(self, escaped_sequence, ngram_size=3):
        sequences = []
        if len(escaped_sequence) > ngram_size:
            for index in range(len(escaped_sequence) - ngram_size + 1):
                escaped_ngram = escaped_sequence[index : index + ngram_size]
                sequences.append(";".join(sorted(escaped_ngram)))
        else:
            sequences.append(";".join(sorted(escaped_sequence)))
        return sequences

    def _filterInstructions(self, instructions):
        sequence = []
        for i in instructions:
            if i.mnemonic in ["push", "pop"]:
                continue
            elif "esp" in i.operands or "rsp" in i.operands:
                continue
            sequence.append(i)
        return sequence

    def _relabelNgrams(self, ngrams):
        restructured = []
        counted_ngrams = Counter()
        for ngram in ngrams:
            counted_ngrams[ngram] += 1
            restructured.append(f"tok-{counted_ngrams[ngram]}|{ngram}")
        return restructured

    def _generateByteSequences(self, function_object):
        blocks_as_sequences = []
        # each instruction is escaped once, for its block and for the whole function
        all_escaped_instructions = []
        for _, block in sorted(function_object.blocks.items()):
            instructions = [ins for ins in block]
            # instructions = self._filterInstructions(instructions)
            escaped_instructions = [self._escapeInstruction(ins) for ins in instructions]
            masked_instructions = self._maskEscapedInstructions(escaped_instructions)
            blocks_as_sequences.extend(masked_instructions)
            all_escaped_instructions.extend(escaped_instructions)
        masked_instructions = self._maskEscapedInstructions(all_escaped_instructions)
        masked_instructions = self._relabelNgrams(masked_instructions)
        return blocks_as_sequences
