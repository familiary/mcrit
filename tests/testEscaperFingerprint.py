#!/usr/bin/python

import importlib
import logging
import unittest
from unittest.mock import patch

from packaging import version
from smda.common.SmdaFunction import SmdaFunction
from smda.common.SmdaInstruction import SmdaInstruction
from smda.SmdaConfig import SmdaConfig

from mcrit.minhash import EscaperFingerprint
from mcrit.minhash.EscaperFingerprint import (
    ESCAPER_COMPATIBILITY_BY_ARCHITECTURE,
    ESCAPER_PROBE_INSTRUCTIONS,
    FINGERPRINT_UNAVAILABLE,
    PROBED_ARCHITECTURES,
    getCompatibilityThresholdsByArchitecture,
    getEscapedProbe,
    getEscaperCodeHashes,
    getEscaperCodeModules,
    getEscaperFingerprint,
    getEscaperFingerprints,
    getPicHashEscapeVersions,
    getPicHashThresholdsByArchitecture,
    getRunningEscaperStamps,
)

LOG = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)-15s %(message)s")
logging.disable(logging.CRITICAL)

# an smda without an ARM (A32/Thumb) escaper fingerprints ARM as unavailable
SMDA_ESCAPES_ARM = SmdaFunction.getInstructionEscaper("arm") is not None

# the fingerprints of the escaping an architecture has had since a release, as recorded (#345): those
# since 4.4.5 under smda 4.11.0, the last release before 5.0.2 raised the threshold for ARM alone
KNOWN_ESCAPING = {
    "4.4.5": {"intel": "110c9d152232a2e6", "aarch64": "3ec83d52504cff67", "cil": "d9a8588e0ec32ad7", "dalvik": "9ab8f754c35aba3f"},
}


class EscaperFingerprintTestSuite(unittest.TestCase):
    """MinHashes are only comparable across functions escaped by the same smda, so the escaper's
    observable behaviour needs to be expressible as a value that can be compared."""

    def testFingerprintIsDeterministic(self):
        self.assertEqual(getEscaperFingerprint(), getEscaperFingerprint())

    def testFingerprintIsAvailableForSupportedSmda(self):
        # MCRIT requires smda >= 4.2.13, which exposes SmdaFunction.getInstructionEscaper
        self.assertTrue(hasattr(SmdaFunction, "getInstructionEscaper"))
        self.assertNotEqual(FINGERPRINT_UNAVAILABLE, getEscaperFingerprint())

    def testFingerprintIsShortAndHexadecimal(self):
        fingerprint = getEscaperFingerprint()
        self.assertEqual(16, len(fingerprint))
        int(fingerprint, 16)

    def testPerArchitectureMappingAgreesWithTheScalar(self):
        """For Intel, the scalar's default, mapping and scalar must agree - exports store the
        mapping, while status reports the scalar next to it."""
        self.assertEqual(getEscaperFingerprint(), getEscaperFingerprints()["intel"])
        self.assertEqual({"intel": getEscaperFingerprint()}, getEscaperFingerprints(("intel",)))

    def testProbeCoversEveryInstruction(self):
        escaped = getEscapedProbe("intel")
        self.assertEqual(len(ESCAPER_PROBE_INSTRUCTIONS["intel"]), len(escaped))
        self.assertTrue(all(line.strip() for line in escaped))

    def testEveryArchitectureWithMinHashesIsProbed(self):
        # MCRIT computes minhashes for these (#93); an escaper change in any of them must show
        fingerprints = getEscaperFingerprints()
        self.assertEqual({"intel", "aarch64", "arm", "cil", "dalvik"}, set(fingerprints))
        if not SMDA_ESCAPES_ARM:
            self.assertEqual(FINGERPRINT_UNAVAILABLE, fingerprints.pop("arm"))
        self.assertNotIn(FINGERPRINT_UNAVAILABLE, fingerprints.values())
        self.assertEqual(len(set(fingerprints.values())), len(fingerprints))

    @unittest.skipUnless(SMDA_ESCAPES_ARM, "this smda has no ARM escaper")
    def testArmIsNotEscapedAsAArch64(self):
        # both are ARM, but a different instruction set each, and so a fingerprint each
        fingerprints = getEscaperFingerprints(("aarch64", "arm"))
        self.assertNotEqual(fingerprints["aarch64"], fingerprints["arm"])
        self.assertNotIn(FINGERPRINT_UNAVAILABLE, fingerprints.values())

    def testEachArchitectureIsFingerprintedOnItsOwn(self):
        # adding an architecture must not change what exports recorded for the others
        for architecture in ESCAPER_PROBE_INSTRUCTIONS:
            self.assertEqual(getEscaperFingerprints((architecture,)), {architecture: getEscaperFingerprints()[architecture]})

    def testAnArchitectureSmdaHasNoEscaperForIsUnavailable(self):
        # an older smda answers None for an architecture it lacks, and escapes to raw text with it
        with patch.object(SmdaFunction, "getInstructionEscaper", return_value=None):
            self.assertEqual({"dalvik": FINGERPRINT_UNAVAILABLE}, getEscaperFingerprints(("dalvik",)))

    def testEveryProbeLineIsEscaped(self):
        for architecture, instructions in ESCAPER_PROBE_INSTRUCTIONS.items():
            if architecture == "arm" and not SMDA_ESCAPES_ARM:
                continue
            escaped = getEscapedProbe(architecture)
            self.assertEqual(len(instructions), len(escaped))
            self.assertTrue(all(line.strip() for line in escaped), architecture)

    def testUnknownArchitectureIsRejected(self):
        with self.assertRaises(ValueError):
            getEscapedProbe("not-an-architecture")

    def testFingerprintIsUnavailableWhenEscaperCannotBeResolved(self):
        # smda releases before 4.2.13 have no getInstructionEscaper; the fingerprint is a
        # diagnostic and must degrade instead of breaking callers such as getStatus()
        # the staticmethod itself, not what attribute access unwraps it to: a plain function put
        # back would bind `self` on instances for every test that runs after this one
        original = SmdaFunction.__dict__["getInstructionEscaper"]
        try:
            del SmdaFunction.getInstructionEscaper
            self.assertEqual(FINGERPRINT_UNAVAILABLE, getEscaperFingerprint())
        finally:
            setattr(SmdaFunction, "getInstructionEscaper", original)

    def testFingerprintReactsToAnEscaperChange(self):
        """The regression this exists to catch: smda 4.4.5 stopped escaping segment-qualified
        memory operands as CONST, which silently changed ~20% of minhashes on a real corpus."""
        baseline = getEscaperFingerprint()
        escaper = SmdaFunction.getInstructionEscaper("intel")
        original = escaper.escapeOperands.__func__ if hasattr(escaper.escapeOperands, "__func__") else escaper.escapeOperands
        try:
            escaper.escapeOperands = staticmethod(lambda instruction: "CHANGED")
            self.assertNotEqual(baseline, getEscaperFingerprint())
        finally:
            escaper.escapeOperands = staticmethod(original)
        self.assertEqual(baseline, getEscaperFingerprint())

    def testProbeExercisesSegmentQualifiedMemoryOperands(self):
        """The probe must keep covering the operand class behind the 4.4.5 change, otherwise the
        fingerprint would not have noticed it."""
        operands = [instruction[3] for instruction in ESCAPER_PROBE_INSTRUCTIONS["intel"]]
        segment_memory = [operand for operand in operands if ":" in operand and "[" in operand]
        self.assertTrue(segment_memory, "probe lost its segment-qualified memory operands")
        far_pointer = [operand for operand in operands if ":" in operand and "[" not in operand]
        self.assertTrue(far_pointer, "probe lost its far-pointer operand")

    def testEveryProbeInstructionEscapesIndividually(self):
        """A single malformed entry would degrade the WHOLE fingerprint to "unavailable" (the
        module degrades loudly on purpose), so rot in the probe table must be attributable to a
        specific instruction rather than surfacing as a blanket loss of provenance."""
        escaper = SmdaFunction.getInstructionEscaper("intel")
        for instruction_list in ESCAPER_PROBE_INSTRUCTIONS["intel"]:
            instruction = SmdaInstruction(instruction_list)
            group = instruction.getMnemonicGroup(escaper)
            self.assertTrue(group, "probe instruction lost its mnemonic group: %r" % (instruction_list,))
            # exercising getEscapedOperands per entry too, so an exception names its culprit here
            instruction.getEscapedOperands(escaper)


class CompatibilityThresholdsByArchitectureTestSuite(unittest.TestCase):
    """#345: an architecture held to an older threshold than the one smda declares has to escape
    as it did back then"""

    def testEveryOlderThresholdIsBelowItsKeyAndHasKnownEscaping(self):
        for declared, older in ESCAPER_COMPATIBILITY_BY_ARCHITECTURE.items():
            for architecture, since in older.items():
                self.assertLess(version.parse(since), version.parse(declared))
                self.assertIn(architecture, KNOWN_ESCAPING[since])

    def testTheRunningSmdaEscapesAsTheOlderThresholdsSay(self):
        declared = getattr(SmdaConfig(), "ESCAPER_DOWNWARD_COMPATIBILITY", None)
        older = getCompatibilityThresholdsByArchitecture(declared) if declared else {}
        if not older:
            self.skipTest("the running smda declares a threshold that holds every architecture")
        fingerprints = getEscaperFingerprints(tuple(older))
        for architecture, since in older.items():
            self.assertEqual(KNOWN_ESCAPING[since][architecture], fingerprints[architecture], architecture)

    def testAnUnknownThresholdHoldsEveryArchitecture(self):
        self.assertEqual({}, getCompatibilityThresholdsByArchitecture("4.4.5"))
        self.assertEqual({}, getCompatibilityThresholdsByArchitecture("9.9.9"))
        self.assertNotIn("arm", getCompatibilityThresholdsByArchitecture("5.0.2"))


class PicHashEscapeVersionsTestSuite(unittest.TestCase):
    """#347: PIC hashes are stale by smda's own PIC hash escape version of their architecture"""

    def _smdaFunctionModule(self):
        return importlib.import_module(SmdaFunction.__module__)

    def testTheDeclaredVersionsAreRead(self):
        module = self._smdaFunctionModule()
        if not hasattr(module, "INTEL_PIC_HASH_ESCAPE_VERSION"):
            self.skipTest("the running smda declares no PIC hash escape versions")
        escape_versions = getPicHashEscapeVersions()
        self.assertEqual(".".join(str(part) for part in module.CIL_PIC_HASH_ESCAPE_VERSION), escape_versions["cil"])
        self.assertEqual({"intel", "aarch64", "cil", "dalvik"}, set(escape_versions))

    def testMcritHoldsTheArchitecturesSmdaChangedLaterToThat(self):
        # smda declares AArch64 4.2.0 and Intel 4.3.5, though 4.2.9 and 4.4.2 changed escapeBinary
        module = self._smdaFunctionModule()
        with patch.object(module, "AARCH64_PIC_HASH_ESCAPE_VERSION", [4, 2, 0], create=True), patch.object(module, "INTEL_PIC_HASH_ESCAPE_VERSION", [4, 3, 5], create=True):
            self.assertEqual("4.2.9", getPicHashEscapeVersions()["aarch64"])
            self.assertEqual("4.4.2", getPicHashEscapeVersions()["intel"])
        with patch.object(module, "INTEL_PIC_HASH_ESCAPE_VERSION", [4, 5, 0], create=True):
            self.assertEqual("4.5.0", getPicHashEscapeVersions()["intel"])

    def testAMissingVersionLeavesItsArchitectureToTheEscaperThreshold(self):
        with patch.object(self._smdaFunctionModule(), "DALVIK_PIC_HASH_ESCAPE_VERSION", None, create=True):
            self.assertNotIn("dalvik", getPicHashEscapeVersions())
            self.assertNotIn("dalvik", getPicHashThresholdsByArchitecture("9.9.9"))
            self.assertEqual("4.4.5", getPicHashThresholdsByArchitecture("5.0.2")["dalvik"])

    def testSmdaRecomputesEveryPicHashBefore130(self):
        with patch.object(self._smdaFunctionModule(), "CIL_PIC_HASH_ESCAPE_VERSION", [1, 2, 0], create=True):
            self.assertEqual("1.3.0", getPicHashEscapeVersions()["cil"])

    def testArmHasNoneAndKeepsTheEscaperThreshold(self):
        self.assertNotIn("arm", getPicHashEscapeVersions())
        self.assertNotIn("arm", getPicHashThresholdsByArchitecture("5.0.2"))


# the modules whose code the escapers of the installed smda run, by its version
KNOWN_CODE_MODULES = {
    "5.2.0": {
        "intel": ["smda.intel.IntelInstructionEscaper"],
        "aarch64": ["smda.aarch64.AArch64CapstoneVerification", "smda.aarch64.AArch64InstructionEscaper", "smda.aarch64.definitions", "smda.common.instruction_set_probe"],
        "arm": ["smda.arm.ArmInstructionEscaper", "smda.arm.definitions", "smda.common.instruction_set_probe", "smda.common.noreturn"],
        "cil": ["smda.cil.CilInstructionEscaper"],
        "dalvik": ["smda.dalvik.DalvikInstructionEscaper", "smda.dalvik.DalvikOpcodeDecoder"],
    },
}


class EscaperCodeHashTestSuite(unittest.TestCase):
    """#347: the probes missed changes smda made to escaping, so samples record a hash of the code
    that escapes them too"""

    def _changed(self, module_name, change):
        """The code hashes, with change appended to the source of module_name."""
        module_source = EscaperFingerprint._moduleSource

        def source(name):
            return module_source(name) + (change if name == module_name else "")

        with patch.object(EscaperFingerprint, "_moduleSource", source):
            return getEscaperCodeHashes()

    def testItIsStable(self):
        code_hashes = getEscaperCodeHashes()
        self.assertEqual(code_hashes, getEscaperCodeHashes())
        self.assertEqual(set(PROBED_ARCHITECTURES), set(code_hashes))
        for architecture, code_hash in code_hashes.items():
            if architecture == "arm" and not SMDA_ESCAPES_ARM:
                self.assertEqual(FINGERPRINT_UNAVAILABLE, code_hash)
            else:
                self.assertRegex(code_hash, "^[0-9a-f]{16}$")

    def testItCoversTheModulesTheEscapersImportTransitively(self):
        known = KNOWN_CODE_MODULES.get(SmdaConfig().VERSION)
        if known is None:
            self.skipTest("no known escaper modules for this smda")
        self.assertEqual(known, {architecture: getEscaperCodeModules(architecture) for architecture in known})

    def testItMovesWithATokenOfAModuleTheEscaperImportsTransitively(self):
        # AArch64InstructionEscaper imports AArch64CapstoneVerification, which imports definitions
        baseline = getEscaperCodeHashes()
        code_hashes = self._changed("smda.aarch64.definitions", "\nCALL_INS = set()\n")
        self.assertNotEqual(baseline["aarch64"], code_hashes["aarch64"])
        self.assertEqual({**baseline, "aarch64": code_hashes["aarch64"]}, code_hashes)

    def testCommentsAndBlankLinesDoNotMoveIt(self):
        baseline = getEscaperCodeHashes()
        self.assertEqual(baseline, self._changed("smda.intel.IntelInstructionEscaper", "\n\n# a comment\n\n"))
        self.assertEqual(EscaperFingerprint._sourceTokens("x = 1\n\n\ny = [1,\n     2]\n"), EscaperFingerprint._sourceTokens("x = 1  # one\n# two\ny = [1,\n  2]\n"))
        self.assertNotEqual(EscaperFingerprint._sourceTokens("x = 1\n"), EscaperFingerprint._sourceTokens("x = 2\n"))
        self.assertNotEqual(EscaperFingerprint._sourceTokens("x = 'ab'\n"), EscaperFingerprint._sourceTokens("x = 'a' 'b'\n"))

    def testImportsCountWhereverTheyAreAndWhateverTheyImport(self):
        source = "\n".join(
            [
                "import os",
                "import smda.intel.definitions",
                "from smda.dalvik.DalvikOpcodeDecoder import OPCODES",
                "from smda.aarch64 import definitions",
                "def escape():",
                "    from smda.common.SmdaInstruction import SmdaInstruction",
                "",
            ]
        )
        with patch.object(EscaperFingerprint, "_moduleSource", return_value=source):
            imported = EscaperFingerprint._importedSmdaModules("smda.intel.IntelInstructionEscaper")
        self.assertEqual(["smda.aarch64.definitions", "smda.common.SmdaInstruction", "smda.dalvik.DalvikOpcodeDecoder", "smda.intel.definitions"], imported)

    def testAnArchitectureWithoutCodeToHashIsNotStamped(self):
        with patch("mcrit.minhash.EscaperFingerprint._escaperCodeHash", side_effect=ValueError("no source")):
            self.assertEqual(dict.fromkeys(PROBED_ARCHITECTURES, FINGERPRINT_UNAVAILABLE), getEscaperCodeHashes())
        stamps = getRunningEscaperStamps()
        fingerprints = getEscaperFingerprints()
        code_hashes = getEscaperCodeHashes()
        self.assertEqual({architecture: {"probe": fingerprints[architecture], "code": code_hashes[architecture]} for architecture in stamps}, stamps)
        self.assertEqual(
            {architecture for architecture in PROBED_ARCHITECTURES if FINGERPRINT_UNAVAILABLE not in (fingerprints[architecture], code_hashes[architecture])}, set(stamps)
        )


if __name__ == "__main__":
    unittest.main()
