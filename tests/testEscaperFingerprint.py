#!/usr/bin/python

import logging
import unittest
from unittest.mock import patch

from packaging import version
from smda.common.SmdaFunction import SmdaFunction
from smda.common.SmdaInstruction import SmdaInstruction
from smda.SmdaConfig import SmdaConfig

from mcrit.minhash.EscaperFingerprint import (
    ESCAPER_COMPATIBILITY_BY_ARCHITECTURE,
    ESCAPER_PROBE_INSTRUCTIONS,
    FINGERPRINT_UNAVAILABLE,
    getCompatibilityThresholdsByArchitecture,
    getEscapedProbe,
    getEscaperFingerprint,
    getEscaperFingerprints,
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


if __name__ == "__main__":
    unittest.main()
