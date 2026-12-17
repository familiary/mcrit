import json
import os
import unittest
from copy import deepcopy
from unittest.mock import MagicMock, patch

import falcon
import falcon.testing
import pymongo
import pytest
from packaging import version
from smda.common.SmdaReport import SmdaReport
from smda.SmdaConfig import SmdaConfig

from mcrit.client.McritClient import McritClient
from mcrit.config.McritConfig import McritConfig
from mcrit.config.MinHashConfig import MinHashConfig
from mcrit.config.QueueConfig import QueueConfig
from mcrit.config.StorageConfig import StorageConfig
from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.minhash.EscaperFingerprint import PROBED_ARCHITECTURES, getCompatibilityThresholdsByArchitecture, getRunningEscaperStamps
from mcrit.minhash.MinHasher import MINHASH_SHINGLER_REVISION
from mcrit.queue.QueueFactory import QueueFactory
from mcrit.server.StatusResource import StatusResource
from mcrit.storage.StorageFactory import StorageFactory
from mcrit.storage.StorageInterface import STALE_MINHASH_REASONS, StorageInterface
from mcrit.Worker import Worker

from .context import config, getTestMongoServerAndPort

EXAMPLE_REPORT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "example_report.smda")


class SelectiveMinHashRepair(unittest.TestCase):
    """#142: only the samples an older escaper hashed are rehashed, and /status says how many
    there are"""

    def _index_with_report(self, mcrit_config=config):
        index = MinHashIndex(mcrit_config)
        with open(EXAMPLE_REPORT) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        sample_entry = index.getStorage().addSmdaReport(report)
        assert sample_entry is not None
        index.updateMinHashesForSample(sample_entry.sample_id, force_recalculation=True)
        return index, sample_entry

    def _hashed_function_ids(self, index, sample_id):
        return sorted(f.function_id for f in index.getStorage().getFunctionsBySampleId(sample_id) if f.minhash)

    def test_hashing_records_the_running_smda_and_a_repair_is_a_no_op(self):
        index, sample_entry = self._index_with_report()
        storage = index.getStorage()
        self.assertGreater(len(self._hashed_function_ids(index, sample_entry.sample_id)), 0)
        self.assertEqual([], storage.getSamplesWithStaleMinHashes(Worker.getMinHashCompatibilityThreshold()))
        status = index.getStatus(with_pichash=False)["status"]
        self.assertEqual(0, status["num_samples_with_stale_minhashes"])
        self.assertEqual(getCompatibilityThresholdsByArchitecture(status["minhash_compatibility_threshold"]), status["minhash_compatibility_by_architecture"])
        report = index.getResultForJob(index.repairMinHashes(force_recalculation=True))
        self.assertEqual(0, report["num_samples_stale"])
        self.assertEqual(0, report["num_samples_repaired"])

    def test_a_stale_sample_is_rehashed_in_place(self):
        index, sample_entry = self._index_with_report()
        storage = index.getStorage()
        hashed_before = self._hashed_function_ids(index, sample_entry.sample_id)
        bands_before = {band: dict(hashes) for band, hashes in storage._bands.items()}
        storage.setMinHashVersionForSamples("4.0.0", [sample_entry.sample_id])
        self.assertEqual([sample_entry.sample_id], storage.getSamplesWithStaleMinHashes("4.4.5"))
        self.assertEqual(1, index.getStatus(with_pichash=False)["status"]["num_samples_with_stale_minhashes"])
        report = index.getResultForJob(index.repairMinHashes(force_recalculation=True))
        self.assertEqual(1, report["num_samples_repaired"])
        self.assertEqual(len(hashed_before), report["num_functions_dropped"])
        self.assertEqual(len(hashed_before), report["num_functions_rehashed"])
        self.assertEqual(SmdaConfig().VERSION, report["smda_version"])
        self.assertEqual(hashed_before, self._hashed_function_ids(index, sample_entry.sample_id))
        # the same escaper gives the same band index back, without a rebuild
        self.assertEqual(bands_before, {band: dict(hashes) for band, hashes in storage._bands.items()})
        self.assertEqual([], storage.getSamplesWithStaleMinHashes("4.4.5"))
        self.assertEqual(0, index.getStatus(with_pichash=False)["status"]["num_samples_with_stale_minhashes"])

    def test_a_sample_whose_disassembly_is_gone_keeps_its_minhashes(self):
        """hash first, drop second: without disassembly nothing could replace the old hashes"""
        index, sample_entry = self._index_with_report()
        storage = index.getStorage()
        hashed_before = self._hashed_function_ids(index, sample_entry.sample_id)
        storage.setMinHashVersionForSamples("4.0.0", [sample_entry.sample_id])
        storage.deleteXcfgForSampleId(sample_entry.sample_id)
        report = index.getResultForJob(index.repairMinHashes(force_recalculation=True))
        self.assertEqual(1, report["num_samples_stale"])
        self.assertEqual(1, report["num_samples_skipped"])
        self.assertEqual(0, report["num_samples_repaired"])
        self.assertEqual(0, report["num_functions_dropped"])
        self.assertEqual(hashed_before, self._hashed_function_ids(index, sample_entry.sample_id))
        # still stale: the next smda with disassembly at hand can repair it
        self.assertEqual([sample_entry.sample_id], storage.getSamplesWithStaleMinHashes("4.4.5"))

    def test_a_sample_without_a_recorded_version_counts_as_stale(self):
        index, sample_entry = self._index_with_report()
        storage = index.getStorage()
        storage._minhash_versions.clear()
        self.assertEqual([sample_entry.sample_id], storage.getSamplesWithStaleMinHashes("4.4.5"))
        storage.setMinHashVersionForSamples("garbage", [sample_entry.sample_id])
        self.assertEqual([sample_entry.sample_id], storage.getSamplesWithStaleMinHashes("4.4.5"))

    def test_the_full_recalculation_records_the_version_for_every_sample(self):
        index, sample_entry = self._index_with_report()
        storage = index.getStorage()
        storage._minhash_versions.clear()
        index.getResultForJob(index.recalculateMinHashes(force_recalculation=True))
        self.assertEqual([], storage.getSamplesWithStaleMinHashes("4.4.5"))

    def test_a_minhash_that_cannot_have_been_banded_blocks_neither_repair_nor_deletion(self):
        """imports stored minhashes unchecked: one shorter than the signature, or not a whole number
        of 32-bit entries, raised on every repair and every deletion of its sample"""
        config_32 = deepcopy(config)
        # a new object, not an edit: McritConfig holds its sub-configs as class attributes shared by every copy
        config_32.MINHASH_CONFIG = MinHashConfig(MINHASH_SIGNATURE_BITS=32)
        for mcrit_config, damage in ((config, lambda minhash: minhash[:8]), (config_32, lambda minhash: minhash + b"\x00")):
            with self.subTest(bits=mcrit_config.MINHASH_CONFIG.MINHASH_SIGNATURE_BITS):
                index, sample_entry = self._index_with_report(mcrit_config)
                storage = index.getStorage()
                hashed_before = self._hashed_function_ids(index, sample_entry.sample_id)
                self.assertGreater(len(hashed_before), 1)
                storage._functions[hashed_before[0]].minhash = damage(storage._functions[hashed_before[0]].minhash)
                storage.setMinHashVersionForSamples("4.0.0", [sample_entry.sample_id])
                report = index.getResultForJob(index.repairMinHashes(force_recalculation=True))
                self.assertEqual(1, report["num_samples_repaired"])
                self.assertEqual(len(hashed_before), report["num_functions_dropped"])
                self.assertEqual(hashed_before, self._hashed_function_ids(index, sample_entry.sample_id))
                storage._functions[hashed_before[1]].minhash = damage(storage._functions[hashed_before[1]].minhash)
                self.assertTrue(storage.deleteSample(sample_entry.sample_id))
                self.assertFalse(storage.isSampleId(sample_entry.sample_id))


AARCH64_REPORT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "crossarch_aarch64_a.smda")


class ShinglerRevisionRepair(unittest.TestCase):
    """#238: minhashes computed before a shingler changed for a sample's architecture are stale,
    and repairMinHashes gives them the ones the running shinglers compute"""

    def _index(self, storage_config=None):
        index = MinHashIndex(config if storage_config is None else storage_config)
        entries = {}
        for name, path in (("aarch64", AARCH64_REPORT), ("intel", EXAMPLE_REPORT)):
            report = SmdaReport.fromFile(path)
            assert report is not None
            entries[name] = index.getStorage().addSmdaReport(report)
            index.updateMinHashesForSample(entries[name].sample_id, force_recalculation=True)
        return index, entries

    def _minhashes(self, index, sample_id):
        return {f.function_id: f.minhash for f in index.getStorage().getFunctionsBySampleId(sample_id) if f.minhash}

    def _from_before_the_revision(self, index, entries):
        """Both samples as a release before revision 1 left them: minhashes computed without the AArch64
        frame size, and no revision recorded."""
        storage = index.getStorage()
        minhasher = index.queue._worker.minhasher
        # ShingleLoader loads the shinglers from their files, so patch the instance the worker hashes with,
        # and hash in this process: the worker's pool would not see the patch
        (fuzzy_stat_pair,) = [shingler for shingler in minhasher._shinglers if type(shingler).__name__ == "FuzzyStatPairShingler"]
        with patch.object(fuzzy_stat_pair, "_getAArch64StackSize", return_value=0):
            for entry in entries.values():
                functions = [(f.function_id, f.toSmdaFunction()) for f in storage.getFunctionsBySampleId(entry.sample_id) if f.xcfg]
                old_minhashes = minhasher.calculateMinHashesFromStorage([(i, f) for i, f in functions if minhasher.isMinHashableFunction(f)])
                storage.deleteMinHashesForSample(entry.sample_id)
                storage.addMinHashes(old_minhashes)
                storage.setMinHashVersionForSamples(SmdaConfig().VERSION, [entry.sample_id])
        self._forget_revisions(storage, [entry.sample_id for entry in entries.values()])

    def _forget_revisions(self, storage, sample_ids):
        for sample_id in sample_ids:
            storage._minhash_shingler_revisions.pop(sample_id, None)

    def _set_revision(self, storage, sample_id, revision):
        storage._minhash_shingler_revisions[sample_id] = revision

    def test_an_older_recorded_revision_is_stale(self):
        index, entries = self._index()
        storage = index.getStorage()
        self._set_revision(storage, entries["aarch64"].sample_id, 0)
        self._set_revision(storage, entries["intel"].sample_id, 0)
        self.assertEqual([entries["aarch64"].sample_id], storage.getSamplesWithStaleMinHashes(Worker.getMinHashCompatibilityThreshold()))

    def test_a_sample_with_nothing_large_enough_to_hash_is_repaired(self):
        """it holds no minhashes at all, so repairing it records it as current rather than skipping it forever"""
        index = self._index()[0]
        storage = index.getStorage()
        report = SmdaReport.fromFile(AARCH64_REPORT)
        assert report is not None
        report.sha256 = "ab" * 32
        report.xcfg = {offset: function for offset, function in report.xcfg.items() if function.num_instructions <= 10}
        entry = storage.addSmdaReport(report)
        index.updateMinHashesForSample(entry.sample_id, force_recalculation=True)
        self.assertEqual({}, self._minhashes(index, entry.sample_id))
        self._forget_revisions(storage, [entry.sample_id])
        self.assertIn(entry.sample_id, storage.getSamplesWithStaleMinHashes(Worker.getMinHashCompatibilityThreshold()))
        # and one without any function at all
        empty_report = SmdaReport.fromFile(AARCH64_REPORT)
        assert empty_report is not None
        empty_report.sha256 = "cd" * 32
        empty_report.xcfg = {}
        empty = storage.addSmdaReport(empty_report)
        index.updateMinHashesForSample(empty.sample_id, force_recalculation=True)
        self._forget_revisions(storage, [entry.sample_id, empty.sample_id])
        self.assertTrue({entry.sample_id, empty.sample_id} <= set(storage.getSamplesWithStaleMinHashes(Worker.getMinHashCompatibilityThreshold())))
        report = index.getResultForJob(index.repairMinHashes(force_recalculation=True))
        self.assertEqual(0, report["num_samples_skipped"])
        self.assertEqual([], storage.getSamplesWithStaleMinHashes(Worker.getMinHashCompatibilityThreshold()))

    def test_aarch64_minhashes_from_before_the_revision_are_stale_and_repaired(self):
        index, entries = self._index()
        storage = index.getStorage()
        current = self._minhashes(index, entries["aarch64"].sample_id)
        intel = self._minhashes(index, entries["intel"].sample_id)
        self.assertEqual([], storage.getSamplesWithStaleMinHashes(Worker.getMinHashCompatibilityThreshold()))
        self._from_before_the_revision(index, entries)
        self.assertNotEqual(current, self._minhashes(index, entries["aarch64"].sample_id))
        # Intel shingling did not change, so an Intel sample without a revision is not stale
        self.assertEqual([entries["aarch64"].sample_id], storage.getSamplesWithStaleMinHashes(Worker.getMinHashCompatibilityThreshold()))
        self.assertEqual(1, index.getStatus(with_pichash=False)["status"]["num_samples_with_stale_minhashes"])
        report = index.getResultForJob(index.repairMinHashes(force_recalculation=True))
        self.assertEqual(1, report["num_samples_repaired"])
        self.assertEqual(MINHASH_SHINGLER_REVISION, report["shingler_revision"])
        self.assertEqual(current, self._minhashes(index, entries["aarch64"].sample_id))
        self.assertEqual(intel, self._minhashes(index, entries["intel"].sample_id))
        self.assertEqual([], storage.getSamplesWithStaleMinHashes(Worker.getMinHashCompatibilityThreshold()))


@pytest.mark.mongo
class ShinglerRevisionRepairMongo(ShinglerRevisionRepair):
    DB_NAME = "test_shingler_revision_repair"

    def _index(self, storage_config=None):
        server, port = getTestMongoServerAndPort()
        self.addCleanup(lambda: pymongo.MongoClient(server, int(port)).drop_database(self.DB_NAME))
        mongo_config = McritConfig()
        mongo_config.STORAGE_CONFIG = StorageConfig(
            STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MONGODB, STORAGE_SERVER=server, STORAGE_PORT=port, STORAGE_MONGODB_DBNAME=self.DB_NAME
        )
        mongo_config.QUEUE_CONFIG = QueueConfig(QUEUE_METHOD=QueueFactory.QUEUE_METHOD_FAKE)
        pymongo.MongoClient(server, int(port)).drop_database(self.DB_NAME)
        return super()._index(mongo_config)

    def _forget_revisions(self, storage, sample_ids):
        storage._database.samples.update_many({"sample_id": {"$in": sample_ids}}, {"$unset": {"minhash_shingler_revision": ""}})

    def _set_revision(self, storage, sample_id, revision):
        storage._database.samples.update_one({"sample_id": sample_id}, {"$set": {"minhash_shingler_revision": revision}})


class ArchitectureThresholds(unittest.TestCase):
    """#345: smda 5.0.2 raised its one escaper threshold for an ARM change, so the samples of the
    other architectures that an older smda hashed stay current, and ARM ones do not"""

    def _storage(self, storage_config=None):
        storage = MinHashIndex(config if storage_config is None else storage_config).getStorage()
        sample_ids = {}
        for architecture, sha256 in (("intel", "ab" * 32), ("arm", "cd" * 32)):
            report = SmdaReport.fromFile(EXAMPLE_REPORT)
            assert report is not None
            report.sha256 = sha256
            sample_ids[architecture] = storage.addSmdaReport(report).sample_id
        # no ARM fixture to store: the Intel report, filed under ARM afterwards
        self._set_architecture(storage, sample_ids["arm"], "arm")
        storage.setMinHashVersionForSamples("4.11.0")
        return storage, sample_ids

    def _set_architecture(self, storage, sample_id, architecture):
        storage._samples[sample_id].architecture = architecture

    def _set_pending(self, storage, sample_id, smda_version):
        storage._minhash_pending[sample_id] = (smda_version, MINHASH_SHINGLER_REVISION)

    def test_only_the_architecture_the_threshold_was_raised_for_is_stale(self):
        storage, sample_ids = self._storage()
        self.assertEqual([sample_ids["arm"]], storage.getSamplesWithStaleMinHashes("5.0.2"))
        self.assertEqual(1, storage.countSamplesWithStaleMinHashes("5.0.2"))
        # older than its own threshold, an Intel sample is still stale
        storage.setMinHashVersionForSamples("4.4.4", [sample_ids["intel"]])
        self.assertEqual(sorted(sample_ids.values()), storage.getSamplesWithStaleMinHashes("5.0.2"))
        # and a threshold mcrit knows nothing about holds every architecture to it
        storage.setMinHashVersionForSamples("4.11.0")
        self.assertEqual(sorted(sample_ids.values()), storage.getSamplesWithStaleMinHashes("5.0.3"))

    def test_a_sample_of_no_known_architecture_is_held_to_the_threshold(self):
        storage, sample_ids = self._storage()
        self._set_architecture(storage, sample_ids["intel"], "")
        self.assertEqual(sorted(sample_ids.values()), storage.getSamplesWithStaleMinHashes("5.0.2"))

    def test_a_pending_sample_counts_by_its_architecture(self):
        storage, sample_ids = self._storage()
        for sample_id in sample_ids.values():
            self._set_pending(storage, sample_id, "4.11.0")
        self.assertEqual([sample_ids["intel"]], storage.getSamplesWithPendingMinHashes("5.0.2"))
        self.assertEqual([], storage.getSamplesWithPendingMinHashes("5.0.3"))


@pytest.mark.mongo
class ArchitectureThresholdsMongo(ArchitectureThresholds):
    DB_NAME = "test_architecture_thresholds"

    def _storage(self, storage_config=None):
        server, port = getTestMongoServerAndPort()
        self.addCleanup(lambda: pymongo.MongoClient(server, int(port)).drop_database(self.DB_NAME))
        mongo_config = McritConfig()
        mongo_config.STORAGE_CONFIG = StorageConfig(
            STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MONGODB, STORAGE_SERVER=server, STORAGE_PORT=port, STORAGE_MONGODB_DBNAME=self.DB_NAME
        )
        mongo_config.QUEUE_CONFIG = QueueConfig(QUEUE_METHOD=QueueFactory.QUEUE_METHOD_FAKE)
        pymongo.MongoClient(server, int(port)).drop_database(self.DB_NAME)
        return super()._storage(mongo_config)

    def _set_architecture(self, storage, sample_id, architecture):
        storage._database.samples.update_one({"sample_id": sample_id}, {"$set": {"architecture": architecture}})

    def _set_pending(self, storage, sample_id, smda_version):
        pending = {"smda_version": smda_version, "shingler_revision": MINHASH_SHINGLER_REVISION}
        storage._database.samples.update_one({"sample_id": sample_id}, {"$set": {"minhash_pending": pending}})

    def test_pichashes_are_stale_by_architecture_too(self):
        storage, sample_ids = self._storage()
        # stamped by an older smda, and unstamped with a report of one
        storage._database.samples.update_many({}, {"$set": {"pichash_smda_version": "4.11.0"}})
        for unstamped in (False, True):
            if unstamped:
                storage._database.samples.update_many({}, {"$set": {"pichash_smda_version": None, "smda_version": "4.11.0"}})
            stale = sorted(document["sample_id"] for document in storage._database.samples.find(storage._stalePicHashQuery("5.0.2")))
            self.assertEqual([sample_ids["arm"]], stale, unstamped)
            # an Intel sample's PIC hashes are held to smda's PIC hash escape version for Intel (#347)
            self.assertEqual(1, storage._database.samples.count_documents(storage._stalePicHashQuery("5.0.3")), unstamped)


class EscaperStamps(unittest.TestCase):
    """#347: a sample records the escaper of its architecture with its minhashes, as the fingerprint
    of its probe and the hash of its code. It is stale when the probe fingerprint differs, and when
    the threshold calls it stale only if the code hash differs too. Only the smda that hashed a
    sample stamps it, at once or as storage connects."""

    def _index(self, storage_config=None):
        index = MinHashIndex(config if storage_config is None else storage_config)
        storage = index.getStorage()
        sample_ids = {}
        for architecture, sha256 in (("intel", "ab" * 32), ("arm", "cd" * 32)):
            report = SmdaReport.fromFile(EXAMPLE_REPORT)
            assert report is not None
            report.sha256 = sha256
            sample_ids[architecture] = storage.addSmdaReport(report).sample_id
        # no ARM fixture to store: the Intel report, filed under ARM afterwards
        self._set_architecture(storage, sample_ids["arm"], "arm")
        storage.setMinHashVersionForSamples(SmdaConfig().VERSION)
        return index, storage, sample_ids

    def _set_architecture(self, storage, sample_id, architecture):
        storage._samples[sample_id].architecture = architecture

    def _remove_architecture(self, storage, sample_id):
        # what a sample entry without one holds
        storage._samples[sample_id].architecture = None

    def _stamp(self, storage, sample_id):
        return storage._minhash_escapers.get(sample_id)

    def _pending_stamp(self, storage, sample_id):
        return storage._minhash_pending_escapers.get(sample_id)

    def _unstamp(self, storage, sample_id):
        """The sample as hashed before samples recorded their escaper."""
        storage._minhash_escapers.pop(sample_id, None)
        storage._minhash_pending_escapers.pop(sample_id, None)

    def _set_pending(self, storage, sample_id, smda_version):
        storage._minhash_pending[sample_id] = (smda_version, MINHASH_SHINGLER_REVISION)
        storage._minhash_pending_escapers.pop(sample_id, None)

    def _changed(self, architecture, **changed):
        """The running escaper, as an smda whose stamp of architecture differs in changed would have it."""
        running = getRunningEscaperStamps()
        running[architecture] = {**running[architecture], **{key: "0" * 16 for key in changed}}
        return patch.object(StorageInterface, "_runningEscaperStamps", return_value=running)

    def test_a_stamped_sample_with_the_running_code_stays_current_when_the_threshold_is_raised(self):
        storage, sample_ids = self._index()[1:]
        self.assertEqual(getRunningEscaperStamps()["intel"], self._stamp(storage, sample_ids["intel"]))
        self.assertEqual(getRunningEscaperStamps()["arm"], self._stamp(storage, sample_ids["arm"]))
        self.assertEqual([], storage.getSamplesWithStaleMinHashes("9.9.9"))
        self.assertEqual(0, storage.countSamplesWithStaleMinHashes("9.9.9"))

    def test_a_stamped_sample_with_other_code_is_stale_only_when_the_threshold_says_so(self):
        storage, sample_ids = self._index()[1:]
        with self._changed("intel", code=True):
            self.assertEqual([sample_ids["intel"]], storage.getSamplesWithStaleMinHashes("9.9.9"))
            self.assertEqual(1, storage.countSamplesWithStaleMinHashes("9.9.9"))
            self.assertEqual([], storage.getSamplesWithStaleMinHashes(Worker.getMinHashCompatibilityThreshold()))

    def test_a_stamped_sample_with_another_probe_fingerprint_is_stale_whatever_the_threshold(self):
        storage, sample_ids = self._index()[1:]
        with self._changed("intel", probe=True):
            self.assertEqual([sample_ids["intel"]], storage.getSamplesWithStaleMinHashes("1.0.0"))
            self.assertEqual(1, storage.countSamplesWithStaleMinHashes("1.0.0"))

    def test_without_a_running_stamp_a_sample_is_held_to_the_threshold(self):
        storage, sample_ids = self._index()[1:]
        without_arm = {architecture: stamp for architecture, stamp in getRunningEscaperStamps().items() if architecture != "arm"}
        with patch.object(StorageInterface, "_runningEscaperStamps", return_value=without_arm):
            self.assertEqual([sample_ids["arm"]], storage.getSamplesWithStaleMinHashes("9.9.9"))
            self.assertEqual([], storage.getSamplesWithStaleMinHashes(Worker.getMinHashCompatibilityThreshold()))

    def test_a_sample_recorded_as_hashed_by_another_smda_is_not_stamped(self):
        storage, sample_ids = self._index()[1:]
        storage.setMinHashVersionForSamples("4.11.0", [sample_ids["intel"]])
        self.assertIsNone(self._stamp(storage, sample_ids["intel"]))
        self.assertEqual([sample_ids["intel"]], storage.getSamplesWithStaleMinHashes("9.9.9"))
        storage.deleteMinHashesForSample(sample_ids["arm"])
        self.assertIsNone(self._stamp(storage, sample_ids["arm"]))

    def test_only_samples_the_running_smda_hashed_are_stamped_later(self):
        storage, sample_ids = self._index()[1:]
        storage.setMinHashVersionForSamples("4.11.0", [sample_ids["intel"]], finish_pending=True)
        storage.setMinHashVersionForSamples(SmdaConfig().VERSION, [sample_ids["arm"]], finish_pending=True)
        self._unstamp(storage, sample_ids["arm"])
        # an Intel sample 4.11.0 hashed is current under the 5.0.2 threshold (#345), but 4.4.5 to
        # 4.4.7 changed escaping under one threshold too, so nothing tells its escaper
        self.assertEqual(1, storage.stampMinHashEscapers())
        self.assertIsNone(self._stamp(storage, sample_ids["intel"]))
        self.assertEqual(getRunningEscaperStamps()["arm"], self._stamp(storage, sample_ids["arm"]))
        self.assertEqual(0, storage.stampMinHashEscapers())
        self.assertEqual([sample_ids["intel"]], storage.getSamplesWithStaleMinHashes("9.9.9"))

    def test_a_pending_sample_is_compatible_by_its_stamp(self):
        storage, sample_ids = self._index()[1:]
        self.assertEqual(getRunningEscaperStamps()["arm"], self._pending_stamp(storage, sample_ids["arm"]))
        self.assertEqual(sorted(sample_ids.values()), storage.getSamplesWithPendingMinHashes("9.9.9"))
        with self._changed("intel", probe=True):
            self.assertEqual([sample_ids["arm"]], storage.getSamplesWithPendingMinHashes(Worker.getMinHashCompatibilityThreshold()))
        with self._changed("intel", code=True):
            self.assertEqual([sample_ids["arm"]], storage.getSamplesWithPendingMinHashes("9.9.9"))
            self.assertEqual(sorted(sample_ids.values()), storage.getSamplesWithPendingMinHashes(Worker.getMinHashCompatibilityThreshold()))
        storage.setMinHashVersionForSamples(SmdaConfig().VERSION, [sample_ids["intel"]], finish_pending=True)
        self.assertIsNone(self._pending_stamp(storage, sample_ids["intel"]))
        self.assertEqual([sample_ids["arm"]], storage.getSamplesWithPendingMinHashes("9.9.9"))

    def test_only_pending_markers_the_running_smda_left_are_stamped_later(self):
        storage, sample_ids = self._index()[1:]
        self._set_pending(storage, sample_ids["intel"], "4.11.0")
        self._set_pending(storage, sample_ids["arm"], SmdaConfig().VERSION)
        self.assertEqual(1, storage.stampMinHashEscapers())
        self.assertIsNone(self._pending_stamp(storage, sample_ids["intel"]))
        self.assertEqual(getRunningEscaperStamps()["arm"], self._pending_stamp(storage, sample_ids["arm"]))
        self.assertEqual([sample_ids["arm"]], storage.getSamplesWithPendingMinHashes("9.9.9"))
        self.assertEqual(0, storage.stampMinHashEscapers())

    def test_the_reasons_add_up_to_the_stale_samples(self):
        storage, sample_ids = self._index()[1:]
        storage.setMinHashVersionForSamples("4.11.0", [sample_ids["arm"]])
        for changed in ({}, {"code": True}, {"probe": True}, {"probe": True, "code": True}):
            for threshold in ("1.0.0", Worker.getMinHashCompatibilityThreshold(), "9.9.9"):
                with self._changed("intel", **changed):
                    reasons = storage.getStaleMinHashReasonsByArchitecture(threshold)
                    stale = storage.getSamplesWithStaleMinHashes(threshold)
                    self.assertEqual(storage.countSamplesWithStaleMinHashes(threshold), sum(sum(counts.values()) for counts in reasons.values()), (changed, threshold))
                    self.assertEqual(len(stale), storage.countSamplesWithStaleMinHashes(threshold), (changed, threshold))
                    intel = reasons.get("intel", {})
                    if changed.get("probe"):
                        self.assertEqual({"escaper_changed": 1}, intel, threshold)
                    elif changed.get("code") and threshold == "9.9.9":
                        self.assertEqual({"older_smda": 1}, intel, threshold)
                    else:
                        self.assertEqual({}, intel, (changed, threshold))

    def test_samples_of_a_missing_and_of_a_null_architecture_count_alike(self):
        storage, sample_ids = self._index()[1:]
        storage.setMinHashVersionForSamples("4.11.0")
        self._set_architecture(storage, sample_ids["intel"], None)
        self._remove_architecture(storage, sample_ids["arm"])
        reasons = storage.getStaleMinHashReasonsByArchitecture("9.9.9")
        self.assertEqual(2, storage.countSamplesWithStaleMinHashes("9.9.9"))
        self.assertEqual({None: {"older_smda": 2}}, reasons)

    def test_status_says_per_architecture_why_samples_are_stale(self):
        index, storage, sample_ids = self._index()
        storage.setMinHashVersionForSamples("4.11.0", [sample_ids["arm"]])
        with self._changed("intel", probe=True):
            status = index.getStatus(with_pichash=False)["status"]
            self.assertEqual(storage.countSamplesWithStaleMinHashes(status["minhash_compatibility_threshold"]), status["num_samples_with_stale_minhashes"])
        staleness = status["staleness_by_architecture"]
        self.assertEqual({*PROBED_ARCHITECTURES, "other"}, set(staleness))
        threshold = status["minhash_compatibility_threshold"]
        for architecture in PROBED_ARCHITECTURES:
            entry = staleness[architecture]
            self.assertEqual(
                {"escaper_fingerprint", "escaper_code_hash", "minhash_threshold", "pichash_threshold", "pichash_threshold_source", "num_samples_with_stale_minhashes"},
                set(entry),
            )
            self.assertEqual(set(STALE_MINHASH_REASONS), set(entry["num_samples_with_stale_minhashes"]))
            self.assertEqual(status["minhash_compatibility_by_architecture"].get(architecture, threshold), entry["minhash_threshold"])
        self.assertEqual("smda PIC hash escape version", staleness["intel"]["pichash_threshold_source"])
        self.assertEqual("escaper compatibility", staleness["arm"]["pichash_threshold_source"])
        self.assertEqual(threshold, staleness["arm"]["pichash_threshold"])
        self.assertEqual(getRunningEscaperStamps()["arm"], {"probe": staleness["arm"]["escaper_fingerprint"], "code": staleness["arm"]["escaper_code_hash"]})
        self.assertEqual(1, staleness["intel"]["num_samples_with_stale_minhashes"]["escaper_changed"])
        arm_is_older = version.parse("4.11.0") < version.parse(staleness["arm"]["minhash_threshold"])
        self.assertEqual(int(arm_is_older), staleness["arm"]["num_samples_with_stale_minhashes"]["older_smda"])
        self.assertEqual(status["num_samples_with_stale_minhashes"], sum(sum(entry["num_samples_with_stale_minhashes"].values()) for entry in staleness.values()))
        # samples of an architecture without a probe count under other
        self._set_architecture(storage, sample_ids["arm"], "mips")
        storage.deleteMinHashesForSample(sample_ids["intel"])
        staleness = index.getStatus(with_pichash=False)["status"]["staleness_by_architecture"]
        self.assertEqual({"num_samples_with_stale_minhashes"}, set(staleness["other"]))
        self.assertEqual(int(arm_is_older), staleness["other"]["num_samples_with_stale_minhashes"]["older_smda"])
        self.assertEqual({**dict.fromkeys(STALE_MINHASH_REASONS, 0), "not_hashed": 1}, staleness["intel"]["num_samples_with_stale_minhashes"])


@pytest.mark.mongo
class EscaperStampsMongo(EscaperStamps):
    DB_NAME = "test_escaper_stamps"

    def _mongo_config(self):
        server, port = getTestMongoServerAndPort()
        mongo_config = McritConfig()
        mongo_config.STORAGE_CONFIG = StorageConfig(
            STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MONGODB, STORAGE_SERVER=server, STORAGE_PORT=port, STORAGE_MONGODB_DBNAME=self.DB_NAME
        )
        mongo_config.QUEUE_CONFIG = QueueConfig(QUEUE_METHOD=QueueFactory.QUEUE_METHOD_FAKE)
        return mongo_config

    def _index(self, storage_config=None):
        server, port = getTestMongoServerAndPort()
        self.addCleanup(lambda: pymongo.MongoClient(server, int(port)).drop_database(self.DB_NAME))
        pymongo.MongoClient(server, int(port)).drop_database(self.DB_NAME)
        return super()._index(self._mongo_config())

    def _set_architecture(self, storage, sample_id, architecture):
        storage._database.samples.update_one({"sample_id": sample_id}, {"$set": {"architecture": architecture}})

    def _remove_architecture(self, storage, sample_id):
        storage._database.samples.update_one({"sample_id": sample_id}, {"$unset": {"architecture": ""}})

    def _sample(self, storage, sample_id):
        return storage._database.samples.find_one({"sample_id": sample_id})

    def _stamp(self, storage, sample_id):
        return self._sample(storage, sample_id).get("minhash_escaper")

    def _pending_stamp(self, storage, sample_id):
        return self._sample(storage, sample_id).get("minhash_pending", {}).get("escaper")

    def _unstamp(self, storage, sample_id):
        storage._database.samples.update_one({"sample_id": sample_id}, {"$unset": {"minhash_escaper": "", "minhash_pending.escaper": ""}})

    def _set_pending(self, storage, sample_id, smda_version):
        pending = {"smda_version": smda_version, "shingler_revision": MINHASH_SHINGLER_REVISION}
        storage._database.samples.update_one({"sample_id": sample_id}, {"$set": {"minhash_pending": pending}})

    def test_storage_stamps_as_it_starts(self):
        storage, sample_ids = self._index()[1:]
        storage._database.samples.update_one({"sample_id": sample_ids["intel"]}, {"$set": {"minhash_smda_version": "4.11.0"}})
        storage._database.samples.update_many({}, {"$unset": {"minhash_escaper": ""}})
        # the next process to connect stamps the samples its own smda hashed, and only those
        MinHashIndex(self._mongo_config()).getStorage()._getDb()
        self.assertIsNone(self._stamp(storage, sample_ids["intel"]))
        self.assertEqual(getRunningEscaperStamps()["arm"], self._stamp(storage, sample_ids["arm"]))


@pytest.mark.mongo
class PicHashEscapeVersions(unittest.TestCase):
    """#347: a sample's PIC hashes are stale by smda's own PIC hash escape version for its architecture,
    where smda declares one, and by the escaper threshold where it does not"""

    DB_NAME = "test_pichash_escape_versions"

    def _storage(self):
        server, port = getTestMongoServerAndPort()
        self.addCleanup(lambda: pymongo.MongoClient(server, int(port)).drop_database(self.DB_NAME))
        mongo_config = McritConfig()
        mongo_config.STORAGE_CONFIG = StorageConfig(
            STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MONGODB, STORAGE_SERVER=server, STORAGE_PORT=port, STORAGE_MONGODB_DBNAME=self.DB_NAME
        )
        mongo_config.QUEUE_CONFIG = QueueConfig(QUEUE_METHOD=QueueFactory.QUEUE_METHOD_FAKE)
        pymongo.MongoClient(server, int(port)).drop_database(self.DB_NAME)
        storage = MinHashIndex(mongo_config).getStorage()
        report = SmdaReport.fromFile(EXAMPLE_REPORT)
        assert report is not None
        sample_id = storage.addSmdaReport(report).sample_id
        return storage, sample_id

    def _is_stale(self, storage, sample_id, architecture, smda_version, stamped=False):
        fields = {"architecture": architecture, "pichash_smda_version": smda_version if stamped else None, "smda_version": smda_version}
        storage._database.samples.update_one({"sample_id": sample_id}, {"$set": fields})
        return storage._database.samples.count_documents({"sample_id": sample_id, **storage._stalePicHashQuery("5.0.2")}) == 1

    def test_intel_is_held_to_its_pic_hash_escape_version(self):
        storage, sample_id = self._storage()
        for stamped in (False, True):
            # smda declares 4.3.5, but 4.4.2 began to strip the lock prefix
            self.assertFalse(self._is_stale(storage, sample_id, "intel", "4.4.2", stamped), stamped)
            self.assertFalse(self._is_stale(storage, sample_id, "intel", "4.4.4", stamped), stamped)
            self.assertTrue(self._is_stale(storage, sample_id, "intel", "4.4.1", stamped), stamped)

    def _store(self, storage, smda_version):
        """A report smda_version states, whose first function states a made-up PIC hash."""
        with open(EXAMPLE_REPORT) as report_file:
            report_dict = json.load(report_file)
        report_dict["smda_version"] = smda_version
        report_dict["sha256"] = "%064x" % abs(hash(smda_version))
        next(iter(report_dict["xcfg"].values()))["metadata"]["pic_hash"] = 1234567
        report = SmdaReport.fromDict(report_dict)
        assert report is not None
        kept = next(iter(report.getFunctions())).pic_hash == 1234567
        sample_id = storage.addSmdaReport(report).sample_id
        stale = storage._database.samples.count_documents({"sample_id": sample_id, **storage._stalePicHashQuery(storage._getPicHashCompatibilityThreshold())}) == 1
        return kept, storage._database.samples.find_one({"sample_id": sample_id})["pichash_smda_version"], stale

    def test_pic_hashes_smda_keeps_from_a_report_are_stamped_with_its_version(self):
        storage = self._storage()[0]
        # smda keeps an Intel report's PIC hashes from 4.3.5 on, MCRIT counts them current from 4.4.2
        self.assertEqual((True, "4.4.0", True), self._store(storage, "4.4.0"))
        self.assertEqual((True, "4.4.0", True), self._store(storage, "MCRIT4IDA v1.1.0 viaSMDA 4.4.0"))
        self.assertEqual((True, SmdaConfig().VERSION, False), self._store(storage, "4.4.2"))
        # and recomputes them before 4.3.5
        self.assertEqual((False, SmdaConfig().VERSION, False), self._store(storage, "4.3.0"))

    def test_arm_keeps_the_escaper_threshold(self):
        storage, sample_id = self._storage()
        self.assertTrue(self._is_stale(storage, sample_id, "arm", "4.11.0"))
        self.assertFalse(self._is_stale(storage, sample_id, "arm", "5.0.2"))

    def test_the_ida_plugin_names_the_smda_it_reports_by(self):
        storage, sample_id = self._storage()
        self.assertTrue(self._is_stale(storage, sample_id, "intel", "MCRIT4IDA v1.1.0 viaSMDA 4.4.1"))
        self.assertFalse(self._is_stale(storage, sample_id, "intel", "MCRIT4IDA v1.1.0 viaSMDA 4.4.2"))
        self.assertTrue(self._is_stale(storage, sample_id, "arm", "MCRIT4IDA v1.1.0 viaSMDA 4.4.0"))


class RepairRouteAndClient(unittest.TestCase):
    def test_the_route_schedules_the_job(self):
        index = MagicMock()
        index.repairMinHashes.return_value = "0123456789abcdef01234567"
        resp = falcon.Response()
        StatusResource(index).on_post_repair_minhashes(falcon.Request(falcon.testing.create_environ(path="/repair_minhashes", method="POST")), resp)
        assert resp.data is not None
        self.assertEqual("0123456789abcdef01234567", json.loads(resp.data)["data"])
        index.repairMinHashes.assert_called_once_with(force_recalculation=True)

    def test_the_client_posts_and_answers_the_job_id(self):
        response = MagicMock(status_code=200)
        response.json.return_value = {"status": "successful", "data": "0123456789abcdef01234567"}
        with patch("mcrit.client.McritClient.requests.Session.post", return_value=response) as post:
            self.assertEqual("0123456789abcdef01234567", McritClient("http://mcrit.test").repairMinHashes())
        self.assertIn("/repair_minhashes", post.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
