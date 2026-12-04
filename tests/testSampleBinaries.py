import hashlib
import io
import json
import os
import unittest
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import MagicMock, patch

import falcon
import falcon.testing
from smda.common.SmdaReport import SmdaReport

from mcrit.client.McritClient import McritClient, McritNotFound, McritServerError
from mcrit.config.StorageConfig import StorageConfig
from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.server.SampleResource import SampleResource
from mcrit.server.StatusResource import StatusResource
from mcrit.storage.SampleEntry import SampleEntry
from mcrit.storage.StorageFactory import StorageFactory
from mcrit.Worker import Worker

from .context import config


class BinaryRouteTest(unittest.TestCase):
    """#95: /samples/{id}/binary answers the raw submission when the instance kept it"""

    @staticmethod
    def _request():
        return falcon.Request(falcon.testing.create_environ(path="/samples/1/binary"))

    @staticmethod
    def _servingIndex():
        index = MagicMock()
        index.isServingSampleBinaries.return_value = True
        return index

    def test_nothing_is_served_while_serving_is_off(self):
        """Keeping binaries and serving them are separate switches: with serving off the route
        refuses every sample alike, without looking up whether it exists or has a binary."""
        index = MagicMock()
        index.isServingSampleBinaries.return_value = False
        index.isSampleId.return_value = True
        index.openSampleBinary.return_value = io.BytesIO(b"MZ")
        resp = falcon.Response()
        SampleResource(index).on_get_binary(self._request(), resp, 1)
        self.assertEqual(falcon.HTTP_403, resp.status)
        self.assertIsNone(resp.stream)
        assert resp.data is not None
        self.assertEqual("failed", json.loads(resp.data)["status"])
        index.isSampleId.assert_not_called()
        index.openSampleBinary.assert_not_called()
        index.getSampleBinary.assert_not_called()

    def test_serving_is_off_by_default_and_follows_its_own_switch(self):
        self.assertFalse(StorageConfig().STORAGE_SERVE_SUBMITTED_BINARIES)
        self.assertFalse(MinHashIndex.isServingSampleBinaries(cast(Any, SimpleNamespace(_storage_config=StorageConfig(STORAGE_KEEP_SUBMITTED_BINARIES=True)))))
        serving = StorageConfig(STORAGE_SERVE_SUBMITTED_BINARIES=True)
        self.assertTrue(MinHashIndex.isServingSampleBinaries(cast(Any, SimpleNamespace(_storage_config=serving))))

    def test_the_stored_binary_is_served_as_octets(self):
        index = self._servingIndex()
        index.isSampleId.return_value = True
        index.openSampleBinary.return_value = io.BytesIO(b"MZ\x90\x00binary")
        resp = falcon.Response()
        SampleResource(index).on_get_binary(self._request(), resp, 1)
        self.assertEqual("application/octet-stream", resp.content_type)
        stream = resp.stream
        assert isinstance(stream, io.BytesIO)
        self.assertEqual(b"MZ\x90\x00binary", stream.read())

    def test_the_binary_is_streamed_rather_than_read_into_memory(self):
        """The point of serving through openSampleBinary: the response carries the handle, so
        the file is read out chunk by chunk by the server instead of being buffered whole."""
        index = self._servingIndex()
        index.isSampleId.return_value = True
        handle = io.BytesIO(b"MZ" * 100)
        index.openSampleBinary.return_value = handle
        resp = falcon.Response()
        SampleResource(index).on_get_binary(self._request(), resp, 1)
        index.getSampleBinary.assert_not_called()
        self.assertIs(handle, resp.stream)
        self.assertIsNone(resp.data)
        self.assertEqual(0, handle.tell(), "the responder must not have read the stream itself")

    def test_a_gridfs_handle_sets_the_content_length(self):
        """GridOut carries `length`; BytesIO does not, and an absent one must not be invented."""
        index = self._servingIndex()
        index.isSampleId.return_value = True
        index.openSampleBinary.return_value = SimpleNamespace(read=lambda size=-1: b"MZ", close=lambda: None, length=1234)
        resp = falcon.Response()
        SampleResource(index).on_get_binary(self._request(), resp, 1)
        content_length = resp.content_length  # falcon keeps it as the header string
        assert content_length is not None
        self.assertEqual(1234, int(content_length))
        index.openSampleBinary.return_value = io.BytesIO(b"MZ")
        resp = falcon.Response()
        SampleResource(index).on_get_binary(self._request(), resp, 1)
        self.assertIsNone(resp.content_length)

    def test_an_unknown_sample_and_a_sample_without_binary_are_404(self):
        index = self._servingIndex()
        index.isSampleId.return_value = False
        resp = falcon.Response()
        SampleResource(index).on_get_binary(self._request(), resp, 1)
        self.assertEqual(falcon.HTTP_404, resp.status)
        index.isSampleId.return_value = True
        index.openSampleBinary.return_value = None
        resp = falcon.Response()
        SampleResource(index).on_get_binary(self._request(), resp, 1)
        self.assertEqual(falcon.HTTP_404, resp.status)
        assert resp.data is not None
        self.assertEqual("failed", json.loads(resp.data)["status"])


class BinaryClientTest(unittest.TestCase):
    def test_the_client_hands_out_the_bytes_or_none(self):
        client = McritClient("http://mcrit.test")
        with patch("mcrit.client.McritClient.requests.Session.get", return_value=MagicMock(status_code=200, content=b"bytes")) as get:
            self.assertEqual(b"bytes", client.getSampleBinary(3))
            self.assertIn("/samples/3/binary", get.call_args.args[0])
        with patch("mcrit.client.McritClient.requests.Session.get", return_value=MagicMock(status_code=404)):
            self.assertIsNone(client.getSampleBinary(3))

    def test_the_client_error_modes_apply(self):
        failure = MagicMock(status_code=404, url="http://mcrit.test/samples/3/binary")
        failure.json.return_value = {"status": "failed", "data": {"message": "No binary kept for this sample."}}
        with patch("mcrit.client.McritClient.requests.Session.get", return_value=failure):
            with self.assertRaises(McritNotFound):
                McritClient("http://mcrit.test", raise_client_errors=True).getSampleBinary(3)
        failure.status_code = 500
        with patch("mcrit.client.McritClient.requests.Session.get", return_value=failure):
            with self.assertRaises(McritServerError):
                McritClient("http://mcrit.test", raise_server_errors=True).getSampleBinary(3)


class WorkerKeepsBinariesTest(unittest.TestCase):
    def _worker(self, keep):
        storage = MagicMock()
        storage.getSampleBySha256.return_value = None
        storage.storeSampleBinary.return_value = True
        worker = Worker(queue=MagicMock(), config=config, storage=storage)
        worker._storage_config = SimpleNamespace(STORAGE_KEEP_SUBMITTED_BINARIES=keep, STORAGE_MONGODB_CLEANUP_TTL=1)
        sample_entry = MagicMock()
        sample_entry.sample_id = 42
        sample_entry.toDict.return_value = {"sample_id": 42}
        setattr(worker, "_addReport", lambda report, **kwargs: sample_entry)
        return worker, storage

    def test_the_binary_is_kept_only_when_configured(self):
        with patch("mcrit.Worker.Disassembler") as disassembler:
            disassembler.return_value.disassembleUnmappedBuffer.return_value = MagicMock()
            worker, storage = self._worker(keep=True)
            result = worker.addBinarySample(b"MZ", "a.exe", "fam", "1", False, None, None)
            storage.storeSampleBinary.assert_called_once_with(42, b"MZ")
            self.assertTrue(result["binary_stored"])
            worker, storage = self._worker(keep=False)
            result = worker.addBinarySample(b"MZ", "a.exe", "fam", "1", False, None, None)
            storage.storeSampleBinary.assert_not_called()
            self.assertNotIn("binary_stored", result)

    def test_a_known_sample_without_a_stored_binary_gets_it_on_resubmission(self):
        """a retried job (sample committed, binary not) or a sample from before binaries were
        kept: the existing-sample path completes the storage instead of skipping it"""
        with patch("mcrit.Worker.Disassembler"):
            worker, storage = self._worker(keep=True)
            known = MagicMock()
            known.sample_id = 7
            known.toDict.return_value = {"sample_id": 7}
            storage.getSampleBySha256.return_value = known
            storage.hasSampleBinary.return_value = False
            result = worker.addBinarySample(b"MZ", "a.exe", "fam", "1", False, None, None)
            storage.storeSampleBinary.assert_called_once_with(7, b"MZ")
            self.assertTrue(result["binary_stored"])
            # the check asks whether a binary is there; it must not fetch one to find out
            storage.getSampleBinary.assert_not_called()
            # already stored: nothing to do
            storage.storeSampleBinary.reset_mock()
            storage.hasSampleBinary.return_value = True
            result = worker.addBinarySample(b"MZ", "a.exe", "fam", "1", False, None, None)
            storage.storeSampleBinary.assert_not_called()
            self.assertNotIn("binary_stored", result)


class Sha256VerifiedTest(unittest.TestCase):
    """#270: a sample is verified only when MCRIT disassembled it from the bytes itself"""

    BINARY = b"MZ\x90\x00 a binary"

    @staticmethod
    def _report(sha256):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "example_report.smda")) as fjson:
            report = SmdaReport.fromDict(json.load(fjson))
        assert report is not None
        report.sha256 = sha256
        return report

    def _addBinarySample(self, storage, report):
        worker = Worker(queue=MagicMock(), config=config, storage=storage)
        with patch("mcrit.Worker.Disassembler") as disassembler:
            disassembler.return_value.disassembleUnmappedBuffer.return_value = report
            return worker.addBinarySample(self.BINARY, "a.exe", "fam", "1", False, None, None)

    def test_a_sample_disassembled_from_the_upload_is_verified(self):
        storage = StorageFactory.getStorage(config)
        binary_sha256 = hashlib.sha256(self.BINARY).hexdigest()
        result = self._addBinarySample(storage, self._report(binary_sha256))
        self.assertIs(True, result["sample_info"]["sha256_verified"])
        stored = storage.getSampleBySha256(binary_sha256)
        assert stored is not None
        self.assertIs(True, stored.sha256_verified)

    def test_a_report_hashing_other_bytes_than_the_upload_is_not(self):
        # smda hashes what it was handed; should that ever differ from the upload, the sample is
        # keyed by bytes MCRIT has not checked against the request
        storage = StorageFactory.getStorage(config)
        result = self._addBinarySample(storage, self._report(64 * "d"))
        self.assertIs(False, result["sample_info"]["sha256_verified"])

    def test_a_submitted_report_is_not_verified(self):
        index = MinHashIndex(config)
        result = index.addReport(self._report(64 * "e"), calculate_hashes=False)
        self.assertIs(False, result["sample_info"]["sha256_verified"])
        result = index.addReportJson(self._report(64 * "f").toDict(), calculate_hashes=False)
        self.assertIs(False, result["sample_info"]["sha256_verified"])

    def test_a_binary_for_an_unverified_sample_is_kept_without_verifying_it(self):
        storage = StorageFactory.getStorage(config)
        binary_sha256 = hashlib.sha256(self.BINARY).hexdigest()
        sample_entry = storage.addSmdaReport(self._report(binary_sha256))
        assert sample_entry is not None
        worker = Worker(queue=MagicMock(), config=config, storage=storage)
        worker._storage_config = SimpleNamespace(STORAGE_KEEP_SUBMITTED_BINARIES=True, STORAGE_MONGODB_CLEANUP_TTL=1)
        with patch("mcrit.Worker.Disassembler") as disassembler:
            result = worker.addBinarySample(self.BINARY, "a.exe", "fam", "1", False, None, None)
            disassembler.assert_not_called()
        self.assertTrue(result["binary_stored"])
        self.assertIs(False, result["sample_info"]["sha256_verified"])
        stored = storage.getSampleById(sample_entry.sample_id)
        assert stored is not None
        self.assertIs(False, stored.sha256_verified)

    def _conflictFor(self, sha256_verified):
        index = MagicMock()
        sample_entry = SampleEntry(self._report(64 * "a"), sample_id=5, family_id=1, sha256_verified=sha256_verified)
        index.getSampleBySha256.return_value = sample_entry
        req = falcon.Request(falcon.testing.create_environ(path="/samples/binary", method="POST", body=self.BINARY))
        resp = falcon.Response()
        SampleResource(index).on_post_submit_binary(req, resp)
        self.assertEqual(falcon.HTTP_409, resp.status)
        index.addBinarySample.assert_not_called()
        assert resp.data is not None
        data = json.loads(resp.data)["data"]
        self.assertEqual(5, data["sample_id"])
        self.assertIs(sha256_verified, data["sha256_verified"])
        return data["message"]

    def test_the_conflict_says_when_the_existing_sample_is_unverified(self):
        message = self._conflictFor(False)
        self.assertEqual("Conflict: Binary already exists as sample with ID: 5, indexed from a submitted report or an import rather than this binary (unverified).", message)
        # verified, or stored before this was recorded: the conflict reads as it always did
        for sha256_verified in (True, None):
            self.assertEqual("Conflict: Binary already exists as sample with ID: 5.", self._conflictFor(sha256_verified))


class DeleteOrphanedSampleBinariesTest(unittest.TestCase):
    """#80: the sweep of kept binaries is reached the way the queue's is, as a job behind a POST"""

    def test_the_job_runs_on_the_worker_and_answers_the_report(self):
        index = MinHashIndex(config)
        storage = cast(Any, index._storage)
        # a binary whose only sample is gone, as an interrupted deletion leaves it
        storage._sample_binaries["ab" * 32] = (b"MZ", {4242})
        dry_job = index.deleteOrphanedSampleBinaries(True, force_recalculation=True)
        self.assertEqual({"dry_run": True, "binaries": 1, "stale_sample_ids": 0, "chunk_files": 0}, index.getResultForJob(dry_job))
        self.assertIn("ab" * 32, storage._sample_binaries)
        real_job = index.deleteOrphanedSampleBinaries(False, force_recalculation=True)
        self.assertEqual({"dry_run": False, "binaries": 1, "stale_sample_ids": 0, "chunk_files": 0}, index.getResultForJob(real_job))
        self.assertEqual({}, storage._sample_binaries)

    def test_the_route_schedules_the_job_with_dry_run_as_asked(self):
        for query, dry_run in (("dry_run=true", True), ("dry_run=false", False), ("dry_run=TRUE", True)):
            with self.subTest(query=query):
                index = MagicMock()
                index.deleteOrphanedSampleBinaries.return_value = "0123456789abcdef01234567"
                app = falcon.App()
                app.add_route("/delete_orphaned_sample_binaries", StatusResource(index), suffix="delete_orphaned_sample_binaries")
                response = falcon.testing.TestClient(app).simulate_post("/delete_orphaned_sample_binaries", query_string=query)
                self.assertEqual(falcon.HTTP_200, response.status)
                self.assertEqual("0123456789abcdef01234567", response.json["data"])
                index.deleteOrphanedSampleBinaries.assert_called_once_with(dry_run, force_recalculation=True)
                index.deleteOrphanedQueueFiles.assert_not_called()

    def test_anything_but_true_or_false_in_the_query_string_is_refused(self):
        # missing (including sent in the body, which is not read), repeated, or not a boolean
        for query, body in (("", None), ("", "dry_run=true"), ("dry_run=true&dry_run=true", None), ("dry_run=1", None), ("dry_run=yes", None)):
            with self.subTest(query=query, body=body):
                index = MagicMock()
                app = falcon.App()
                app.add_route("/delete_orphaned_sample_binaries", StatusResource(index), suffix="delete_orphaned_sample_binaries")
                headers = {"Content-Type": "application/x-www-form-urlencoded"} if body else None
                response = falcon.testing.TestClient(app).simulate_post("/delete_orphaned_sample_binaries", query_string=query, body=body, headers=headers)
                self.assertEqual(falcon.HTTP_400, response.status)
                index.deleteOrphanedSampleBinaries.assert_not_called()

    def test_the_client_posts_to_the_route(self):
        with patch("mcrit.client.McritClient.requests.Session.post") as post:
            post.return_value.status_code = 200
            post.return_value.json.return_value = {"status": "successful", "data": "0123456789abcdef01234567"}
            self.assertEqual("0123456789abcdef01234567", McritClient("http://mcrit.test").deleteOrphanedSampleBinaries(dry_run=True))
        self.assertEqual("http://mcrit.test/delete_orphaned_sample_binaries", post.call_args.args[0])
        self.assertEqual({"dry_run": "true"}, post.call_args.kwargs["params"])


if __name__ == "__main__":
    unittest.main()
