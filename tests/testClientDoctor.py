import contextlib
import datetime
import io
import json
import os
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import requests

from mcrit.client.McritClient import McritNotFound
from mcrit.client.McritConsole import McritConsole
from mcrit.client.McritDoctor import REPEATED_FAILURES, STUCK_JOB_HOURS, _clientVersion, runChecks

NOW = datetime.datetime(2026, 12, 20, 12, 0, 0)


def healthyClient():
    """A client double of a server where every check passes; only the client is mocked, no server or storage runs."""
    client = MagicMock()
    client.mcrit_server = "http://mcrit.test:8000"
    client.getVersion.return_value = "1.18.0"
    client.getStatus.return_value = {
        "status": {
            "storage_type": "mongodb",
            "num_samples": 3,
            "num_families": 2,
            "num_functions": 100,
            "num_samples_with_stale_minhashes": 0,
            "num_samples_with_stale_pichashes": 0,
            "num_samples_with_stale_picblockhashes": 0,
        }
    }
    client.getQueueStatistics.return_value = {"addBinarySample": {"queued": 0, "in_progress": 1, "failed": 0, "finished": 5, "terminated": 0}}
    # started half an hour ago by the clock the console run compares with
    started_at = (datetime.datetime.now() - datetime.timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    client.getQueueData.return_value = [SimpleNamespace(job_id="a" * 24, method="addBinarySample", started_at=started_at, locked_by="worker-1")]
    client.raise_client_errors = False
    client.getHealth.return_value = healthyHealth()
    return client


def healthyHealth():
    """What /status/health answers for a healthy MongoDB deployment, in the client's own version."""
    return {
        "versions": {"mcrit": _clientVersion() or "1.18.0", "smda": "5.2.0", "storage_type": "mongodb", "queue_type": "mongodb", "mongodb": "7.0.15"},
        "workers": {
            "timeout_seconds": 300,
            "registered": [{"worker_id": "worker-1", "last_heartbeat_utc": "2026-12-20T11:59:50", "age_seconds": 10.0, "live": True}],
            "num_live": 1,
            "num_dead": 0,
        },
        "indexes": {"collections": {"samples": {"expected": ["sample_id_1"], "present": ["_id_", "sample_id_1"], "missing": []}}, "missing": []},
        "sizes": {
            "storage": {"database": {"data_size": 3 * 2**20, "storage_size": 2 * 2**20, "index_size": 2**20}, "collections": {}},
            "queue": {"collections": {"queue": None, "fs.files": {"storage_size": 2**20}, "fs.chunks": {"storage_size": 2**20}}},
        },
        "queue": {
            "num_queued": 0,
            "oldest_queued": None,
            "failures": {"addBinarySample": {"num_failed": 4, "num_failed_last_24h": 1, "newest_failure_started_at": "2026-12-20T10:00:00"}},
        },
        "orphans": None,
    }


def runConsole(client, *arguments):
    """`mcrit client doctor ...` through the console, answering its exit code and output."""
    stdout, stderr = io.StringIO(), io.StringIO()
    with (
        patch("mcrit.client.McritConsole.McritClient", return_value=client),
        patch.object(sys, "argv", ["mcrit", "client", "doctor", *arguments]),
        contextlib.redirect_stdout(stdout),
        contextlib.redirect_stderr(stderr),
    ):
        try:
            McritConsole().run()
        except SystemExit as exc:
            return exc.code, stdout.getvalue(), stderr.getvalue()
    raise AssertionError("mcrit client doctor did not exit")


def levels(checks):
    return {check["name"]: check["level"] for check in checks}


class TestClientDoctor(unittest.TestCase):
    def testAllChecksPassExitsZero(self):
        exit_code, output, _ = runConsole(healthyClient())
        self.assertEqual(0, exit_code)
        lines = output.splitlines()
        self.assertEqual(
            ["server", "storage", "minhashes", "pichashes", "queue", "failed jobs", "running jobs", "versions", "mongodb", "workers", "indexes", "sizes", "failing"],
            [line[6:18].strip() for line in lines],
        )
        self.assertTrue(all(line.startswith(("OK  ", "INFO")) for line in lines), output)

    def testAWarningStillExitsZero(self):
        client = healthyClient()
        client.getQueueStatistics.return_value = {"addBinarySample": {"queued": 0, "in_progress": 1, "failed": 2}, "getMatchesForSample": {"failed": 1}}
        exit_code, output, _ = runConsole(client)
        self.assertEqual(0, exit_code)
        warnings = [line for line in output.splitlines() if line.startswith("WARN")]
        self.assertEqual(1, len(warnings), output)
        self.assertIn("failed jobs: 3 (addBinarySample: 2, getMatchesForSample: 1)", warnings[0])
        self.assertIn("POST /jobs/<job_id>/rerun", warnings[0])

    def testAFailureExitsOne(self):
        client = healthyClient()
        # what the client answers for a /status the server could not serve, as with MongoDB down
        client.getStatus.return_value = None
        exit_code, output, _ = runConsole(client)
        self.assertEqual(1, exit_code)
        failures = [line for line in output.splitlines() if line.startswith("FAIL")]
        self.assertEqual(1, len(failures), output)
        self.assertIn("storage", failures[0])
        self.assertIn("MongoDB", failures[0])

    def testUnreachableServerIsOneFailureWithoutTraceback(self):
        for error in [requests.exceptions.ConnectionError("refused"), requests.exceptions.ConnectTimeout("timed out")]:
            with self.subTest(error=type(error).__name__):
                client = healthyClient()
                client.getVersion.side_effect = error
                exit_code, output, stderr = runConsole(client)
                self.assertEqual(1, exit_code)
                self.assertEqual(1, len(output.splitlines()), output)
                self.assertTrue(output.startswith("FAIL  server"), output)
                self.assertIn("http://mcrit.test:8000", output)
                self.assertNotIn("Traceback", output + stderr)
                client.getStatus.assert_not_called()

    def testJsonReportParses(self):
        client = healthyClient()
        client.getStatus.return_value["status"]["num_samples_with_stale_minhashes"] = 4
        exit_code, output, _ = runConsole(client, "--json")
        self.assertEqual(0, exit_code)
        report = json.loads(output)
        self.assertTrue(report["ok"])
        self.assertEqual("WARN", levels(report["checks"])["minhashes"])
        self.assertEqual({"name", "level", "message", "fix"}, set(report["checks"][0]))
        unreachable = healthyClient()
        unreachable.getVersion.side_effect = requests.exceptions.ConnectionError("refused")
        exit_code, output, _ = runConsole(unreachable, "--json")
        self.assertEqual(1, exit_code)
        self.assertEqual({"ok": False, "checks": [json.loads(output)["checks"][0]]}, json.loads(output))
        self.assertEqual("FAIL", json.loads(output)["checks"][0]["level"])

    def testServerThatAnswersWithoutAVersionFails(self):
        client = healthyClient()
        # a wrong api token or a proxy's page: the server is up, but the client gets no answer it can use
        client.getVersion.return_value = None
        checks = runChecks(client, now=NOW)
        self.assertEqual([("server", "FAIL")], [(check["name"], check["level"]) for check in checks])

    def testStaleHashesWarnWithTheirFix(self):
        client = healthyClient()
        status = client.getStatus.return_value["status"]
        status["num_samples_with_stale_minhashes"] = 5
        status["num_samples_with_stale_pichashes"] = 2
        status["num_samples_pichash_unrehashable"] = 1
        # the per-architecture breakdown only newer servers send
        status["staleness_by_architecture"] = {"intel": {"num_samples_with_stale_minhashes": 0}, "arm": {"num_samples_with_stale_minhashes": 5}}
        checks = {check["name"]: check for check in runChecks(client, now=NOW)}
        self.assertEqual("WARN", checks["minhashes"]["level"])
        self.assertIn("(arm: 5)", checks["minhashes"]["message"])
        self.assertEqual("POST /repair_minhashes", checks["minhashes"]["fix"])
        self.assertEqual("WARN", checks["pichashes"]["level"])
        self.assertIn("of which 1 cannot be redone", checks["pichashes"]["message"])
        self.assertEqual("GET /recalculate_pichashes", checks["pichashes"]["fix"])

    def testHashChecksAreLeftOutWhereTheServerDoesNotReportThem(self):
        client = healthyClient()
        client.getStatus.return_value = {"status": {"storage_type": "memory", "num_samples": 0, "num_families": 0, "num_functions": 0}}
        names = [check["name"] for check in runChecks(client, now=NOW)]
        self.assertNotIn("minhashes", names)
        self.assertNotIn("pichashes", names)

    def testQueuedJobsWithoutAnyInProgressWarn(self):
        client = healthyClient()
        client.getQueueStatistics.return_value = {"addBinarySample": {"queued": 7, "in_progress": 0, "failed": 0}}
        client.getQueueData.return_value = []
        checks = {check["name"]: check for check in runChecks(client, now=NOW)}
        self.assertEqual("WARN", checks["queue"]["level"])
        self.assertIn("mcrit worker", checks["queue"]["fix"])

    def testJobInProgressForTooLongWarns(self):
        client = healthyClient()
        started_at = NOW - datetime.timedelta(hours=STUCK_JOB_HOURS + 1)
        client.getQueueData.return_value = [
            SimpleNamespace(job_id="b" * 24, method="getMatchesForSample", started_at=started_at.strftime("%Y-%m-%dT%H:%M:%S.000Z"), locked_by="worker-2"),
            SimpleNamespace(job_id="c" * 24, method="addBinarySample", started_at="2026-12-20T11:59:00.000Z", locked_by="worker-1"),
        ]
        checks = {check["name"]: check for check in runChecks(client, now=NOW)}
        self.assertEqual("WARN", checks["running jobs"]["level"])
        self.assertIn("b" * 24, checks["running jobs"]["message"])
        self.assertIn("worker-2", checks["running jobs"]["message"])
        client.getQueueData.assert_called_once_with(state="in_progress")

    def testReadTimeoutIsAFailureWithoutTraceback(self):
        client = healthyClient()
        client.timeout = (10, None)
        client.getStatus.side_effect = requests.exceptions.ReadTimeout("read timed out")
        exit_code, output, stderr = runConsole(client, "--timeout", "30")
        self.assertEqual(1, exit_code)
        self.assertEqual((10, 30.0), client.timeout)
        failures = [line for line in output.splitlines() if line.startswith("FAIL")]
        self.assertEqual(1, len(failures), output)
        self.assertIn("ReadTimeout", failures[0])
        self.assertNotIn("Traceback", output + stderr)
        # without --timeout the read stays unbounded
        client = healthyClient()
        client.timeout = (10, None)
        runConsole(client)
        self.assertEqual((10, None), client.timeout)

    def testServerLostDuringTheChecksFails(self):
        client = healthyClient()
        client.getQueueStatistics.side_effect = requests.exceptions.ConnectionError("reset")
        checks = runChecks(client, now=NOW)
        self.assertEqual("FAIL", checks[-1]["level"])


class TestClientDoctorHealth(unittest.TestCase):
    """The checks on /status/health, which servers before it lack (#340)."""

    def testAServerWithoutTheRouteIsOneInfoLineAndTheOtherChecksStillRun(self):
        client = healthyClient()
        client.getHealth.side_effect = McritNotFound(404, "", "http://mcrit.test:8000/status/health")
        exit_code, output, _ = runConsole(client)
        self.assertEqual(0, exit_code)
        names = [line[6:18].strip() for line in output.splitlines()]
        self.assertEqual(["server", "storage", "minhashes", "pichashes", "queue", "failed jobs", "running jobs", "deep checks"], names)
        self.assertTrue(output.splitlines()[-1].startswith("INFO"), output)
        self.assertIn("newer server", output)
        # the client is left in the error mode it was given
        self.assertFalse(client.raise_client_errors)

    def testAFailingHealthRouteWarns(self):
        client = healthyClient()
        # a 500: the client answers None in the console's error mode
        client.getHealth.return_value = None
        checks = {check["name"]: check for check in runChecks(client, now=NOW)}
        self.assertEqual("WARN", checks["deep checks"]["level"])
        self.assertNotIn("workers", checks)

    def testQueuedJobsWithoutALiveWorkerFail(self):
        client = healthyClient()
        health = client.getHealth.return_value
        health["workers"].update({"registered": [], "num_live": 0})
        health["queue"].update({"num_queued": 3, "oldest_queued": {"job_id": "d" * 24, "method": "addBinarySample", "created_at": "2026-12-20T09:00:00", "age_seconds": 7300.0}})
        exit_code, output, _ = runConsole(client)
        self.assertEqual(1, exit_code)
        failures = [line for line in output.splitlines() if line.startswith("FAIL")]
        self.assertEqual(1, len(failures), output)
        self.assertIn("workers", failures[0])
        self.assertIn("jobs queued: 3, no live worker, the oldest waiting for 2 h 1 min", failures[0])
        self.assertIn("mcrit worker", failures[0])

    def testRegisteredButDeadWorkersWarnByNameAndAge(self):
        client = healthyClient()
        workers = client.getHealth.return_value["workers"]
        workers["registered"].append({"worker_id": "worker-2", "last_heartbeat_utc": "2026-12-20T10:00:00", "age_seconds": 7200.0, "live": False})
        workers["num_dead"] = 1
        checks = {check["name"]: check for check in runChecks(client, now=NOW)}
        self.assertEqual("OK", checks["workers"]["level"])
        self.assertEqual("WARN", checks["dead workers"]["level"])
        self.assertIn("worker-2 (last heartbeat 2 h 0 min ago)", checks["dead workers"]["message"])
        self.assertNotIn("worker-1", checks["dead workers"]["message"])

    def testMongoDbVersionAndSizesAreInfoLines(self):
        checks = {check["name"]: check for check in runChecks(healthyClient(), now=NOW)}
        self.assertEqual(("INFO", "MongoDB 7.0.15"), (checks["mongodb"]["level"], checks["mongodb"]["message"]))
        self.assertEqual("INFO", checks["sizes"]["level"])
        self.assertEqual("storage data 3.0 MB, on disk 2.0 MB, indexes 1.0 MB; queue GridFS on disk 2.0 MB", checks["sizes"]["message"])

    def testMissingIndexesWarnWithTheRestartAsFix(self):
        client = healthyClient()
        client.getHealth.return_value["indexes"]["missing"] = ["samples.smda_version_1", "band_3.band_hash_1"]
        checks = {check["name"]: check for check in runChecks(client, now=NOW)}
        self.assertEqual("WARN", checks["indexes"]["level"])
        self.assertIn("missing indexes: 2 (samples.smda_version_1, band_3.band_hash_1)", checks["indexes"]["message"])
        self.assertIn("restart mcrit server", checks["indexes"]["fix"])

    def testRepeatedFailuresInTheLast24HoursWarnPerMethod(self):
        client = healthyClient()
        client.getHealth.return_value["queue"]["failures"] = {
            "getMatchesForSample": {"num_failed": 9, "num_failed_last_24h": REPEATED_FAILURES + 1, "newest_failure_started_at": "2026-12-20T11:00:00"},
            "addBinarySample": {"num_failed": 5, "num_failed_last_24h": REPEATED_FAILURES, "newest_failure_started_at": "2026-12-20T10:00:00"},
            # failed once recently, or only long ago: the failed jobs check names those
            "updateMinHashes": {"num_failed": 1, "num_failed_last_24h": 1, "newest_failure_started_at": "2026-12-20T09:00:00"},
            "rebuildIndex": {"num_failed": 7, "num_failed_last_24h": 0, "newest_failure_started_at": "2026-11-01T09:00:00"},
        }
        failing = [check for check in runChecks(client, now=NOW) if check["name"] == "failing"]
        self.assertEqual(["WARN", "WARN"], [check["level"] for check in failing])
        self.assertTrue(failing[0]["message"].startswith(f"addBinarySample: {REPEATED_FAILURES} jobs failed in the last 24 hours"), failing[0]["message"])
        self.assertIn("2026-12-20T10:00:00", failing[0]["message"])
        self.assertTrue(failing[1]["message"].startswith("getMatchesForSample:"), failing[1]["message"])
        self.assertEqual("read their errors with GET /jobs?state=failed&method=getMatchesForSample", failing[1]["fix"])

    def testAClientOfAnotherVersionWarns(self):
        client = healthyClient()
        client.getHealth.return_value["versions"]["mcrit"] = "1.18.0"
        with patch("mcrit.client.McritDoctor._clientVersion", return_value="1.17.0"):
            checks = {check["name"]: check for check in runChecks(client, now=NOW)}
        self.assertEqual(("WARN", "client 1.17.0, server 1.18.0"), (checks["versions"]["level"], checks["versions"]["message"]))
        with patch("mcrit.client.McritDoctor._clientVersion", return_value=None):
            checks = {check["name"]: check for check in runChecks(client, now=NOW)}
        self.assertEqual("INFO", checks["versions"]["level"])

    def testTheClientVersionIsReadWithoutTheConfigAndItsLogLines(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = "import sys; from mcrit.client.McritDoctor import _clientVersion; _clientVersion(); print('mcrit.config.McritConfig' in sys.modules)"
        result = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True, check=True)
        self.assertEqual("False", result.stdout.strip())
        self.assertEqual("", result.stderr)

    def testDeepAsksForTheOrphansAndWarnsWithTheSweeps(self):
        client = healthyClient()
        client.getHealth.return_value["orphans"] = {
            "queue_files": {"dry_run": True, "results": 2, "file_params": 1, "chunk_files": 0},
            "sample_binaries": {"dry_run": True, "binaries": 0, "stale_sample_ids": 0, "chunk_files": 0},
        }
        exit_code, output, _ = runConsole(client, "--deep")
        self.assertEqual(0, exit_code)
        client.getHealth.assert_called_once_with(with_orphans=True)
        lines = {line[6:18].strip(): line for line in output.splitlines()}
        self.assertTrue(lines["queue files"].startswith("WARN"), output)
        self.assertIn("orphaned queue files: 3", lines["queue files"])
        self.assertIn("POST /delete_orphaned_queue_files?dry_run=false", lines["queue files"])
        self.assertTrue(lines["binaries"].startswith("OK"), output)
        # without --deep the server is not asked to scan, and there are no orphan lines
        client = healthyClient()
        exit_code, output, _ = runConsole(client)
        client.getHealth.assert_called_once_with(with_orphans=False)
        self.assertNotIn("queue files", output)

    def testOrphanedBinariesWarnWithTheirSweep(self):
        client = healthyClient()
        client.getHealth.return_value["orphans"] = {
            "queue_files": {"dry_run": True, "results": 0, "file_params": 0, "chunk_files": 0},
            "sample_binaries": {"dry_run": True, "binaries": 2, "stale_sample_ids": 1, "chunk_files": 1},
        }
        checks = {check["name"]: check for check in runChecks(client, now=NOW, deep=True)}
        self.assertEqual("OK", checks["queue files"]["level"])
        self.assertEqual("WARN", checks["binaries"]["level"])
        self.assertIn("orphaned sample binaries: 3", checks["binaries"]["message"])
        self.assertEqual("POST /delete_orphaned_sample_binaries?dry_run=false", checks["binaries"]["fix"])

    def testWhatTheMemoryStorageAndLocalQueueLackIsLeftOut(self):
        client = healthyClient()
        health = client.getHealth.return_value
        health["versions"].update({"storage_type": "memory", "queue_type": "fake", "mongodb": None})
        health.update({"workers": None, "indexes": None, "sizes": {"storage": None, "queue": None}})
        names = [check["name"] for check in runChecks(client, now=NOW)]
        for name in ("mongodb", "workers", "dead workers", "indexes", "sizes"):
            self.assertNotIn(name, names)
        self.assertIn("versions", names)
        self.assertIn("failing", names)


if __name__ == "__main__":
    unittest.main()
