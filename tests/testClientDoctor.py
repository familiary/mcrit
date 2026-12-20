import contextlib
import datetime
import io
import json
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import requests

from mcrit.client.McritConsole import McritConsole
from mcrit.client.McritDoctor import STUCK_JOB_HOURS, runChecks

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
    return client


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
        self.assertEqual(["server", "storage", "minhashes", "pichashes", "queue", "failed jobs", "running jobs"], [line[6:18].strip() for line in lines])
        self.assertTrue(all(line.startswith("OK  ") for line in lines), output)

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


if __name__ == "__main__":
    unittest.main()
