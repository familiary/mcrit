"""`mcrit client queue --retry-failed` and `--purge` (#342), against a mocked client."""

import argparse
import contextlib
import datetime
import io
import json
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from mcrit.client.McritConsole import McritConsole, parse_queue_cutoff
from mcrit.queue.LocalQueue import Job

EPOCH = datetime.datetime(2026, 12, 1)


def job(job_id, method="getMatchesForSample", created_at=None, finished_at=None):
    return SimpleNamespace(job_id=job_id, method=method, created_at=created_at, finished_at=finished_at)


def stamp(minutes):
    return {"$date": (EPOCH + datetime.timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"}


class FakeQueue:
    """The server as far as the retry talks to it: listings newest first, and reruns made as MinHashIndex.rerunJob makes them."""

    def __init__(self):
        self.jobs = []
        self.states = {}
        self.rerun_calls = []
        self.listings = []
        self.refused = set()

    def add(self, method="getMatchesForSample", params=None, state="failed", descriptor=None):
        job_id = f"{len(self.jobs) + 1:024x}"
        params = json.dumps({"0": 1} if params is None else params)
        stamps = {"created_at": stamp(len(self.jobs)), "started_at": None, "finished_at": None, "locked_by": None}
        if state in ("failed", "in_progress", "finished"):
            stamps["started_at"] = stamp(len(self.jobs))
        if state == "in_progress":
            stamps["locked_by"] = "worker"
        if state == "finished":
            stamps["finished_at"] = stamp(len(self.jobs))
        data = {
            "_id": {"$oid": job_id},
            "payload": {"method": method, "params": params, "file_params": "{}", "descriptor": descriptor or json.dumps([method, params])},
            "attempts_left": 0 if state == "failed" else 2,
            "terminated": False,
            "result": None,
            "progress": 0,
            **stamps,
        }
        self.jobs.append(Job(data, None))
        self.states[job_id] = state
        return job_id

    def getQueueData(self, method=None, state=None, filter=None):
        self.listings.append({"method": method, "state": state, "filter": filter})
        selected = [
            job
            for job in self.jobs
            if (method is None or job.method == method)
            and (state is None or self.states[job.job_id] == state)
            and (filter is None or filter.lower() in job.payload["descriptor"].lower())
        ]
        return selected[::-1]

    def _rerun(self, job_id):
        original = next(job for job in self.jobs if job.job_id == job_id)
        params = json.loads(original.payload["params"])
        if original.method == "combineMatchesToCross":
            params["0"] = {sample_id: self._rerun(child_job_id) for sample_id, child_job_id in params["0"].items()}
        return self.add(method=original.method, params=params, state="queued", descriptor=original.payload["descriptor"])

    def requestJobRerun(self, job_id):
        self.rerun_calls.append(job_id)
        return None if job_id in self.refused else self._rerun(job_id)


class TestQueueActions(unittest.TestCase):
    def setUp(self):
        self.console = McritConsole()
        self.client = MagicMock()
        self.console.client = self.client

    def _run(self, argv, answer=None, tty=True):
        """Run `client queue <argv>`, typing <answer> at the confirmation; answers stdout."""
        stdout = io.StringIO()
        with (
            patch("mcrit.client.McritConsole.sys.stdin", isatty=lambda: tty),
            patch("builtins.input", return_value=answer) as prompt,
            contextlib.redirect_stdout(stdout),
        ):
            try:
                self.console._handle_queue(self.console.parser.parse_args(["client", "queue"] + argv))
            finally:
                self.prompted = prompt.called
        return stdout.getvalue()

    def _queue(self):
        queue = FakeQueue()
        # wrapped, as the console expects a McritClient: the calls reach the fake
        self.console.client = MagicMock(wraps=queue)
        return queue

    def testRetryFailedRerunsEachFailedJob(self):
        queue = self._queue()
        first = queue.add()
        second = queue.add(method="getUniqueBlocks", params={"0": [1, 2]})
        output = self._run(["--retry-failed", "--yes"])
        self.assertEqual([second, first], queue.rerun_calls)
        self.assertEqual([{"method": None, "state": "failed", "filter": None}, {"method": None, "state": None, "filter": None}], queue.listings)
        # newest first, as the listing answers them
        self.assertIn(f"requeued: {second} getUniqueBlocks as {3:024x}", output)
        self.assertIn(f"requeued: {first} getMatchesForSample as {4:024x}", output)
        self.assertIn("Requeued 2 of 2 failed job(s), skipped 0 already rerun.", output)
        self.assertFalse(self.prompted)

    def testRetryFailedOfOneMethodCountsTheJobsTheServerRefused(self):
        queue = self._queue()
        queue.add()
        refused = queue.add(method="getUniqueBlocks", params={"0": [1]})
        accepted = queue.add(method="getUniqueBlocks", params={"0": [2]})
        # a 409 answers None: the job is no analysis, or its input is gone
        queue.refused.add(refused)
        output = self._run(["--retry-failed", "--method", "getUniqueBlocks", "--yes"])
        self.assertEqual([accepted, refused], queue.rerun_calls)
        self.assertEqual({"getUniqueBlocks"}, {listing["method"] for listing in queue.listings})
        self.assertIn(f"not rerun: {refused} getUniqueBlocks", output)
        self.assertIn("Requeued 1 of 2 failed job(s), skipped 0 already rerun.", output)

    def testRetryFailedDeclinedRerunsNothing(self):
        queue = self._queue()
        queue.add()
        output = self._run(["--retry-failed"], answer="n")
        self.assertTrue(self.prompted)
        self.assertEqual([], queue.rerun_calls)
        self.assertIn("Aborted", output)

    def testRunningTwiceRerunsNothingTheSecondTime(self):
        queue = self._queue()
        failed = queue.add()
        self._run(["--retry-failed", "--yes"])
        rerun = queue.jobs[-1].job_id
        # without --yes as well: with nothing to rerun, nothing is asked
        output = self._run(["--retry-failed"])
        self.assertFalse(self.prompted)
        self.assertEqual([failed], queue.rerun_calls)
        self.assertIn(f"already rerun: {failed} getMatchesForSample (newer job {rerun}, queued)", output)
        self.assertIn("Requeued 0 of 1 failed job(s), skipped 1 already rerun.", output)

    def testANewerFailedRerunIsTheOneRetried(self):
        queue = self._queue()
        original = queue.add()
        rerun = queue.add()
        output = self._run(["--retry-failed", "--yes"])
        self.assertEqual([rerun], queue.rerun_calls)
        self.assertIn(f"already rerun: {original} getMatchesForSample (newer job {rerun}, failed)", output)
        self.assertIn("Requeued 1 of 2 failed job(s), skipped 1 already rerun.", output)

    def testOtherParametersAreAnotherTask(self):
        queue = self._queue()
        failed = queue.add(params={"0": 1})
        queue.add(params={"0": 2}, state="finished")
        queue.add(method="getMatchesForSampleVs", params={"0": 1}, state="finished")
        self._run(["--retry-failed", "--yes"])
        self.assertEqual([failed], queue.rerun_calls)

    def testTheNewestJobIsLookedForBeyondTheFilter(self):
        queue = self._queue()
        failed = queue.add(descriptor='["getMatchesForSample", "wannacry"]')
        # rerun after a release changed the results version: the descriptor differs, the task does not
        queue.add(state="in_progress", descriptor='["getMatchesForSample", "other", {"results_version": 2}]')
        output = self._run(["--retry-failed", "--filter", "WannaCry", "--yes"])
        self.assertEqual([], queue.rerun_calls)
        self.assertEqual([{"method": None, "state": "failed", "filter": "WannaCry"}, {"method": None, "state": None, "filter": None}], queue.listings)
        self.assertIn(f"already rerun: {failed} getMatchesForSample (newer job {2:024x}, in_progress)", output)

    def testCrossCompareIsMatchedToItsRerunThroughTheJobsItCombined(self):
        for argv in ([], ["--method", "combineMatchesToCross"]):
            with self.subTest(argv=argv):
                queue = self._queue()
                children = {"1": queue.add(params={"0": 1}, state="finished"), "2": queue.add(params={"0": 2}, state="finished")}
                cross = queue.add(method="combineMatchesToCross", params={"0": children})
                # another cross compare of other samples is another task
                other_cross = queue.add(method="combineMatchesToCross", params={"0": {"1": children["1"], "3": queue.add(params={"0": 3}, state="finished")}})
                self._run(["--retry-failed", "--yes"] + argv)
                self.assertEqual([other_cross, cross], queue.rerun_calls)
                output = self._run(["--retry-failed", "--yes"] + argv)
                self.assertEqual([other_cross, cross], queue.rerun_calls)
                self.assertIn(f"already rerun: {cross} combineMatchesToCross (newer job", output)
                self.assertIn("Requeued 0 of 2 failed job(s), skipped 2 already rerun.", output)

    def testAFailedJobACrossCompareCombinedIsRerunWithIt(self):
        queue = self._queue()
        child = queue.add(params={"0": 1})
        cross = queue.add(method="combineMatchesToCross", params={"0": {"1": child, "2": queue.add(params={"0": 2}, state="finished")}})
        output = self._run(["--retry-failed", "--yes"])
        # the cross compare reran the failed job it combined, which is not rerun a second time
        self.assertEqual([cross], queue.rerun_calls)
        self.assertIn(f"already rerun: {child} getMatchesForSample (with cross compare {cross})", output)
        self.assertIn("Requeued 1 of 2 failed job(s), skipped 1 already rerun.", output)
        output = self._run(["--retry-failed", "--yes"])
        self.assertEqual([cross], queue.rerun_calls)
        self.assertIn("Requeued 0 of 2 failed job(s), skipped 2 already rerun.", output)

    def testPurgeDryRunCountsAndDeletesNothing(self):
        cutoff = datetime.datetime.now() - datetime.timedelta(days=30)
        old = (cutoff - datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        recent = (cutoff + datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.client.getQueueData.return_value = [
            job("a" * 24, created_at=old, finished_at=old),
            job("b" * 24, created_at=old, finished_at=recent),
            # a failed or running job has no finished_at, --finished-before never selects it
            job("c" * 24, created_at=old, finished_at=None),
        ]
        output = self._run(["--purge", "--finished-before", "30d", "--dry-run"], tty=False)
        self.client.deleteQueueData.assert_not_called()
        self.assertFalse(self.prompted)
        self.assertIn("Dry run: 1 job(s) finished before", output)

    def testPurgeWithYesDeletesWithTheCutoffAndPrintsTheCount(self):
        self.client.deleteQueueData.return_value = {"num_deleted": 7}
        before = datetime.datetime.now().replace(microsecond=0) - datetime.timedelta(days=30)
        output = self._run(["--purge", "--finished-before", "30d", "--method", "getMatchesForSample", "--yes"], tty=False)
        after = datetime.datetime.now() - datetime.timedelta(days=30)
        self.assertFalse(self.prompted)
        # no listing is needed when nothing is asked
        self.client.getQueueData.assert_not_called()
        kwargs = self.client.deleteQueueData.call_args.kwargs
        self.assertEqual("getMatchesForSample", kwargs["method"])
        self.assertIsNone(kwargs["created_before"])
        self.assertTrue(before <= kwargs["finished_before"] <= after, kwargs["finished_before"])
        self.assertIn("Deleted 7 job(s) of method getMatchesForSample, finished before", output)

    def testPurgeByCreationDate(self):
        self.client.deleteQueueData.return_value = {"num_deleted": 2}
        self._run(["--purge", "--created-before", "2026-12-01", "--yes"])
        self.client.deleteQueueData.assert_called_once_with(method=None, created_before=datetime.datetime(2026, 12, 1), finished_before=None)

    def testPurgeDeclinedDeletesNothing(self):
        self.client.getQueueData.return_value = [job("a" * 24, created_at="2026-01-01T00:00:00Z", finished_at="2026-01-01T00:00:01Z")]
        output = self._run(["--purge", "--finished-before", "2026-06-01"], answer="")
        self.assertTrue(self.prompted)
        self.client.deleteQueueData.assert_not_called()
        self.assertIn("Aborted", output)

    def testPurgeConfirmedDeletes(self):
        self.client.getQueueData.return_value = [job("a" * 24, created_at="2026-01-01T00:00:00Z", finished_at="2026-01-01T00:00:01Z")]
        self.client.deleteQueueData.return_value = {"num_deleted": 1}
        output = self._run(["--purge", "--finished-before", "2026-06-01"], answer="y")
        self.client.deleteQueueData.assert_called_once_with(method=None, created_before=None, finished_before=datetime.datetime(2026, 6, 1))
        self.assertIn("Deleted 1 job(s)", output)

    def testWithoutTerminalAndYesNothingIsAskedOrDone(self):
        for argv in (["--purge", "--finished-before", "30d"], ["--retry-failed"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as raised:
                self._run(argv, tty=False)
            self.assertIn("--yes", str(raised.exception.code))
        self.assertFalse(self.prompted)
        self.client.getQueueData.assert_not_called()
        self.client.deleteQueueData.assert_not_called()
        self.client.requestJobRerun.assert_not_called()

    def testFlagCombinationsThatWouldMisleadAreRejected(self):
        for argv in (
            ["--purge"],
            ["--purge", "--finished-before", "30d", "--filter", "x"],
            ["--purge", "--retry-failed", "--created-before", "1d"],
            ["--retry-failed", "--finished-before", "30d"],
            ["--dry-run"],
            ["--method", "getMatchesForSample"],
        ):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as raised, contextlib.redirect_stderr(io.StringIO()):
                self._run(argv + ["--yes"] if "--yes" not in argv else argv)
            self.assertEqual(2, raised.exception.code)
        self.client.getQueueData.assert_not_called()
        self.client.deleteQueueData.assert_not_called()

    def testListingIsUnchanged(self):
        self.client.getQueueData.return_value = []
        self._run(["--filter", "wannacry"])
        self.client.getQueueData.assert_called_once_with(filter="wannacry")


class TestQueueCutoff(unittest.TestCase):
    def testDurations(self):
        for value, delta in (("30d", datetime.timedelta(days=30)), ("12h", datetime.timedelta(hours=12)), ("90m", datetime.timedelta(minutes=90))):
            before = datetime.datetime.now().replace(microsecond=0) - delta
            cutoff = parse_queue_cutoff(value)
            self.assertTrue(before <= cutoff <= datetime.datetime.now() - delta, (value, cutoff))
            self.assertEqual(0, cutoff.microsecond)

    def testDates(self):
        self.assertEqual(datetime.datetime(2026, 12, 1), parse_queue_cutoff("2026-12-01"))
        self.assertEqual(datetime.datetime(2026, 12, 1, 13, 14, 15), parse_queue_cutoff("2026-12-01T13:14:15"))

    def testGarbageIsAnArgparseError(self):
        for value in ("30", "d", "-5d", "30 d", "30days", "1w", "2026-13-01", "yesterday", "", "99999999999d"):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                parse_queue_cutoff(value)
        stderr = io.StringIO()
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(stderr):
            McritConsole().parser.parse_args(["client", "queue", "--purge", "--finished-before", "soon"])
        self.assertIn("argument --finished-before", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
