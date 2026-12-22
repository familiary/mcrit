"""Names for a sample's unnamed functions, suggested from the named functions it matched (#337).

GET /samples/{sample_id}/label_suggestions reads them off a matching job that has finished already,
and a name that is accepted is stored as a label that says which function it came from.
"""

import datetime
import json
import logging
import os
import random
import unittest
from unittest.mock import MagicMock, patch

import falcon
import falcon.testing
import pymongo
import pytest
from bson import ObjectId
from smda.common.SmdaReport import SmdaReport

import mcrit.matchers.MatcherFlags as MatcherFlags
from mcrit.client.McritClient import McritClient
from mcrit.config.McritConfig import McritConfig
from mcrit.config.QueueConfig import QueueConfig
from mcrit.config.StorageConfig import StorageConfig
from mcrit.index.LabelSuggestions import suggestLabels
from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.queue.QueueFactory import QueueFactory
from mcrit.queue.QueueRemoteCalls import JobNotFoundError
from mcrit.server.FunctionResource import FunctionResource
from mcrit.server.SampleResource import SampleResource
from mcrit.storage.FunctionLabelEntry import FunctionLabelEntry
from mcrit.storage.StorageFactory import StorageFactory
from mcrit.Worker import Worker

from .context import config, getTestMongoServerAndPort

logging.disable(logging.CRITICAL)

FIXTURES = os.path.dirname(os.path.abspath(__file__))
DB_NAME = "test_label_suggestions"
PIC = MatcherFlags.IS_PICHASH_FLAG | MatcherFlags.IS_MINHASH_FLAG
MIN = MatcherFlags.IS_MINHASH_FLAG


def load_report(name, unnamed=False, sha256=None, family=None):
    with open(os.path.join(FIXTURES, name)) as handle:
        report_dict = json.load(handle)
    if unnamed:
        for function in report_dict["xcfg"].values():
            function["metadata"]["function_name"] = ""
    if sha256 is not None:
        report_dict["sha256"] = sha256
    if family is not None:
        report_dict["metadata"]["family"] = family
    return SmdaReport.fromDict(report_dict)


def label(name, username="alice", timestamp="2024-01-01T00:00:00", source=None):
    return FunctionLabelEntry(name, username, timestamp=datetime.datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%S"), source=source)


def naming(function_id, function_name="", labels=(), sample_id=1, family_id=1):
    return {"function_id": function_id, "sample_id": sample_id, "family_id": family_id, "function_name": function_name, "function_labels": list(labels)}


class LabelSourceTest(unittest.TestCase):
    """A label can say where it came from; one that does not is read and written as before."""

    def test_a_label_without_source_reads_and_writes_as_it_did(self):
        stored = {"function_label": "decrypt", "username": "alice", "timestamp": "2024-01-01T00:00:00"}
        entry = FunctionLabelEntry.fromDict(stored)
        self.assertIsNone(entry.source)
        self.assertEqual(stored, entry.toDict())
        self.assertIsNone(FunctionLabelEntry("decrypt", "alice").source)

    def test_a_source_round_trips(self):
        for source in ({"type": "manual"}, {"type": "match", "function_id": 1234, "score": 91.0, "is_pichash": False}):
            entry = FunctionLabelEntry.fromDict(label("decrypt", source=source).toDict())
            self.assertEqual(source, entry.source)

    def test_what_is_no_source_reads_as_unknown(self):
        for source in ("manual", 7, [], {"function_id": 3}, {"type": 5}, None):
            stored = {"function_label": "decrypt", "username": "alice", "timestamp": "2024-01-01T00:00:00", "source": source}
            self.assertIsNone(FunctionLabelEntry.fromDict(stored).source)

    def test_normalize_source(self):
        self.assertEqual({"type": "manual"}, FunctionLabelEntry.normalizeSource({"type": "manual"}))
        self.assertEqual({"type": "match", "function_id": 5, "score": 91.0}, FunctionLabelEntry.normalizeSource({"type": "match", "function_id": 5, "score": 91}))
        self.assertEqual(
            {"type": "match", "function_id": 5, "score": 100.0, "is_pichash": True},
            FunctionLabelEntry.normalizeSource({"type": "match", "function_id": 5, "score": 100, "is_pichash": True}),
        )
        for source in (
            None,
            "manual",
            {},
            {"type": "guess"},
            {"type": "manual", "function_id": 5},
            {"type": "match"},
            {"type": "match", "function_id": 5},
            {"type": "match", "function_id": "5", "score": 91},
            {"type": "match", "function_id": -5, "score": 91},
            {"type": "match", "function_id": 2**63, "score": 91},
            {"type": "match", "function_id": True, "score": 91},
            {"type": "match", "function_id": 5, "score": 101},
            {"type": "match", "function_id": 5, "score": float("nan")},
            {"type": "match", "function_id": 5, "score": "91"},
            {"type": "match", "function_id": 5, "score": 91, "is_pichash": 1},
            {"type": "match", "function_id": 5, "score": 91, "note": "x"},
        ):
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    FunctionLabelEntry.normalizeSource(source)

    def test_an_imported_source_loses_the_function_id_of_the_other_instance(self):
        self.assertEqual(
            {"type": "match", "score": 91.0, "is_pichash": True}, FunctionLabelEntry.importedSource({"type": "match", "function_id": 5, "score": 91, "is_pichash": True})
        )
        self.assertEqual({"type": "match", "score": 91.0}, FunctionLabelEntry.importedSource({"type": "match", "score": 91}))
        self.assertEqual({"type": "manual"}, FunctionLabelEntry.importedSource({"type": "manual"}))
        for source in (None, "manual", {"type": "match", "function_id": 5, "score": 2**70}, {"type": "later"}, {"type": "match", "score": 5, "x\x00": 1}):
            self.assertIsNone(FunctionLabelEntry.importedSource(source))


class CurrentLabelTest(unittest.TestCase):
    """Which of a function's names counts: its own name when real, else its newest real label."""

    def test_the_own_name_wins_with_the_label_that_gave_it(self):
        labels = [label("old_name", timestamp="2024-01-01T00:00:00"), label("decrypt", "bob", "2024-02-01T00:00:00"), label("resubmitted", timestamp="2024-03-01T00:00:00")]
        name, entry = FunctionLabelEntry.currentLabel("decrypt", labels) or ("", None)
        assert entry is not None
        self.assertEqual(("decrypt", "bob"), (name, entry.username))

    def test_a_name_no_label_records_counts_without_an_entry(self):
        self.assertEqual(("decrypt", None), FunctionLabelEntry.currentLabel("decrypt", [label("other")]))

    def test_without_a_real_name_the_newest_real_label_counts(self):
        labels = [label("newer", timestamp="2024-03-01T00:00:00"), label("older", timestamp="2024-01-01T00:00:00"), label("sub_401000", "mcrit-import", "2025-01-01T00:00:00")]
        for function_name in ("", None, "sub_401000", "  "):
            current = FunctionLabelEntry.currentLabel(function_name, labels)
            assert current is not None
            self.assertEqual("newer", current[0])

    def test_of_two_labels_from_the_same_second_the_one_stored_later_counts(self):
        first, second = label("first"), label("second")
        # a label held in memory still has the microseconds a stored one has lost
        first.timestamp = first.timestamp.replace(microsecond=900)
        current = FunctionLabelEntry.currentLabel("", [first, second])
        assert current is not None
        self.assertEqual("second", current[0])

    def test_generated_and_empty_names_are_no_name(self):
        self.assertIsNone(FunctionLabelEntry.currentLabel("sub_401000", []))
        self.assertIsNone(FunctionLabelEntry.currentLabel("", [label("sub_10001000", "mcrit-import"), label("")]))
        self.assertIsNone(FunctionLabelEntry.currentLabel(None, []))


class SuggestLabelsTest(unittest.TestCase):
    """How a name is chosen among the matches of one function."""

    def _suggest(self, matches, foreign, min_score=0, matched_at=None, own=None):
        function_matches = [{"fid": 10, "offset": 0x1000, "num_bytes": 50, "matches": matches}]
        return suggestLabels(function_matches, own or {10: naming(10, "sub_1000", sample_id=9)}, foreign, 9, min_score=min_score, matched_at=matched_at)

    def test_an_exact_match_goes_before_a_higher_scoring_fuzzy_one(self):
        foreign = {1: naming(1, "exact_name"), 2: naming(2, "fuzzy_name")}
        # a PicHash match the MinHash did not confirm carries the score of the MinHash, if any
        (suggestion,) = self._suggest([(1, 1, 2, 100.0, MIN), (1, 1, 1, 90.0, MatcherFlags.IS_PICHASH_FLAG)], foreign)
        self.assertEqual(("exact_name", True, False, 90.0), (suggestion["function_label"], suggestion["is_pichash"], suggestion["is_minhash"], suggestion["score"]))
        self.assertEqual({"type": "match", "function_id": 1, "score": 90.0, "is_pichash": True}, suggestion["label_source"])
        self.assertEqual([{"function_label": "fuzzy_name", "score": 100.0, "is_pichash": False, "function_id": 2, "num_matches": 1}], suggestion["alternatives"])

    def test_the_higher_score_wins_and_unnamed_matches_are_passed_over(self):
        foreign = {2: naming(2, "weaker"), 3: naming(3, "stronger")}
        (suggestion,) = self._suggest([(1, 1, 1, 99.0, MIN), (1, 1, 2, 70.0, MIN), (1, 1, 3, 80.0, MIN)], foreign)
        self.assertEqual(("stronger", 80.0, 3), (suggestion["function_label"], suggestion["score"], suggestion["source"]["function_id"]))
        self.assertEqual((2, 1), (suggestion["num_named_matches"], suggestion["num_agreeing_matches"]))

    def test_equally_good_matches_that_disagree_are_decided_the_same_way_every_time(self):
        foreign = {1: naming(1, "zeta"), 2: naming(2, "alpha"), 3: naming(3, "zeta"), 4: naming(4, "beta"), 5: naming(5, "alpha"), 6: naming(6, "weak", sample_id=2)}
        matches = [(1, 1, function_id, 100.0, PIC) for function_id in (1, 2, 3, 4, 5)] + [(1, 2, 6, 60.0, MIN)]
        expected = None
        for seed in range(20):
            shuffled = list(matches)
            random.Random(seed).shuffle(shuffled)
            (suggestion,) = self._suggest(shuffled, dict(sorted(foreign.items(), key=lambda item: random.Random(seed + item[0]).random())))
            expected = expected or suggestion
            self.assertEqual(expected, suggestion)
        assert expected is not None
        # two names with two matches each: the one that sorts first, from its lowest function id
        self.assertEqual(("alpha", 2, 2, 6), (expected["function_label"], expected["source"]["function_id"], expected["num_agreeing_matches"], expected["num_named_matches"]))
        # the other names by their best match: exact ones first, then by score, then by name
        self.assertEqual(["beta", "zeta", "weak"], [alternative["function_label"] for alternative in expected["alternatives"]])
        self.assertEqual({"function_label": "zeta", "score": 100.0, "is_pichash": True, "function_id": 1, "num_matches": 2}, expected["alternatives"][1])

    def test_the_name_most_of_the_best_matches_carry_wins(self):
        foreign = {1: naming(1, "alpha"), 2: naming(2, "zeta"), 3: naming(3, "zeta")}
        (suggestion,) = self._suggest([(1, 1, function_id, 100.0, PIC) for function_id in (1, 2, 3)], foreign)
        self.assertEqual(("zeta", 2), (suggestion["function_label"], suggestion["source"]["function_id"]))

    def test_min_score_and_matches_within_the_sample_are_left_out(self):
        foreign = {1: naming(1, "weak"), 2: naming(2, "own_copy", sample_id=9)}
        matches = [(1, 1, 1, 60.0, MIN), (1, 9, 2, 100.0, PIC)]
        self.assertEqual("weak", self._suggest(matches, foreign, min_score=60)[0]["function_label"])
        self.assertEqual([], self._suggest(matches, foreign, min_score=60.5))

    def test_only_unnamed_functions_get_a_suggestion(self):
        foreign = {1: naming(1, "decrypt")}
        matches = [(1, 1, 1, 100.0, PIC)]
        for own in (naming(10, "already_named", sample_id=9), naming(10, "sub_1000", [label("labelled")], sample_id=9)):
            self.assertEqual([], self._suggest(matches, foreign, own={10: own}))
        for own in (naming(10, "", sample_id=9), naming(10, "sub_1000", [label("sub_1000", "mcrit-import")], sample_id=9)):
            self.assertEqual(1, len(self._suggest(matches, foreign, own={10: own})))
        # a function the storage no longer has is not suggested for
        self.assertEqual([], suggestLabels([{"fid": 10, "offset": 0, "matches": matches}], {}, foreign, 9))

    def test_a_label_of_the_matched_function_counts_when_its_name_is_generated(self):
        foreign = {1: naming(1, "sub_401000", [label("decrypt", "bob", "2024-02-01T00:00:00"), label("sub_401000", "mcrit-import", "2024-03-01T00:00:00")])}
        (suggestion,) = self._suggest([(1, 1, 1, 100.0, PIC)], foreign)
        self.assertEqual(("decrypt", "bob", "2024-02-01T00:00:00"), (suggestion["function_label"], suggestion["source"]["username"], suggestion["source"]["timestamp"]))

    def test_only_names_a_rename_takes_are_suggested(self):
        matches = [(1, 1, 1, 100.0, PIC), (1, 1, 2, 80.0, MIN)]
        for unusable in ("d\u00e9crypt", "x" * 257, "tab\tbed"):
            foreign = {1: naming(1, unusable), 2: naming(2, "  usable ")}
            (suggestion,) = self._suggest(matches, foreign)
            self.assertEqual(("usable", 2, 1), (suggestion["function_label"], suggestion["source"]["function_id"], suggestion["num_named_matches"]))

    def test_a_source_label_newer_than_the_match_is_flagged(self):
        matches = [(1, 1, 1, 100.0, PIC)]
        matched_at = datetime.datetime(2024, 6, 1, 12, 0, 0, 500)
        for timestamp, changed in (("2024-06-01T11:59:59", False), ("2024-06-01T12:00:00", True), ("2024-06-02T00:00:00", True)):
            foreign = {1: naming(1, "decrypt", [label("decrypt", timestamp=timestamp)])}
            self.assertIs(changed, self._suggest(matches, foreign, matched_at=matched_at)[0]["source_label_changed"])
        # unknown without the time of the match, or for a name no label records
        self.assertIsNone(self._suggest(matches, {1: naming(1, "decrypt", [label("decrypt")])})[0]["source_label_changed"])
        self.assertIsNone(self._suggest(matches, {1: naming(1, "decrypt")}, matched_at=matched_at)[0]["source_label_changed"])

    def test_suggestions_are_ordered_by_offset(self):
        function_matches = [{"fid": fid, "offset": offset, "matches": [(1, 1, 1, 100.0, PIC)]} for fid, offset in ((12, 0x30), (10, 0x10), (11, 0x20))]
        own = {fid: naming(fid, sample_id=9) for fid in (10, 11, 12)}
        self.assertEqual([10, 11, 12], [suggestion["function_id"] for suggestion in suggestLabels(function_matches, own, {1: naming(1, "decrypt")}, 9)])


class LabelSuggestionsTest(unittest.TestCase):
    """The suggestions for a sample whose functions lost their names, in memory; MongoLabelSuggestionsTest repeats it on MongoDB."""

    def _makeIndex(self):
        index = MinHashIndex(config)
        index._storage.clearStorage()
        index.queue.clear()
        return index

    def _runQueuedJobs(self):
        """Process what the queue holds; LocalQueue runs every job as it is put."""

    def _deleteResult(self, job_id):
        self.index.queue._delete_grid(self.index.queue.get_job(job_id).result)

    def setUp(self):
        self.index = self._makeIndex()
        self.storage = self.index.getStorage()
        self.named = self.index.addReport(load_report("example_report.smda", family="named_family"), username="alice")["sample_info"]["sample_id"]
        self.other = self.index.addReport(load_report("example_report_2.smda", family="other_family"), username="bob")["sample_info"]["sample_id"]
        self.target = self.index.addReport(load_report("example_report.smda", unnamed=True, sha256="ab" * 32, family="target_family"))["sample_info"]["sample_id"]
        self._runQueuedJobs()
        self.named_by_offset = {entry.offset: entry for entry in self.storage.getFunctionsBySampleId(self.named)}
        self.target_by_offset = {entry.offset: entry for entry in self.storage.getFunctionsBySampleId(self.target)}

    def _match(self, sample_id=None, **parameters):
        job_id = self.index.getMatchesForSample(self.target if sample_id is None else sample_id, **parameters)
        self._runQueuedJobs()
        return job_id

    def test_without_a_finished_match_it_says_so_and_matches_nothing(self):
        answer = self.index.getLabelSuggestions(self.target)
        self.assertEqual(("missing", None, None, []), (answer["match_status"], answer["job_id"], answer["pending_job_id"], answer["suggestions"]))
        self.assertIn("no finished match", answer["message"])
        self.assertEqual(0, self.index.queue.get_job_count(method="getMatchesForSample"))
        # a match of another sample is not this sample's
        self._match(self.named)
        self.assertEqual("missing", self.index.getLabelSuggestions(self.target)["match_status"])

    def test_names_come_from_the_exact_matches_of_the_finished_job(self):
        job_id = self._match()
        num_jobs = self.index.queue.get_job_count()
        answer = self.index.getLabelSuggestions(self.target)
        self.assertEqual(("finished", job_id, None, 0), (answer["match_status"], answer["job_id"], answer["pending_job_id"], answer["min_score"]))
        self.assertEqual((len(self.target_by_offset), len(self.target_by_offset)), (answer["num_functions"], answer["num_unnamed_functions"]))
        suggestions = answer["suggestions"]
        self.assertGreaterEqual(len(suggestions), 9)
        self.assertEqual(sorted(suggestion["offset"] for suggestion in suggestions), [suggestion["offset"] for suggestion in suggestions])
        family_id = self.storage.getSampleById(self.named).family_id
        for suggestion in suggestions:
            source_function = self.named_by_offset[suggestion["offset"]]
            self.assertEqual(self.target_by_offset[suggestion["offset"]].function_id, suggestion["function_id"])
            self.assertEqual("", suggestion["function_name"])
            self.assertEqual(source_function.function_name, suggestion["function_label"])
            self.assertEqual((100.0, True, False), (suggestion["score"], suggestion["is_pichash"], suggestion["is_library"]))
            source = dict(suggestion["source"])
            # the label the report of the named sample gave, by who submitted it
            self.assertRegex(source.pop("timestamp"), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$")
            self.assertEqual({"function_id": source_function.function_id, "sample_id": self.named, "family_id": family_id, "family": "named_family", "username": "alice"}, source)
            self.assertEqual({"type": "match", "function_id": source_function.function_id, "score": 100.0, "is_pichash": True}, suggestion["label_source"])
            self.assertIs(False, suggestion["source_label_changed"])
        # reading them queued nothing, and reading them again answers the same
        self.assertEqual(num_jobs, self.index.queue.get_job_count())
        self.assertEqual(answer, self.index.getLabelSuggestions(self.target))

    def test_the_functions_are_looked_up_together_not_one_by_one(self):
        self._match()
        expected = self.index.getLabelSuggestions(self.target)
        forbidden = ("getFunctionById", "getFunctionsByIds", "getFunctionsBySampleId", "getSampleById", "isFunctionId")
        with patch.object(self.storage, "getFunctionNamingByIds", wraps=self.storage.getFunctionNamingByIds) as lookup:
            for name in forbidden:
                stack = patch.object(self.storage, name, side_effect=AssertionError(name))
                stack.start()
                self.addCleanup(stack.stop)
            self.assertEqual(expected, self.index.getLabelSuggestions(self.target))
        # once for the sample's functions, once for everything they matched
        self.assertEqual(2, lookup.call_count)
        self.assertIs(True, lookup.call_args_list[1].kwargs["named_only"])

    def test_naming_is_read_as_stored_and_only_for_named_functions_when_asked(self):
        named_ids = [entry.function_id for entry in self.named_by_offset.values()]
        target_ids = [entry.function_id for entry in self.target_by_offset.values()]
        everything = self.storage.getFunctionNamingByIds(named_ids + target_ids + [10**9, -1])
        self.assertEqual(sorted(named_ids + target_ids), sorted(everything))
        entry = self.named_by_offset[min(self.named_by_offset)]
        found = everything[entry.function_id]
        self.assertEqual(
            (entry.function_id, self.named, entry.family_id, entry.function_name), (found["function_id"], found["sample_id"], found["family_id"], found["function_name"])
        )
        self.assertEqual([label.toDict() for label in entry.function_labels], [label.toDict() for label in found["function_labels"]])
        # to the second, whichever storage answers
        self.assertEqual({0}, {label.timestamp.microsecond for naming in everything.values() for label in naming["function_labels"]})
        self.assertEqual(sorted(named_ids), sorted(self.storage.getFunctionNamingByIds(iter(named_ids + target_ids), named_only=True)))

    def test_min_score_leaves_out_weaker_matches(self):
        self._match()
        strict = self.index.getLabelSuggestions(self.target, min_score=100)
        self.assertEqual(100, strict["min_score"])
        chosen = [
            (suggestion["function_id"], suggestion["function_label"], suggestion["label_source"]) for suggestion in self.index.getLabelSuggestions(self.target)["suggestions"]
        ]
        self.assertEqual(chosen, [(suggestion["function_id"], suggestion["function_label"], suggestion["label_source"]) for suggestion in strict["suggestions"]])
        # only the exact matches are left to count
        self.assertEqual({1}, {suggestion["num_named_matches"] for suggestion in strict["suggestions"]})
        # the fuzzy matches into the other sample alone: its functions are matched below 100
        self.storage.deleteSample(self.named)
        fuzzy = self.index.getLabelSuggestions(self.target)["suggestions"]
        self.assertTrue(fuzzy)
        self.assertTrue(all(suggestion["source"]["sample_id"] == self.other and suggestion["source"]["family"] == "other_family" for suggestion in fuzzy))
        lowest = min(suggestion["score"] for suggestion in fuzzy)
        self.assertLess(lowest, 100)
        above = self.index.getLabelSuggestions(self.target, min_score=lowest + 0.01)["suggestions"]
        self.assertTrue(all(suggestion["score"] > lowest for suggestion in above))
        self.assertEqual([suggestion["function_id"] for suggestion in fuzzy if suggestion["score"] > lowest], [suggestion["function_id"] for suggestion in above])

    def test_an_accepted_name_is_a_label_with_its_source_and_no_longer_suggested(self):
        self._match()
        suggestion = self.index.getLabelSuggestions(self.target)["suggestions"][0]
        self.assertTrue(
            self.index.modifyFunction(suggestion["function_id"], {"function_name": suggestion["function_label"], "label_source": suggestion["label_source"]}, username="carol")
        )
        function_entry = self.storage.getFunctionById(suggestion["function_id"])
        accepted = function_entry.function_labels[-1]
        self.assertEqual((suggestion["function_label"], "carol", suggestion["label_source"]), (accepted.function_label, accepted.username, accepted.source))
        self.assertEqual(suggestion["label_source"], function_entry.toDict()["function_labels"][-1]["source"])
        answer = self.index.getLabelSuggestions(self.target)
        self.assertNotIn(suggestion["function_id"], [other["function_id"] for other in answer["suggestions"]])
        self.assertEqual(answer["num_functions"] - 1, answer["num_unnamed_functions"])
        # a rename without a source stores none, as before
        self.assertTrue(self.index.modifyFunction(suggestion["function_id"], {"function_name": "by_hand"}, username="carol"))
        self.assertNotIn("source", self.storage.getFunctionById(suggestion["function_id"]).toDict()["function_labels"][-1])

    def test_a_source_renamed_after_the_match_is_suggested_by_its_new_name_and_flagged(self):
        self._match()
        before = self.index.getLabelSuggestions(self.target)["suggestions"][0]
        self.assertIs(False, before["source_label_changed"])
        # a job's time is the local clock's and a label's is UTC: an hour later on either
        later = datetime.datetime.now(datetime.UTC).replace(tzinfo=None) + datetime.timedelta(hours=1)
        with patch("mcrit.storage.FunctionLabelEntry.datetime") as clock:
            clock.datetime.now.return_value = later
            clock.UTC = datetime.UTC
            self.assertTrue(self.index.modifyFunction(before["source"]["function_id"], {"function_name": "renamed_since"}, username="dave"))
        after = self.index.getLabelSuggestions(self.target)["suggestions"][0]
        self.assertEqual(before["function_id"], after["function_id"])
        self.assertEqual(("renamed_since", "dave", True), (after["function_label"], after["source"]["username"], after["source_label_changed"]))
        self.assertEqual(before["label_source"], after["label_source"])

    def test_the_newest_finished_match_with_a_stored_result_is_used(self):
        first = self._match()
        second = self._match(minhash_threshold=90)
        self.assertNotEqual(first, second)
        self.assertEqual(second, self.index.getLabelSuggestions(self.target)["job_id"])
        self.assertEqual(first, self.index.getLabelSuggestions(self.target, job_id=first)["job_id"])
        self._deleteResult(second)
        self.assertEqual(first, self.index.getLabelSuggestions(self.target)["job_id"])
        self._deleteResult(first)
        self.assertEqual("missing", self.index.getLabelSuggestions(self.target)["match_status"])

    def test_a_job_that_cannot_be_used_is_refused(self):
        job_id = self._match()
        other_sample = self._match(self.named)
        versus = self.index.getMatchesForSampleVs(self.target, self.named)
        no_match = self.index.getUniqueBlocks([self.target])
        self._runQueuedJobs()
        with self.assertRaises(JobNotFoundError):
            self.index.getLabelSuggestions(self.target, job_id=str(ObjectId()))
        for unusable, fragment in ((other_sample, "did not match sample"), (no_match, "not a match of a sample")):
            with self.assertRaises(ValueError) as refused:
                self.index.getLabelSuggestions(self.target, job_id=unusable)
            self.assertIn(fragment, str(refused.exception))
        # a match against one other sample lists matches the same way, and can be named
        answer = self.index.getLabelSuggestions(self.target, job_id=versus)
        self.assertEqual(("finished", versus), (answer["match_status"], answer["job_id"]))
        self.assertTrue(answer["suggestions"])
        self._deleteResult(job_id)
        with self.assertRaises(ValueError) as refused:
            self.index.getLabelSuggestions(self.target, job_id=job_id)
        self.assertIn("no longer stored", str(refused.exception))

    def test_the_route(self):
        app = falcon.App()
        app.add_route("/samples/{sample_id:int}/label_suggestions", SampleResource(self.index), suffix="label_suggestions")
        client = falcon.testing.TestClient(app)
        path = f"/samples/{self.target}/label_suggestions"
        response = client.simulate_get(path)
        self.assertEqual((falcon.HTTP_200, "successful", "missing"), (response.status, response.json["status"], response.json["data"]["match_status"]))
        job_id = self._match()
        response = client.simulate_get(path, params={"min_score": "50", "job_id": job_id.upper()})
        self.assertEqual(falcon.HTTP_200, response.status)
        self.assertEqual(self.index.getLabelSuggestions(self.target, min_score=50.0, job_id=job_id), response.json["data"])
        self.assertEqual(falcon.HTTP_404, client.simulate_get("/samples/987654/label_suggestions").status)
        response = client.simulate_get(path, params={"job_id": str(ObjectId())})
        self.assertEqual((falcon.HTTP_404, "We don't have a job with that id."), (response.status, response.json["data"]["message"]))
        for params, fragment in (
            ({"min_score": "high"}, "min_score"),
            ({"min_score": "-1"}, "min_score"),
            ({"min_score": "100.5"}, "min_score"),
            ({"min_score": "nan"}, "min_score"),
            ({"job_id": "not-an-id"}, "JobIDs"),
            ({"job_id": self._match(self.named)}, "did not match sample"),
        ):
            with self.subTest(params=params):
                response = client.simulate_get(path, params=params)
                self.assertEqual((falcon.HTTP_400, "failed"), (response.status, response.json["status"]))
                self.assertIn(fragment, response.json["data"]["message"])

    def test_labels_keep_their_source_through_export_and_import_except_the_function_id(self):
        target_function = self.target_by_offset[min(self.target_by_offset)]
        self.assertTrue(
            self.index.modifyFunction(
                target_function.function_id, {"function_name": "accepted", "label_source": {"type": "match", "function_id": 0, "score": 91.5}}, username="carol"
            )
        )
        self.assertTrue(self.index.modifyFunction(target_function.function_id, {"function_name": "typed", "label_source": {"type": "manual"}}, username="carol"))
        export = json.loads(json.dumps(self.index.getExportData(sample_ids=[self.target])))
        exported = [function for function in export["function_entries"]["ab" * 32].values() if function["offset"] == target_function.offset][0]
        self.assertEqual([{"type": "match", "function_id": 0, "score": 91.5}, {"type": "manual"}], [entry.get("source") for entry in exported["function_labels"]])
        # what a label source cannot hold does not reach the storage
        exported["function_labels"].append({"function_label": "odd", "username": "carol", "timestamp": "2024-01-01T00:00:00", "source": {"type": "match", "score": 2**70}})
        self.storage.deleteSample(self.target)
        self.index.addImportData(export)
        imported_sample = self.storage.getSampleBySha256("ab" * 32)
        assert imported_sample is not None
        imported = [entry for entry in self.storage.getFunctionsBySampleId(imported_sample.sample_id) if entry.offset == target_function.offset][0]
        self.assertEqual(
            [("accepted", {"type": "match", "score": 91.5}), ("typed", {"type": "manual"}), ("odd", None)],
            [(entry.function_label, entry.source) for entry in imported.function_labels],
        )

    def test_an_export_from_before_sources_still_imports(self):
        export = json.loads(json.dumps(self.index.getExportData(sample_ids=[self.named])))
        exported = list(export["function_entries"][self.storage.getSampleById(self.named).sha256].values())
        self.assertTrue(all("source" not in entry for function in exported for entry in function["function_labels"]))
        labels_by_offset = {function["offset"]: function["function_labels"] for function in exported}
        self.storage.deleteSample(self.named)
        self.index.addImportData(export)
        named_again = [sample for sample in self.storage.getSamples(0, 10) if sample.sample_id not in (self.other, self.target)]
        self.assertEqual(1, len(named_again))
        for entry in self.storage.getFunctionsBySampleId(named_again[0].sample_id):
            self.assertEqual(labels_by_offset[entry.offset], [function_label.toDict() for function_label in entry.function_labels])


@pytest.mark.mongo
class MongoLabelSuggestionsTest(LabelSuggestionsTest):
    """The same against MongoDB storage and MongoQueue, with a worker taking the jobs."""

    def _makeIndex(self):
        server, port = getTestMongoServerAndPort()
        mongo_config = McritConfig()
        mongo_config.STORAGE_CONFIG = StorageConfig(STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MONGODB, STORAGE_SERVER=server, STORAGE_PORT=port, STORAGE_MONGODB_DBNAME=DB_NAME)
        mongo_config.QUEUE_CONFIG = QueueConfig(QUEUE_METHOD=QueueFactory.QUEUE_METHOD_MONGODB, QUEUE_SERVER=server, QUEUE_PORT=port, QUEUE_MONGODB_DBNAME=DB_NAME + "_queue")
        # the hashing configuration of the in-memory tests, so both storages match alike
        mongo_config.MINHASH_CONFIG = config.MINHASH_CONFIG
        mongo_config.SHINGLER_CONFIG = config.SHINGLER_CONFIG
        client = pymongo.MongoClient(server, int(port))
        for name in (DB_NAME, DB_NAME + "_queue"):
            client.drop_database(name)
            self.addCleanup(client.drop_database, name)
        index = MinHashIndex(config=mongo_config)
        self.worker = Worker(config=mongo_config)
        self.addCleanup(self.worker.queue.unregisterWorker)
        return index

    def _runQueuedJobs(self):
        while True:
            job = self.worker.queue.next()
            if job is None:
                return
            self.worker._executeJob(job)

    def _deleteResult(self, job_id):
        self.index.queue._getFs().delete(ObjectId(self.index.queue.get_job(job_id).result))

    def test_a_match_that_has_not_finished_is_reported_as_pending(self):
        queued = self.index.getMatchesForSample(self.target)
        answer = self.index.getLabelSuggestions(self.target)
        self.assertEqual(("pending", None, queued, []), (answer["match_status"], answer["job_id"], answer["pending_job_id"], answer["suggestions"]))
        with self.assertRaises(ValueError) as refused:
            self.index.getLabelSuggestions(self.target, job_id=queued)
        self.assertIn("is queued", str(refused.exception))
        taken = self.worker.queue.next()
        assert taken is not None
        self.assertEqual(("pending", queued), (self.index.getLabelSuggestions(self.target)["match_status"], self.index.getLabelSuggestions(self.target)["pending_job_id"]))
        self.worker._executeJob(taken)
        self.assertEqual(("finished", queued), (self.index.getLabelSuggestions(self.target)["match_status"], self.index.getLabelSuggestions(self.target)["job_id"]))

    def test_ids_are_looked_up_in_batches_with_the_same_answer(self):
        self._match()
        expected = self.index.getLabelSuggestions(self.target)
        with patch.object(type(self.storage), "FUNCTION_NAMING_BATCH_SIZE", 3):
            self.assertEqual(expected, self.index.getLabelSuggestions(self.target))

    def test_a_label_stored_before_sources_is_read(self):
        function_id = self.named_by_offset[min(self.named_by_offset)].function_id
        document = self.storage._getDb().functions.find_one({"function_id": function_id})
        self.assertTrue(document["function_labels"])
        self.assertTrue(all("source" not in entry for entry in document["function_labels"]))
        self.assertTrue(self.index.modifyFunction(function_id, {"function_name": "accepted", "label_source": {"type": "match", "function_id": 3, "score": 80.0}}, username="carol"))
        document = self.storage._getDb().functions.find_one({"function_id": function_id})
        self.assertEqual({"type": "match", "function_id": 3, "score": 80.0}, document["function_labels"][-1]["source"])
        self.assertEqual([None] * (len(document["function_labels"]) - 1), [entry.source for entry in self.storage.getFunctionById(function_id).function_labels[:-1]])


def _put(path, body, headers=None):
    environ = falcon.testing.create_environ(path=path, method="PUT", body=json.dumps(body), headers={"Content-Type": "application/json", **(headers or {})})
    return falcon.Request(environ)


class FunctionResourceLabelSourceTest(unittest.TestCase):
    """PUT /functions/{id} records where a name came from."""

    def _index(self, known_ids=(7, 1234)):
        index = MagicMock()
        index.isFunctionId.side_effect = lambda function_id: function_id in known_ids
        index.modifyFunction.return_value = True
        return index

    def test_a_rename_without_a_source_is_recorded_as_manual(self):
        index = self._index()
        resp = falcon.Response()
        FunctionResource(index).on_put(_put("/functions/7", {"function_name": "decrypt"}, {"username": "alice"}), resp, function_id=7)
        self.assertEqual(falcon.HTTP_200, resp.status)
        index.modifyFunction.assert_called_once_with(7, {"function_name": "decrypt", "label_source": {"type": "manual"}}, username="alice")

    def test_a_match_source_is_checked_and_passed_on(self):
        index = self._index()
        resp = falcon.Response()
        body = {"function_name": "decrypt", "label_source": {"type": "match", "function_id": 1234, "score": 91, "is_pichash": False}}
        FunctionResource(index).on_put(_put("/functions/7", body, {"username": "alice"}), resp, function_id=7)
        self.assertEqual(falcon.HTTP_200, resp.status)
        index.modifyFunction.assert_called_once_with(
            7, {"function_name": "decrypt", "label_source": {"type": "match", "function_id": 1234, "score": 91.0, "is_pichash": False}}, username="alice"
        )

    def test_a_bad_source_is_refused(self):
        for function_name, label_source, fragment in (
            ("decrypt", "match", "label_source"),
            ("decrypt", {"type": "match", "function_id": 1234}, "score"),
            ("decrypt", {"type": "match", "function_id": 1234, "score": 191}, "score"),
            ("decrypt", {"type": "match", "function_id": 1234, "score": 91, "comment": "x"}, "unknown fields"),
            ("decrypt", {"type": "match", "function_id": 999, "score": 91}, "no other function"),
            ("decrypt", {"type": "match", "function_id": 7, "score": 91}, "no other function"),
            ("", {"type": "match", "function_id": 1234, "score": 91}, "empty function_name"),
        ):
            with self.subTest(label_source=label_source):
                index = self._index()
                resp = falcon.Response()
                FunctionResource(index).on_put(_put("/functions/7", {"function_name": function_name, "label_source": label_source}), resp, function_id=7)
                self.assertEqual(falcon.HTTP_400, resp.status)
                index.modifyFunction.assert_not_called()
                assert resp.data is not None
                self.assertIn(fragment, json.loads(resp.data)["data"]["message"])

    def test_an_unknown_function_is_still_404(self):
        index = self._index()
        resp = falcon.Response()
        FunctionResource(index).on_put(
            _put("/functions/99", {"function_name": "decrypt", "label_source": {"type": "match", "function_id": 1234, "score": 91}}), resp, function_id=99
        )
        self.assertEqual(falcon.HTTP_404, resp.status)
        index.modifyFunction.assert_not_called()


class ClientLabelSuggestionsTest(unittest.TestCase):
    def _client(self, data):
        client = McritClient("http://mcrit.invalid")
        response = MagicMock(status_code=200)
        response.json.return_value = {"status": "successful", "data": data}
        client._session = MagicMock()
        client._session.get.return_value = response
        client._session.put.return_value = response
        return client

    def test_get_label_suggestions(self):
        client = self._client({"match_status": "missing", "suggestions": []})
        self.assertEqual({"match_status": "missing", "suggestions": []}, client.getLabelSuggestions(5))
        self.assertEqual(("http://mcrit.invalid/samples/5/label_suggestions", {}), (client._session.get.call_args.args[0], client._session.get.call_args.kwargs["params"]))
        client.getLabelSuggestions(5, min_score=80, job_id="a" * 24)
        self.assertEqual({"min_score": 80, "job_id": "a" * 24}, client._session.get.call_args.kwargs["params"])

    def test_modify_function_sends_the_source(self):
        client = self._client({"message": "Function modified."})
        client.modifyFunction(7, "decrypt")
        self.assertEqual({"function_name": "decrypt"}, client._session.put.call_args.kwargs["json"])
        source = {"type": "match", "function_id": 1234, "score": 91.0}
        client.modifyFunction(7, "decrypt", label_source=source)
        self.assertEqual({"function_name": "decrypt", "label_source": source}, client._session.put.call_args.kwargs["json"])


if __name__ == "__main__":
    unittest.main()
