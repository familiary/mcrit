"""migrate_xcfg_split's verify reports what a migration lost, and nothing it has not reached yet."""

import contextlib
import io
from unittest import TestCase, main
from unittest.mock import patch

import pytest
from pymongo import MongoClient

from mcrit.migrations import migrate_xcfg_split

from .context import getTestMongoServerAndPort

SOURCE_DB = "test_migrate_xcfg_split"
TARGET_DB = "test_migrate_xcfg_split_target"


@pytest.mark.mongo
class MigrateXcfgSplitVerifyTest(TestCase):
    def setUp(self):
        server, port = getTestMongoServerAndPort()
        self.client = MongoClient(server, int(port))
        self._dropDatabases()
        self.addCleanup(self.client.close)
        self.addCleanup(self._dropDatabases)
        self.source = self.client[SOURCE_DB]
        self.target = self.client[TARGET_DB]
        # the shape from before the split, with the blobs inline; query functions have negative ids
        self.source.functions.insert_many([{"function_id": i, "_xcfg": "blob %d" % i} for i in range(10)])
        self.source.query_functions.insert_many([{"function_id": -i, "_xcfg": "query blob %d" % i} for i in range(1, 11)])

    def _dropDatabases(self):
        for name in (SOURCE_DB, TARGET_DB):
            self.client.drop_database(name)

    def _migrate(self, collection, limit=0, mode="copy"):
        target = self.target if mode == "copy" else self.source
        with contextlib.redirect_stdout(io.StringIO()):
            migrate_xcfg_split.migrate_functions(self.source, target, mode, 2, limit, collection, self._blobsOf(collection))

    def _verify(self, collection, target=None):
        return migrate_xcfg_split.verify(self.source, self.target if target is None else target, 100, collection, self._blobsOf(collection))

    def _blobsOf(self, collection):
        return "query_xcfg" if collection == "query_functions" else "xcfg"

    def testAFinishedCopyHasNoProblems(self):
        for collection in ("functions", "query_functions"):
            self._migrate(collection)
            result = self._verify(collection)
            self.assertEqual(([], 10), (result["problems"], result["checked"]), collection)

    def testFunctionsLostFromAFinishedCopyAreReported(self):
        for collection in ("functions", "query_functions"):
            for lost in ({"function_id": {"$in": [5, 6, 7, 8, 9, -5, -6, -7, -8, -9]}}, {}):
                with self.subTest(collection=collection, lost=lost):
                    self.target[collection].drop()
                    self.target[migrate_xcfg_split.STATE_COLLECTION].drop()
                    self._migrate(collection)
                    self.target[collection].delete_many(lost)
                    problems = self._verify(collection)["problems"]
                    self.assertEqual(1, len(problems), problems)
                    self.assertIn("function count mismatch: source 10 target %d" % (5 if lost else 0), problems[0])

    def testAPartialCopyIsHeldToWhatItMigrated(self):
        for collection, last_function_id in (("functions", 3), ("query_functions", -7)):
            with self.subTest(collection=collection):
                self._migrate(collection, limit=4)
                result = self._verify(collection)
                self.assertEqual([], result["problems"])
                self.assertEqual((last_function_id, 4), (result["verified_range_max_function_id"], result["checked"]))
                self.target[collection].delete_one({"function_id": last_function_id})
                problems = self._verify(collection)["problems"]
                self.assertEqual(1, len(problems), problems)
                self.assertIn("function count mismatch: source 4 target 3", problems[0])

    def testFunctionsAddedToTheSourceAfterwardsAreNoLoss(self):
        self._migrate("functions")
        self.source.functions.insert_one({"function_id": 10, "_xcfg": "blob 10"})
        self.assertEqual([], self._verify("functions")["problems"])

    def testLostQueryFunctionsFailTheRun(self):
        for collection in ("functions", "query_functions"):
            self._migrate(collection)
        server, port = getTestMongoServerAndPort()
        arguments = ["", "--mode", "verify", "--host", server, "--port", str(port), "--source", SOURCE_DB, "--target", TARGET_DB, "--include-query-functions"]
        for lost, exit_code in ((None, 0), (-5, 1)):
            with self.subTest(lost=lost):
                self.target.query_functions.delete_one({"function_id": lost})
                with patch("sys.argv", arguments), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(exit_code, migrate_xcfg_split.main())

    def testAPartialInplaceRunIsHeldToWhatItMigrated(self):
        self._migrate("query_functions", limit=4, mode="inplace")
        self.assertEqual([], self._verify("query_functions", target=self.source)["problems"])


if __name__ == "__main__":
    main()
