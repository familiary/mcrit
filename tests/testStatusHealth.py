"""GET /status/health and what it reads (#340): it reports, and it never writes."""

import copy
import datetime
import logging
import unittest
from unittest.mock import MagicMock, patch

import falcon.testing
import gridfs
import pymongo
import pytest
from bson import ObjectId

from mcrit.client.McritClient import McritClient
from mcrit.config.McritConfig import McritConfig
from mcrit.config.QueueConfig import QueueConfig
from mcrit.config.StorageConfig import StorageConfig
from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.libs.mongoqueue import MongoQueue, _utcNow
from mcrit.queue.QueueFactory import QueueFactory
from mcrit.server import application_routes
from mcrit.storage.MongoDbStorage import MongoDbStorage
from mcrit.storage.StorageFactory import StorageFactory

from .context import config as memory_config
from .context import getTestMongoServerAndPort

logging.disable(logging.CRITICAL)

STORAGE_DB = "test_status_health_mcrit"
QUEUE_DB = "test_status_health_queue"


def appFor(index):
    """The real route table and middlewares, serving ``index``."""
    with patch.object(application_routes, "create_index", return_value=index):
        return falcon.testing.TestClient(application_routes.get_app())


class StatusHealthMemoryTest(unittest.TestCase):
    """Memory storage and the local queue: what applies is reported, the rest is null."""

    def setUp(self):
        self.index = MinHashIndex(copy.deepcopy(memory_config))
        self.client = appFor(self.index)

    def testTheResponseShape(self):
        response = self.client.simulate_get("/status/health")
        self.assertEqual(200, response.status_code)
        self.assertEqual("successful", response.json["status"])
        health = response.json["data"]
        self.assertEqual({"versions", "workers", "indexes", "sizes", "queue", "orphans"}, set(health))
        self.assertEqual(McritConfig.VERSION, health["versions"]["mcrit"])
        self.assertEqual("memory", health["versions"]["storage_type"])
        self.assertEqual("fake", health["versions"]["queue_type"])
        self.assertIsNone(health["versions"]["mongodb"])
        self.assertTrue(health["versions"]["smda"])
        # no workers to register, no indexes and collections to check: not applicable, not faked
        self.assertIsNone(health["workers"])
        self.assertIsNone(health["indexes"])
        self.assertEqual({"storage": None, "queue": None}, health["sizes"])
        self.assertEqual({"num_queued": 0, "oldest_queued": None, "failures": {}}, health["queue"])
        # only on request
        self.assertIsNone(health["orphans"])

    def testOrphansOnlyOnRequest(self):
        self.index._storage._sample_binaries["0" * 64] = (b"MZ", {12345})
        with patch.object(self.index.queue, "delete_orphaned_files", wraps=self.index.queue.delete_orphaned_files) as sweep:
            self.assertIsNone(self.client.simulate_get("/status/health", query_string="with_orphans=0").json["data"]["orphans"])
            sweep.assert_not_called()
            orphans = self.client.simulate_get("/status/health", query_string="with_orphans=1").json["data"]["orphans"]
            sweep.assert_called_once_with(dry_run=True)
        self.assertEqual({"dry_run": True, "binaries": 1, "stale_sample_ids": 0, "chunk_files": 0}, orphans["sample_binaries"])
        self.assertEqual({"dry_run": True, "results": 0, "file_params": 0, "chunk_files": 0}, orphans["queue_files"])
        # counted, not swept
        self.assertIn("0" * 64, self.index._storage._sample_binaries)

    def testTheLocalQueuesWaitingAndFailedJobs(self):
        now = datetime.datetime(2026, 12, 20, 12, 0, 0)
        queue = self.index.queue

        def job(job_id, method, created_at, started_at=None, attempts_left=1, locked_by=None):
            queue._jobs[job_id] = {
                "_id": job_id,
                "payload": {"method": method},
                "created_at": created_at,
                "started_at": started_at,
                "attempts_left": attempts_left,
                "locked_by": locked_by,
                "finished_at": None,
                "terminated": None,
            }

        job("a", "addBinarySample", now - datetime.timedelta(hours=2))
        job("b", "addBinarySample", now - datetime.timedelta(hours=1))
        job("c", "getMatchesForSample", now - datetime.timedelta(hours=3), now - datetime.timedelta(hours=1), attempts_left=0)
        job("d", "getMatchesForSample", now - datetime.timedelta(hours=40), now - datetime.timedelta(hours=30), attempts_left=0)
        health = queue.getHealth(now=now)
        self.assertEqual(2, health["jobs"]["num_queued"])
        self.assertEqual({"job_id": "a", "method": "addBinarySample", "created_at": "2026-12-20T10:00:00", "age_seconds": 7200.0}, health["jobs"]["oldest_queued"])
        self.assertEqual({"getMatchesForSample": {"num_failed": 2, "num_failed_last_24h": 1, "newest_failure_started_at": "2026-12-20T11:00:00"}}, health["jobs"]["failures"])

    def testItWritesNothingAndSchedulesNothing(self):
        # getStorage() runs the cleanup callback, which may schedule a job; the other routes log an event
        with (
            patch.object(self.index, "getStorage", wraps=self.index.getStorage) as get_storage,
            patch.object(self.index._storage, "dbLogEvent") as log_event,
            patch.object(self.index.queue, "put") as put,
        ):
            self.assertEqual(200, self.client.simulate_get("/status/health", query_string="with_orphans=1").status_code)
        get_storage.assert_not_called()
        log_event.assert_not_called()
        put.assert_not_called()

    def testItIsAuthenticatedAsStatusIs(self):
        with patch.object(McritConfig, "AUTH_TOKEN", "secret"):
            client = appFor(self.index)
            for path in ("/status", "/status/health"):
                with self.subTest(path=path):
                    self.assertEqual(401, client.simulate_get(path).status_code)
                    self.assertEqual(401, client.simulate_get(path, headers={"apitoken": "wrong"}).status_code)
                    self.assertEqual(200, client.simulate_get(path, headers={"apitoken": "secret"}).status_code)

    def testTheClientAsksForTheRoute(self):
        client = McritClient("http://mcrit.test:8000", timeout=(3, 7))
        response = MagicMock(status_code=200)
        response.json.return_value = {"status": "successful", "data": {"versions": {}}}
        with patch.object(client._session, "get", return_value=response) as get:
            self.assertEqual({"versions": {}}, client.getHealth())
            get.assert_called_with("http://mcrit.test:8000/status/health", headers=client.headers, timeout=(3, 7))
            client.getHealth(with_orphans=True)
            get.assert_called_with("http://mcrit.test:8000/status/health?with_orphans=1", headers=client.headers, timeout=(3, 7))
            client.raw = True
            self.assertIs(response, client.getHealth())


def mongoConfig():
    """The test contexts' config on the test MongoDB, with test databases for storage and queue."""
    server, port = getTestMongoServerAndPort()
    config = copy.deepcopy(memory_config)
    config.STORAGE_CONFIG = StorageConfig(STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MONGODB, STORAGE_SERVER=server, STORAGE_PORT=port, STORAGE_MONGODB_DBNAME=STORAGE_DB)
    config.QUEUE_CONFIG = QueueConfig(QUEUE_METHOD=QueueFactory.QUEUE_METHOD_MONGODB, QUEUE_SERVER=server, QUEUE_PORT=port, QUEUE_MONGODB_DBNAME=QUEUE_DB)
    return config


def legacyIndexes(db, num_bands):
    """The create_index calls of _ensureIndexAndUnknownFamily before its list of indexes was made declarative (#340),
    with the indexes its unique builders create on a database without duplicates."""
    db["samples"].create_index("sample_id")
    db["samples"].create_index("sha256", unique=True)
    db["samples"].create_index("family_id")
    db["samples"].create_index("minhash_smda_version")
    db["samples"].create_index([("architecture", 1), ("picblockhash_version", 1)])
    db["samples"].create_index([("architecture", 1), ("minhash_shingler_revision", 1)])
    db["samples"].create_index([("pichash_smda_version", 1), ("smda_version", 1)])
    db["samples"].create_index("smda_version")
    db["samples"].create_index("minhash_pending.smda_version", sparse=True)
    db["samples"].create_index("pichash_unrehashable_smda_version", sparse=True)
    db["families"].create_index("family_id")
    db["families"].create_index("family_name", unique=True)
    db["functions"].create_index("function_id")
    db["functions"].create_index("sample_id")
    db["functions"].create_index("family_id")
    db["functions"].create_index("function_name")
    db["functions"].create_index("_pichash")
    db["functions"].create_index("_picblockhashes.hash")
    for field in ("family_name", "num_samples", "num_library_samples", "num_functions"):
        db["families"].create_index([(field, 1), ("family_id", 1)])
    for field in ("family_id", "family", "filename", "version", "bitness", "sha256", "statistics.num_functions"):
        db["samples"].create_index([(field, 1), ("sample_id", 1)])
    for field in ("family_id", "sample_id", "function_name", "offset", "num_instructions", "num_blocks", "_pichash"):
        db["functions"].create_index([(field, 1), ("function_id", 1)])
    db["pichash_counts"].create_index([("_pichash", 1), ("df", 1)])
    db["function_ranges"].create_index("sample_id")
    db["function_ranges"].create_index("first_function_id")
    db["query_samples"].create_index("sample_id")
    db["query_samples"].create_index("sha256")
    db["query_functions"].create_index("function_id")
    db["query_functions"].create_index("sample_id")
    for collection in ("smda_extras", "query_smda_extras"):
        db[collection].create_index([("sample_id", 1), ("chunk", 1)], unique=True)
    db["sample_binaries.files"].create_index("metadata.sha256", unique=True, partialFilterExpression={"metadata.sha256": {"$type": "string"}})
    db["sample_binaries.files"].create_index("metadata.sample_ids")
    db["matches"].create_index("match_id")
    db["candidates"].create_index("function_id")
    db["counters"].create_index("name", unique=True)
    db["logs"].create_index("username")
    for band_id in range(num_bands):
        db["band_%d" % band_id].create_index("band_hash")
        db["band_%d" % band_id].create_index([("band_hash", 1), ("df", 1)])
        db["band_%d" % band_id].create_index([("band_hash", 1), ("bucket", 1)])


def indexesOf(db):
    """Every index but _id's, per collection, as MongoDB describes it."""
    indexes = {}
    for name in db.list_collection_names():
        information = {index: spec for index, spec in db[name].index_information().items() if index != "_id_"}
        if information:
            indexes[name] = information
    return indexes


def snapshot(mongo):
    """What a write to either test database would change: contents, collections, indexes."""
    state = {"databases": sorted(name for name in mongo.list_database_names() if name in (STORAGE_DB, QUEUE_DB))}
    for name in state["databases"]:
        db = mongo[name]
        state[name] = {"hash": db.command("dbHash")["md5"], "collections": sorted(db.list_collection_names()), "indexes": indexesOf(db)}
    return state


@pytest.mark.mongo
class StatusHealthMongoTest(unittest.TestCase):
    def setUp(self):
        self.config = mongoConfig()
        server, port = getTestMongoServerAndPort()
        self.mongo = pymongo.MongoClient(server, int(port))
        for name in (STORAGE_DB, QUEUE_DB):
            self.mongo.drop_database(name)
            self.addCleanup(self.mongo.drop_database, name)
        # the database as a server that has run would leave it
        self.storage = MongoDbStorage(self.config)
        self.storage._getDb()
        self.queue = MongoQueue(self.config.QUEUE_CONFIG, "index", timeout=300)
        self.queue._getCollection()
        self.db = self.mongo[STORAGE_DB]
        self.queue_db = self.mongo[QUEUE_DB]

    def coldIndex(self):
        """A MinHashIndex as a freshly started server holds it: storage and queue not used yet."""
        index = MinHashIndex(self.config)
        self.assertIsNone(index._storage._database)
        self.assertIsNone(index.queue.collection)
        return index

    def testTheDeclarativeIndexesAreTheOnesCreatedBefore(self):
        legacy = self.mongo["test_status_health_legacy"]
        self.addCleanup(self.mongo.drop_database, legacy.name)
        legacyIndexes(legacy, self.config.STORAGE_CONFIG.STORAGE_NUM_BANDS)
        self.assertEqual(indexesOf(legacy), indexesOf(self.db))
        self.assertEqual(len(self.storage._expectedIndexes()), sum(len(indexes) for indexes in indexesOf(legacy).values()))

    def testTheMongoDbVersion(self):
        health = self.coldIndex().getHealth()
        self.assertEqual(self.mongo.server_info()["version"], health["versions"]["mongodb"])
        self.assertEqual("mongodb", health["versions"]["storage_type"])

    def testMissingIndexesAreReportedAndNotRecreated(self):
        self.assertEqual([], self.coldIndex().getHealth()["indexes"]["missing"])
        self.db["samples"].drop_index("smda_version_1")
        self.db["band_1"].drop_index("band_hash_1_bucket_1")
        indexes = self.coldIndex().getHealth()["indexes"]
        self.assertEqual(["samples.smda_version_1", "band_1.band_hash_1_bucket_1"], indexes["missing"])
        self.assertEqual(["smda_version_1"], indexes["collections"]["samples"]["missing"])
        self.assertIn("sample_id_1", indexes["collections"]["samples"]["expected"])
        self.assertNotIn("smda_version_1", indexes["collections"]["samples"]["present"])
        self.assertNotIn("smda_version_1", self.db["samples"].index_information())
        # a collection dropped whole has none of its indexes
        self.db.drop_collection("candidates")
        self.assertIn("candidates.function_id_1", self.coldIndex().getHealth()["indexes"]["missing"])
        # an index with the expected keys counts, as the unique ones fall back to plain ones
        self.db["families"].drop_index("family_name_1")
        self.db["families"].create_index("family_name")
        self.assertNotIn("families.family_name_1", self.coldIndex().getHealth()["indexes"]["missing"])

    def testWorkerLivenessByTheQueuesOwnRule(self):
        now = _utcNow()
        local_now = now + (datetime.datetime.now() - _utcNow())
        workers = {
            "name": "workers",
            "workers": ["live", "dead", "older-release", "no-heartbeat"],
            "heartbeats_utc": {"live": now - datetime.timedelta(seconds=10), "dead": now - datetime.timedelta(hours=2)},
            "heartbeats": {"live": local_now, "dead": local_now - datetime.timedelta(hours=2), "older-release": local_now - datetime.timedelta(seconds=20)},
        }
        self.queue_db["queue_counters"].replace_one({"name": "workers"}, workers, upsert=True)
        stored = self.queue_db["queue_counters"].find_one({"name": "workers"}, {"_id": 0})
        index = self.coldIndex()
        health = index.queue.getHealth(now=now)["workers"]
        by_id = {worker["worker_id"]: worker for worker in health["registered"]}
        self.assertEqual(["live", "dead", "older-release", "no-heartbeat"], list(by_id))
        self.assertEqual({"live": True, "dead": False, "older-release": True, "no-heartbeat": True}, {worker_id: worker["live"] for worker_id, worker in by_id.items()})
        self.assertEqual(7200.0, by_id["dead"]["age_seconds"])
        self.assertEqual((now - datetime.timedelta(hours=2)).isoformat(timespec="seconds"), by_id["dead"]["last_heartbeat_utc"])
        self.assertAlmostEqual(20.0, by_id["older-release"]["age_seconds"], delta=1)
        self.assertIsNone(by_id["no-heartbeat"]["last_heartbeat_utc"])
        self.assertEqual((300, 3, 1), (health["timeout_seconds"], health["num_live"], health["num_dead"]))
        # the worker without a heartbeat is not stamped, as _live_worker_ids() would
        self.assertEqual(stored, self.queue_db["queue_counters"].find_one({"name": "workers"}, {"_id": 0}))
        # and that method agrees on who is live
        self.assertEqual({"live", "older-release", "no-heartbeat"}, self.queue._live_worker_ids(now=now))

    def testSizesQueueAndFailures(self):
        self.queue.put({"method": "addBinarySample", "params": "{}", "file_params": "{}"})
        now = datetime.datetime.now()
        failed = {"locked_by": None, "locked_at": None, "finished_at": None, "attempts_left": 0, "terminated": False, "created_at": now - datetime.timedelta(hours=40)}
        self.queue_db["queue"].insert_many(
            [
                {**failed, "payload": {"method": "getMatchesForSample"}, "started_at": now - datetime.timedelta(hours=1)},
                {**failed, "payload": {"method": "getMatchesForSample"}, "started_at": now - datetime.timedelta(hours=2)},
                {**failed, "payload": {"method": "getMatchesForSample"}, "started_at": now - datetime.timedelta(hours=30)},
            ]
        )
        health = self.coldIndex().getHealth()
        self.assertEqual(1, health["queue"]["num_queued"])
        self.assertEqual("addBinarySample", health["queue"]["oldest_queued"]["method"])
        self.assertGreaterEqual(health["queue"]["oldest_queued"]["age_seconds"], 0)
        failures = health["queue"]["failures"]["getMatchesForSample"]
        self.assertEqual((3, 2), (failures["num_failed"], failures["num_failed_last_24h"]))
        self.assertEqual((now - datetime.timedelta(hours=1)).isoformat(timespec="seconds"), failures["newest_failure_started_at"])
        storage_sizes = health["sizes"]["storage"]
        self.assertGreater(storage_sizes["database"]["storage_size"], 0)
        self.assertEqual(1, storage_sizes["collections"]["families"]["count"])
        self.assertGreater(storage_sizes["collections"]["families"]["data_size"], 0)
        self.assertEqual(4, health["sizes"]["queue"]["collections"]["queue"]["count"])
        # no file was ever stored in the queue's GridFS
        self.assertIsNone(health["sizes"]["queue"]["collections"]["fs.chunks"])

    def testOrphanCounts(self):
        gridfs.GridFS(self.queue_db).put(b"a result", metadata={"result": True, "job": ObjectId()})
        gridfs.GridFS(self.db, collection="sample_binaries").put(b"MZ", metadata={"sha256": "0" * 64, "sample_ids": [12345]})
        index = self.coldIndex()
        self.assertIsNone(index.getHealth()["orphans"])
        orphans = index.getHealth(with_orphans=True)["orphans"]
        self.assertEqual({"dry_run": True, "results": 1, "file_params": 0, "chunk_files": 0}, orphans["queue_files"])
        self.assertEqual({"dry_run": True, "binaries": 1, "stale_sample_ids": 0, "chunk_files": 0}, orphans["sample_binaries"])
        self.assertEqual(1, self.queue_db["fs.files"].count_documents({}))
        self.assertEqual(1, self.db["sample_binaries.files"].count_documents({}))

    def testTheEndpointWritesNothing(self):
        # something of everything it reads: a worker, queued and failed jobs, orphans, a missing index
        self.queue_db["queue_counters"].update_one(
            {"name": "workers"}, {"$set": {"workers": ["no-heartbeat", "dead"], "heartbeats_utc": {"dead": _utcNow() - datetime.timedelta(hours=1)}}}, upsert=True
        )
        self.queue.put({"method": "addBinarySample", "params": "{}", "file_params": "{}"})
        self.queue_db["queue"].insert_one(
            {"payload": {"method": "x"}, "locked_by": None, "finished_at": None, "attempts_left": 0, "terminated": False, "started_at": datetime.datetime.now()}
        )
        gridfs.GridFS(self.queue_db).put(b"a result", metadata={"result": True, "job": ObjectId()})
        gridfs.GridFS(self.db, collection="sample_binaries").put(b"MZ", metadata={"sha256": "0" * 64, "sample_ids": [12345]})
        self.db["samples"].drop_index("smda_version_1")
        before = snapshot(self.mongo)
        index = self.coldIndex()
        client = appFor(index)
        for query in ("", "with_orphans=1"):
            response = client.simulate_get("/status/health", query_string=query)
            self.assertEqual(200, response.status_code)
        self.assertEqual(["samples.smda_version_1"], response.json["data"]["indexes"]["missing"])
        self.assertEqual(before, snapshot(self.mongo))
        # neither the storage nor the queue went through its first-use setup
        self.assertIsNone(index._storage._database)
        self.assertIsNone(index.queue.collection)

    def testTheDryRunSweepsWriteNothingOnAStorageAndQueueNotUsedBefore(self):
        gridfs.GridFS(self.queue_db).put(b"a result", metadata={"result": True, "job": ObjectId()})
        gridfs.GridFS(self.db, collection="sample_binaries").put(b"MZ", metadata={"sha256": "0" * 64, "sample_ids": [12345]})
        self.db["samples"].drop_index("smda_version_1")
        before = snapshot(self.mongo)
        index = self.coldIndex()
        self.assertEqual(1, index._storage.deleteOrphanedSampleBinaries(dry_run=True)["binaries"])
        self.assertEqual(1, index.queue.delete_orphaned_files(dry_run=True)["results"])
        self.assertEqual(before, snapshot(self.mongo))
        # the sweeps that delete still set up their connection, and delete
        self.assertEqual(1, index._storage.deleteOrphanedSampleBinaries()["binaries"])
        self.assertEqual(1, index.queue.delete_orphaned_files()["results"])
        self.assertEqual(0, self.queue_db["fs.files"].count_documents({}))
        self.assertEqual(0, self.db["sample_binaries.files"].count_documents({}))


if __name__ == "__main__":
    unittest.main()
