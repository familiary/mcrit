#   Copyright 2012 Kapil Thangavelu
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.


import json
import logging
import re
import threading
import time
import traceback
from datetime import UTC, datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

import gridfs
import pymongo
import pymongo.errors
from bson.errors import InvalidId
from bson.objectid import ObjectId
from bson.regex import Regex
from pymongo import MongoClient, ReturnDocument, UpdateOne

LOGGER = logging.getLogger(__name__)

DEFAULT_INSERT: Dict[str, Any] = {
    "locked_by": None,
    "locked_at": None,
    "last_error": None,
    "finished_at": None,
    "created_at": None,
    "started_at": None,
    "terminated": False,
    "required_by": [],
    "number": None,
    "result": None,
    "notify_done": False,
}


# added to track incremental job numbers via MCRIT storage (apart from OIDs)
def _useCounter(database, name: str) -> int:
    result = database.counters.find_one_and_update(filter={"name": name}, update={"$inc": {"value": 1}}, upsert=True)
    if result is None:
        return 0
    return result["value"]


def _utcNow() -> datetime:
    """Naive UTC, as pymongo hands datetimes back: comparable across hosts, time zones and DST changes."""
    return datetime.now(UTC).replace(tzinfo=None)


def _unlockSpendingAnAttempt(**fields) -> List[Dict[str, Any]]:
    """The update that unlocks a job and charges it the attempt it lost, never below 0.

    A job already out of attempts stays at 0 rather than going negative, which made it count as
    queued forever (familiary/mcrit#181). An update pipeline, so that the charge and the unlock stay
    one write; the other fields are set as literals."""
    values = {"locked_by": None, "locked_at": None, **fields}
    stage: Dict[str, Any] = {key: {"$literal": value} for key, value in values.items()}
    stage["attempts_left"] = {"$max": [0, {"$subtract": ["$attempts_left", 1]}]}
    return [{"$set": stage}]


def _heartbeatFields(consumer_id: str) -> Dict[str, datetime]:
    # heartbeats_utc is what liveness is judged by; heartbeats keeps the local time that workers of
    # older releases write and read, so a queue shared during a rolling upgrade judges both alike
    return {f"heartbeats.{consumer_id}": datetime.now(), f"heartbeats_utc.{consumer_id}": _utcNow()}


def _isoformat(value) -> Optional[str]:
    return value.isoformat(timespec="seconds") if isinstance(value, datetime) else None


def _jobAge(document, local_now: datetime) -> Dict[str, Any]:
    created_at = document.get("created_at")
    return {
        "job_id": str(document["_id"]),
        "method": (document.get("payload") or {}).get("method"),
        "created_at": _isoformat(created_at),
        "age_seconds": round((local_now - created_at).total_seconds(), 1) if isinstance(created_at, datetime) else None,
    }


def collectionSizes(database, names: List[str]) -> Dict[str, Optional[Dict[str, Any]]]:
    """Per collection, its document count and data, storage and index size in bytes (None for one that does not exist).

    $collStats only reads; on a sharded collection it answers per shard, which are added up.
    """
    existing = set(database.list_collection_names())
    sizes: Dict[str, Optional[Dict[str, Any]]] = {}
    for name in names:
        if name not in existing:
            sizes[name] = None
            continue
        totals = {"count": 0, "data_size": 0, "storage_size": 0, "index_size": 0}
        for shard in database[name].aggregate([{"$collStats": {"storageStats": {}}}]):
            stats = shard.get("storageStats") or {}
            for key, field in (("count", "count"), ("data_size", "size"), ("storage_size", "storageSize"), ("index_size", "totalIndexSize")):
                totals[key] += int(stats.get(field) or 0)
        sizes[name] = totals
    return sizes


class MongoQueue:
    """A queue class"""

    # most jobs one clean() deletes, at one round trip each
    CLEAN_MAX_JOBS = 1000

    def __init__(self, queue_config, consumer_id, timeout=300, max_attempts=3):
        """ """
        self.queue_config = queue_config
        self.collection = None
        # see _readCollection()
        self._read_collection = None
        self.queue_counters = None
        self.queue_counters_initialized = False
        self.consumer_id = consumer_id
        self.timeout = timeout
        self.max_attempts = max_attempts
        self._default_insert = dict(DEFAULT_INSERT)
        self._default_insert["attempts_left"] = max_attempts
        self.fs = None
        self.fs_files = None
        # age in seconds after which clean() deletes a finished job of a transient method; 0 deletes
        # nothing. Both are set by QueueFactory (QUEUE_TRANSIENT_JOB_RETENTION_SECONDS and
        # mcrit.queue.retention), so that this module stays free of mcrit imports.
        self.retention_seconds: float = 0
        self.transient_methods: frozenset = frozenset()
        # overridden by QueueFactory from QUEUE_CLEAN_INTERVAL
        self.clean_interval: float = queue_config.QUEUE_CLEAN_INTERVAL
        # worker liveness (#150): a worker refreshes its heartbeat while polling, and a
        # registered worker whose heartbeat is older than the timeout counts as dead, so
        # the jobs it holds can be reclaimed. Both are throttled off the poll loop.
        self.heartbeat_interval: float = max(1.0, self.timeout / 3)
        self._last_heartbeat: float = 0.0
        # the heartbeat has to keep going while a job runs, and jobs run synchronously in the
        # poll loop (a job longer than the timeout would otherwise look dead and be reclaimed):
        # a daemon thread refreshes it from registration to unregistration
        self._heartbeat_stop: Optional[threading.Event] = None
        self._heartbeat_thread: Optional[threading.Thread] = None
        self._last_reclaim: float = 0.0

    def _getCollection(self):
        # because of gunicorn and forking workers, we want to delay creation of MongoClient until actual usage and avoid it within __init__()
        if self.collection is None:
            db = MongoClient(self._mongoUri(), connect=False)
            self.collection = db[self.queue_config.QUEUE_MONGODB_DBNAME][self.queue_config.QUEUE_MONGODB_COLLECTION_NAME]
            self.fs = gridfs.GridFS(self.collection.database)
            self.fs_files = self.collection.database["fs.files"]
            self.queue_counters = db[self.queue_config.QUEUE_MONGODB_DBNAME][self.queue_config.QUEUE_MONGODB_COLLECTION_NAME + "_counters"]
            self.queue_counters_initialized = self.queue_counters.find_one({"last_updated": {"$ne": None}})
            if not self.queue_counters_initialized:
                self.refreshCounters()
            self.registerWorker()
            self._ensure_indices()
        return self.collection

    def _mongoUri(self):
        userpw_url = (
            f"{self.queue_config.QUEUE_MONGODB_USERNAME}:{self.queue_config.QUEUE_MONGODB_PASSWORD}@"
            if self.queue_config.QUEUE_MONGODB_USERNAME
            and len(self.queue_config.QUEUE_MONGODB_USERNAME) > 0
            and self.queue_config.QUEUE_MONGODB_PASSWORD
            and len(self.queue_config.QUEUE_MONGODB_PASSWORD) > 0
            else ""
        )
        port_url = f":{self.queue_config.QUEUE_PORT}" if self.queue_config.QUEUE_PORT else ""
        flags_url = f"?{self.queue_config.QUEUE_MONGODB_FLAGS}" if self.queue_config.QUEUE_MONGODB_FLAGS and len(self.queue_config.QUEUE_MONGODB_FLAGS) > 0 else ""
        return f"mongodb://{userpw_url}{self.queue_config.QUEUE_SERVER}{port_url}/{self.queue_config.QUEUE_MONGODB_DBNAME}{flags_url}"

    def _readCollection(self):
        """The jobs collection, for a reader that must not write (getHealth, a dry run of delete_orphaned_files).

        _getCollection() refreshes the counters, registers this consumer, releases the jobs of dead
        workers and creates the indexes on first use, so a server whose first request is a health
        check would write. Once _getCollection() has run, this is its collection; before, it is one
        of a client of its own, which only connects.
        """
        if self.collection is not None:
            return self.collection
        if self._read_collection is None:
            client = MongoClient(self._mongoUri(), connect=False)
            self._read_collection = client[self.queue_config.QUEUE_MONGODB_DBNAME][self.queue_config.QUEUE_MONGODB_COLLECTION_NAME]
        return self._read_collection

    def _getFs(self):
        if self.fs is None:
            collection = self._getCollection()
            self.fs = gridfs.GridFS(collection.database)
            self.fs_files = collection.database["fs.files"]
        return self.fs

    def _getFsFiles(self):
        if self.fs_files is None:
            collection = self._getCollection()
            self.fs = gridfs.GridFS(collection.database)
            self.fs_files = collection.database["fs.files"]
        return self.fs_files

    def _getQueueCounters(self):
        self._getCollection()
        assert self.queue_counters is not None
        return self.queue_counters

    def _ensure_indices(self):
        # should only be called, after self.collection has been initiated
        collection = self.collection
        assert collection is not None
        collection.create_index("payload.method")
        collection.create_index("payload.descriptor")
        # serves the polling query in next() and _jobs_to_do(): equality on locked_by/finished_at, then the sort keys
        collection.create_index(
            [
                ("locked_by", pymongo.ASCENDING),
                ("finished_at", pymongo.ASCENDING),
                ("priority", pymongo.DESCENDING),
                ("created_at", pymongo.ASCENDING),
            ]
        )
        # serves the method filter and the oldest-first range scan of clean()
        collection.create_index([("payload.method", pymongo.ASCENDING), ("finished_at", pymongo.ASCENDING)])
        self._getFsFiles().create_index("metadata.sha256")

    def _identifyJobState(self, doc):
        # started_at and not finished_at or terminated -> in_progress
        if doc["started_at"] and doc["locked_by"] and not (doc["finished_at"] or doc["terminated"]):
            return "in_progress"
        # attempts_left <= 0 and not finished_at and not terminated -> failed; below 0 only on
        # jobs a release charged once too often before it stopped at 0 (familiary/mcrit#181)
        elif doc["attempts_left"] <= 0 and not doc["finished_at"] and not doc["terminated"]:
            return "failed"
        # not finished_at, not locked_by -> queued
        elif not doc["finished_at"] and not doc["locked_by"] and not doc["terminated"]:
            return "queued"
        # finished_at and not terminated -> finished
        elif doc["finished_at"] and not doc["terminated"]:
            return "finished"
        # terminated -> terminated
        elif doc["terminated"]:
            return "terminated"
        return "unknown"

    def getQueueStatistics(self, refresh=False):
        self._getCollection()
        if refresh:
            self.refreshCounters()
        statistics = {}
        for doc in self._getQueueCounters().find({}, {"_id": 0}):
            if "name" in doc and doc["name"] != "workers":
                name = doc.pop("name")
                statistics[name] = doc
        return statistics

    def refreshCounters(self):
        """Recount the jobs per method and state. Counters are best-effort: a job put, taken or
        deleted while the collection is being scanned may be counted in its old state."""
        aggregated = {}
        # the names before the scan: a method whose first job arrives during it keeps its count
        # instead of being zeroed for having had no jobs when the scan went past
        counted_methods = [document["name"] for document in self._getQueueCounters().find({"name": {"$type": "string", "$ne": "workers"}}, {"name": 1})]
        for doc in self._getCollection().find():
            method = doc["payload"]["method"]
            if method not in aggregated:
                aggregated[method] = {"queued": 0, "failed": 0, "in_progress": 0, "finished": 0, "terminated": 0}
            state = self._identifyJobState(doc)
            aggregated[method][state] += 1

        # a method with no jobs left is counted as zero, not left at whatever it was counted at before
        for name in counted_methods:
            aggregated.setdefault(name, {"queued": 0, "failed": 0, "in_progress": 0, "finished": 0, "terminated": 0})
        operations = [UpdateOne({"name": key}, {"$set": counters}, upsert=True) for key, counters in aggregated.items()]
        operations.append(UpdateOne({"last_updated": {"$ne": None}}, {"$set": {"last_updated": datetime.now()}}, upsert=True))
        if operations:
            self._getQueueCounters().bulk_write(operations)

    def updateQueueCounter(self, method, state, value):
        self.updateQueueCounters([(method, state, value)])
        return

    def updateQueueCounters(self, updates):
        self._getCollection()
        operations = []
        # Aggregate increments by method to minimize operations per document
        aggregated_incs = {}
        for method, state, value in updates:
            if method not in aggregated_incs:
                aggregated_incs[method] = {}
            aggregated_incs[method][state] = aggregated_incs[method].get(state, 0) + value

        for method, states in aggregated_incs.items():
            operations.append(UpdateOne({"name": method}, {"$inc": states}, upsert=True))
            for state, total_value in states.items():
                if total_value < 0:
                    operations.append(UpdateOne({"name": method, state: {"$lt": 0}}, {"$set": {state: 0}}))

        if not operations:
            return

        operations.append(UpdateOne({"last_updated": {"$ne": None}}, {"$set": {"last_updated": datetime.now()}}, upsert=True))
        self._getQueueCounters().bulk_write(operations)

    def registerWorker(self):
        if self.consumer_id != "index":
            self._getQueueCounters().find_one_and_update(
                {"name": "workers"},
                {"$addToSet": {"workers": self.consumer_id}, "$set": _heartbeatFields(self.consumer_id)},
                upsert=True,
            )
            self._last_heartbeat = time.monotonic()
            self._startHeartbeatThread()
        self.release_orphaned_jobs()

    def _startHeartbeatThread(self):
        if self._heartbeat_thread is not None and self._heartbeat_thread.is_alive():
            return
        self._heartbeat_stop = threading.Event()
        self._heartbeat_thread = threading.Thread(target=self._heartbeatLoop, name=f"heartbeat-{self.consumer_id}", daemon=True)
        self._heartbeat_thread.start()

    def _heartbeatLoop(self):
        stop = self._heartbeat_stop
        assert stop is not None
        while not stop.wait(self.heartbeat_interval):
            try:
                self.heartbeat(force=True)
            except Exception:
                LOGGER.warning("Heartbeat of %s could not be written.", self.consumer_id, exc_info=True)

    def _stopHeartbeatThread(self):
        if self._heartbeat_stop is not None:
            self._heartbeat_stop.set()
        if self._heartbeat_thread is not None:
            self._heartbeat_thread.join(timeout=self.heartbeat_interval + 1)
        self._heartbeat_thread = None

    def unregisterWorker(self):
        self._stopHeartbeatThread()
        if self.queue_counters is not None:
            self._getQueueCounters().find_one_and_update(
                {"name": "workers"},
                {"$pull": {"workers": self.consumer_id}, "$unset": {f"heartbeats.{self.consumer_id}": "", f"heartbeats_utc.{self.consumer_id}": ""}},
                upsert=True,
            )

    def heartbeat(self, force=False):
        """Record that this worker is alive. Throttled to heartbeat_interval unless forced."""
        if self.consumer_id == "index":
            return
        if not force and time.monotonic() - self._last_heartbeat < self.heartbeat_interval:
            return
        # re-adds the registration as well: a worker judged dead by mistake (paused, a stalled
        # database connection) lost its current job to a reclaim, but must serve the next ones
        self._getQueueCounters().find_one_and_update({"name": "workers"}, {"$addToSet": {"workers": self.consumer_id}, "$set": _heartbeatFields(self.consumer_id)}, upsert=True)
        self._last_heartbeat = time.monotonic()

    def _live_worker_ids(self, now=None):
        """The registered workers whose heartbeat is younger than the timeout.

        A registered worker without any heartbeat is either a process from before heartbeats
        existed (a rolling upgrade: it may well be busy with a job) or one that died before
        writing its first one. It is given the benefit of the doubt once: a heartbeat is
        stamped for it now, so it counts as alive for one timeout and is judged like every
        other worker after that. A worker killed with SIGKILL never unregisters, so
        registration alone is not liveness (#150).

        `now` is naive UTC. Heartbeats are compared in UTC, so that workers on hosts in other
        time zones, or a DST change, don't make live workers look dead; a worker of an older
        release only writes local time, which is compared with local time as before.
        """
        utc_now = now or _utcNow()
        local_now = utc_now + (datetime.now() - _utcNow())
        registration = self._getQueueCounters().find_one({"name": "workers"}, {"workers": 1, "heartbeats": 1, "heartbeats_utc": 1, "_id": 0})
        if not registration:
            return set()
        live = set()
        for worker_id, age in self._heartbeat_ages(registration, utc_now, local_now):
            if age is None:
                # only if still absent: two pollers must not keep re-stamping each other's view
                self._getQueueCounters().update_one(
                    {"name": "workers", f"heartbeats.{worker_id}": {"$exists": False}, f"heartbeats_utc.{worker_id}": {"$exists": False}},
                    {"$set": {f"heartbeats.{worker_id}": local_now, f"heartbeats_utc.{worker_id}": utc_now}},
                )
                live.add(worker_id)
                continue
            if self._heartbeat_is_fresh(age):
                live.add(worker_id)
        return live

    @staticmethod
    def _heartbeat_ages(registration, utc_now, local_now) -> List[Tuple[str, Optional[timedelta]]]:
        """Each worker the workers document registers, with the age of its heartbeat (None without one).

        Only computes: it reads and writes nothing, so that _live_worker_ids() and getHealth() judge
        workers by the same ages. A UTC heartbeat is aged in UTC, the local-time one a worker of an
        older release writes in local time.
        """
        local_heartbeats = registration.get("heartbeats") or {}
        utc_heartbeats = registration.get("heartbeats_utc") or {}
        ages: List[Tuple[str, Optional[timedelta]]] = []
        for worker_id in registration.get("workers") or []:
            if worker_id in utc_heartbeats:
                ages.append((worker_id, utc_now - utc_heartbeats[worker_id]))
            elif worker_id in local_heartbeats:
                ages.append((worker_id, local_now - local_heartbeats[worker_id]))
            else:
                ages.append((worker_id, None))
        return ages

    def _heartbeat_is_fresh(self, age: timedelta) -> bool:
        return age < timedelta(seconds=self.timeout)

    # the failed jobs no worker holds, which a worker's error and a release of a dead worker's job
    # leave all of them as; unlike _STATE_QUERIES["failed"], the (locked_by, finished_at, ...)
    # index serves it, so a large queue of finished jobs is not scanned
    _UNHELD_FAILED_QUERY = {"locked_by": None, "finished_at": None, "attempts_left": {"$lte": 0}, "terminated": False}

    def getHealth(self, with_orphans=False, now=None):
        """The workers, waiting and failing jobs and the queue's sizes, for /status/health (#340).

        Reads only, through _readCollection(): it registers, heartbeats, reclaims and indexes
        nothing. A worker is live by the rule _live_worker_ids() applies; one registered without a
        heartbeat counts as live, as that method gives it one timeout, but is not stamped here.
        The queue records no time a job failed, so a failure is dated by the start of its last
        attempt. Job times are the server's local time, as the queue stamps them; heartbeats UTC.
        With ``with_orphans``, the orphaned GridFS files as a dry run of delete_orphaned_files
        counts them, which reads every file document and groups every chunk.
        """
        collection = self._readCollection()
        utc_now = now or _utcNow()
        local_now = utc_now + (datetime.now() - _utcNow())
        registration = collection.database[collection.name + "_counters"].find_one({"name": "workers"}, {"workers": 1, "heartbeats": 1, "heartbeats_utc": 1, "_id": 0})
        workers = []
        for worker_id, age in self._heartbeat_ages(registration or {}, utc_now, local_now):
            workers.append(
                {
                    "worker_id": worker_id,
                    "last_heartbeat_utc": None if age is None else _isoformat(utc_now - age),
                    "age_seconds": None if age is None else round(age.total_seconds(), 1),
                    "live": age is None or self._heartbeat_is_fresh(age),
                }
            )
        queued = self._STATE_QUERIES["queued"]
        oldest = collection.find_one(queued, {"created_at": 1, "payload.method": 1}, sort=[("created_at", pymongo.ASCENDING)])
        last_24h = local_now - timedelta(hours=24)
        failures = {}
        grouping = {
            "_id": "$payload.method",
            "num_failed": {"$sum": 1},
            "num_last_24h": {"$sum": {"$cond": [{"$gte": ["$started_at", last_24h]}, 1, 0]}},
            "newest": {"$max": "$started_at"},
        }
        for row in collection.aggregate([{"$match": self._UNHELD_FAILED_QUERY}, {"$group": grouping}]):
            failures[str(row["_id"])] = {"num_failed": row["num_failed"], "num_failed_last_24h": row["num_last_24h"], "newest_failure_started_at": _isoformat(row["newest"])}
        return {
            "workers": {
                "timeout_seconds": self.timeout,
                "registered": workers,
                "num_live": sum(1 for worker in workers if worker["live"]),
                "num_dead": sum(1 for worker in workers if not worker["live"]),
            },
            "jobs": {
                "num_queued": collection.count_documents(queued),
                "oldest_queued": None if oldest is None else _jobAge(oldest, local_now),
                "failures": failures,
            },
            "sizes": {"collections": collectionSizes(collection.database, [collection.name, "fs.files", "fs.chunks"])},
            "orphaned_files": self.delete_orphaned_files(dry_run=True) if with_orphans else None,
        }

    def _housekeeping(self):
        """Called off the poll loop: refresh our heartbeat, reclaim what dead workers hold."""
        self.heartbeat()
        if time.monotonic() - self._last_reclaim >= self.timeout:
            self.release_orphaned_jobs()
            self._last_reclaim = time.monotonic()

    def close(self):
        """Close the in memory queue connection."""
        self._getCollection().connection.close()

    def clear(self):
        """Clear the queue, with the results and file parameters its jobs kept in GridFS."""
        self._getCollection().drop()
        self._ensure_indices()
        # this used to drop a collection named "fs", which GridFS doesn't use, and left every result
        # and query binary behind. The GridFS of a database is shared by all its queues, so this
        # removes what no job of any of them refers to any more, rather than dropping it whole
        self.delete_orphaned_files()

    def size(self):
        """Total size of the queue"""
        return self._getCollection().count_documents({"finished_at": None})

    def size_inc_finished(self):
        """Total size of the queue"""
        return self._getCollection().count_documents(filter={})

    def repair(self):
        """Clear out stale locks.

        Increments per job attempt counter.

        NOTE: this currently has no callers. Before wiring it up, be aware that the
        staleness threshold only means what it says for jobs that refresh their lock:
        `locked_at` is only bumped by Job.progressor(), and a matcher running as a single
        batch never steps its progress reporter, so a long job can look "stale" while it
        is healthily running. Reclaiming it would decrement attempts_left underneath a
        live worker. release_orphaned_jobs() tests the worker's liveness instead (#150).
        """
        self._getCollection().find_one_and_update(
            # timedelta()'s first positional argument is DAYS: the timeout, which is
            # seconds everywhere else (QUEUE_TIMEOUT, default 300), has to be named
            filter={"locked_by": {"$ne": None}, "locked_at": {"$lt": datetime.now() - timedelta(seconds=self.timeout)}},
            update=_unlockSpendingAnAttempt(),
        )

    def drop_max_attempts(self):
        """ """
        self._getCollection().find_one_and_update({"attempts_left": {"$lte": 0}}, remove=True)

    def put(self, payload, priority=0, await_jobs: List[str] = [], username=None):
        """Place a job into the queue; username records who asked for it (fkie-cad/mcritweb#37)"""
        job = dict(self._default_insert)
        job["number"] = _useCounter(self._getCollection().database, "job")
        job["created_at"] = datetime.now()
        job["priority"] = priority
        job["payload"] = payload
        job["username"] = username
        await_jobs_set = set(await_jobs)
        job["unfinished_dependencies"] = list(await_jobs_set)
        job["all_dependencies"] = list(await_jobs_set)
        insert_result = self._getCollection().insert_one(job)
        if insert_result.acknowledged:
            job_id = insert_result.inserted_id
            for child_job_id in await_jobs_set:
                self._notify_on_done(child_job_id, job_id)
            self.updateQueueCounter(payload["method"], "queued", 1)
            return job_id
        return None

    def _notify_on_done(self, notifying_job_id: str, notified_job_id: str):
        self._getCollection().find_one_and_update(filter={"_id": ObjectId(notifying_job_id)}, update={"$push": {"required_by": notified_job_id}})
        notifying_job = self._getCollection().find_one({"_id": ObjectId(notifying_job_id)})
        if notifying_job["notify_done"]:
            self._getCollection().find_one_and_update(
                filter={"_id": ObjectId(notified_job_id)},
                update={"$pull": {"unfinished_dependencies": notifying_job_id}},
            )
        #     # atomically
        #     # should handle already deleted deps gracefully
        #     remove job.id from job_to_notify.unfinished_deps

    def _notify_dependent_jobs(self, job_id: str):
        job = self._getCollection().find_one_and_update(
            filter={"_id": ObjectId(job_id)},
            update={"$set": {"notify_done": True}},
        )
        if job is None:
            # deleted meanwhile, which released its dependents already
            return
        for job_id_to_notify in job["required_by"]:
            self._getCollection().find_one_and_update(
                filter={"_id": ObjectId(job_id_to_notify)},
                update={"$pull": {"unfinished_dependencies": job_id}},
            )

    def next(self):
        self._getCollection()
        self._housekeeping()
        current_time = datetime.now()
        job = self._getCollection().find_one_and_update(
            filter={
                # locked_by is the authoritative lock; locked_at is only its heartbeat
                # timestamp. Requiring locked_at: None as well would starve any job left in
                # a half-released state by the progressor/release race (#106 analysis).
                "locked_by": None,
                "attempts_left": {"$gt": 0},
                "finished_at": None,
                "unfinished_dependencies": [],
            },
            update={"$set": {"locked_by": self.consumer_id, "locked_at": current_time, "started_at": current_time}},
            sort=[("priority", pymongo.DESCENDING), ("created_at", pymongo.ASCENDING)],
            new=1,
            # limit=1
        )
        if job:
            self.updateQueueCounters([(job["payload"]["method"], "in_progress", 1), (job["payload"]["method"], "queued", -1)])
        return self._wrap_one(job)

    def _jobs_to_do(self):
        return self._getCollection().find(
            filter={"locked_by": None, "attempts_left": {"$gt": 0}, "finished_at": None},
            sort=[("priority", pymongo.DESCENDING)],
        )

    def _jobs_in_progress(self):
        return self._getCollection().find(
            filter={
                "locked_by": {"$ne": None},
                "locked_at": {"$ne": None},
                "attempts_left": {"$gt": 0},
                "finished_at": None,
            },
            sort=[("priority", pymongo.DESCENDING)],
        )

    def _jobs_given_up(self):
        return self._getCollection().find(
            filter={"attempts_left": {"$le": 0}, "finished_at": None},
            sort=[("priority", pymongo.DESCENDING)],
        )

    def _jobs_finished(self):
        return self._getCollection().findOne(
            filter={"finished_at": {"$ne": None}},
            sort=[("priority", pymongo.DESCENDING)],
        )

    def _wrap_one(self, data):
        return data and Job(self, data) or None

    def stats(self):
        """Get statistics on the queue.

        Use sparingly requires a collection lock.
        """
        queries = []
        queries.append({"locked_by": None, "attempts_left": {"$gt": 0}})
        queries.append({"locked_by": {"$ne": None}})
        queries.append({"attempts_left": {"$lte": 0}})
        queries.append({})
        counts = [self._getCollection().count_documents(q) for q in queries]

        return dict(zip(["available", "locked", "errors", "total"], counts))

    # The states of _identifyJobState as queries, in the same order of precedence: each query
    # excludes what an earlier branch would have claimed, so a document lands in exactly one.
    _STATE_QUERIES = {
        "in_progress": {"started_at": {"$ne": None}, "locked_by": {"$ne": None}, "finished_at": None, "terminated": False},
        "failed": {"attempts_left": {"$lte": 0}, "finished_at": None, "terminated": False, "$or": [{"started_at": None}, {"locked_by": None}]},
        "queued": {"attempts_left": {"$gt": 0}, "finished_at": None, "locked_by": None, "terminated": False},
        "finished": {"finished_at": {"$ne": None}, "terminated": False},
        "terminated": {"terminated": True},
    }

    @classmethod
    def _job_query(cls, method=None, state=None, filter=None, username=None, sample_ids: Optional[List[int]] = None, job_ids: Optional[List[str]] = None) -> dict:
        """The query behind get_jobs and get_job_count, so that paging, filtering and counting
        all see the same set of documents (fkie-cad/mcritweb#57): a text filter used to be applied to a page
        after it had been cut, which answered "the matches among jobs 0-24" instead of "the
        first 25 matches", and a state used to be decided in Python per document."""
        conditions: List[dict] = []
        if sample_ids is not None:
            conditions.append(cls._sample_ids_condition(method, sample_ids))
        elif method is not None:
            conditions.append({"payload.method": method})
        if job_ids is not None:
            valid_ids = []
            for job_id in job_ids:
                try:
                    valid_ids.append(ObjectId(job_id))
                except (InvalidId, TypeError):
                    continue
            # an empty $in matches nothing, which is exactly "present but no valid id"
            conditions.append({"_id": {"$in": valid_ids}})
        if state is not None:
            # an unknown state names no job, as it never did
            conditions.append(dict(cls._STATE_QUERIES.get(state, {"_id": {"$exists": False}})))
        if filter:
            # what the job's parameters rendering is made of: the method name and the
            # serialized parameters
            pattern = re.compile(re.escape(filter), re.IGNORECASE)
            conditions.append({"$or": [{"payload.method": pattern}, {"payload.params": pattern}]})
        if username is not None:
            conditions.append({"username": username})
        if not conditions:
            return {}
        return {"$and": conditions}

    @staticmethod
    def _sample_ids_condition(method, sample_ids: List[int]) -> dict:
        """Selects the jobs of <method> whose first positional argument is one of <sample_ids>.

        It matches payload.descriptor: rearrange_params stores positional arguments under "0",
        "1", ... and keyword names sort after digits, so get_descriptor's json.dumps(sort_keys=True)
        always puts "0" right after the method name. Each id becomes two anchored regexes that are
        literal to their end, one for an argument followed by another and one for the last, so each
        bounds its own range of the payload.descriptor index; a single regex with an alternation
        gets no bounds and is tested against every key. The literal prefix pins the method, so
        payload.method is not queried as well.
        """
        selected_ids: Dict[int, None] = {}
        for sample_id in sample_ids:
            try:
                selected_ids[int(sample_id)] = None
            except (TypeError, ValueError):
                continue
        if method is None or not selected_ids:
            # no method to anchor the regexes on, or no id that parses: select nothing
            return {"_id": {"$exists": False}}
        prefix = '^\\["%s", \\{"0": ' % re.escape(method)
        return {"payload.descriptor": {"$in": [Regex("%s%d%s" % (prefix, sample_id, end)) for sample_id in selected_ids for end in (",", "\\}")]}}

    def get_jobs(
        self,
        start_index: int,
        limit: int,
        method=None,
        state=None,
        ascending=False,
        filter=None,
        username=None,
        sample_ids: Optional[List[int]] = None,
        job_ids: Optional[List[str]] = None,
    ) -> List["Job"]:
        query = self._job_query(method=method, state=state, filter=filter, username=username, sample_ids=sample_ids, job_ids=job_ids)
        cursor = self._getCollection().find(query, sort=[("_id", 1 if ascending else -1)]).skip(start_index).limit(limit)
        return [self._wrap_one(job_document) for job_document in cursor]

    def get_job_count(self, method=None, state=None, filter=None, username=None, sample_ids: Optional[List[int]] = None, job_ids: Optional[List[str]] = None) -> int:
        return self._getCollection().count_documents(self._job_query(method=method, state=state, filter=filter, username=username, sample_ids=sample_ids, job_ids=job_ids))

    def get_job(self, job_id):
        job_id = ObjectId(job_id)
        return self._wrap_one(self._getCollection().find_one({"_id": job_id}))

    def delete_job(self, job_id, with_result=True):
        # the job first, its data after: interrupted in between, this leaves files no job refers
        # to, which delete_orphaned_files reclaims - never a finished job whose result is gone,
        # which the job cache would keep handing out. One command, so that the state it is
        # uncounted from is the state it was deleted in, not one a worker has moved it out of.
        deletable_job = self._getCollection().find_one_and_delete({"_id": ObjectId(job_id)})
        if deletable_job is None:
            return 0
        self.updateQueueCounter(deletable_job["payload"]["method"], self._identifyJobState(deletable_job), -1)
        if with_result and deletable_job["result"]:
            self._getFs().delete(ObjectId(deletable_job["result"]))
        self._releaseFileParams(deletable_job)
        self._releaseDependents(deletable_job)
        return 1

    def _releaseDependents(self, job_document):
        """Let the jobs waiting on a deleted job run, as they do when it fails.

        A cross compare's combine job waits for its child jobs; one deleted before it finished never
        notified it, and the combine job stayed queued forever while its requester kept polling.
        Released, it runs, finds the child's result missing and fails like for a failed child.
        """
        if job_document.get("notify_done") or not job_document.get("required_by"):
            return
        job_id = str(job_document["_id"])
        self._getCollection().update_many({"_id": {"$in": [ObjectId(dependent) for dependent in job_document["required_by"]]}}, {"$pull": {"unfinished_dependencies": job_id}})

    def _releaseFileParams(self, job_document):
        """Unlink a job from the files it was given, and delete those no other job uses any more.

        Deleting goes through GridFS, which removes a file's chunks along with it; deleting only the
        fs.files document, as this used to, left the chunks - the whole binary - behind (#80).
        """
        job_id = str(job_document["_id"])
        file_ids = [ObjectId(file_id) for file_id in json.loads(job_document["payload"].get("file_params", "{}")).values()]
        if not file_ids:
            return
        self._getFsFiles().update_many({"_id": {"$in": file_ids}}, {"$pull": {"metadata.jobs": job_id}})
        for file_id in file_ids:
            self._retireAndDeleteFile(file_id, {"metadata.jobs": [], "metadata.tmp_lock": 0})

    def _retireAndDeleteFile(self, file_id, still_unused):
        """Delete a file parameter, unless it has been claimed again since it was found unused.

        Files are shared by sha256 and a new submission claims one by raising its tmp_lock through
        that hash. Clearing the hash in the same update that re-checks `still_unused` makes the
        file unclaimable before it is deleted, so it cannot vanish under a job just handed it.
        """
        if self._getFsFiles().find_one_and_update({"_id": file_id, **still_unused}, {"$set": {"metadata.sha256": None}}) is None:
            return False
        self._getFs().delete(file_id)
        return True

    def delete_jobs(self, method=None, created_before=None, finished_before=None, with_results=True):
        # every filter given narrows the selection; finished_before used to be dropped whenever
        # created_before was given as well, which deleted queued and running jobs with the rest
        conditions = []
        if method is not None:
            conditions.append({"payload.method": method})
        if created_before is not None:
            conditions.append({"created_at": {"$lt": created_before}})
        if finished_before is not None:
            conditions.append({"finished_at": {"$lt": finished_before}})
        combined_filter = {"$and": conditions} if len(conditions) > 1 else (conditions[0] if conditions else {})
        # the ids first, which fixes the selection; each chunk's documents are read when it is deleted
        jobs_to_be_deleted = list(self._getCollection().find(combined_filter, {"_id": 1}))
        num_deleted = 0
        # in chunks, each finished before the next starts: one $in over every id stops being a valid
        # command beyond ~800k ids, and failing then would leave jobs whose results are already gone
        for chunk in self._batched(jobs_to_be_deleted, 10000):
            # by id, not by the filter again: a job matching it that arrived since find() was not
            # counted above, and its files would not be released. The jobs go first, as in delete_job.
            chunk_ids = [job["_id"] for job in chunk]
            # read again just before deleting: the states from find() may be minutes old by now,
            # and a job a worker took meanwhile would be uncounted from the state it left
            current = list(self._getCollection().find({"_id": {"$in": chunk_ids}}))
            deleted_now = self._getCollection().delete_many({"_id": {"$in": chunk_ids}}).deleted_count
            num_deleted += deleted_now
            if deleted_now == len(current):
                self.updateQueueCounters([(job["payload"]["method"], self._identifyJobState(job), -1) for job in current])
            else:
                # someone else deleted some of them in between, and which ones is not known
                self.refreshCounters()
            for deletable_job in current:
                if with_results and deletable_job["result"]:
                    # delete result from GridFS
                    self._getFs().delete(ObjectId(deletable_job["result"]))
                # after the job is gone, so that a file shared with a job outside the selection stays
                self._releaseFileParams(deletable_job)
                self._releaseDependents(deletable_job)
        if len(jobs_to_be_deleted) != num_deleted:
            raise Exception("Number of deleted jobs was unequal to number of jobs to delete!")
        return num_deleted

    def _file_to_grid(self, binary, metadata=None):
        object_id = self._getFs().put(binary, metadata=metadata)
        return str(object_id)

    def _grid_to_file(self, grid, results_only=True):
        oid = ObjectId(grid)
        if not self._getFs().exists(oid):
            return None
        entry = self._getFs().get(oid)
        if results_only:
            metadata = entry.metadata
            if "result" not in metadata or not metadata["result"]:
                return b'"Access Not Allowed"'
        result = entry.read()
        return result

    def _dicts_to_grid(self, dicts, **kwargs):
        return self._file_to_grid(json.dumps(dicts).encode("ascii"), **kwargs)

    def _grid_to_dicts(self, grid, **kwargs):
        result = None
        grid_file = self._grid_to_file(grid, **kwargs)
        if grid_file is not None:
            result = json.loads(grid_file)
        return result

    def _delete_grid(self, grid):
        oid = ObjectId(grid)
        self._getFs().delete(oid)

    def _grid_to_meta(self, grid):
        # None for an unknown id, as _grid_to_file answers: GridFS.get raised NoFile, a 500 on /results/{id}
        entry = self._getFs().find_one({"_id": ObjectId(grid)})
        return None if entry is None else entry.metadata

    def get_cached_job_id(self, payload):
        """The job whose result a repeated request with the same descriptor should reuse.

        Two things decide that. What is eligible: a job is only worth handing out again when
        it is finished, waiting, or actually in flight on a live worker - not when a dead
        worker still holds its lock (#150), and never when it failed (no attempts left) or
        was terminated. Which of the eligible ones wins: a finished job is preferred over one
        still queued or running, and among several of the same kind the newest. Sorting by
        finished_at descending puts the finished jobs first, because a descending sort places
        null (unfinished) after every date (fkie-cad/mcritweb#47).
        """
        job = self._wrap_one(
            self._getCollection().find_one(
                {
                    "attempts_left": {"$gt": 0},
                    "payload.descriptor": payload["descriptor"],
                    "terminated": False,
                    # a result that depended on state outside its arguments (UncacheableResult)
                    "cacheable": {"$ne": False},
                    "$or": [
                        {"finished_at": {"$ne": None}},
                        {"locked_by": None},
                        {"locked_by": {"$in": sorted(self._live_worker_ids())}},
                    ],
                },
                sort=[("finished_at", pymongo.DESCENDING), ("created_at", pymongo.DESCENDING)],
            )
        )
        return job and job.job_id or None

    def getFileByHash(self, sha256, max_bytes=-1):
        file = self._getFs().find_one({"metadata.sha256": sha256})
        if file:
            return file.read(max_bytes)

    def get_file_by_hash_inc_lock(self, sha256):
        file = self._getFsFiles().find_one_and_update({"metadata.sha256": sha256}, {"$inc": {"metadata.tmp_lock": 1}})
        return file and str(file["_id"]) or None

    def add_job_id_to_file(self, job_id, file_id):
        file_id = ObjectId(file_id)
        self._getFsFiles().find_one_and_update({"_id": file_id}, {"$inc": {"metadata.tmp_lock": -1}, "$addToSet": {"metadata.jobs": job_id}})

    def claim_file(self, file_id):
        """Claim a file parameter by its id, as get_file_by_hash_inc_lock does by hash, and answer its sha256.

        None for a file that is gone or retired: _retireAndDeleteFile clears the hash in the update
        that re-checks the file is unused, so a file is either claimed here or retired, never both.
        """
        file = self._getFsFiles().find_one_and_update({"_id": ObjectId(file_id), "metadata.sha256": {"$ne": None}}, {"$inc": {"metadata.tmp_lock": 1}})
        return file and file["metadata"]["sha256"] or None

    def release_file(self, file_id):
        """Give up a claim no job was linked by. Nothing is deleted here: a file no job holds any more is left to delete_orphaned_files."""
        self._getFsFiles().update_one({"_id": ObjectId(file_id)}, {"$inc": {"metadata.tmp_lock": -1}})

    def clean(self):
        """Delete finished jobs of the transient methods older than retention_seconds, oldest first.

        At most CLEAN_MAX_JOBS per call, so that switching retention on for a large backlog does not
        hold a worker for long; the rest follows on the next interval. Failed jobs never finish and
        terminated jobs are kept for diagnosis, even where they reached finished_at.
        """
        # The worker calls clean() on startup. Reaching the collection here, even where expiry is
        # off, runs _getCollection()'s lazy setup (client, counters, indices) once, before the
        # worker's polling thread and the submitting caller can both trigger it: that setup is not
        # thread-safe.
        collection = self._getCollection()
        if self.retention_seconds <= 0:
            return
        try:
            threshold = datetime.now() - timedelta(seconds=self.retention_seconds)
        except OverflowError:
            # a retention beyond what a datetime can reach is "never expire"
            return
        query = {
            "finished_at": {"$lt": threshold},
            "payload.method": {"$in": list(self.transient_methods)},
            "terminated": {"$ne": True},
        }
        try:
            for data in collection.find(query, {"_id": 1}).sort("finished_at", 1).limit(self.CLEAN_MAX_JOBS):
                # delete_job removes the document first, then its GridFS result and file parameters.
                # If interrupted, deleteOrphanedQueueFiles can reclaim files without serving a broken cache hit.
                self.delete_job(data["_id"])
        except pymongo.errors.PyMongoError:
            # only the expiry pass is spared, so that it cannot keep a worker from starting; a setup
            # that fails in _getCollection() above still does. The next pass picks up what is left.
            LOGGER.error("Expiring finished jobs failed, deferring to the next cleanup.", exc_info=True)

    # a chunk group without its fs.files document can be a file GridFS is still writing: put()
    # stores the chunks first, so only ids older than this are taken as leftovers
    ORPHANED_CHUNKS_MIN_AGE = timedelta(hours=1)

    def delete_orphaned_files(self, dry_run=False):
        """Delete the GridFS data no job refers to any more, and answer how much of it was deleted.

        Job deletion used to remove only a file's fs.files document, which left its chunks behind,
        and delete_jobs never released the file parameters of the jobs it deleted (#80). This
        reclaims what that left: results whose job is gone, file parameters no existing job uses
        and no submission holds, and chunks whose file document is gone. With dry_run, nothing is
        deleted and the answer is what would have been.

        Files are read in batches, and only then are the jobs they name looked up: a job is
        created before it is linked to a file or given a result, so every job a file names when it
        is read is found, and a submission arriving during the sweep cannot lose its file to it.
        Jobs are looked up in every queue of the database, as they all share its GridFS. A dry run
        reads through _readCollection(), so that it writes nothing even on a queue not used before.
        """
        fs_files = self._readCollection().database["fs.files"] if dry_run else self._getFsFiles()
        # taken before anything is read: a chunk group older than this was complete before the sweep began
        chunk_cutoff = datetime.now(UTC) - self.ORPHANED_CHUNKS_MIN_AGE
        report = {"dry_run": dry_run, "results": 0, "file_params": 0, "chunk_files": 0}
        batch = []
        # batch_size: a getMore after each batch is handled, so no cursor sits idle while a large one is deleted
        for document in fs_files.find({}, {"metadata": 1}).batch_size(1000):
            batch.append(document)
            if len(batch) == 1000:
                self._deleteOrphanedFileBatch(batch, dry_run, report)
                batch = []
        self._deleteOrphanedFileBatch(batch, dry_run, report)
        fs_chunks = fs_files.database["fs.chunks"]
        # a streamed $group rather than distinct(), whose answer is one document and capped at 16 MB
        old_groups = (group["_id"] for group in fs_chunks.aggregate([{"$group": {"_id": "$files_id"}}], allowDiskUse=True, batchSize=1000))
        old_groups = (files_id for files_id in old_groups if isinstance(files_id, ObjectId) and files_id.generation_time < chunk_cutoff)
        for chunk_batch in self._batched(old_groups, 1000):
            # checked against fs.files right before deleting, not against what the scan above saw
            with_document = {document["_id"] for document in fs_files.find({"_id": {"$in": chunk_batch}}, {"_id": 1})}
            orphaned = [files_id for files_id in chunk_batch if files_id not in with_document]
            report["chunk_files"] += len(orphaned)
            if orphaned and not dry_run:
                fs_chunks.delete_many({"files_id": {"$in": orphaned}})
        return report

    def _deleteOrphanedFileBatch(self, documents, dry_run, report):
        results, file_params, referenced_job_ids = [], [], set()
        for document in documents:
            metadata = document.get("metadata") or {}
            if metadata.get("result"):
                # results name their job by ObjectId (QueueRemoteCalls), file parameters by its str
                results.append((document["_id"], str(metadata.get("job"))))
                referenced_job_ids.add(str(metadata.get("job")))
            elif metadata.get("tmp_lock") == 0 and isinstance(metadata.get("jobs"), list):
                file_params.append((document["_id"], metadata["jobs"]))
                referenced_job_ids.update(str(job_id) for job_id in metadata["jobs"])
        if not documents:
            return
        existing = self._existingJobIds(referenced_job_ids)
        orphaned_results = [file_id for file_id, job_id in results if job_id not in existing]
        orphaned_file_params = [(file_id, jobs) for file_id, jobs in file_params if not existing.intersection(str(job_id) for job_id in jobs)]
        if dry_run:
            report["results"] += len(orphaned_results)
            report["file_params"] += len(orphaned_file_params)
            return
        for file_id in orphaned_results:
            self._getFs().delete(file_id)
        report["results"] += len(orphaned_results)
        # a submission can still claim one of them until it is retired, and then it stays
        report["file_params"] += sum(self._retireAndDeleteFile(file_id, {"metadata.jobs": jobs, "metadata.tmp_lock": 0}) for file_id, jobs in orphaned_file_params)

    def _existingJobIds(self, job_ids):
        """Which of the given job ids (as str) belong to a job in any queue of this database, looked up in batches."""
        # only reads, so a dry run can call it; a sweep that deletes has set up the collection already
        collection = self._readCollection()
        database = collection.database
        collection_names = set(database.list_collection_names())
        # every queue keeps a counters collection next to its jobs, which tells them from other collections
        queues = [database[name] for name in collection_names if f"{name}_counters" in collection_names and name != collection.name]
        queues.append(collection)
        object_ids = [ObjectId(job_id) for job_id in job_ids if ObjectId.is_valid(job_id)]
        existing = set()
        for id_batch in self._batched(iter(object_ids), 1000):
            for queue in queues:
                existing.update(str(document["_id"]) for document in queue.find({"_id": {"$in": id_batch}}, {"_id": 1}))
        return existing

    @staticmethod
    def _batched(items, size):
        batch = []
        for item in items:
            batch.append(item)
            if len(batch) == size:
                yield batch
                batch = []
        if batch:
            yield batch

    def release_all_jobs(self, consumer_id=None):
        # release all jobs associated with our consumer id if they are started, locked, but not finished.
        holder = consumer_id if consumer_id else self.consumer_id
        self._release_stranded_jobs({"locked_by": holder, "started_at": {"$ne": None}, "finished_at": None})

    def _release_stranded_jobs(self, stranded) -> int:
        """Release the jobs matching the filter and return how many were released.

        Per job, like Job.error(): the attempt that was lost counts, and a job out of
        attempts fails and releases whatever waits on it instead of being requeued. The
        queue counters follow the job.
        """
        counter_updates = []
        released = 0
        for job_id in [job["_id"] for job in self._getCollection().find(stranded, {"_id": 1})]:
            job = self._getCollection().find_one_and_update(
                {"_id": job_id, **stranded},
                _unlockSpendingAnAttempt(),
                return_document=ReturnDocument.AFTER,
            )
            if job is None:
                continue
            released += 1
            method = job["payload"]["method"]
            counter_updates.append((method, "in_progress", -1))
            if job["attempts_left"] <= 0:
                self._notify_dependent_jobs(str(job["_id"]))
                counter_updates.append((method, "failed", 1))
            else:
                counter_updates.append((method, "queued", 1))
        if released:
            self.updateQueueCounters(counter_updates)
        return released

    def release_orphaned_jobs(self):
        """Return the jobs held by workers that are not alive to the queue.

        A worker is alive while it is registered with a fresh heartbeat; one that was
        never registered, unregistered, or stopped heartbeating (killed with SIGKILL,
        OOM) is not, and its unfinished jobs are released with one attempt fewer, like
        a worker's own error path does. Dead registrations are dropped along the way, so
        the worker list stops accumulating ids of processes that are long gone (#150).
        """
        live_worker_ids = self._live_worker_ids()
        registration = self._getQueueCounters().find_one({"name": "workers"}, {"workers": 1, "heartbeats_utc": 1, "_id": 0}) or {}
        dead_registered = [worker_id for worker_id in registration.get("workers") or [] if worker_id not in live_worker_ids]
        # an older release drops only the local heartbeat of a dead worker, and leaves its UTC one
        stray_heartbeats = [worker_id for worker_id in registration.get("heartbeats_utc") or {} if worker_id not in (registration.get("workers") or [])]
        if dead_registered or stray_heartbeats:
            unset = {f"{field}.{worker_id}": "" for worker_id in dead_registered for field in ("heartbeats", "heartbeats_utc")}
            unset.update({f"heartbeats_utc.{worker_id}": "" for worker_id in stray_heartbeats})
            self._getQueueCounters().update_one({"name": "workers"}, {"$pull": {"workers": {"$in": dead_registered}}, "$unset": unset})
        holders = set(wid for wid in self._getCollection().distinct("locked_by") if wid)
        orphan_ids = sorted(holders.difference(live_worker_ids))
        if not orphan_ids:
            return
        stranded = {"locked_by": {"$in": orphan_ids}, "started_at": {"$ne": None}, "finished_at": None}
        released = self._release_stranded_jobs(stranded)
        if released:
            LOGGER.warning("Released %d job(s) held by dead worker(s) %s back to the queue.", released, ", ".join(orphan_ids))

    def terminate_all_jobs(self):
        pass


class Job:
    def __init__(self, queue, data):
        """ """
        self._queue = queue
        self._data = data

    def __str__(self) -> str:
        return f"ID: {self.job_id}, created: {self.created_at}, finished: {self.finished_at}, result: {self.result}"

    @property
    def method(self):
        return self._data["payload"]["method"]

    @property
    def payload(self):
        return self._data["payload"]

    @property
    def job_id(self):
        return self._data["_id"]

    @property
    def number(self):
        return self._data["number"] if "number" in self._data else -1

    @property
    def priority(self):
        return self._data["priority"]

    @property
    def username(self):
        # absent on jobs created before the field existed
        return self._data.get("username")

    @property
    def attempts_left(self):
        return self._data["attempts_left"]

    @property
    def is_failed(self):
        return self._data["attempts_left"] <= 0

    @property
    def locked_by(self):
        return self._data["locked_by"]

    @property
    def locked_at(self):
        return self._data["locked_at"]

    @property
    def created_at(self):
        return self._data["created_at"]

    @property
    def started_at(self):
        return self._data["started_at"]

    @property
    def last_error(self):
        return self._data["last_error"]

    @property
    def finished_at(self):
        return self._data["finished_at"]

    @property
    def is_finished(self):
        return self._data["finished_at"] is not None

    @property
    def parameters(self):
        method_str = ""
        if "payload" in self._data and "params" in self._data["payload"] and "method" in self._data["payload"]:
            payload_params = json.loads(self._data["payload"]["params"])
            method_str = self._data["payload"]["method"]
            indexed_key_values = []
            named_key_values = []
            for k, v in payload_params.items():
                try:
                    int(k)
                    indexed_key_values.append(v)
                except (TypeError, ValueError):
                    named_key_values.append(v)
            combined_values = indexed_key_values + named_key_values
            method_str += "(" + ", ".join([str(v) for v in combined_values]) + ")"
        return method_str

    @property
    def progress(self):
        return self._data["progress"]

    # This is a GridFS id, not the actual result
    @property
    def result(self):
        return self._data["result"]

    @result.setter
    def result(self, res):
        self._data["result"] = res

    ## job control

    def _held(self):
        """The job as long as whoever took it still holds it and it is not finished.

        complete(), error() and release() only act on that: once a job was released, by its own
        holder or by a reclaim, it may already run on another worker, which a late write from the
        first must not finish, unlock or charge another attempt to. A SpawningWorker's job process
        acts for the worker that took the job, and shares its hold.
        """
        return {"_id": self.job_id, "locked_by": self._data["locked_by"], "finished_at": None}

    def complete(self, result=None):
        """job has been completed."""
        if result:
            self._data["result"] = result
        job = self._queue.collection.find_one_and_update(filter=self._held(), update={"$set": {"finished_at": datetime.now(), "progress": 1}}, return_document=ReturnDocument.AFTER)
        if not job:
            # finished already by its job process, which may have died before telling the jobs that
            # wait on it; doing that again is harmless, never doing it leaves them queued forever
            # (the pulls are idempotent, and notify_done is set before them, so it can't tell)
            if self._queue.collection.find_one({"_id": self.job_id, "locked_by": self._data["locked_by"], "finished_at": {"$ne": None}}, {"_id": 1}):
                self._queue._notify_dependent_jobs(str(self.job_id))
            else:
                LOGGER.warning("Job %s was released before it completed here, which leaves its queue state as it is.", self.job_id)
            return
        # job result was not set by another completion before, or if it is forced by argument
        if job["result"] is None or result:
            job = self._queue.collection.find_one_and_update(filter={"_id": self.job_id}, update={"$set": {"result": self._data["result"]}}, return_document=ReturnDocument.AFTER)
        if not job:
            return
        # the dependents first: a failure in between leaves a counter off, not a job waiting forever
        self._queue._notify_dependent_jobs(str(self.job_id))
        self._queue.updateQueueCounters([(self.method, "in_progress", -1), (self.method, "finished", 1)])
        return job

    def mark_uncacheable(self):
        """keep this job from being served to later requests with the same descriptor."""
        self._data["cacheable"] = False
        self._queue.collection.update_one({"_id": self.job_id}, {"$set": {"cacheable": False}})

    def error(self, message=None):
        """note an error processing a job, and return it to the queue."""
        job = self._queue.collection.find_one_and_update(
            filter=self._held(),
            update=_unlockSpendingAnAttempt(last_error=message),
            return_document=ReturnDocument.AFTER,
        )
        if not job:
            # the usual case being a SpawningWorker whose job process errored the job already
            LOGGER.debug("Job %s was released or finished before it failed here, which leaves its queue state as it is.", self.job_id)
            return
        updates = [(self.method, "in_progress", -1), (self.method, "queued", 1)]
        if job["attempts_left"] <= 0:
            self._queue._notify_dependent_jobs(str(job["_id"]))
            updates.append((self.method, "queued", -1))
            updates.append((self.method, "failed", 1))
        self._queue.updateQueueCounters(updates)

    def progressor(self, count=0):
        """note progress on a long running task."""
        # refresh the lock heartbeat only while the job is actually held: an unconditional
        # write can race a concurrent release and resurrect locked_at on a job whose
        # locked_by was just cleared, leaving a half-locked document (observed while
        # reproducing #106 - the job then starves, invisible to polling forever)
        updated_job = self._queue.collection.find_one_and_update(
            filter={"_id": self.job_id, "locked_by": {"$ne": None}},
            update={"$set": {"progress": count, "locked_at": datetime.now()}},
            return_document=ReturnDocument.AFTER,
        )
        if updated_job is None:
            # the job was released while we were working on it; still record the progress
            updated_job = self._queue.collection.find_one_and_update(filter={"_id": self.job_id}, update={"$set": {"progress": count}}, return_document=ReturnDocument.AFTER)
        return updated_job

    def release(self):
        """put the job back into_queue."""
        job = self._queue.collection.find_one_and_update(filter=self._held(), update=_unlockSpendingAnAttempt(), return_document=ReturnDocument.AFTER)
        if not job:
            return
        updates = [(self.method, "in_progress", -1), (self.method, "queued", 1)]
        if job["attempts_left"] <= 0:
            self._queue._notify_dependent_jobs(str(job["_id"]))
            updates.append((self.method, "queued", -1))
            updates.append((self.method, "failed", 1))
        self._queue.updateQueueCounters(updates)
        return job

    ## context manager support

    def __enter__(self):
        return self._data

    def __exit__(self, type, value, tb):
        if (type, value, tb) == (None, None, None):
            self.complete()
        else:
            error = traceback.format_exc()
            self.error(error)

    # only works for jobs that report progress
    def _is_terminated(self, use_cached=False):
        if use_cached:
            data = self._data
        else:
            data = self._queue.collection.find_one({"_id": self.job_id})

        if data is None:
            return True

        return ("terminated" in data) and data["terminated"] or False

    # only works for jobs that report progress
    def terminate(self):
        job = self._queue.collection.find_one_and_update(
            filter={"_id": self.job_id}, update={"$set": {"terminated": True, "locked_at": datetime.now()}}, return_document=ReturnDocument.AFTER
        )
        if not job:
            return
        self._queue.updateQueueCounters([(job["payload"]["method"], "in_progress", -1), (job["payload"]["method"], "terminated", 1)])
        return job
