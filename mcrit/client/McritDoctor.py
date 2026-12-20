"""`mcrit client doctor`: one OK / WARN / FAIL line per health check of a deployment (#340).

It only reads what the server reports (/version, /status, /jobs/stats, /jobs and, where the server
has it, /status/health) and never changes anything; each WARN and FAIL names the command or
endpoint that would fix it, and an INFO line only informs.
"""

import datetime
import importlib.metadata
import json
import sys
from typing import Any, Dict, List, Optional

import requests

from mcrit.client.McritClient import McritClientError, McritNotFound

OK = "OK"
INFO = "INFO"
WARN = "WARN"
FAIL = "FAIL"

# a method whose jobs failed this often within the last 24 hours is failing repeatedly
REPEATED_FAILURES = 2

# a job in progress for longer than this is reported; the queue stamps jobs in the server's local
# time and this compares with the local time here, so a client in another time zone shifts it
STUCK_JOB_HOURS = 24


def _check(name: str, level: str, message: str, fix: Optional[str] = None) -> Dict[str, Any]:
    return {"name": name, "level": level, "message": message, "fix": fix}


def _checkServer(client) -> Dict[str, Any]:
    server = client.mcrit_server
    version = client.getVersion()
    if version is None:
        return _check("server", FAIL, f"{server} answered, but not with an MCRIT version", "check --server and --apitoken (or MCRIT_CLI_SERVER / MCRIT_CLI_APITOKEN)")
    return _check("server", OK, f"MCRIT {version} at {server}")


def _checkStorage(status: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if status is None:
        return _check("storage", FAIL, "/status failed, the server could not read its storage", "check that MongoDB is up and reachable from the server, and the server log")
    counts = f"{status.get('num_samples')} samples, {status.get('num_families')} families, {status.get('num_functions')} functions"
    return _check("storage", OK, f"{status.get('storage_type')} reachable, {counts}")


def _checkMinHashes(status: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    num_stale = status.get("num_samples_with_stale_minhashes")
    if num_stale is None:
        return None
    if not num_stale:
        return _check("minhashes", OK, "no sample's minhashes are stale")
    message = f"samples with stale minhashes: {num_stale}, escaped by an older smda"
    # per architecture where the server breaks it down (#347)
    by_architecture = status.get("staleness_by_architecture")
    if isinstance(by_architecture, dict):
        parts = [
            f"{architecture}: {entry['num_samples_with_stale_minhashes']}"
            for architecture, entry in by_architecture.items()
            if isinstance(entry, dict) and entry.get("num_samples_with_stale_minhashes")
        ]
        if parts:
            message += f" ({', '.join(parts)})"
    return _check("minhashes", WARN, message, "POST /repair_minhashes")


def _checkPicHashes(status: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    num_stale_pichashes = status.get("num_samples_with_stale_pichashes")
    num_stale_picblockhashes = status.get("num_samples_with_stale_picblockhashes")
    if num_stale_pichashes is None and num_stale_picblockhashes is None:
        return None
    if not num_stale_pichashes and not num_stale_picblockhashes:
        return _check("pichashes", OK, "no sample's pichashes or picblockhashes are stale")
    message = f"samples with stale pichashes: {num_stale_pichashes or 0}, with stale picblockhashes: {num_stale_picblockhashes or 0}"
    num_unrehashable = status.get("num_samples_pichash_unrehashable")
    if num_unrehashable:
        message += f", of which {num_unrehashable} cannot be redone as their disassembly is gone"
    return _check("pichashes", WARN, message, "GET /recalculate_pichashes")


def _checkQueue(statistics: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if statistics is None:
        return [_check("queue", WARN, "/jobs/stats failed", "check the server log for the error")]
    totals = {"queued": 0, "in_progress": 0, "failed": 0}
    failed_by_method = {}
    for method, counters in statistics.items():
        if not isinstance(counters, dict):
            continue
        for state in totals:
            totals[state] += counters.get(state) or 0
        if counters.get("failed"):
            failed_by_method[method] = counters["failed"]
    checks = []
    if totals["queued"] and not totals["in_progress"]:
        checks.append(_check("queue", WARN, f"jobs queued: {totals['queued']}, none in progress, no worker seems to take jobs", "start a worker: mcrit worker"))
    else:
        checks.append(_check("queue", OK, f"jobs queued: {totals['queued']}, in progress: {totals['in_progress']}"))
    if failed_by_method:
        methods = ", ".join(f"{method}: {count}" for method, count in sorted(failed_by_method.items()))
        checks.append(
            _check("failed jobs", WARN, f"failed jobs: {totals['failed']} ({methods})", "list them with GET /jobs?state=failed, rerun one with POST /jobs/<job_id>/rerun")
        )
    else:
        checks.append(_check("failed jobs", OK, "no failed jobs"))
    return checks


def _parseJobTime(value) -> Optional[datetime.datetime]:
    # the client hands job times on as the server's ISO strings, e.g. 2026-03-29T13:20:39.065Z
    try:
        return datetime.datetime.strptime(str(value)[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def _checkRunningJobs(jobs, now: datetime.datetime) -> Dict[str, Any]:
    if jobs is None:
        return _check("running jobs", WARN, "GET /jobs?state=in_progress failed", "check the server log for the error")
    stuck = []
    for job in jobs:
        started_at = _parseJobTime(job.started_at)
        if started_at is not None and now - started_at > datetime.timedelta(hours=STUCK_JOB_HOURS):
            stuck.append((started_at, job))
    if not stuck:
        return _check("running jobs", OK, f"in progress: {len(jobs)}, none for over {STUCK_JOB_HOURS} hours")
    started_at, oldest = min(stuck, key=lambda entry: entry[0])
    message = f"in progress for over {STUCK_JOB_HOURS} hours: {len(stuck)}, the oldest {oldest.job_id} ({oldest.method}) since {started_at} on worker {oldest.locked_by}"
    return _check("running jobs", WARN, message, "check that worker's log and restart it if it hangs, the queue then hands its jobs on")


def _clientVersion() -> Optional[str]:
    # the installed package's metadata: importing McritConfig for its VERSION would print the
    # configuration's log lines on every client command. An editable install reports the version
    # it was installed at, which can lag behind its checkout.
    try:
        return importlib.metadata.version("mcrit")
    except importlib.metadata.PackageNotFoundError:
        return None


def _getHealth(client, with_orphans: bool):
    """/status/health's data; False for a server without the route (404), None for one that failed to answer it."""
    raise_client_errors = client.raise_client_errors
    client.raise_client_errors = True
    try:
        return client.getHealth(with_orphans=with_orphans)
    except McritNotFound:
        return False
    except McritClientError:
        return None
    finally:
        client.raise_client_errors = raise_client_errors


def _megabytes(num_bytes) -> str:
    return f"{(num_bytes or 0) / 2**20:.1f} MB"


def _duration(seconds) -> str:
    if seconds is None:
        return "an unknown time"
    seconds = int(seconds)
    if seconds >= 3600:
        return f"{seconds // 3600} h {seconds % 3600 // 60} min"
    if seconds >= 60:
        return f"{seconds // 60} min"
    return f"{seconds} s"


def _checkVersions(versions: Dict[str, Any], client_version: Optional[str]) -> List[Dict[str, Any]]:
    checks = []
    server_version = versions.get("mcrit")
    if client_version is None:
        checks.append(_check("versions", INFO, f"server {server_version}, the client's version is unknown (no package metadata)"))
    elif client_version != server_version:
        checks.append(
            _check("versions", WARN, f"client {client_version}, server {server_version}", "upgrade the older side, so that client and server agree (pip install -U mcrit)")
        )
    else:
        checks.append(_check("versions", OK, f"client and server {server_version}, smda {versions.get('smda')}"))
    if versions.get("mongodb") is not None:
        checks.append(_check("mongodb", INFO, f"MongoDB {versions['mongodb']}"))
    return checks


def _checkWorkers(workers: Optional[Dict[str, Any]], queue: Dict[str, Any]) -> List[Dict[str, Any]]:
    if workers is None:
        # the local queue runs its jobs in the server's process
        return []
    num_queued = queue.get("num_queued") or 0
    checks = []
    if num_queued and not workers.get("num_live"):
        message = f"jobs queued: {num_queued}, no live worker"
        oldest = queue.get("oldest_queued") or {}
        if oldest.get("age_seconds") is not None:
            message += f", the oldest waiting for {_duration(oldest['age_seconds'])}"
        checks.append(_check("workers", FAIL, message, "start a worker: mcrit worker"))
    else:
        checks.append(_check("workers", OK, f"live workers: {workers.get('num_live')}, jobs queued: {num_queued}"))
    dead = [worker for worker in workers.get("registered") or [] if not worker.get("live")]
    if dead:
        names = ", ".join(f"{worker['worker_id']} (last heartbeat {_duration(worker.get('age_seconds'))} ago)" for worker in dead)
        checks.append(
            _check(
                "dead workers",
                WARN,
                f"registered but without a heartbeat for over {workers.get('timeout_seconds')} s: {names}",
                "check those workers' hosts and logs; a live worker drops their registration and releases their jobs",
            )
        )
    return checks


def _checkIndexes(indexes: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if indexes is None:
        return None
    missing = indexes.get("missing") or []
    if not missing:
        return _check("indexes", OK, "every index the storage creates is there")
    return _check(
        "indexes", WARN, f"missing indexes: {len(missing)} ({', '.join(missing)})", "restart mcrit server: a server or worker process creates them when it first uses the database"
    )


def _checkSizes(sizes: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    storage = sizes.get("storage")
    if storage is None:
        return None
    database = storage.get("database") or {}
    message = f"storage data {_megabytes(database.get('data_size'))}, on disk {_megabytes(database.get('storage_size'))}, indexes {_megabytes(database.get('index_size'))}"
    collections = (sizes.get("queue") or {}).get("collections") or {}
    gridfs = [collections.get(name) for name in ("fs.files", "fs.chunks")]
    if any(gridfs):
        message += f"; queue GridFS on disk {_megabytes(sum((entry or {}).get('storage_size') or 0 for entry in gridfs))}"
    return _check("sizes", INFO, message)


def _checkFailures(queue: Dict[str, Any]) -> List[Dict[str, Any]]:
    repeated = {method: entry for method, entry in (queue.get("failures") or {}).items() if (entry.get("num_failed_last_24h") or 0) >= REPEATED_FAILURES}
    if not repeated:
        return [_check("failing", OK, f"no method failed {REPEATED_FAILURES} or more times in the last 24 hours")]
    return [
        _check(
            "failing",
            WARN,
            f"{method}: {entry['num_failed_last_24h']} jobs failed in the last 24 hours, the newest one's last attempt started {entry.get('newest_failure_started_at')} (server time)",
            f"read their errors with GET /jobs?state=failed&method={method}",
        )
        for method, entry in sorted(repeated.items())
    ]


def _checkOrphans(orphans: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if orphans is None:
        return []
    checks = []
    queue_files = orphans.get("queue_files") or {}
    num_files = sum(queue_files.get(key) or 0 for key in ("results", "file_params", "chunk_files"))
    if num_files:
        details = f"results: {queue_files.get('results')}, file parameters: {queue_files.get('file_params')}, chunk groups: {queue_files.get('chunk_files')}"
        checks.append(_check("queue files", WARN, f"orphaned queue files: {num_files} ({details})", "POST /delete_orphaned_queue_files?dry_run=false"))
    else:
        checks.append(_check("queue files", OK, "no orphaned queue files"))
    binaries = orphans.get("sample_binaries") or {}
    num_binaries = (binaries.get("binaries") or 0) + (binaries.get("chunk_files") or 0)
    if num_binaries:
        details = f"binaries: {binaries.get('binaries')}, chunk groups: {binaries.get('chunk_files')}, gone samples still named: {binaries.get('stale_sample_ids')}"
        checks.append(_check("binaries", WARN, f"orphaned sample binaries: {num_binaries} ({details})", "POST /delete_orphaned_sample_binaries?dry_run=false"))
    else:
        checks.append(_check("binaries", OK, "no orphaned sample binaries"))
    return checks


def _checkHealth(client, deep: bool) -> List[Dict[str, Any]]:
    health = _getHealth(client, with_orphans=deep)
    if health is False:
        return [_check("deep checks", INFO, "the server has no /status/health; workers, indexes, sizes, recent failures and orphans need a newer server")]
    if not isinstance(health, dict):
        return [_check("deep checks", WARN, "/status/health failed", "check the server log for the error")]
    checks = _checkVersions(health.get("versions") or {}, _clientVersion())
    queue = health.get("queue") or {}
    checks.extend(_checkWorkers(health.get("workers"), queue))
    checks.extend(check for check in [_checkIndexes(health.get("indexes")), _checkSizes(health.get("sizes") or {})] if check is not None)
    checks.extend(_checkFailures(queue))
    if deep:
        checks.extend(_checkOrphans(health.get("orphans")))
    return checks


def runChecks(client, now: Optional[datetime.datetime] = None, deep: bool = False) -> List[Dict[str, Any]]:
    """The checks against the server ``client`` talks to; only one FAIL when it cannot be reached."""
    now = datetime.datetime.now() if now is None else now
    try:
        server = _checkServer(client)
    except requests.exceptions.RequestException as exc:
        return [_check("server", FAIL, f"cannot reach {client.mcrit_server}: {type(exc).__name__}", "check --server (or MCRIT_CLI_SERVER) and that mcrit server is running")]
    if server["level"] == FAIL:
        return [server]
    checks = [server]
    try:
        result = client.getStatus(with_pichash=False)
        status = result.get("status") if isinstance(result, dict) else None
        checks.append(_checkStorage(status))
        if status is not None:
            checks.extend(check for check in [_checkMinHashes(status), _checkPicHashes(status)] if check is not None)
        checks.extend(_checkQueue(client.getQueueStatistics()))
        checks.append(_checkRunningJobs(client.getQueueData(state="in_progress"), now))
        checks.extend(_checkHealth(client, deep))
    except requests.exceptions.RequestException as exc:
        checks.append(_check("server", FAIL, f"lost {client.mcrit_server} during the checks: {type(exc).__name__}", "check that mcrit server is still running"))
    return checks


def runDoctor(client, as_json: bool = False, out=None, timeout: Optional[float] = None, deep: bool = False) -> int:
    """Print the report, as text or JSON, and answer the exit code: 1 if any check FAILed, 0 otherwise.

    ``timeout`` bounds the read of every request, keeping the client's connect bound; without it the
    read stays unbounded, as a /status over a large corpus can take minutes. ``deep`` adds the
    orphan counts, for which the server scans the GridFS buckets.
    """
    # imported here, as McritConsole imports this module
    from mcrit.client.McritConsole import printable

    out = sys.stdout if out is None else out
    if timeout is not None:
        connect = client.timeout[0] if isinstance(client.timeout, tuple) else client.timeout
        client.timeout = (connect, timeout)
    checks = runChecks(client, deep=deep)
    has_failed = any(check["level"] == FAIL for check in checks)
    if as_json:
        print(json.dumps({"ok": not has_failed, "checks": checks}, indent=1), file=out)
    else:
        for check in checks:
            line = f"{check['level']:<4}  {check['name']:<12}  {check['message']}"
            if check["fix"]:
                line += f" -> {check['fix']}"
            print(printable(line), file=out)
    return 1 if has_failed else 0
