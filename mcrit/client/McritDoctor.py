"""`mcrit client doctor`: one OK / WARN / FAIL line per health check of a deployment (#340).

It only reads what the server already reports (/version, /status, /jobs/stats, /jobs) and never
changes anything; each WARN and FAIL names the command or endpoint that would fix it.
"""

import datetime
import json
import sys
from typing import Any, Dict, List, Optional

import requests

OK = "OK"
WARN = "WARN"
FAIL = "FAIL"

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


def runChecks(client, now: Optional[datetime.datetime] = None) -> List[Dict[str, Any]]:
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
    except requests.exceptions.RequestException as exc:
        checks.append(_check("server", FAIL, f"lost {client.mcrit_server} during the checks: {type(exc).__name__}", "check that mcrit server is still running"))
    return checks


def runDoctor(client, as_json: bool = False, out=None, timeout: Optional[float] = None) -> int:
    """Print the report, as text or JSON, and answer the exit code: 1 if any check FAILed, 0 otherwise.

    ``timeout`` bounds the read of every request, keeping the client's connect bound; without it the
    read stays unbounded, as a /status over a large corpus can take minutes.
    """
    # imported here, as McritConsole imports this module
    from mcrit.client.McritConsole import printable

    out = sys.stdout if out is None else out
    if timeout is not None:
        connect = client.timeout[0] if isinstance(client.timeout, tuple) else client.timeout
        client.timeout = (connect, timeout)
    checks = runChecks(client)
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
