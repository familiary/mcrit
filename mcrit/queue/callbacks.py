"""Job callbacks (#338): tell a URL the requester named that its job has ended.

A request that schedules a job may name a callback URL. Once the job is finished, failed or
terminated, one POST with a small JSON body goes to that URL, signed as Standard Webhooks
(https://www.standardwebhooks.com) describes, so a receiver verifies it with an existing library.

Whoever may schedule a job could otherwise make a worker send requests into the network it runs in,
so the feature is off until an operator lists the hosts that may be called
(QUEUE_CALLBACK_ALLOWED_HOSTS) and sets a signing secret (QUEUE_CALLBACK_SECRET). A URL is read by
the one parser in this module, both when the job is scheduled and again right before sending, and the
connection is opened to the host and port that parser returned - never by handing the URL to another
library that might read it differently. Redirects are not followed and proxies are not used.

A callback is kept with its job and sent by a thread next to the job loop, never by the job: a
receiver that is slow, down or answering errors costs the job nothing. Its id is made once, when it
is scheduled, and every attempt carries it, so a receiver can tell a retry from a new message.
"""

import base64
import binascii
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import re
import ssl
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Set, Tuple

from bson import ObjectId
from bson.errors import InvalidId

LOGGER = logging.getLogger(__name__)

SECRET_PREFIX = "whsec_"
# Standard Webhooks asks for a key of 24 to 64 bytes
SECRET_MIN_BYTES = 24
SECRET_MAX_BYTES = 64
MAX_URL_LENGTH = 2048
DEFAULT_TIMEOUT = 5
# seconds to wait before the second and the third attempt
DEFAULT_RETRY_DELAYS = (10, 60)
# the last line of a failed job's traceback is sent, cut to this many characters
MAX_ERROR_LENGTH = 500
USER_AGENT = "mcrit-job-callback"

_DEFAULT_PORTS = {"http": 80, "https": 443}
_AUTHORITY = re.compile(r"(?:\[(?P<v6>[0-9A-Fa-f:.]+)\]|(?P<name>[A-Za-z0-9._-]+))(?::(?P<port>[0-9]{1,5}))?")
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
# a last label resolvers read as a number makes the whole name an IPv4 address in one of its spellings
_NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*")


class CallbackUrlError(ValueError):
    """A callback URL that is not taken; the message says why and is safe to answer."""


class CallbackTarget(NamedTuple):
    scheme: str
    # as a socket takes it: an IPv6 address without its brackets
    host: str
    port: int
    request_target: str
    # the URL in its one spelling, which is what is stored
    url: str


def _utcNow() -> datetime:
    """Naive UTC, as MongoDB hands datetimes back."""
    return datetime.now(UTC).replace(tzinfo=None)


def parseAuthority(authority: str) -> Tuple[str, Optional[int]]:
    """The host, in its one spelling, and the port of ``host``, ``host:port``, ``[v6]`` or ``[v6]:port``.

    Anything else raises ValueError: userinfo, percent-encoding, a trailing dot, an empty port, a zone
    id, characters outside letters, digits, dot, dash and underscore, and an IPv4 address written any
    other way than as four decimal numbers (``127.1``, ``2130706433``, ``0x7f.0.0.1``, ``0177.0.0.1``),
    which a resolver would read as an address although it is not spelled like the one on a list.
    """
    match = _AUTHORITY.fullmatch(authority)
    if match is None:
        raise ValueError("not a host name or address, optionally with a port")
    port = None
    if match.group("port") is not None:
        port = int(match.group("port"))
        if not 1 <= port <= 65535:
            raise ValueError("the port is not between 1 and 65535")
    if match.group("v6") is not None:
        return "[%s]" % ipaddress.IPv6Address(match.group("v6")).compressed, port
    name = match.group("name").lower()
    labels = name.split(".")
    if len(name) > 253 or any(_LABEL.fullmatch(label) is None for label in labels):
        raise ValueError("not a host name")
    if _NUMERIC_LABEL.fullmatch(labels[-1]) is not None:
        name = str(ipaddress.IPv4Address(name))
    return name, port


def decodeSecret(secret) -> Optional[bytes]:
    """The key of a Standard Webhooks secret (``whsec_`` and 24 to 64 bytes in base64), or None."""
    if not isinstance(secret, str) or not secret.startswith(SECRET_PREFIX):
        return None
    try:
        key = base64.b64decode(secret[len(SECRET_PREFIX) :], validate=True)
    except (binascii.Error, ValueError):
        return None
    return key if SECRET_MIN_BYTES <= len(key) <= SECRET_MAX_BYTES else None


def signMessage(key: bytes, message_id: str, timestamp: int, body: bytes) -> str:
    """The ``webhook-signature`` of Standard Webhooks: v1, HMAC-SHA256 over ``id.timestamp.body``."""
    signed = b"%s.%d." % (message_id.encode("utf-8"), timestamp) + body
    return "v1," + base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode("ascii")


class CallbackPolicy:
    """Which URLs may be called and how a message is signed, from the queue's configuration.

    An entry of the allowlist is a host as parseAuthority reads it. Without a port it allows the
    scheme's own port only (80 for http, 443 for https), with one it allows exactly that port. There
    are no wildcards. The policy is off unless at least one host is listed and the secret is usable.
    """

    def __init__(self, allowed_hosts=(), secret=None, timeout=DEFAULT_TIMEOUT, retry_delays=DEFAULT_RETRY_DELAYS):
        self._allowed: Set[Tuple[str, Optional[int]]] = set()
        for entry in allowed_hosts or ():
            try:
                self._allowed.add(parseAuthority(str(entry).strip()))
            except ValueError as error:
                LOGGER.warning("Ignoring the entry %r of QUEUE_CALLBACK_ALLOWED_HOSTS: %s.", entry, error)
        self._key = decodeSecret(secret)
        self.timeout = timeout
        self.retry_delays = tuple(retry_delays)
        if not self._allowed:
            self.disabled_reason: Optional[str] = "Job callbacks are not enabled on this instance."
        elif self._key is None:
            self.disabled_reason = "Job callbacks are not enabled on this instance: it has no usable signing secret."
            LOGGER.warning(
                "QUEUE_CALLBACK_ALLOWED_HOSTS is set, but QUEUE_CALLBACK_SECRET (MCRIT_CALLBACK_SECRET) is not %s followed by 24 to 64 bytes in base64; job callbacks stay off.",
                SECRET_PREFIX,
            )
        else:
            self.disabled_reason = None

    @classmethod
    def fromConfig(cls, queue_config) -> "CallbackPolicy":
        # getattr: a deployment may run a QueueConfig that predates these settings (docker-mcrit ships its own)
        return cls(
            allowed_hosts=getattr(queue_config, "QUEUE_CALLBACK_ALLOWED_HOSTS", ()),
            secret=getattr(queue_config, "QUEUE_CALLBACK_SECRET", None),
            timeout=getattr(queue_config, "QUEUE_CALLBACK_TIMEOUT", DEFAULT_TIMEOUT),
            retry_delays=getattr(queue_config, "QUEUE_CALLBACK_RETRY_DELAYS", DEFAULT_RETRY_DELAYS),
        )

    @property
    def enabled(self) -> bool:
        return self.disabled_reason is None

    def resolve(self, url) -> CallbackTarget:
        """Where a callback URL leads, or CallbackUrlError if it is not one this instance calls."""
        if self.disabled_reason is not None:
            raise CallbackUrlError(self.disabled_reason)
        if not isinstance(url, str) or not url:
            raise CallbackUrlError("callback_url is not a URL.")
        if len(url) > MAX_URL_LENGTH:
            raise CallbackUrlError(f"callback_url is longer than {MAX_URL_LENGTH} characters.")
        # before any parsing: whitespace and control characters are what URL parsers silently drop,
        # a backslash is what some of them read as a slash, and anything else arrives percent-encoded
        if any(not "!" <= character <= "~" for character in url) or "\\" in url:
            raise CallbackUrlError("callback_url may only hold printable ASCII characters, without spaces or backslashes.")
        scheme, separator, rest = url.partition("://")
        scheme = scheme.lower()
        if not separator or scheme not in _DEFAULT_PORTS:
            raise CallbackUrlError("callback_url has to start with http:// or https://.")
        end = re.search(r"[/?#]", rest)
        authority, tail = (rest[: end.start()], rest[end.start() :]) if end else (rest, "")
        if "#" in tail:
            raise CallbackUrlError("callback_url must not have a fragment.")
        try:
            host, port = parseAuthority(authority)
        except ValueError:
            raise CallbackUrlError("The host of callback_url has to be a plain host name or IP address, optionally with a port, and nothing else.") from None
        effective_port = port or _DEFAULT_PORTS[scheme]
        if (host, effective_port) not in self._allowed and not (effective_port == _DEFAULT_PORTS[scheme] and (host, None) in self._allowed):
            raise CallbackUrlError("The host and port of callback_url are not among the ones this instance may call (QUEUE_CALLBACK_ALLOWED_HOSTS).")
        request_target = tail if tail.startswith("/") else "/" + tail
        origin = f"{scheme}://{host}" + ("" if effective_port == _DEFAULT_PORTS[scheme] else f":{effective_port}")
        return CallbackTarget(scheme, host.strip("[]"), effective_port, request_target, origin + request_target)

    def check(self, url) -> str:
        """The URL in the spelling it is stored and called in, or CallbackUrlError."""
        return self.resolve(url).url

    def sign(self, message_id: str, timestamp: int, body: bytes) -> str:
        if self._key is None:
            raise CallbackUrlError("Job callbacks are not enabled on this instance.")
        return signMessage(self._key, message_id, timestamp, body)


def sendCallback(target: CallbackTarget, headers: Dict[str, str], body: bytes, timeout: float) -> int:
    """POST the body to the target and answer the status. One request: http.client follows no redirect and reads no proxy setting."""
    if target.scheme == "https":
        connection: http.client.HTTPConnection = http.client.HTTPSConnection(target.host, target.port, timeout=timeout, context=ssl.create_default_context())
    else:
        connection = http.client.HTTPConnection(target.host, target.port, timeout=timeout)
    try:
        connection.request("POST", target.request_target, body=body, headers=headers)
        # the status line and headers only; whatever body the receiver sends is not read
        return connection.getresponse().status
    finally:
        connection.close()


def isEnded(job: Dict[str, Any]) -> bool:
    """Whether a job document is finished, failed or terminated, which none of them leaves again."""
    return bool(job.get("finished_at")) or bool(job.get("terminated")) or (job.get("attempts_left") is not None and job["attempts_left"] <= 0)


def buildBody(job: Dict[str, Any], now: datetime) -> str:
    """What is sent for an ended job, in the type/timestamp/data shape Standard Webhooks suggests."""
    state = "terminated" if job.get("terminated") else "finished" if job.get("finished_at") else "failed"
    error = None
    if state == "failed" and job.get("last_error"):
        # the exception, not the traceback above it: GET /jobs/{job_id} has the whole of it
        error = str(job["last_error"]).strip().rsplit("\n", 1)[-1].strip()[:MAX_ERROR_LENGTH]
    result = job.get("result")
    data = {
        "job_id": str(job["_id"]),
        "method": job["payload"]["method"],
        "state": state,
        "result_id": str(result) if result is not None else None,
        "error": error,
    }
    return json.dumps({"type": f"job.{state}", "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "data": data}, separators=(",", ":"))


def planAttempt(job: Dict[str, Any], entry: Dict[str, Any], now: datetime, retry_delays) -> Dict[str, Any]:
    """What claiming a due callback writes to it, before anything is sent.

    The attempt is counted and the next one scheduled here, so a sender that dies half way has
    spent the attempt, and the last one leaves the callback failed unless its answer says otherwise.
    The body is made on the first attempt and kept, so every retry sends the same bytes.
    """
    attempts = entry["attempts"] + 1
    update: Dict[str, Any] = {"attempts": attempts}
    if entry.get("body") is None:
        update["body"] = buildBody(job, now)
    if attempts > len(retry_delays):
        update["due_at"] = None
        update["state"] = "failed"
    else:
        update["due_at"] = now + timedelta(seconds=retry_delays[attempts - 1])
    return update


def describeCallbacks(callbacks) -> List[Dict[str, Any]]:
    """The callbacks of a job as a job listing shows them: with the URL cut down to scheme, host and port.

    Its path and query may carry a token of the receiver, and job listings are read by every user.
    """
    return [
        {
            "id": entry.get("id"),
            "url": "/".join(str(entry.get("url")).split("/", 3)[:3]),
            "state": entry.get("state"),
            "attempts": entry.get("attempts"),
            "delivered_at": entry.get("delivered_at"),
            "last_result": entry.get("last_result"),
        }
        for entry in callbacks or []
    ]


class _MongoCallbackStore:
    """Callbacks as a list in their job's document, so they go when the job is deleted."""

    _ENDED = {"$or": [{"finished_at": {"$ne": None}}, {"terminated": True}, {"attempts_left": {"$lte": 0}}]}

    def __init__(self, queue):
        self._queue = queue
        self._indexed = False

    def _collection(self):
        collection = self._queue._getCollection()
        if not self._indexed:
            # sparse: only jobs that have a callback are in it, and only those are looked at when polling
            collection.create_index("callbacks.due_at", sparse=True)
            self._indexed = True
        return collection

    def add(self, job_id, entry) -> bool:
        try:
            job_id = ObjectId(job_id)
        except (InvalidId, TypeError):
            return False
        return self._collection().update_one({"_id": job_id}, {"$push": {"callbacks": entry}}).matched_count == 1

    def claim(self, now, retry_delays) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        collection = self._collection()
        # another worker may take the one found first; a handful of tries, the next poll has the rest
        for _ in range(5):
            job = collection.find_one({"callbacks": {"$elemMatch": {"due_at": {"$lte": now}}}, **self._ENDED})
            if job is None:
                return None
            entry = next((entry for entry in job["callbacks"] if entry.get("due_at") is not None and entry["due_at"] <= now), None)
            if entry is None:
                return None
            update = planAttempt(job, entry, now, retry_delays)
            # taken only if it is as it was read, so that two workers do not both send this attempt
            claimed = collection.update_one(
                {"_id": job["_id"], "callbacks": {"$elemMatch": {"id": entry["id"], "attempts": entry["attempts"], "due_at": entry["due_at"]}}},
                {"$set": {f"callbacks.$.{key}": value for key, value in update.items()}},
            )
            if claimed.modified_count == 1:
                return job, {**entry, **update}
        return None

    def update(self, job_id, callback_id, fields) -> None:
        self._collection().update_one({"_id": job_id, "callbacks.id": callback_id}, {"$set": {f"callbacks.$.{key}": value for key, value in fields.items()}})


class _LocalCallbackStore:
    """The same for LocalQueue, whose jobs are dicts in this process and have ended once put() returns."""

    def __init__(self, queue):
        self._queue = queue
        self._lock = threading.Lock()
        self._pending: Set[str] = set()

    def add(self, job_id, entry) -> bool:
        with self._lock:
            job = self._queue._jobs.get(str(job_id))
            if job is None:
                return False
            if job["callbacks"] is None:
                job["callbacks"] = []
            job["callbacks"].append(entry)
            self._pending.add(str(job_id))
            return True

    def claim(self, now, retry_delays) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        with self._lock:
            for job_id in sorted(self._pending):
                job = self._queue._jobs.get(job_id)
                waiting = [entry for entry in (job or {}).get("callbacks") or [] if entry.get("due_at") is not None]
                if job is None or not waiting:
                    # deleted with its job, or nothing left to send
                    self._pending.discard(job_id)
                    continue
                if not isEnded(job):
                    continue
                for entry in waiting:
                    if entry["due_at"] <= now:
                        entry.update(planAttempt(job, entry, now, retry_delays))
                        return job, dict(entry)
        return None

    def update(self, job_id, callback_id, fields) -> None:
        with self._lock:
            job = self._queue._jobs.get(str(job_id))
            for entry in (job or {}).get("callbacks") or []:
                if entry.get("id") == callback_id:
                    entry.update(fields)


class JobCallbacks:
    """The callbacks of one queue: QueueFactory hangs it on the queue as ``queue.callbacks``.

    ``check`` and ``schedule`` are what scheduling a job uses, ``deliverDue`` sends what is due.
    A worker calls ``start`` for a thread that does so every POLL_INTERVAL seconds. A LocalQueue
    has no worker loop, so there the thread starts with the first callback that is scheduled.
    """

    POLL_INTERVAL = 2.0

    def __init__(self, queue, policy: CallbackPolicy, send: Callable[[CallbackTarget, Dict[str, str], bytes, float], int] = sendCallback):
        self.policy = policy
        self._is_local = not hasattr(queue, "_getCollection")
        self._store: Any = _LocalCallbackStore(queue) if self._is_local else _MongoCallbackStore(queue)
        self._send = send
        self._thread: Optional[threading.Thread] = None
        self._thread_lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()

    def check(self, url) -> str:
        return self.policy.check(url)

    def schedule(self, job_id, url) -> Optional[str]:
        """Keep a callback to <url> with the job and answer its id, or None if the job is gone.

        The job may be in any state: one that has ended already, as a request answered from an
        existing identical job may find it, has its callback sent at the next poll.
        """
        now = _utcNow()
        entry = {
            "id": "msg_" + uuid.uuid4().hex,
            "url": self.policy.check(url),
            "state": "pending",
            "attempts": 0,
            "created_at": now,
            "due_at": now,
            "delivered_at": None,
            "last_result": None,
            "body": None,
        }
        if not self._store.add(job_id, entry):
            return None
        if self._is_local:
            self.start()
            self._wake.set()
        return entry["id"]

    def deliverDue(self, now: Optional[datetime] = None) -> int:
        """Make one attempt for every callback that is due on an ended job; answers how many were made."""
        attempts = 0
        while True:
            claimed = self._store.claim(now or _utcNow(), self.policy.retry_delays)
            if claimed is None:
                return attempts
            attempts += 1
            self._attempt(*claimed)

    def _attempt(self, job, entry) -> None:
        job_id, callback_id = job["_id"], entry["id"]
        try:
            # checked again: the list may have changed since the job was scheduled, and what a
            # database holds is not taken on trust
            target = self.policy.resolve(entry["url"])
        except CallbackUrlError:
            LOGGER.warning("Callback %s of job %s is not sent: its URL is not one this instance may call.", callback_id, job_id)
            self._store.update(job_id, callback_id, {"state": "rejected", "due_at": None, "last_result": "not allowed"})
            return
        body = entry["body"].encode("utf-8")
        timestamp = int(time.time())
        headers = {
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            "webhook-id": callback_id,
            "webhook-timestamp": str(timestamp),
            "webhook-signature": self.policy.sign(callback_id, timestamp, body),
        }
        try:
            status = self._send(target, headers, body, self.policy.timeout)
            outcome = f"HTTP {status}"
            delivered = 200 <= status < 300
        except Exception as error:
            # the kind of failure only: nothing of the request, whose headers hold the signature
            outcome = type(error).__name__
            delivered = False
        if delivered:
            self._store.update(job_id, callback_id, {"state": "delivered", "due_at": None, "delivered_at": _utcNow(), "last_result": outcome})
            return
        LOGGER.warning("Callback %s of job %s to %s was not delivered at attempt %d: %s.", callback_id, job_id, target.host, entry["attempts"], outcome)
        self._store.update(job_id, callback_id, {"last_result": outcome})

    def start(self) -> None:
        """Send due callbacks from a daemon thread from now on; does nothing while the policy is off."""
        if not self.policy.enabled:
            return
        with self._thread_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, name="job-callbacks", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        with self._thread_lock:
            if self._thread is not None:
                self._thread.join(timeout=self.policy.timeout + self.POLL_INTERVAL + 1)
            self._thread = None

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.deliverDue()
            except Exception as error:
                # e.g. the database is away; the next poll tries again
                LOGGER.warning("Job callbacks could not be processed, trying again: %s.", type(error).__name__)
            self._wake.wait(self.POLL_INTERVAL)
            self._wake.clear()
