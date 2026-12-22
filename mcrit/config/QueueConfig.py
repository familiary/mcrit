import os
from dataclasses import dataclass, field
from typing import List, Optional

from mcrit.config.ConfigInterface import ConfigInterface
from mcrit.queue.QueueFactory import QueueFactory


@dataclass
class QueueConfig(ConfigInterface):
    # QUEUE_METHOD:... = QueueFactory.QUEUE_METHOD_FAKE
    QUEUE_METHOD: str = QueueFactory.QUEUE_METHOD_MONGODB
    QUEUE_SERVER: str = "127.0.0.1"
    QUEUE_PORT: str = "27017"
    # By default, MongoDbStorage's DB's name and MongoQueue's DB's name are both "mcrit"
    # Changing one DB name here or at runtime DOES NOT change the other name!
    QUEUE_MONGODB_DBNAME: str = "mcrit"
    QUEUE_MONGODB_USERNAME: Optional[str] = None
    QUEUE_MONGODB_PASSWORD: Optional[str] = None
    QUEUE_MONGODB_FLAGS: str = ""
    QUEUE_MONGODB_COLLECTION_NAME: str = "queue"
    QUEUE_TIMEOUT: int = 300
    QUEUE_MAX_ATTEMPTS: int = 3
    # QUEUE_CLEAN_INTERVAL is the time EACH WORKER waits between cleaning
    QUEUE_CLEAN_INTERVAL: int = 20 * 60  # Clean every 20 minutes
    # 0 (the default) never deletes a job. A positive value lets the clean-up expire finished
    # maintenance and ingestion jobs after this many seconds (at most 1,000 per clean-up);
    # matching, query, cross compare, unique-block and getBandDfCutoffCoverage results, and failed or
    # terminated jobs, stay (see mcrit/queue/retention.py). finished_at is
    # naive local time, so keep this well above any clock or time zone offset between hosts.
    QUEUE_TRANSIENT_JOB_RETENTION_SECONDS: int = 0
    # timeout in seconds for child processes spawned by SpawningWorker
    QUEUE_SPAWNINGWORKER_CHILDREN_TIMEOUT: int = 60 * 60
    # timeout in seconds for a job run by a plain `mcrit worker`, 0 for none: its heartbeat keeps a job
    # claimed however long it runs, so nothing else frees the worker from a job that does not end. A
    # job over it fails and is retried like any failing job. Applies to the jobs that read the index and
    # whose cost a request controls (matching, unique blocks), not to jobs that write it (binary
    # submission, minhash updates: an interruption could split minhashes from their band postings) or
    # to corpus maintenance (rebuild*, recalculate*, repair*, deletions, cleanup). Needs SIGALRM (POSIX).
    QUEUE_WORKER_JOB_TIMEOUT: int = 60 * 60
    # Memory, in bytes, a job run by a SpawningWorker may hold before it is stopped; 0 is no limit.
    # Measured as the resident size of the job's process and everything it started, such as its
    # hashing pool, once a second. A job over it is killed and fails like any failing job instead
    # of taking the host's memory from the other workers (#69). Needs /proc (Linux); ignored with
    # a warning elsewhere.
    QUEUE_SPAWNINGWORKER_CHILD_MAX_MEMORY: int = 0
    # Job callbacks (#338): a request that schedules a job may name a callback_url, which gets one signed
    # POST when the job has finished, failed or was terminated. Off while this list is empty: whoever may
    # schedule a job could otherwise have a worker send requests into its network. An entry is a host name
    # or IP address exactly as the URL has to name it, without wildcards; "host" allows the scheme's own
    # port only (80 for http, 443 for https), "host:8443" or "[::1]:8443" exactly that port. Also read from
    # MCRIT_CALLBACK_ALLOWED_HOSTS, comma separated. The server (which checks a URL when the job is
    # scheduled) and the workers (which check it again and send) both need the list and the secret.
    QUEUE_CALLBACK_ALLOWED_HOSTS: List[str] = field(default_factory=lambda: [host.strip() for host in os.getenv("MCRIT_CALLBACK_ALLOWED_HOSTS", "").split(",") if host.strip()])
    # The secret callbacks are signed with, as Standard Webhooks writes one: "whsec_" followed by 24 to 64
    # random bytes in base64 (python -c "import base64, os; print('whsec_' + base64.b64encode(os.urandom(32)).decode())").
    # Better supplied as MCRIT_CALLBACK_SECRET than stored here. Without a usable one callbacks stay off.
    QUEUE_CALLBACK_SECRET: Optional[str] = field(default_factory=lambda: os.getenv("MCRIT_CALLBACK_SECRET") or None, repr=False)
    # seconds a receiver has to accept the connection and to answer
    QUEUE_CALLBACK_TIMEOUT: int = 5
    # seconds to wait before each retry; two entries make three attempts in all. Keep them above the timeout.
    QUEUE_CALLBACK_RETRY_DELAYS: List[int] = field(default_factory=lambda: [10, 60])

    def toDict(self):
        # the signing secret is never handed out with the rest of the configuration
        result = super().toDict()
        result.pop("QUEUE_CALLBACK_SECRET", None)
        return result
