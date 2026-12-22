import copy
import hashlib
import json
import logging
import os
import signal
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import wraps
from typing import Iterator, List, Optional

import pymongo.errors

from mcrit.libs.memory import return_freed_memory
from mcrit.queue.callbacks import CallbackUrlError, describeCallbacks

# Only do basicConfig if no handlers have been configured
if not logging.root.handlers:
    logging.basicConfig(level=logging.INFO, format="%(asctime)-15s %(message)s")
LOGGER = logging.getLogger(__name__)


################# Caller ##################
class BaseRemoteCallerClass:
    def __init__(self, queue):
        self.queue = queue

    #### JOB CONTROL ####
    def JobStatus(self, job_id):
        # returns status, msg
        # status can be "NotFound", "Running", "Done", "Error"
        # msg can be the error message or Result_id in case of Done
        # Check mongoqueue for job_id if Error or Running -> Return
        # Check results-collection/job-archive for results with original_job_id=job_id
        # -> either return "Done" with result / where to find result, OR NotFound
        pass

    def getQueueStats(self, refresh=False):
        LOGGER.debug("called getQueueStats()")
        return self.queue.getQueueStatistics(refresh=refresh)

    def getQueueData(self, start_index: int, limit: int, method=None, state=None, filter=None, ascending=False, username=None, sample_ids=None, job_ids=None) -> List[dict]:
        LOGGER.debug(
            f"called getQueueData(start_index={start_index}, limit={limit}, method={method}, state={state}, filter={filter}, ascending={ascending}, username={username}, sample_ids={sample_ids}, job_ids={job_ids}):"
        )
        # the filter is part of the query, so a page is a page of the matches (fkie-cad/mcritweb#57)
        jobs = self.queue.get_jobs(start_index, limit, method=method, state=state, ascending=ascending, filter=filter, username=username, sample_ids=sample_ids, job_ids=job_ids)
        return [public_job_data(job._data) for job in jobs]

    def getQueueCount(self, method=None, state=None, filter=None, username=None, sample_ids=None, job_ids=None) -> int:
        LOGGER.debug(f"called getQueueCount(method={method}, state={state}, filter={filter}, username={username}, sample_ids={sample_ids}, job_ids={job_ids}):")
        return self.queue.get_job_count(method=method, state=state, filter=filter, username=username, sample_ids=sample_ids, job_ids=job_ids)

    def deleteQueueData(self, method=None, created_before=None, finished_before=None):
        LOGGER.debug(f"called getQueueData(filter={method}, filter={filter}, created_before={created_before}, finished_before={finished_before}):")
        return self.queue.delete_jobs(method=method, created_before=created_before, finished_before=finished_before)

    def getJob(self, job_id):
        LOGGER.debug("called GetJob: %s", job_id)
        return self.queue.get_job(job_id)

    def deleteJob(self, job_id):
        LOGGER.debug("called DeleteJob: %s", job_id)
        return self.queue.delete_job(job_id)

    def getJobData(self, job_id):
        LOGGER.debug("called GetJobData: %s", job_id)
        job_info = self.queue.get_job(job_id)
        if job_info:
            return public_job_data(job_info._data)

    def getResultForJob(self, job_id):
        result = None
        job_info = self.queue.get_job(job_id)
        if job_info:
            res_id = self.queue.get_job(job_id).result
            if res_id is not None:
                LOGGER.debug("called GetResultForJob: %s -> %s", job_id, res_id)
                result = self.queue._grid_to_dicts(res_id)
        return result

    def getResultBytesForJob(self, job_id):
        """The stored result of the job as the JSON bytes it was written with, or None.

        Serving a report does not need the parsed dict, only its bytes inside the response
        envelope; parsing and re-serialising an 8 MB report costs more than reading it (#152).
        """
        job_info = self.queue.get_job(job_id)
        if job_info is None or job_info.result is None:
            return None
        return self.queue._grid_to_file(job_info.result)

    def getResultBytes(self, res_id):
        """The stored result as the JSON bytes it was written with, or None (#152)."""
        return self.queue._grid_to_file(res_id)

    def getJobIdForResult(self, result_id):
        job_id = None
        meta = self.queue._grid_to_meta(result_id)
        if meta is not None and "job" in meta:
            job_id = meta["job"]
            LOGGER.debug("called getJobIdForResult: %s -> %s", result_id, job_id)
        return job_id

    def getResult(self, res_id):
        result_dict = self.queue._grid_to_dicts(res_id)
        return result_dict

    def awaitResult(self, job_id):
        """Wait for a result ID.

        Returns None if the job is failed or terminated, does not exist, or disappears while being
        polled (removed by queue cleanup under QUEUE_TRANSIENT_JOB_RETENTION_SECONDS, or by a clear).
        """
        job = self.queue.get_job(job_id)
        while job is not None and job.result is None and not job._is_terminated(use_cached=True) and not job.is_failed:
            time.sleep(0.05)
            job = self.queue.get_job(job_id)
        return None if job is None else job.result


########### START Class Metaprogramming
# Add proxies to clsCallee to clsCaller
# clsCallee is expected to be derived from QueueRemoteCallee
# clsCaller needs an self.queue attribute
def addRemoteCallFunctions(clsCallee, clsCaller):
    method_list = [func for func in dir(clsCallee) if callable(getattr(clsCallee, func)) and not func.startswith("__")]
    for name, method in zip(method_list, [getattr(clsCallee, func) for func in method_list]):
        if hasattr(method, "remote") and method.remote:
            new_method = RemotifyFunctionWrapper(method)
            new_method.__qualname__ = ".".join([clsCaller.__qualname__, new_method.__name__])
            setattr(clsCaller, name, new_method)
    return clsCaller


# Usage:
# MyCallerClass = QueueRemoteCallee(MyWorkerClass)
# or
# class MyAdvancedCallerClass(QueueRemoteCallee(MyWorkerClass)):
#     ...
def QueueRemoteCaller(clsCallee):
    class RemoteCallerClass(BaseRemoteCallerClass):
        pass

    return addRemoteCallFunctions(clsCallee, RemoteCallerClass)


########### END Class Metaprogramming


class UncacheableResult(dict):
    """A job result that is right for the run that produced it but must not answer a later request.

    A job is reused for any later request with the same descriptor. A method returns its result
    wrapped in this when the result depends on state its arguments do not capture - a matching job
    whose shortlist fell back because the function range index went incomplete after the job was
    submitted (#217) - and the worker then marks the job so the queue's cache lookup skips it.
    """


class JobNotFoundError(LookupError):
    """No job has the id that was asked for."""


class JobNotRerunnableError(ValueError):
    """A job that cannot be queued again from what it stored; the message says why."""


# Wrapper that creates a remote call proxy for a given method
def RemotifyFunctionWrapper(function):
    def submitPayloadQueue(self, payload, await_jobs, username):
        return str(self.queue.put(payload, await_jobs=await_jobs, username=username))

    # remote call proxy
    # username is who asked for the job (fkie-cad/mcritweb#37): it is recorded on the job document and is not
    # part of the descriptor, so a request by another user is still served from the cache
    # callback_url is called once the job has ended (#338). Like username it is no part of the descriptor, so a
    # request answered from an existing job has its callback kept with that job
    def remote_call_function(self, *params, await_jobs=None, force_recalculation=False, username=None, callback_url=None, **kwparams):
        name = function.__name__
        # refused before anything is uploaded or queued
        callback_url = check_callback_url(self.queue, callback_url)

        # join file locations:
        file_locations = function.kwfile_locations + function.file_locations
        json_locations = function.kwjson_locations + function.json_locations

        # get rearranged parameters
        params, file_params = rearrange_params(params, kwparams, file_locations, json_locations)

        # get descriptor:
        hashes = hash_all(file_params)
        descriptor = get_descriptor(name, params, hashes, results_version=function.results_version)

        # Evaluate Cached jobs
        if not force_recalculation:
            cachedJobId = self.queue.get_cached_job_id({"descriptor": descriptor})
            # a cached job that was deleted since it was looked up could not take the callback, and is not answered
            if cachedJobId is not None and attach_callback(self.queue, cachedJobId, callback_url):
                return str(cachedJobId)

        # Upload
        grid_params = upload_file_params(self, file_params, hashes)

        # Submit
        payload = _createJobPayload(name, params, grid_params, descriptor)
        if await_jobs is None:
            await_jobs = []
        job_id = submitPayloadQueue(self, payload, await_jobs, username)

        # Add job ids to parameters
        add_job_id_to_files(self, job_id, grid_params)
        attach_callback(self.queue, job_id, callback_url)

        return job_id

    return wraps(function)(remote_call_function)


### Helper functions
def public_job_data(data):
    """A job document as it is answered: its callbacks without the path and query of their URLs, or their bodies."""
    if not data.get("callbacks"):
        return data
    # copy.copy keeps a LocalQueue job the defaultdict it is
    shown = copy.copy(data)
    shown["callbacks"] = describeCallbacks(data["callbacks"])
    return shown


def check_callback_url(queue, callback_url):
    """The callback URL as it is stored, None for None, or CallbackUrlError if this queue does not call it (#338)."""
    if callback_url is None:
        return None
    callbacks = getattr(queue, "callbacks", None)
    if callbacks is None:
        raise CallbackUrlError("Job callbacks are not enabled on this instance.")
    return callbacks.check(callback_url)


def attach_callback(queue, job_id, callback_url) -> bool:
    """Keep a checked callback URL with the job; False only if there was one and the job no longer exists."""
    if callback_url is None:
        return True
    return queue.callbacks.schedule(job_id, callback_url) is not None


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def to_binary(dicts):
    return json.dumps(dicts, sort_keys=True).encode("ascii")


## helpers for rearange_params
def add_list_to_dict(Dict, List):
    for i, entry in enumerate(List):
        Dict[i] = entry


def stringify_keys(d):
    return {str(key): val for key, val in d.items()}


def json_param_preprocessing(params, locations):
    for f in locations:
        if f in params:
            params[f] = to_binary(params[f])
    return params


def file_param_split(params, locations):
    files = {}
    for f in locations:
        if f in params:
            files[str(f)] = params[f]
            params[f] = None
    return params, files


# This function merges params and kwparams, by using VALUE-KEYS like "0", "1", ...
# Then the parameters are split again, into "normal" params, and file_params, which are transmitted via gridfs
def rearrange_params(params, kwparams, file_locations, json_locations):
    all_file_locations = file_locations + json_locations
    # join parameters:
    add_list_to_dict(kwparams, params)
    # all parameters are in params now:
    params = kwparams
    # do json preprocessing, replacing datastructures with strings
    params = json_param_preprocessing(params, json_locations)
    # split params into params and file_params
    params, file_params = file_param_split(params, all_file_locations)
    # stringify keys for params
    params = stringify_keys(params)
    # file_params = stringify_keys(file_params) #already done bei file_param_split
    return params, file_params


def hash_all(d):
    return {key: sha256(val) for key, val in d.items()}


def get_descriptor(name, params, hashes, results_version=None):
    """What identifies a request, so a repeated one can reuse the job that answered it.

    A method whose result is a report computed from the corpus declares a results_version
    (see Remote). It is appended as a fourth element, so a job made before a release that
    changed such reports - or before the version was recorded at all - is not handed out
    again. Readers that take the parameters or hashes by position ([1], [2], and the
    anchored "0" regex of MongoQueue's sample_ids selector) are unaffected.
    """
    if results_version is None:
        return json.dumps((name, params, hashes), sort_keys=True)
    return json.dumps((name, params, hashes, {"results_version": results_version}), sort_keys=True)


def upload_file_params(self, file_params, hashes):
    grid_params = {}
    for key, val in file_params.items():
        grid = self.queue.get_file_by_hash_inc_lock(hashes[key])
        if grid is None:
            metadata = {"sha256": hashes[key], "tmp_lock": 1, "jobs": []}
            grid = self.queue._file_to_grid(val, metadata=metadata)
        grid_params[key] = grid
    return grid_params


def add_job_id_to_files(self, job_id, grid_params):
    for key, val in grid_params.items():
        self.queue.add_job_id_to_file(job_id, val)


def resubmit_payload(self, payload, results_version=None, params=None, await_jobs=None, username=None, callback_url=None):
    """Queue a new job from a stored job's payload, as remote_call_function does with force_recalculation.

    The new job gets the stored method and file parameters, and the stored parameters unless <params>
    replaces them (keyed as rearrange_params leaves them). Its descriptor is computed anew, so it carries
    the <results_version> given rather than the one the stored job was made with. The files are not
    uploaded again: each is claimed by its id, as upload_file_params claims one by its hash, and then
    linked to the new job, so deleting either job keeps the files the other one needs. A file that is
    gone, or retired on its way out, raises JobNotRerunnableError, and nothing is queued. Whatever
    fails, the claims not yet handed to the new job are given up again. <callback_url> is called once
    the new job has ended (#338).
    """
    callback_url = check_callback_url(self.queue, callback_url)
    if params is None:
        params = json.loads(payload["params"])
    grid_params = json.loads(payload["file_params"])
    hashes = {}
    # the files claimed and not linked yet: a claim left behind keeps its file from ever being deleted,
    # as delete_job and delete_orphaned_files both pass over a file whose tmp_lock is raised
    claimed = []
    try:
        for key, file_id in grid_params.items():
            file_hash = self.queue.claim_file(file_id)
            if file_hash is None:
                raise JobNotRerunnableError("A file the job was given is no longer stored.")
            claimed.append(file_id)
            hashes[key] = file_hash
        descriptor = get_descriptor(payload["method"], params, hashes, results_version=results_version)
        new_payload = _createJobPayload(payload["method"], params, grid_params, descriptor)
        job_id = str(self.queue.put(new_payload, await_jobs=await_jobs or [], username=username))
        while claimed:
            # linking lowers the lock the claim raised, so a linked file's claim is the new job's
            self.queue.add_job_id_to_file(job_id, claimed[-1])
            claimed.pop()
    except Exception:
        for file_id in claimed:
            self.queue.release_file(file_id)
        raise
    attach_callback(self.queue, job_id, callback_url)
    return job_id


# Function to encode call
def _createJobPayload(method_name, params, grid_params, descriptor):
    payload = {
        "method": method_name,
        # not ASCII-escaped: the serialized parameters are what the job listing's text
        # filter matches against, and a filter typed as "Müller" must find a job whose
        # parameter reads "Müller" in the listing (fkie-cad/mcritweb#57)
        "params": json.dumps(params, ensure_ascii=False),
        "file_params": json.dumps(grid_params),
        "descriptor": descriptor,
    }
    return payload


################# Callee ##################


# Marks Functions within a QueueRemoteCallee
def Remote(progress=False, file_locations=[], kwfile_locations=[], json_locations=[], kwjson_locations=[], results_version=None, time_limited=False):
    def change_function(function):
        function.remote = True
        function.progressor = progress
        function.results_version = results_version
        # whether a plain worker's QUEUE_WORKER_JOB_TIMEOUT applies: for jobs whose cost a request controls
        function.time_limited = time_limited
        function.file_locations = file_locations
        function.kwfile_locations = kwfile_locations
        function.json_locations = json_locations
        function.kwjson_locations = kwjson_locations
        return function

    return change_function


class JobTimeoutExceeded(BaseException):
    """Raised inside a job that ran longer than its worker allows (QUEUE_WORKER_JOB_TIMEOUT).

    A BaseException, so that the `except Exception` blocks of the job's own code do not swallow it.
    """


@contextmanager
def job_deadline(seconds):
    """Raise JobTimeoutExceeded in the block once it has run for ``seconds``; 0 is no limit.

    Uses SIGALRM, so it only works in the main thread of a POSIX process, and leaves no alarm armed.
    """
    if seconds <= 0:
        yield
        return

    def expire(signum, frame):
        raise JobTimeoutExceeded(f"The job ran longer than QUEUE_WORKER_JOB_TIMEOUT ({seconds} s) and was stopped.")

    previous_handler = signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)


# Class to be extended
# It is derived from BaseRemoteCallerClass -> it can also query job results, etc
class QueueRemoteCallee(BaseRemoteCallerClass):
    def __init__(self, queue, profiling_path=None):
        self.queue = queue
        self.queue.clean()
        self._alive = True
        self.t_last_cleanup = time.time()
        # seconds a job may run before it is stopped, 0 for no limit; set by the plain worker's run()
        self._job_timeout = 0
        # NOTE: the profiling variant is kept in a separate attribute rather than rebinding
        # _executeJob itself, so the method keeps its normal signature.
        self._executeJobProfiled = self.profiling_wrapper(self._executeJobImpl, profiling_path) if profiling_path is not None else None

    def profiling_wrapper(self, function, profiling_path):
        import cProfile

        @wraps(function)
        def wrapped_function(job, *args, **kwargs):
            start = datetime.now(UTC).replace(tzinfo=None)
            with cProfile.Profile() as pr:
                result = function(job, *args, **kwargs)
            end = datetime.now(UTC).replace(tzinfo=None)
            method = job.payload["method"]
            duration = int((end - start).total_seconds() * 1000)
            filename = f"WORKER-{method}-{int(start.timestamp())}-{duration}ms.prof"
            pr.dump_stats(os.path.join(profiling_path, filename))
            return result

        return wrapped_function

    def _receive_files(self, d):
        for key, val in d.items():
            d[key] = self.queue._grid_to_file(val, results_only=False)
        return d

    def _decodeJobPayload(self, job_payload):
        method_name = job_payload["method"]
        method = getattr(self, method_name)
        if not (hasattr(method, "remote") and method.remote):
            raise NotImplementedError

        params = json.loads(job_payload["params"])
        params = restore_int_keys(params)

        file_params = json.loads(job_payload["file_params"])
        file_params = restore_int_keys(file_params)

        file_params = self._receive_files(file_params)
        file_params = json_post_processing(file_params, method.json_locations + method.kwjson_locations)

        params = join_files_to_params(params, file_params)
        params, kwparams = split_list_dict(params)

        return method, params, kwparams

    def _executeJobPayload(self, job_payload, job):
        LOGGER.debug("DECODE JOB: %s", job_payload)
        method, params, kwparams = self._decodeJobPayload(job_payload)
        # Add progress reporter if necessary:
        if method.progressor:
            LOGGER.debug("kwparams: %s", kwparams)
            kwparams["progress_reporter"] = JobProgressReporter(job, 0.1)
        LOGGER.debug("EXECUTE JOB: %s", job_payload)
        # only the job's own work is timed, so the alarm cannot cut into the queue's bookkeeping; maintenance
        # jobs run as long as their corpus needs and are not timed
        with job_deadline(self._job_timeout if getattr(method, "time_limited", False) else 0):
            result = method(*params, **kwparams)
        LOGGER.debug("FINISHED JOB: %s", job_payload)
        return result

    def _executeJob(self, job):
        if self._executeJobProfiled is not None:
            return self._executeJobProfiled(job)
        return self._executeJobImpl(job)

    def _storeJobResult(self, job, result):
        """Store a finished job's result and answer its id; every execution path goes through here.

        A result returned as an UncacheableResult marks its job first, so that no identical request
        is handed it between the job completing and being marked.
        """
        if isinstance(result, UncacheableResult):
            job.mark_uncacheable()
        return self.queue._dicts_to_grid(result, metadata={"result": True, "job": job.job_id})

    def _executeJobImpl(self, job):
        if time.time() - self.t_last_cleanup >= self.queue.clean_interval:
            try:
                self.queue.clean()
            except pymongo.errors.PyMongoError:
                # periodic housekeeping must not take the worker down with it; the next
                # interval retries once the database is reachable again
                LOGGER.error("Queue cleanup failed, deferring to next interval.", exc_info=True)
            self.t_last_cleanup = time.time()
        try:
            with job as j:
                LOGGER.info("Processing Remote Job: %s", job)
                result = self._executeJobPayload(j["payload"], job)
                LOGGER.debug("Remote Job Result: %s", result)
                # ensure we always have a job_id for finished job payloads
                job.result = self._storeJobResult(job, result)
                LOGGER.info("Finished Remote Job: %s", job)
        except (Exception, JobTimeoutExceeded):
            # the failure may include the Job.__exit__ error() write itself (e.g. the
            # database went away mid-job), in which case the job is still locked by us
            # with its release lost - reconcile before the next claim
            self._needs_lock_reconcile = True
            LOGGER.error("Error occurred while executing job: %s", job, exc_info=True)
        finally:
            # this process takes the next job; a spawning worker's job process ends instead
            return_freed_memory()

    def _startCallbacks(self):
        """Have the callbacks of ended jobs sent next to the job loop (#338), by any worker that polls the queue."""
        callbacks = getattr(self.queue, "callbacks", None)
        if callbacks is not None:
            callbacks.start()

    def run(self):
        self._alive = True
        self._needs_lock_reconcile = False
        self._startCallbacks()
        backoff_seconds = 1
        while self._alive:
            try:
                if self._needs_lock_reconcile:
                    # a previous failure may have left a job locked by this consumer with
                    # its error() release lost; nothing else reclaims a live worker's locks
                    # (orphan release only covers unregistered consumers), so release our
                    # own before claiming anew. Runs BEFORE next() so it can never release
                    # a job we just claimed. No-op when the release already landed.
                    self.queue.release_all_jobs()
                    self._needs_lock_reconcile = False
                job = self.queue.next()
                if job:
                    LOGGER.debug("Found job")
                    self._executeJob(job)
                else:
                    time.sleep(0.1)
                backoff_seconds = 1
            except pymongo.errors.PyMongoError:
                # a transient database outage (e.g. mongod restart during maintenance) must
                # suspend the worker, not kill it: pymongo re-establishes the connection on
                # its own once the server is back, so keep polling with a capped backoff
                LOGGER.error("Queue polling failed, retrying in %d s.", backoff_seconds, exc_info=True)
                time.sleep(backoff_seconds)
                backoff_seconds = min(backoff_seconds * 2, 30)

    def terminate(self):
        self._alive = False


### Helper functions


def from_binary(binary):
    return json.loads(binary.decode("ascii"))


def join_files_to_params(params, file_params):
    for key, val in file_params.items():
        params[key] = val
    return params


def split_list_dict(in_dict):
    L = []
    i = 0
    while i in in_dict:
        L.append(in_dict[i])
        i += 1
    out_dict = {key: val for key, val in in_dict.items() if not isinstance(key, int)}
    return L, out_dict


def json_post_processing(params, locations):
    for f in locations:
        if f in params:
            params[f] = from_binary(params[f])
    return params


def restore_int_keys(params):
    int_dict = {}
    del_keys = []
    for key, val in params.items():
        try:
            key_int = int(key)
            int_dict[key_int] = val
            del_keys.append(key)
        except (TypeError, ValueError):
            pass

    for k in del_keys:
        del params[k]
    params.update(int_dict)
    return params


################################### progress iterator


class NoProgressReporter:
    # mirrors JobProgressReporter so callers can tweak the interval regardless of reporter
    _report_interval = 0

    def set_total(self, total):
        pass

    def step(self):
        pass

    def poll(self):
        pass

    def get_total(self):
        return 1

    def has_total_set(self):
        return True


class JobProgressReporter:
    def __init__(self, job, report_interval):
        self._job = job
        self._total = 1
        self._last_update = time.time()
        self._report_interval = report_interval
        self._count = 0
        self._has_total_set = False
        self._submit_progress(0)

    # Total should be set after creation of this object, in the called function.
    # If total is not set, progress will be reported as absolute number of steps.
    def set_total(self, total):
        self._has_total_set = True
        self._total = total

    def get_total(self):
        return self._total

    def has_total_set(self):
        return self._has_total_set

    def step(self):
        self._count += 1
        self.poll()

    # report progress and check for termination once the interval has passed, without counting a step
    def poll(self):
        now = time.time()
        if now - self._last_update > self._report_interval:
            progress = self._count / self._total
            self._submit_progress(progress)
            if self._check_terminated():
                self._terminate_job()
            self._last_update = now

    def _submit_progress(self, progress):
        self._job.progressor(count=progress)

    def _check_terminated(self):
        return self._job._is_terminated()

    def _terminate_job(self):
        raise Exception("The job received a terminatation message while reporting progress")


class EmptyProgressWrapper:
    def __init__(self, iterable, total=None):
        self._iterable = iterable
        self._iterator: Optional[Iterator] = None
        if total is not None:
            self._length = total
        else:
            self._length = len(iterable)
        self._progress_reporter = JobProgressReporter(None, 1)

    def __iter__(self):
        self._iterator = iter(self._iterable)
        return self

    def __next__(self):
        if self._iterator is None:
            self._iterator = iter(self._iterable)
        self._progress_reporter.step()
        return next(self._iterator)
