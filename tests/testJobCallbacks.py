"""A job tells a callback URL that it has ended (#338).

The request that schedules a job names the URL; once the job is finished, failed or terminated one
POST goes there, signed as Standard Webhooks describes. Whoever may schedule a job could otherwise
make a worker send requests into its network, so most of this file is about what is refused.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time
import unittest
import unittest.mock
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Tuple, cast
from unittest.mock import MagicMock

import falcon
import falcon.testing
import pymongo
import pytest

from mcrit.config.McritConfig import McritConfig
from mcrit.config.QueueConfig import QueueConfig
from mcrit.config.StorageConfig import StorageConfig
from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.libs.mongoqueue import MongoQueue
from mcrit.queue import callbacks as callbacks_module
from mcrit.queue.callbacks import CallbackPolicy, CallbackTarget, CallbackUrlError, JobCallbacks, _utcNow, decodeSecret, parseAuthority, sendCallback, signMessage
from mcrit.queue.LocalQueue import LocalQueue
from mcrit.queue.QueueFactory import QueueFactory
from mcrit.queue.QueueRemoteCalls import QueueRemoteCallee, QueueRemoteCaller, Remote
from mcrit.server import api_reference, application_routes
from mcrit.server.application_routes import JOB_CALLBACK_ROUTES, JobCallbackMiddleware, RepeatedParameterMiddleware
from mcrit.server.JobResource import JobResource
from mcrit.server.StatusResource import StatusResource
from mcrit.storage.StorageFactory import StorageFactory

from .context import getTestMongoServerAndPort

logging.disable(logging.CRITICAL)

# 32 bytes, made for these tests
SECRET = "whsec_" + base64.b64encode(bytes(range(32))).decode("ascii")
HOOK = "https://hooks.example/mcrit?job=1"


def _policy(hosts=("hooks.example",), secret=SECRET, **options):
    return CallbackPolicy(allowed_hosts=hosts, secret=secret, **options)


class SignatureTest(unittest.TestCase):
    """The signature is the one of Standard Webhooks, so a receiver checks it with a library it already has."""

    def test_the_published_example_is_reproduced(self):
        # the worked example of the Standard Webhooks and Svix documentation for verifying by hand
        key = decodeSecret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
        assert key is not None
        self.assertEqual(
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
            signMessage(key, "msg_p5jXN8AQM9LWM0D4loKWxJek", 1614265330, b'{"test": 2432232314}'),
        )

    def test_it_is_the_hmac_of_id_timestamp_and_body_under_the_decoded_secret(self):
        body = b'{"type":"job.finished"}'
        expected = base64.b64encode(hmac.new(bytes(range(32)), b"msg_1.1700000000." + body, hashlib.sha256).digest()).decode("ascii")
        self.assertEqual("v1," + expected, _policy().sign("msg_1", 1700000000, body))

    def test_a_secret_has_the_prefix_and_24_to_64_bytes_of_base64(self):
        encode = lambda size: "whsec_" + base64.b64encode(b"k" * size).decode("ascii")  # noqa: E731
        self.assertEqual(b"k" * 24, decodeSecret(encode(24)))
        self.assertEqual(b"k" * 64, decodeSecret(encode(64)))
        for unusable in (None, "", 7, "whsec_", encode(23), encode(65), encode(32)[6:], "WHSEC_" + encode(32)[6:], "whsec_not base64!", encode(32) + "\n"):
            with self.subTest(secret=unusable):
                self.assertIsNone(decodeSecret(unusable))


class CallbackUrlTest(unittest.TestCase):
    """Which URLs are taken. The host and port have to be on the list exactly as they are spelled there."""

    def assertRefused(self, policy, url):
        with self.assertRaises(CallbackUrlError, msg=repr(url)):
            policy.check(url)

    def test_callbacks_are_off_until_hosts_and_a_secret_are_configured(self):
        self.assertFalse(CallbackPolicy.fromConfig(QueueConfig(QUEUE_CALLBACK_ALLOWED_HOSTS=[], QUEUE_CALLBACK_SECRET=None)).enabled)
        self.assertFalse(CallbackPolicy.fromConfig(QueueConfig(QUEUE_CALLBACK_ALLOWED_HOSTS=[], QUEUE_CALLBACK_SECRET=SECRET)).enabled)
        self.assertFalse(CallbackPolicy.fromConfig(QueueConfig(QUEUE_CALLBACK_ALLOWED_HOSTS=["hooks.example"], QUEUE_CALLBACK_SECRET=None)).enabled)
        self.assertFalse(CallbackPolicy.fromConfig(QueueConfig(QUEUE_CALLBACK_ALLOWED_HOSTS=["hooks.example"], QUEUE_CALLBACK_SECRET="hunter2")).enabled)
        self.assertTrue(CallbackPolicy.fromConfig(QueueConfig(QUEUE_CALLBACK_ALLOWED_HOSTS=["hooks.example"], QUEUE_CALLBACK_SECRET=SECRET)).enabled)
        # a QueueConfig from before the settings existed, as a deployment may still run
        self.assertFalse(CallbackPolicy.fromConfig(object()).enabled)
        for off in (_policy(hosts=()), _policy(secret=None), _policy(hosts=("not a host!",))):
            self.assertRefused(off, HOOK)
            with self.assertRaises(CallbackUrlError):
                off.sign("msg_1", 1, b"") if off._key is None else off.check(HOOK)

    def test_a_listed_host_is_taken_in_one_spelling(self):
        policy = _policy(hosts=("hooks.example", "Sandbox.Example:8443", "127.0.0.1:9000", "[::1]:9000", "[2001:DB8::1]"))
        for url, stored in (
            ("https://hooks.example/mcrit?job=1", "https://hooks.example/mcrit?job=1"),
            ("HTTPS://HOOKS.Example/Path", "https://hooks.example/Path"),
            ("https://hooks.example", "https://hooks.example/"),
            ("https://hooks.example?x=1", "https://hooks.example/?x=1"),
            ("https://hooks.example:443/a", "https://hooks.example/a"),
            ("http://hooks.example:80/a", "http://hooks.example/a"),
            ("http://hooks.example/a", "http://hooks.example/a"),
            ("https://sandbox.example:8443/a", "https://sandbox.example:8443/a"),
            ("http://sandbox.example:8443/a", "http://sandbox.example:8443/a"),
            ("http://127.0.0.1:9000/a", "http://127.0.0.1:9000/a"),
            ("http://[::1]:9000/a", "http://[::1]:9000/a"),
            ("http://[0:0:0:0:0:0:0:1]:9000/a", "http://[::1]:9000/a"),
            ("https://[2001:db8:0::1]/a", "https://[2001:db8::1]/a"),
        ):
            with self.subTest(url=url):
                self.assertEqual(stored, policy.check(url))
        target = policy.resolve("http://[::1]:9000/a?b=c")
        self.assertEqual(CallbackTarget("http", "::1", 9000, "/a?b=c", "http://[::1]:9000/a?b=c"), target)

    def test_a_port_has_to_be_the_listed_one(self):
        policy = _policy(hosts=("hooks.example", "sandbox.example:8443"))
        for url in (
            "https://hooks.example:8443/",
            "https://hooks.example:80/",
            "http://hooks.example:443/",
            "http://hooks.example:8080/",
            "https://sandbox.example/",
            "http://sandbox.example/",
            "https://sandbox.example:443/",
            "https://sandbox.example:8444/",
            "https://hooks.example:0/",
            "https://hooks.example:65536/",
            "https://hooks.example:/",
            "https://hooks.example:-1/",
            "https://hooks.example:44 3/",
            "https://hooks.example:443:443/",
            "https://hooks.example:0443/extra/../",
        ):
            with self.subTest(url=url):
                if url == "https://hooks.example:0443/extra/../":
                    # a leading zero is still the listed port, and the path is the receiver's business
                    self.assertEqual("https://hooks.example/extra/../", policy.check(url))
                else:
                    self.assertRefused(policy, url)

    def test_there_is_no_way_around_the_list(self):
        policy = _policy(hosts=("hooks.example", "127.0.0.1:9000", "[::1]:9000", "10.0.0.5"))
        for url in (
            # other schemes, and no scheme
            "ftp://hooks.example/",
            "file:///etc/passwd",
            "gopher://hooks.example/",
            "javascript://hooks.example/",
            "//hooks.example/",
            "hooks.example/",
            "https:/hooks.example/",
            "https:hooks.example/",
            "https:///hooks.example/",
            # userinfo, in every place a parser might look for the host
            "https://hooks.example@evil.example/",
            "https://evil.example@hooks.example/",
            "https://user:password@hooks.example/",
            "https://hooks.example:443@evil.example/",
            "https://@hooks.example/",
            "https://hooks.example%40evil.example/",
            "https://evil.example\\@hooks.example/",
            "https://evil.example#@hooks.example/",
            # another host that only contains the listed one
            "https://hooks.example.evil.example/",
            "https://evilhooks.example/",
            "https://sub.hooks.example/",
            "https://evil.example/hooks.example",
            "https://evil.example?hooks.example",
            "https://evil.example/?x=https://hooks.example/",
            # the same name spelled another way
            "https://hooks.example./",
            "https://.hooks.example/",
            "https://hooks..example/",
            "https://hooks%2eexample/",
            "https://h%6foks.example/",
            "https://hooks.example%00.evil.example/",
            "https://hooks.example%2f@evil.example/",
            "https://hooks\u3002example/",
            "https://\uff48ooks.example/",
            "https://h\u043eoks.example/",
            "https://xn--hoks-55a.example/",
            # whitespace and control characters, which URL parsers drop silently
            " https://hooks.example/",
            "https://hooks.example/ ",
            "https://hooks.example/a b",
            "https://hooks.\texample/",
            "https://evil.example\r\n.hooks.example/",
            "https://hooks.example/\r\nHost: evil.example",
            "https://hooks.example/\x00",
            "https://hooks.example\\.evil.example/",
            # 127.0.0.1 and 10.0.0.5 in the other ways an address can be written
            "http://127.1:9000/",
            "http://2130706433:9000/",
            "http://0x7f000001:9000/",
            "http://0x7f.0.0.1:9000/",
            "http://0177.0.0.1:9000/",
            "http://127.0.0.01:9000/",
            "http://127.0.0.1.:9000/",
            "http://localhost:9000/",
            "http://[::ffff:127.0.0.1]:9000/",
            "http://[::ffff:7f00:1]:9000/",
            "http://[::127.0.0.1]:9000/",
            "http://0:9000/",
            "http://10.5/",
            "http://167772165/",
            "http://[::ffff:10.0.0.5]/",
            # IPv6 without brackets, with a zone, or not an address
            "http://::1:9000/",
            "http://[::1%25lo]:9000/",
            "http://[::1%lo]:9000/",
            "http://[::1]9000/",
            "http://[::1/",
            "http://[hooks.example]/",
            "http://[::2]:9000/",
            "http://[::1]/",
            # a fragment, too long, not a string
            "https://hooks.example/#x",
            "https://hooks.example/" + "a" * 2048,
            "",
            None,
            7,
            ["https://hooks.example/"],
            b"https://hooks.example/",
        ):
            with self.subTest(url=url):
                self.assertRefused(policy, url)

    def test_what_is_sent_to_is_what_was_checked(self):
        # the stored URL reads the same when it is read again, and names the host that is connected to
        policy = _policy(hosts=("hooks.example", "[::1]:9000"))
        for url in ("HTTPS://Hooks.Example:443/a?b=c", "http://[0::1]:9000"):
            stored = policy.check(url)
            self.assertEqual(stored, policy.check(stored))
            target = policy.resolve(stored)
            self.assertEqual(stored, target.url)
            self.assertIn(target.host, ("hooks.example", "::1"))

    def test_an_address_is_read_in_dotted_decimal_only(self):
        self.assertEqual(("127.0.0.1", None), parseAuthority("127.0.0.1"))
        self.assertEqual(("host_1.internal", 8080), parseAuthority("Host_1.Internal:8080"))
        for authority in ("127.1", "1.2.3.4.5", "256.1.1.1", "0x10", "example.0x", "example.123", "-a.example", "a-.example", "a" * 64 + ".example", "", ":80", "a:b"):
            with self.subTest(authority=authority):
                with self.assertRaises(ValueError):
                    parseAuthority(authority)

    def test_the_secret_is_not_in_what_the_config_shows(self):
        queue_config = QueueConfig(QUEUE_CALLBACK_ALLOWED_HOSTS=["hooks.example"], QUEUE_CALLBACK_SECRET=SECRET)
        self.assertNotIn(SECRET, repr(queue_config))
        self.assertNotIn("QUEUE_CALLBACK_SECRET", queue_config.toDict())
        self.assertEqual(["hooks.example"], queue_config.toDict()["QUEUE_CALLBACK_ALLOWED_HOSTS"])
        policy = CallbackPolicy.fromConfig(queue_config)
        self.assertNotIn(SECRET[6:], repr(policy) + repr(vars(policy)))

    def test_the_settings_can_come_from_the_environment(self):
        saved = {name: os.environ.get(name) for name in ("MCRIT_CALLBACK_ALLOWED_HOSTS", "MCRIT_CALLBACK_SECRET")}
        try:
            os.environ["MCRIT_CALLBACK_ALLOWED_HOSTS"] = "hooks.example, sandbox.example:8443 ,"
            os.environ["MCRIT_CALLBACK_SECRET"] = SECRET
            queue_config = QueueConfig()
            self.assertEqual(["hooks.example", "sandbox.example:8443"], queue_config.QUEUE_CALLBACK_ALLOWED_HOSTS)
            self.assertTrue(CallbackPolicy.fromConfig(queue_config).enabled)
            del os.environ["MCRIT_CALLBACK_ALLOWED_HOSTS"], os.environ["MCRIT_CALLBACK_SECRET"]
            self.assertEqual([], QueueConfig().QUEUE_CALLBACK_ALLOWED_HOSTS)
            self.assertIsNone(QueueConfig().QUEUE_CALLBACK_SECRET)
        finally:
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value


class _Receiver:
    """Stands in for sendCallback: records what would be sent and answers what the test lined up."""

    def __init__(self):
        self.requests = []
        self.answers = []

    def __call__(self, target, headers, body, timeout):
        self.requests.append({"target": target, "headers": dict(headers), "body": body, "timeout": timeout})
        answer = self.answers.pop(0) if self.answers else 200
        if isinstance(answer, BaseException):
            raise answer
        return answer


class _TestWorker(QueueRemoteCallee):
    @Remote()
    def answer(self, value):
        return {"value": value}

    @Remote()
    def explode(self, value):
        raise RuntimeError(f"no result for {value}")


_TestCaller = QueueRemoteCaller(_TestWorker)


class LocalQueueCallbackTest(unittest.TestCase):
    """What happens to a job's callback, on the queue in memory; MongoQueueCallbackTest repeats it on MongoDB."""

    JOBS_WAIT_FOR_A_WORKER = False

    def setUp(self):
        self.queue: Any = LocalQueue()
        self.queue.set_worker(_TestWorker(self.queue))
        self.caller = _TestCaller(self.queue)
        self.receiver = self._attach(self.queue)

    def _runQueuedJobs(self):
        """LocalQueue runs every job as it is put."""

    def _storedJob(self, job_id):
        return self.queue._jobs[job_id]

    def _tamperWithCallbackUrl(self, job_id, url):
        self.queue._jobs[job_id]["callbacks"][0]["url"] = url

    def _terminatedJobWithCallback(self):
        job_id = self.caller.answer(1)
        self.queue.get_job(job_id).terminate()
        self.assertIsNotNone(self.queue.callbacks.schedule(job_id, HOOK))
        return job_id

    def _attach(self, queue, policy=None):
        receiver = _Receiver()
        queue.callbacks = JobCallbacks(queue, policy or _policy(), send=receiver)
        # the tests send by hand, at the times they choose
        queue.callbacks.start = lambda: None
        return receiver

    def _signatureIsValid(self, request):
        headers = request["headers"]
        signed = f"{headers['webhook-id']}.{headers['webhook-timestamp']}.".encode() + request["body"]
        expected = "v1," + base64.b64encode(hmac.new(bytes(range(32)), signed, hashlib.sha256).digest()).decode("ascii")
        return hmac.compare_digest(expected, headers["webhook-signature"])

    def test_a_finished_job_is_reported_once(self):
        job_id = self.caller.answer(1, callback_url=HOOK)
        # a job on MongoDB waits for a worker, and nothing is sent before it has ended
        sent_before_it_ran = self.queue.callbacks.deliverDue()
        self.assertEqual(0 if self.JOBS_WAIT_FOR_A_WORKER else 1, sent_before_it_ran)
        self._runQueuedJobs()
        self.assertEqual(1, sent_before_it_ran + self.queue.callbacks.deliverDue())
        self.assertEqual(0, self.queue.callbacks.deliverDue())
        self.assertEqual(0, self.queue.callbacks.deliverDue(_utcNow() + timedelta(days=1)))
        (request,) = self.receiver.requests
        self.assertEqual(CallbackTarget("https", "hooks.example", 443, "/mcrit?job=1", HOOK), request["target"])
        self.assertEqual(5, request["timeout"])
        message = json.loads(request["body"])
        self.assertEqual({"type", "timestamp", "data"}, set(message))
        self.assertEqual("job.finished", message["type"])
        self.assertRegex(message["timestamp"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        job = self.caller.getJob(job_id)
        self.assertEqual({"job_id": str(job_id), "method": "answer", "state": "finished", "result_id": str(job.result), "error": None}, message["data"])
        headers = request["headers"]
        self.assertEqual({"Content-Type", "User-Agent", "webhook-id", "webhook-timestamp", "webhook-signature"}, set(headers))
        self.assertRegex(headers["webhook-id"], r"^msg_[0-9a-f]{32}$")
        self.assertLess(abs(int(headers["webhook-timestamp"]) - time.time()), 60)
        self.assertTrue(self._signatureIsValid(request))
        self.assertEqual("application/json", headers["Content-Type"])

    def test_the_job_shows_its_callback_without_the_path_the_body_or_the_secret(self):
        job_id = self.caller.answer(1, callback_url="https://hooks.example/token-in-the-path?key=token-in-the-query")
        self._runQueuedJobs()
        for shown in (self.caller.getJobData(job_id), self.caller.getQueueData(0, 0)[0]):
            (callback,) = shown["callbacks"]
            self.assertEqual({"id", "url", "state", "attempts", "delivered_at", "last_result"}, set(callback))
            self.assertEqual(("https://hooks.example", "pending", 0, None), (callback["url"], callback["state"], callback["attempts"], callback["delivered_at"]))
        self.queue.callbacks.deliverDue()
        shown = self.caller.getJobData(job_id)
        (callback,) = shown["callbacks"]
        self.assertEqual(("delivered", 1, "HTTP 200"), (callback["state"], callback["attempts"], callback["last_result"]))
        self.assertIsNotNone(callback["delivered_at"])
        self.assertEqual(self.receiver.requests[0]["headers"]["webhook-id"], callback["id"])
        everything = repr(shown) + repr(self._storedJob(job_id))
        self.assertNotIn(SECRET[6:], everything)
        self.assertNotIn("v1,", everything)
        self.assertNotIn("token-in", repr(shown))
        # a job without a callback is answered as it always was
        plain = self.caller.getJobData(self.caller.answer(99))
        self.assertIsNone(plain.get("callbacks"))
        self.assertEqual(plain, self.caller.getJob(plain["_id"])._data)

    def test_a_failed_job_is_reported_with_its_error(self):
        job_id = self.caller.explode(7, callback_url=HOOK)
        self._runQueuedJobs()
        self.assertEqual(1, self.queue.callbacks.deliverDue())
        message = json.loads(self.receiver.requests[0]["body"])
        self.assertEqual("job.failed", message["type"])
        self.assertEqual({"job_id": str(job_id), "method": "explode", "state": "failed", "result_id": None, "error": "RuntimeError: no result for 7"}, message["data"])

    def test_a_terminated_job_is_reported(self):
        job_id = self._terminatedJobWithCallback()
        self.assertEqual(1, self.queue.callbacks.deliverDue())
        message = json.loads(self.receiver.requests[0]["body"])
        self.assertEqual(("job.terminated", "terminated", str(job_id)), (message["type"], message["data"]["state"], message["data"]["job_id"]))
        self.assertEqual(0, self.queue.callbacks.deliverDue(_utcNow() + timedelta(days=1)))

    def test_a_request_answered_from_an_existing_job_gets_its_own_callback(self):
        first = self.caller.answer(1, callback_url=HOOK)
        self._runQueuedJobs()
        self.queue.callbacks.deliverDue()
        # the identical request is answered with the job that has finished already
        second = self.caller.answer(1, callback_url="https://hooks.example/other")
        self.assertEqual(first, second)
        third = self.caller.answer(1)
        self.assertEqual(first, third)
        self._runQueuedJobs()
        self.assertEqual(1, self.queue.callbacks.deliverDue())
        self.assertEqual(0, self.queue.callbacks.deliverDue())
        self.assertEqual(["/mcrit?job=1", "/other"], [request["target"].request_target for request in self.receiver.requests])
        ids = [request["headers"]["webhook-id"] for request in self.receiver.requests]
        self.assertEqual(2, len(set(ids)))
        self.assertEqual([request["body"] for request in self.receiver.requests][0][:20], self.receiver.requests[1]["body"][:20])
        self.assertEqual(["delivered", "delivered"], [callback["state"] for callback in self.caller.getJobData(first)["callbacks"]])

    def test_a_failing_receiver_gets_two_retries_under_the_same_id_and_never_touches_the_job(self):
        self.receiver.answers = [500, TimeoutError("the receiver did not answer"), 302, 200]
        job_id = self.caller.answer(1, callback_url=HOOK)
        self._runQueuedJobs()
        result_before = self.caller.getJob(job_id).result
        start = _utcNow()
        self.assertEqual(1, self.queue.callbacks.deliverDue(start))
        # not before its time: 10 seconds to the second attempt, 60 more to the third
        self.assertEqual(0, self.queue.callbacks.deliverDue(start + timedelta(seconds=9)))
        self.assertEqual(1, self.queue.callbacks.deliverDue(start + timedelta(seconds=11)))
        self.assertEqual(0, self.queue.callbacks.deliverDue(start + timedelta(seconds=60)))
        self.assertEqual(1, self.queue.callbacks.deliverDue(start + timedelta(seconds=72)))
        # and that was the last one, although the receiver would answer 200 now
        self.assertEqual(0, self.queue.callbacks.deliverDue(start + timedelta(days=30)))
        self.assertEqual(3, len(self.receiver.requests))
        self.assertEqual(1, len({request["headers"]["webhook-id"] for request in self.receiver.requests}))
        self.assertEqual(1, len({request["body"] for request in self.receiver.requests}))
        self.assertTrue(all(self._signatureIsValid(request) for request in self.receiver.requests))
        (callback,) = self.caller.getJobData(job_id)["callbacks"]
        self.assertEqual(("failed", 3, None, "HTTP 302"), (callback["state"], callback["attempts"], callback["delivered_at"], callback["last_result"]))
        job = self.caller.getJob(job_id)
        self.assertEqual((result_before, True, False), (job.result, job.is_finished, job.is_failed))
        self.assertEqual("finished", self.queue._identifyJobState(self._storedJob(job_id)))

    def test_a_retry_that_gets_through_ends_it(self):
        self.receiver.answers = [503, 204]
        job_id = self.caller.answer(1, callback_url=HOOK)
        self._runQueuedJobs()
        start = _utcNow()
        self.assertEqual(1, self.queue.callbacks.deliverDue(start))
        self.assertEqual(1, self.queue.callbacks.deliverDue(start + timedelta(seconds=11)))
        self.assertEqual(0, self.queue.callbacks.deliverDue(start + timedelta(days=1)))
        (callback,) = self.caller.getJobData(job_id)["callbacks"]
        self.assertEqual(("delivered", 2, "HTTP 204"), (callback["state"], callback["attempts"], callback["last_result"]))

    def test_an_attempt_is_spent_before_it_is_sent(self):
        # a sender that dies in the middle of an attempt, here by an error nothing catches, has used
        # it up: whoever looks next waits for the retry instead of sending right away again
        self.receiver.answers = [KeyboardInterrupt()]
        job_id = self.caller.answer(1, callback_url=HOOK)
        self._runQueuedJobs()
        start = _utcNow()
        with self.assertRaises(KeyboardInterrupt):
            self.queue.callbacks.deliverDue(start)
        (callback,) = self.caller.getJobData(job_id)["callbacks"]
        self.assertEqual(("pending", 1), (callback["state"], callback["attempts"]))
        self.assertEqual(0, self.queue.callbacks.deliverDue(start + timedelta(seconds=5)))
        self.assertEqual(1, self.queue.callbacks.deliverDue(start + timedelta(seconds=11)))
        self.assertEqual(1, len({request["headers"]["webhook-id"] for request in self.receiver.requests}))

    def test_a_url_that_is_not_allowed_schedules_nothing(self):
        for url in ("https://evil.example/", "https://hooks.example@evil.example/", "http://169.254.169.254/latest/meta-data/", "ftp://hooks.example/", 7):
            with self.subTest(url=url):
                with self.assertRaises(CallbackUrlError):
                    self.caller.answer(1, callback_url=url)
        self.assertEqual(0, self.queue.get_job_count())
        self.assertEqual([], self.receiver.requests)

    def test_without_configuration_a_callback_is_refused_and_nothing_is_scheduled(self):
        for off in (None, JobCallbacks(self.queue, CallbackPolicy()), JobCallbacks(self.queue, _policy(secret=None))):
            self.queue.callbacks = off
            with self.assertRaises(CallbackUrlError):
                self.caller.answer(1, callback_url=HOOK)
            self.assertEqual(0, self.queue.get_job_count())
        # and a job without a callback is scheduled as it always was
        self.assertIsNotNone(self.caller.answer(1))
        self.assertEqual(1, self.queue.get_job_count())

    def test_the_url_is_checked_again_before_it_is_sent(self):
        job_id = self.caller.answer(1, callback_url=HOOK)
        other_job_id = self.caller.answer(2, callback_url=HOOK)
        self._runQueuedJobs()
        # the host is taken off the list, and one stored URL is changed behind the queue's back
        self._tamperWithCallbackUrl(other_job_id, "http://169.254.169.254/latest/meta-data/")
        self.queue.callbacks.policy = _policy(hosts=("elsewhere.example",))
        self.assertEqual(2, self.queue.callbacks.deliverDue())
        self.assertEqual([], self.receiver.requests)
        for rejected in (job_id, other_job_id):
            (callback,) = self.caller.getJobData(rejected)["callbacks"]
            self.assertEqual(("rejected", 1, "not allowed"), (callback["state"], callback["attempts"], callback["last_result"]))
        self.assertEqual(0, self.queue.callbacks.deliverDue(_utcNow() + timedelta(days=1)))

    def test_a_callback_goes_with_its_job(self):
        job_id = self.caller.answer(1, callback_url=HOOK)
        self._runQueuedJobs()
        self.queue.delete_job(job_id)
        self.assertEqual(0, self.queue.callbacks.deliverDue())
        self.assertIsNone(self.queue.callbacks.schedule(job_id, HOOK))
        self.assertIsNone(self.queue.callbacks.schedule("not an id", HOOK))
        self.assertEqual([], self.receiver.requests)


class LocalQueueThreadTest(unittest.TestCase):
    def setUp(self):
        self.queue = LocalQueue()
        self.queue.set_worker(_TestWorker(self.queue))
        self.caller = _TestCaller(self.queue)

    def test_a_local_queue_sends_from_a_thread_of_its_own(self):
        # there is no worker loop to send from: the first callback starts the thread, and the call
        # that scheduled the job has long returned when a slow receiver answers
        sent = threading.Event()
        release = threading.Event()

        def slow_receiver(target, headers, body, timeout):
            release.wait(10)
            sent.set()
            return 200

        self.queue.callbacks = JobCallbacks(self.queue, _policy(), send=slow_receiver)
        try:
            started = time.monotonic()
            job_id = self.caller.answer(1, callback_url=HOOK)
            self.assertLess(time.monotonic() - started, 5)
            self.assertTrue(self.caller.getJob(job_id).is_finished)
            self.assertFalse(sent.is_set())
            release.set()
            self.assertTrue(sent.wait(10))
        finally:
            release.set()
            self.queue.callbacks.stop()

    def test_the_thread_stays_off_while_callbacks_are_off(self):
        callbacks = JobCallbacks(self.queue, CallbackPolicy())
        callbacks.start()
        self.assertIsNone(callbacks._thread)


@pytest.mark.mongo
class MongoQueueCallbackTest(LocalQueueCallbackTest):
    DB_NAME = "test_job_callbacks"
    JOBS_WAIT_FOR_A_WORKER = True

    def setUp(self):
        self.client = pymongo.MongoClient(os.environ.get("TEST_MONGODB"))
        self.client.drop_database(self.DB_NAME)
        self.queue_config = QueueConfig(QUEUE_CALLBACK_ALLOWED_HOSTS=[], QUEUE_CALLBACK_SECRET=None)
        self.queue_config.QUEUE_SERVER, self.queue_config.QUEUE_PORT = getTestMongoServerAndPort()
        self.queue_config.QUEUE_MONGODB_DBNAME = self.DB_NAME
        # a job fails for good at its second error, so the first one is a retry
        self.queue = MongoQueue(self.queue_config, "worker_1", max_attempts=2)
        self.worker = _TestWorker(self.queue)
        self.caller = _TestCaller(self.queue)
        self.receiver = self._attach(self.queue)

    def tearDown(self):
        self.queue.unregisterWorker()
        self.client.drop_database(self.DB_NAME)

    def _runQueuedJobs(self):
        while True:
            job = self.queue.next()
            if job is None:
                return
            self.worker._executeJob(job)

    def _storedJob(self, job_id):
        return self.queue._getCollection().find_one({"_id": pymongo.collection.ObjectId(job_id)})

    def _tamperWithCallbackUrl(self, job_id, url):
        self.queue._getCollection().update_one({"_id": pymongo.collection.ObjectId(job_id)}, {"$set": {"callbacks.0.url": url}})

    def _terminatedJobWithCallback(self):
        job_id = self.caller.answer(1, callback_url=HOOK)
        self.assertIsNotNone(self.queue.next())
        self.assertEqual(0, self.queue.callbacks.deliverDue())
        self.queue.get_job(job_id).terminate()
        return job_id

    def test_a_job_that_is_retried_is_reported_when_it_has_ended_for_good(self):
        job_id = self.caller.explode(7, callback_url=HOOK)
        self.worker._executeJob(self.queue.next())
        # one attempt is left, the job is queued again and nobody is told yet
        self.assertEqual("queued", self.queue._identifyJobState(self._storedJob(job_id)))
        self.assertEqual(0, self.queue.callbacks.deliverDue())
        self.worker._executeJob(self.queue.next())
        self.assertEqual("failed", self.queue._identifyJobState(self._storedJob(job_id)))
        self.assertEqual(1, self.queue.callbacks.deliverDue())
        self.assertEqual(0, self.queue.callbacks.deliverDue(_utcNow() + timedelta(days=1)))
        self.assertEqual("job.failed", json.loads(self.receiver.requests[0]["body"])["type"])

    def test_a_job_taken_over_after_a_worker_crash_is_reported_once(self):
        job_id = self.caller.answer(1, callback_url=HOOK)
        crashed = MongoQueue(self.queue_config, "worker_that_dies", max_attempts=2)
        self.assertIsNotNone(crashed.next())
        self.assertEqual(0, self.queue.callbacks.deliverDue())
        # the worker is gone without a word; its job goes back to the queue, as release_orphaned_jobs does it
        crashed._stopHeartbeatThread()
        self.queue.release_all_jobs("worker_that_dies")
        self.assertEqual("queued", self.queue._identifyJobState(self._storedJob(job_id)))
        self.assertEqual(0, self.queue.callbacks.deliverDue())
        self._runQueuedJobs()
        self.assertEqual(1, self.queue.callbacks.deliverDue())
        self.assertEqual(0, self.queue.callbacks.deliverDue(_utcNow() + timedelta(days=1)))
        (request,) = self.receiver.requests
        self.assertEqual("job.finished", json.loads(request["body"])["type"])

    def test_a_job_whose_worker_crashed_on_its_last_attempt_is_reported_as_failed(self):
        job_id = self.caller.answer(1, callback_url=HOOK)
        for _ in range(2):
            self.assertIsNotNone(self.queue.next())
            self.queue.release_all_jobs()
        self.assertEqual("failed", self.queue._identifyJobState(self._storedJob(job_id)))
        self.assertEqual(1, self.queue.callbacks.deliverDue())
        message = json.loads(self.receiver.requests[0]["body"])
        self.assertEqual(("job.failed", None), (message["type"], message["data"]["error"]))

    def test_two_workers_do_not_both_send_an_attempt(self):
        self.caller.answer(1, callback_url=HOOK)
        self._runQueuedJobs()
        other_queue = MongoQueue(self.queue_config, "worker_2", max_attempts=2)
        other_receiver = self._attach(other_queue)
        try:
            now = _utcNow()
            # both have read the callback as due before either takes it
            store, other_store = self.queue.callbacks._store, other_queue.callbacks._store
            job = self._storedJob(self.queue.get_jobs(0, 0)[0].job_id)
            entry = job["callbacks"][0]
            first = store.claim(now, (10, 60))
            self.assertIsNotNone(first)
            stale = other_store._collection().update_one(
                {"_id": job["_id"], "callbacks": {"$elemMatch": {"id": entry["id"], "attempts": entry["attempts"], "due_at": entry["due_at"]}}},
                {"$set": {"callbacks.$.attempts": 1}},
            )
            self.assertEqual(0, stale.modified_count)
            self.assertIsNone(other_store.claim(now, (10, 60)))
            self.assertEqual(0, other_queue.callbacks.deliverDue(now))
            self.assertEqual([], other_receiver.requests)
        finally:
            other_queue.unregisterWorker()

    def test_only_jobs_with_a_callback_are_looked_at(self):
        for value in range(20):
            self.caller.answer(value)
        self.caller.answer(100, callback_url=HOOK)
        self._runQueuedJobs()
        store = self.queue.callbacks._store
        plan = store._collection().find({"callbacks": {"$elemMatch": {"due_at": {"$lte": _utcNow()}}}, **store._ENDED}).explain()
        self.assertEqual(1, plan["executionStats"]["totalDocsExamined"])
        self.assertEqual(1, self.queue.callbacks.deliverDue())

    def test_a_worker_sends_while_it_polls_and_the_server_does_not(self):
        self.queue_config.QUEUE_CALLBACK_ALLOWED_HOSTS = ["hooks.example"]
        self.queue_config.QUEUE_CALLBACK_SECRET = SECRET
        config = McritConfig()
        config.QUEUE_CONFIG = self.queue_config
        queue = QueueFactory.getQueue(config, consumer_id="worker_3")
        self.assertIsInstance(queue.callbacks, JobCallbacks)
        self.assertTrue(queue.callbacks.policy.enabled)
        sent = threading.Event()
        queue.callbacks._send = lambda target, headers, body, timeout: sent.set() or 200
        queue.callbacks.POLL_INTERVAL = 0.05
        worker = _TestWorker(queue)
        caller = _TestCaller(QueueFactory.getQueue(config, consumer_id="index"))
        loop = threading.Thread(target=worker.run, daemon=True)
        try:
            caller.answer(1, callback_url=HOOK)
            # scheduling starts no thread on the side that only schedules
            self.assertIsNone(caller.queue.callbacks._thread)
            loop.start()
            self.assertTrue(sent.wait(20))
        finally:
            worker.terminate()
            loop.join(10)
            queue.callbacks.stop()
            queue.unregisterWorker()


class _RecordingHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        server = cast("_ReceiverServer", self.server)
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        server.seen.append({"path": self.path, "headers": {key.lower(): value for key, value in self.headers.items()}, "body": body})
        server.behave(self)

    def do_GET(self):
        cast("_ReceiverServer", self.server).seen.append({"path": self.path, "method": "GET"})
        self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):
        pass


class _ReceiverServer(HTTPServer):
    def __init__(self, behave):
        super().__init__(("127.0.0.1", 0), _RecordingHandler)
        self.seen: List[Dict[str, Any]] = []
        self.behave = behave


def _startReceiver(behave):
    server = _ReceiverServer(behave)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _answer(status, headers=()):
    def behave(handler):
        handler.send_response(status)
        for name, value in headers:
            handler.send_header(name, value)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    return behave


class RealRequestTest(unittest.TestCase):
    """The request as it goes over a socket, to receivers on this machine."""

    def setUp(self):
        self.servers = []
        self.queue = LocalQueue()
        self.queue.set_worker(_TestWorker(self.queue))
        self.caller = _TestCaller(self.queue)

    def tearDown(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()

    def _receiver(self, behave):
        server = _startReceiver(behave)
        self.servers.append(server)
        return server

    def _callbacksFor(self, *servers, **options):
        policy = _policy(hosts=tuple(f"127.0.0.1:{server.server_port}" for server in servers), **options)
        self.queue.callbacks = JobCallbacks(self.queue, policy)
        self.queue.callbacks.start = lambda: None
        return self.queue.callbacks

    def test_a_receiver_can_verify_the_request(self):
        receiver = self._receiver(_answer(204))
        callbacks = self._callbacksFor(receiver)
        job_id = self.caller.answer(1, callback_url=f"http://127.0.0.1:{receiver.server_port}/hook?source=mcrit")
        self.assertEqual(1, callbacks.deliverDue())
        (seen,) = receiver.seen
        self.assertEqual("/hook?source=mcrit", seen["path"])
        headers = seen["headers"]
        self.assertEqual(f"127.0.0.1:{receiver.server_port}", headers["host"])
        self.assertEqual("application/json", headers["content-type"])
        self.assertEqual(str(len(seen["body"])), headers["content-length"])
        signed = f"{headers['webhook-id']}.{headers['webhook-timestamp']}.".encode() + seen["body"]
        expected = base64.b64encode(hmac.new(bytes(range(32)), signed, hashlib.sha256).digest()).decode("ascii")
        self.assertEqual("v1," + expected, headers["webhook-signature"])
        self.assertEqual(job_id, json.loads(seen["body"])["data"]["job_id"])
        self.assertNotIn(SECRET[6:], repr(seen))
        self.assertEqual("delivered", self.caller.getJobData(job_id)["callbacks"][0]["state"])

    def test_a_redirect_is_not_followed(self):
        inside = self._receiver(_answer(200))
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                redirecting = self._receiver(_answer(status, [("Location", f"http://127.0.0.1:{inside.server_port}/internal")]))
                # the place it points to is even on the list
                callbacks = self._callbacksFor(redirecting, inside, retry_delays=())
                job_id = self.caller.answer(status, callback_url=f"http://127.0.0.1:{redirecting.server_port}/hook")
                self.assertEqual(1, callbacks.deliverDue())
                self.assertEqual(1, len(redirecting.seen))
                self.assertEqual([], inside.seen)
                (callback,) = self.caller.getJobData(job_id)["callbacks"]
                self.assertEqual(("failed", f"HTTP {status}"), (callback["state"], callback["last_result"]))

    def test_a_receiver_that_does_not_answer_costs_the_timeout_and_no_more(self):
        release = threading.Event()
        silent = self._receiver(lambda handler: release.wait(20))
        try:
            callbacks = self._callbacksFor(silent, timeout=0.3, retry_delays=())
            job_id = self.caller.answer(1, callback_url=f"http://127.0.0.1:{silent.server_port}/hook")
            started = time.monotonic()
            self.assertEqual(1, callbacks.deliverDue())
            self.assertLess(time.monotonic() - started, 5)
            (callback,) = self.caller.getJobData(job_id)["callbacks"]
            self.assertEqual(("failed", "TimeoutError"), (callback["state"], callback["last_result"]))
            self.assertTrue(self.caller.getJob(job_id).is_finished)
        finally:
            release.set()

    def test_nobody_listening_is_a_failed_attempt(self):
        closed = self._receiver(_answer(200))
        port = closed.server_port
        callbacks = self._callbacksFor(closed, retry_delays=())
        closed.shutdown()
        closed.server_close()
        self.servers.remove(closed)
        job_id = self.caller.answer(1, callback_url=f"http://127.0.0.1:{port}/hook")
        self.assertEqual(1, callbacks.deliverDue())
        (callback,) = self.caller.getJobData(job_id)["callbacks"]
        self.assertEqual(("failed", "ConnectionRefusedError"), (callback["state"], callback["last_result"]))

    def test_proxy_settings_are_not_used(self):
        receiver = self._receiver(_answer(200))
        proxy = self._receiver(_answer(200))
        saved = {name: os.environ.get(name) for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY")}
        try:
            for name in saved:
                os.environ[name] = f"http://127.0.0.1:{proxy.server_port}"
            status = sendCallback(CallbackTarget("http", "127.0.0.1", receiver.server_port, "/hook", ""), {"Content-Type": "application/json"}, b"{}", 5)
        finally:
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
        self.assertEqual(200, status)
        self.assertEqual(1, len(receiver.seen))
        self.assertEqual([], proxy.seen)

    def test_https_is_sent_with_certificate_checks(self):
        made = {}

        class FakeConnection:
            def __init__(self, host, port, timeout=None, context=None):
                made.update(host=host, port=port, timeout=timeout, context=context)

            def request(self, method, url, body=None, headers=None):
                made.update(method=method, url=url)

            def getresponse(self):
                return MagicMock(status=202)

            def close(self):
                made["closed"] = True

        with unittest.mock.patch.object(callbacks_module.http.client, "HTTPSConnection", FakeConnection):
            status = sendCallback(CallbackTarget("https", "hooks.example", 443, "/hook", "https://hooks.example/hook"), {}, b"{}", 5)
        self.assertEqual(202, status)
        self.assertEqual(("hooks.example", 443, "POST", "/hook", True), (made["host"], made["port"], made["method"], made["url"], made["closed"]))
        self.assertTrue(made["context"].check_hostname)
        self.assertEqual(callbacks_module.ssl.CERT_REQUIRED, made["context"].verify_mode)


def _memoryConfig(allowed_hosts=("hooks.example",), secret=SECRET):
    config = McritConfig()
    config.STORAGE_CONFIG = StorageConfig(STORAGE_METHOD=StorageFactory.STORAGE_METHOD_MEMORY)
    config.QUEUE_CONFIG = QueueConfig(QUEUE_METHOD=QueueFactory.QUEUE_METHOD_FAKE, QUEUE_CALLBACK_ALLOWED_HOSTS=list(allowed_hosts), QUEUE_CALLBACK_SECRET=secret)
    return config


class CallbackRequestTest(unittest.TestCase):
    """callback_url on the REST API, against an index in memory."""

    def _client(self, config):
        self.index = MinHashIndex(config)
        self.received = []
        self.sent = threading.Event()

        def receive(target, headers, body, timeout):
            self.received.append({"target": target, "headers": dict(headers), "body": body})
            self.sent.set()
            return 200

        self.index.queue.callbacks._send = receive
        self.addCleanup(self.index.queue.callbacks.stop)
        app = falcon.App(middleware=[RepeatedParameterMiddleware(), JobCallbackMiddleware(self.index)])
        status = StatusResource(self.index)
        jobs = JobResource(self.index)
        app.add_route("/status", status, suffix="status")
        app.add_route("/rebuild_index", status, suffix="rebuild_index")
        app.add_route("/jobs", jobs, suffix="collection")
        app.add_route("/jobs/{job_id}", jobs)
        return falcon.testing.TestClient(app)

    def test_a_scheduled_job_calls_back(self):
        client = self._client(_memoryConfig())
        response = client.simulate_get("/rebuild_index", params={"callback_url": "https://Hooks.Example/done?token=abc"})
        self.assertEqual(200, response.status_code)
        job_id = response.json["data"]
        self.assertTrue(self.sent.wait(10))
        (received,) = self.received
        self.assertEqual("https://hooks.example/done?token=abc", received["target"].url)
        message = json.loads(received["body"])
        self.assertEqual(("job.finished", job_id, "rebuildIndex"), (message["type"], message["data"]["job_id"], message["data"]["method"]))
        # the result the callback names is the one the API serves
        self.assertEqual(message["data"]["result_id"], client.simulate_get(f"/jobs/{job_id}").json["data"]["result"])
        for answered in (client.simulate_get(f"/jobs/{job_id}").text, client.simulate_get("/jobs").text):
            self.assertIn('"url": "https://hooks.example"', answered)
            self.assertNotIn("token=abc", answered)
            self.assertNotIn("/done", answered)
            self.assertNotIn(SECRET[6:], answered)
            self.assertNotIn("v1,", answered)
            self.assertNotIn("job.finished", answered)

    def test_a_refused_url_is_a_400_and_schedules_nothing(self):
        client = self._client(_memoryConfig())
        for url in (
            "https://evil.example/",
            "https://hooks.example@evil.example/",
            "https://hooks.example:8443/",
            "https://hooks.example./",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://localhost/",
            "file:///etc/passwd",
            "https://h%6foks.example/",
            "",
        ):
            with self.subTest(url=url):
                response = client.simulate_get("/rebuild_index", params={"callback_url": url})
                self.assertEqual(400, response.status_code)
                self.assertEqual("failed", response.json["status"])
                self.assertNotIn(SECRET[6:], response.text)
        response = client.simulate_get("/rebuild_index", query_string="callback_url=https://hooks.example/a&callback_url=https://hooks.example/b")
        self.assertEqual((400, "Given more than once: callback_url."), (response.status_code, response.json["data"]["message"]))
        self.assertEqual(0, self.index.getQueueCount())
        self.assertEqual([], self.received)

    def test_callbacks_are_refused_until_they_are_configured(self):
        for config in (McritConfigWithDefaults(), _memoryConfig(allowed_hosts=()), _memoryConfig(secret=None), _memoryConfig(secret="whsec_c2hvcnQ=")):
            client = self._client(config)
            response = client.simulate_get("/rebuild_index", params={"callback_url": HOOK})
            self.assertEqual(400, response.status_code)
            self.assertIn("not enabled", response.json["data"]["message"])
            self.assertEqual(0, self.index.getQueueCount())
            # without a callback_url everything is as it was
            self.assertEqual(200, client.simulate_get("/rebuild_index").status_code)
            self.assertEqual(1, self.index.getQueueCount())
            self.assertNotIn("callbacks", client.simulate_get("/jobs").text)

    def test_a_request_that_schedules_no_job_refuses_a_callback(self):
        client = self._client(_memoryConfig())
        for path in ("/status", "/jobs"):
            response = client.simulate_get(path, params={"callback_url": HOOK})
            self.assertEqual(400, response.status_code)
            self.assertEqual("callback_url is only taken by the requests that schedule a job.", response.json["data"]["message"])
            self.assertEqual(200, client.simulate_get(path).status_code)


def McritConfigWithDefaults():
    # the defaults of QueueConfig, whatever this machine's environment says
    config = _memoryConfig()
    defaults = QueueConfig.__dataclass_fields__
    config.QUEUE_CONFIG.QUEUE_CALLBACK_TIMEOUT = defaults["QUEUE_CALLBACK_TIMEOUT"].default
    saved = {name: os.environ.pop(name, None) for name in ("MCRIT_CALLBACK_ALLOWED_HOSTS", "MCRIT_CALLBACK_SECRET")}
    try:
        fresh = QueueConfig(QUEUE_METHOD=QueueFactory.QUEUE_METHOD_FAKE)
    finally:
        for name, value in saved.items():
            if value is not None:
                os.environ[name] = value
    assert fresh.QUEUE_CALLBACK_ALLOWED_HOSTS == [] and fresh.QUEUE_CALLBACK_SECRET is None
    config.QUEUE_CONFIG = fresh
    return config


# a request that reaches the scheduling call of each route, against an index that is a mock
_SCHEDULING_REQUESTS: Dict[Tuple[str, str], Dict[str, Any]] = {
    ("GET", "/complete_minhashes"): {},
    ("GET", "/rebuild_index"): {},
    ("GET", "/rebuild_picblockhash_index"): {},
    ("GET", "/rebuild_function_range_index"): {},
    ("GET", "/rebuild_band_df_index"): {},
    ("GET", "/band_df_cutoff_coverage"): {},
    ("GET", "/recalculate_pichashes"): {},
    ("GET", "/recalculate_minhashes"): {},
    ("POST", "/recompute_family_stats"): {},
    ("POST", "/delete_orphaned_queue_files"): {"params": {"dry_run": "true"}},
    ("POST", "/delete_orphaned_sample_binaries"): {"params": {"dry_run": "true"}},
    ("POST", "/repair_minhashes"): {},
    ("PUT", "/families/{family_id:int}"): {"path": "/families/1", "json": {"family_name": "renamed"}},
    ("DELETE", "/families/{family_id:int}"): {"path": "/families/1"},
    ("POST", "/samples"): {"json": {"sha256": "0" * 64}},
    ("POST", "/samples/binary"): {"body": b"MZ", "params": {"filename": "a.exe", "family": "f"}},
    ("PUT", "/samples/{sample_id:int}"): {"path": "/samples/1", "json": {"family_name": "renamed"}},
    ("DELETE", "/samples/{sample_id:int}"): {"path": "/samples/1"},
    ("GET", "/matches/sample/{sample_id:int}"): {"path": "/matches/sample/1"},
    ("GET", "/matches/sample/cross/{sample_ids}"): {"path": "/matches/sample/cross/1,2"},
    ("GET", "/matches/sample/{sample_id:int}/{sample_id_b:int}"): {"path": "/matches/sample/1/2"},
    ("GET", "/uniqueblocks/samples/{comma_separated_sample_ids}"): {"path": "/uniqueblocks/samples/1,2"},
    ("POST", "/uniqueblocks/samples/{comma_separated_sample_ids}"): {"path": "/uniqueblocks/samples/1,2", "json": {"exclude_picblockhashes": []}},
    ("GET", "/uniqueblocks/family/{family_id:int}"): {"path": "/uniqueblocks/family/1"},
    ("POST", "/uniqueblocks/family/{family_id:int}"): {"path": "/uniqueblocks/family/1", "json": {"exclude_picblockhashes": []}},
    ("POST", "/query"): {"json": {"sha256": "0" * 64}},
    ("POST", "/query/binary"): {"body": b"MZ"},
    ("POST", "/query/binary/mapped/{base_address}"): {"path": "/query/binary/mapped/0x400000", "body": b"MZ"},
    ("POST", "/jobs/{job_id}/rerun"): {"path": "/jobs/0123456789abcdef01234567/rerun"},
}


class CallbackRouteTest(unittest.TestCase):
    """Every request that schedules a job hands its callback on, and no other request takes one."""

    def setUp(self):
        self.index = MagicMock()
        self.index.config = McritConfig()
        self.index.queue.callbacks.check.side_effect = lambda url: "checked:" + url
        self.index.getSampleBySha256.return_value = None
        with unittest.mock.patch.object(application_routes, "create_index", return_value=self.index):
            app = application_routes.get_app()
        self.routes = {(entry["method"], entry["path"]) for entry in api_reference.routes(app)}
        self.client = falcon.testing.TestClient(app)

    def test_the_list_of_routes_is_the_list_of_requests_tested(self):
        self.assertEqual(set(_SCHEDULING_REQUESTS), set(JOB_CALLBACK_ROUTES))
        self.assertLessEqual(set(JOB_CALLBACK_ROUTES), self.routes)

    def test_every_scheduling_request_hands_its_callback_to_the_job(self):
        for (method, template), request in sorted(_SCHEDULING_REQUESTS.items()):
            with self.subTest(method=method, route=template):
                self.index.reset_mock()
                request = dict(request)
                params = {"callback_url": HOOK, **request.pop("params", {})}
                # the responders of the binary routes read their body with read(), which wsgiref's validator refuses
                with unittest.mock.patch("wsgiref.validate.validator", lambda app: app):
                    response = self.client.simulate_request(method, request.pop("path", template), params=params, **request)
                self.assertLess(response.status_code, 300, response.text)
                handed_on = [call for call in self.index.mock_calls if call.kwargs.get("callback_url") is not None]
                self.assertEqual(1, len(handed_on), self.index.mock_calls)
                self.assertEqual("checked:" + HOOK, handed_on[0].kwargs["callback_url"])

    def test_every_other_request_refuses_a_callback(self):
        for method, template in sorted(self.routes - set(JOB_CALLBACK_ROUTES)):
            with self.subTest(method=method, route=template):
                self.index.reset_mock()
                path = template
                for placeholder, value in (("{job_id}", "0123456789abcdef01234567"), ("{result_id}", "0123456789abcdef01234567"), ("{sample_sha256}", "0" * 64)):
                    path = path.replace(placeholder, value)
                path = re.sub(r"\{[^}]*\}", "1", path)
                response = self.client.simulate_request(method, path, params={"callback_url": HOOK})
                self.assertEqual(400, response.status_code, response.text)
                self.assertEqual("callback_url is only taken by the requests that schedule a job.", response.json["data"]["message"])
                self.assertEqual([], self.index.mock_calls)


class DocumentationTest(unittest.TestCase):
    def test_the_documented_example_carries_its_real_signature(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "job-callbacks.md")) as handle:
            document = handle.read()
        headers = dict(re.findall(r"^(webhook-[a-z]+): (\S+)$", document, re.MULTILINE))
        body = re.search(r'^\{"type":"job\.finished".*$', document, re.MULTILINE)
        secret = re.search(r"`(whsec_[A-Za-z0-9+/=]+)`", document)
        assert body is not None and secret is not None
        key = decodeSecret(secret.group(1))
        assert key is not None
        self.assertEqual(headers["webhook-signature"], signMessage(key, headers["webhook-id"], int(headers["webhook-timestamp"]), body.group(0).encode("utf-8")))
        self.assertEqual({"type", "timestamp", "data"}, set(json.loads(body.group(0))))
