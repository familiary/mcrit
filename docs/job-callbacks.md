# Job callbacks

Whatever submits work to MCRIT - a sandbox pipeline, an ingest script - used to poll
`GET /jobs/{job_id}` until its job was done. A request that schedules a job can name a
`callback_url` instead, and gets one `POST` there when the job has finished, failed or was
terminated.

```
GET /matches/sample/17?callback_url=https://pipeline.example/hooks/mcrit
```

Every endpoint that answers a job id takes the parameter; the list is `JOB_CALLBACK_ROUTES` in
`mcrit/server/application_routes.py`. A request that schedules nothing answers 400 for it rather
than leaving the caller waiting.

## Turning it on

Callbacks are off by default. Anyone who may schedule a job could otherwise have a worker send
requests into the network it runs in, so the operator lists the hosts that may be called and sets
the secret the messages are signed with. Both go to the server, which checks a URL when the job is
scheduled, and to every worker, which checks it again and sends.

| Setting (`QueueConfig`) | Environment | Meaning |
|---|---|---|
| `QUEUE_CALLBACK_ALLOWED_HOSTS` | `MCRIT_CALLBACK_ALLOWED_HOSTS` (comma separated) | Hosts that may be called. Empty by default, which leaves callbacks off. |
| `QUEUE_CALLBACK_SECRET` | `MCRIT_CALLBACK_SECRET` | `whsec_` followed by 24 to 64 random bytes in base64. Without a usable one callbacks stay off. |
| `QUEUE_CALLBACK_TIMEOUT` | - | Seconds a receiver has to accept the connection and to answer; 5. |
| `QUEUE_CALLBACK_RETRY_DELAYS` | - | Seconds before each retry; `[10, 60]`, which makes three attempts. |

A secret can be made with

```bash
python -c "import base64, os; print('whsec_' + base64.b64encode(os.urandom(32)).decode())"
```

An entry of the list is a host name or IP address, spelled as the URL will spell it. There are no
wildcards. `pipeline.example` allows the scheme's own port only (80 for `http`, 443 for `https`);
`pipeline.example:8443` and `[::1]:8443` allow exactly that port.

A URL is taken if it is `http` or `https`, its host and port are on the list, and it has no
userinfo, fragment, whitespace or backslash. The host has to be a plain name or address:
`127.1`, `2130706433`, `0x7f.0.0.1`, a trailing dot, percent-encoding and non-ASCII characters are
refused instead of being read as some listed host. The list names hosts, not addresses: if a
listed name resolves to something else tomorrow, that is where the request goes, so list names
whose DNS you control. Redirects are not followed and proxy settings are not used.

Do not put a credential into the path or query of a callback URL: it reaches the server in a query
string, which web servers log. The signature is what tells the receiver the message is MCRIT's.

## What is sent

```
POST /hooks/mcrit HTTP/1.1
Content-Type: application/json
webhook-id: msg_2f1c0c1d7f0a4f6b9a5d3f0e6b7c8d9e
webhook-timestamp: 1798000000
webhook-signature: v1,IUpeuYCQyiMeRhX03//KnxzGuCfs672661JLoedrsqE=

{"type":"job.finished","timestamp":"2026-12-22T15:56:08Z","data":{"job_id":"6b2a9d98a40c35dc5c4c56d2","method":"getMatchesForSample","state":"finished","result_id":"6b2a9d98a40c35dc5c4c56d3","error":null}}
```

This example is signed with the secret `whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw` from the Standard
Webhooks documentation, so a receiver's check can be tried on it.

`state` is `finished`, `failed` or `terminated`, and `type` is `job.` followed by it. `result_id`
is what `GET /results/{result_id}` takes, and is null for a job without a result. `error` is the
last line of a failed job's error; `GET /jobs/{job_id}` has the rest. A job that fails and is
tried again, or that is taken over from a worker that died, is reported once, when it has ended
for good.

The request is signed as [Standard Webhooks](https://www.standardwebhooks.com) describes, so its
libraries verify it as they are: the signature is `v1,` and the base64 of the HMAC-SHA256 of
`{webhook-id}.{webhook-timestamp}.{body}` under the bytes the secret encodes. A receiver should
check it over the body as received, refuse a `webhook-timestamp` more than a few minutes off, and
remember the `webhook-id`s it has handled.

Any 2xx answer ends the delivery. Anything else - another status, a redirect, no answer within
the timeout - is tried again after 10 and after 60 seconds, with the same `webhook-id` and body
and a new timestamp and signature, and then given up. The job is not affected either way: a
worker sends callbacks from a thread next to its job loop, and `mcrit server` on the in-memory
queue from a thread of its own. `GET /jobs/{job_id}` shows a job's callbacks under `callbacks`,
with `state` (`pending`, `delivered`, `failed` or `rejected`), `attempts` and `last_result`, and
the URL cut down to scheme, host and port.

A request answered with an existing identical job has its callback kept with that job, and sent
right away if the job has ended already. A callback is deleted with its job. Two requests naming
the same URL for the same job get two messages with different ids.
