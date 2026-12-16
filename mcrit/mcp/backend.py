"""The MCP server's one connection to MCRIT: a shared McritClient, called from worker threads.

McritClient is blocking (requests), so every call runs in a thread, at most `max_concurrency` at
once. The client is built in raw-responses mode with both raising flags set: each call answers
the `requests.Response`, and `_unwrap` turns it into the envelope's `data` or a BackendError. The
MCP caller's own credentials never reach MCRIT; the client sends the API token and username this
server was configured with, and nothing else.
"""

import json
import logging
from typing import Any, Callable, Dict, Mapping, Optional

import anyio
import anyio.to_thread
import requests

from mcrit.client.McritClient import McritClient, McritClientError, handle_response

LOGGER = logging.getLogger(__name__)

# what a fixed tool reads in one answer before giving up: these answers are summarised before they
# reach the client, so the bound only protects this process
MAX_INTERNAL_BYTES = 64 * 1024 * 1024
_CHUNK = 64 * 1024


class BackendError(Exception):
    """MCRIT refused or failed a request, or could not be reached. The message is safe to show a client."""

    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


def _describe_failure(error: McritClientError) -> BackendError:
    # the client's own text carries the URL; the status and MCRIT's message are what a client can act on
    message = f"MCRIT answered {error.status_code}"
    if error.message:
        message += f": {error.message}"
    return BackendError(message, error.status_code)


class Backend:
    def __init__(self, server: str, apitoken: Optional[str], username: str, timeout: float, max_concurrency: int, client: Optional[McritClient] = None):
        self.server = server.rstrip("/")
        self.client = client or McritClient(
            mcrit_server=self.server,
            apitoken=apitoken,
            username=username,
            raw_responses=True,
            raise_client_errors=True,
            raise_server_errors=True,
            timeout=(min(10.0, timeout), timeout),
        )
        self._limiter = anyio.CapacityLimiter(max_concurrency)

    def close(self) -> None:
        self.client._session.close()

    async def run(self, function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Run a blocking function in a worker thread under the concurrency cap."""
        return await anyio.to_thread.run_sync(lambda: function(*args, **kwargs), limiter=self._limiter)

    async def call(self, method_name: str, *args: Any, **kwargs: Any) -> Any:
        """Call a McritClient method (its name is the OpenAPI operationId) and answer the envelope's `data`."""
        method = getattr(self.client, method_name)

        def blocking() -> Any:
            try:
                return _unwrap(method(*args, **kwargs))
            except McritClientError as error:
                raise _describe_failure(error) from None
            except requests.Timeout:
                raise BackendError("MCRIT did not answer in time") from None
            except requests.RequestException:
                raise BackendError("MCRIT cannot be reached") from None

        return await self.run(blocking)

    async def request(self, method: str, path: str, query: Mapping[str, Any], json_body: Any = None, text_body: Optional[str] = None, max_bytes: int = MAX_INTERNAL_BYTES) -> Dict[str, Any]:
        """One request to `path` below the configured server, read up to `max_bytes`; only JSON answers are accepted.

        `path` must start with "/" and come from the OpenAPI document's template (spec.Operation.build_path):
        no URL from a client ever reaches this. Answers {"status": HTTP status, "data": envelope data}.
        """
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("path must be absolute below the server")
        url = self.server + path
        params = {key: (("true" if value else "false") if isinstance(value, bool) else value) for key, value in query.items()}

        def blocking() -> Dict[str, Any]:
            session = self.client._session
            try:
                kwargs: Dict[str, Any] = {"params": params, "headers": dict(self.client.headers), "timeout": self.client.timeout, "stream": True, "allow_redirects": False}
                if json_body is not None:
                    kwargs["json"] = json_body
                elif text_body is not None:
                    kwargs["data"] = text_body.encode("utf-8")
                    kwargs["headers"]["Content-Type"] = "text/plain; charset=utf-8"
                with session.request(method, url, **kwargs) as response:
                    if 300 <= response.status_code < 400:
                        raise BackendError(f"MCRIT answered a redirect ({response.status_code}), which is not followed")
                    content_type = response.headers.get("Content-Type", "").split(";")[0].strip().lower()
                    if content_type != "application/json":
                        raise BackendError(f"MCRIT answered {response.status_code} with {content_type or 'no content type'}; only JSON answers are passed on")
                    declared = response.headers.get("Content-Length")
                    if declared is not None and declared.isdigit() and int(declared) > max_bytes:
                        raise BackendError(f"the answer is {int(declared)} bytes, more than the {max_bytes} this server passes on; narrow the request")
                    body = bytearray()
                    for chunk in response.iter_content(_CHUNK):
                        body.extend(chunk)
                        if len(body) > max_bytes:
                            raise BackendError(f"the answer is larger than the {max_bytes} bytes this server passes on; narrow the request")
                    status = response.status_code
            except requests.Timeout:
                raise BackendError("MCRIT did not answer in time") from None
            except requests.RequestException:
                raise BackendError("MCRIT cannot be reached") from None
            try:
                envelope = json.loads(bytes(body))
            except ValueError:
                raise BackendError(f"MCRIT answered {status} with a body that is not JSON") from None
            if not isinstance(envelope, dict) or envelope.get("status") != "successful" or not 200 <= status < 300:
                message = ""
                if isinstance(envelope, dict) and isinstance(envelope.get("data"), dict):
                    message = str(envelope["data"].get("message") or "")
                raise BackendError(f"MCRIT answered {status}" + (f": {message}" if message else ""), status)
            return {"status": status, "data": envelope.get("data")}

        return await self.run(blocking)


def _unwrap(answer: Any) -> Any:
    """The data of a raw-mode answer. search_* answer parsed data even in raw mode; it passes through."""
    if not isinstance(answer, requests.Response):
        return answer
    declared = answer.headers.get("Content-Length")
    if declared is not None and declared.isdigit() and int(declared) > MAX_INTERNAL_BYTES:
        raise BackendError("MCRIT's answer is too large to process")
    return handle_response(answer, raise_client_errors=True, raise_server_errors=True)
