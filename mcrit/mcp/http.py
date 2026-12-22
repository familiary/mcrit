"""What stands in front of the MCP server on the streamable HTTP transport: Host, Origin and the user's token.

A local HTTP server can be reached by any web page the user has open: the page's scripts may send
requests to 127.0.0.1, and with DNS rebinding they can read the answers too. So every request has
to name a host this server is known by, come from no foreign web origin, and carry the token.
The token is the one this server itself uses against MCRIT, so whoever may talk to it could have
asked MCRIT directly. It is compared in constant time and never logged.
"""

import hashlib
import hmac
import ipaddress
import logging
from typing import Any, Awaitable, Callable, Dict, FrozenSet, Iterable, List, Optional, Tuple

LOGGER = logging.getLogger(__name__)
LOOPBACK_NAMES = ("127.0.0.1", "localhost", "[::1]")

Scope = Dict[str, Any]
Receive = Callable[[], Awaitable[Dict[str, Any]]]
Send = Callable[[Dict[str, Any]], Awaitable[None]]
AsgiApp = Callable[[Scope, Receive, Send], Awaitable[None]]


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def allowed_hosts_and_origins(host: str, port: int, extra_hosts: Iterable[str] = ()) -> Tuple[List[str], List[str]]:
    """The Host header values and Origins a server bound to host:port answers.

    Bound to loopback, those are the loopback names with the port. Any other name the server is
    reached by (behind a reverse proxy, or bound to another interface) has to be given, as the
    client sends it in Host: `mcrit.example.org` or `mcrit.example.org:8443`.
    """
    hosts = [f"{name}:{port}" for name in LOOPBACK_NAMES] if is_loopback(host) else []
    origins = [f"http://{name}" for name in hosts]
    for name in extra_hosts:
        name = name.strip().lower()
        if name and name not in hosts:
            hosts.append(name)
            origins.extend([f"https://{name}", f"http://{name}"])
    return hosts, origins


class HttpGuard:
    """ASGI middleware: answers 421 for a foreign Host, 403 for a foreign Origin, 401 without the token."""

    def __init__(self, app: AsgiApp, token: str, allowed_hosts: Iterable[str], allowed_origins: Iterable[str]):
        if not token:
            raise ValueError("the HTTP transport needs a token")
        self._app = app
        # only the digest is kept; digests of equal length are what compare_digest compares in constant time
        self._token_digest = hashlib.sha256(token.encode("utf-8")).digest()
        self._hosts: FrozenSet[str] = frozenset(host.lower() for host in allowed_hosts)
        self._origins: FrozenSet[str] = frozenset(origin.lower() for origin in allowed_origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._app(scope, receive, send)
            return
        if scope["type"] != "http":
            # no websockets here
            return
        refusal = self._refusal(scope)
        if refusal is None:
            await self._app(scope, receive, send)
            return
        status, reason, headers = refusal
        # the reason only: header values are the caller's, and one of them may be a token
        LOGGER.warning("Refused an MCP request: %s", reason)
        body = reason.encode("utf-8")
        await send(
            {"type": "http.response.start", "status": status, "headers": [(b"content-type", b"text/plain; charset=utf-8"), (b"content-length", str(len(body)).encode()), *headers]}
        )
        await send({"type": "http.response.body", "body": body})

    def _refusal(self, scope: Scope) -> Optional[Tuple[int, str, List[Tuple[bytes, bytes]]]]:
        headers: Dict[bytes, List[bytes]] = {}
        for name, value in scope.get("headers") or []:
            headers.setdefault(name.lower(), []).append(value)
        host = self._single(headers, b"host")
        if host is None or host.lower() not in self._hosts:
            return 421, "Host header not allowed", []
        origins = headers.get(b"origin")
        if origins is not None:
            origin = self._single(headers, b"origin")
            if origin is None or origin.lower() not in self._origins:
                return 403, "Origin not allowed", []
        authorization = self._single(headers, b"authorization") or ""
        scheme, _, presented = authorization.partition(" ")
        presented_digest = hashlib.sha256(presented.strip().encode("utf-8")).digest()
        if scheme.lower() != "bearer" or not hmac.compare_digest(presented_digest, self._token_digest):
            return 401, "Bearer token missing or wrong", [(b"www-authenticate", b"Bearer")]
        return None

    @staticmethod
    def _single(headers: Dict[bytes, List[bytes]], name: bytes) -> Optional[str]:
        """The header's value when it was sent exactly once: two Host or Authorization headers have no one meaning."""
        values = headers.get(name)
        if values is None or len(values) != 1:
            return None
        return values[0].decode("latin-1").strip()
