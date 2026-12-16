"""Authentication, DNS-rebinding protection and call logging for the MCP server, on the SDK's own hooks."""

import hashlib
import hmac
import logging
import re
import time
from typing import Any, List, Optional, Sequence

import anyio.to_thread
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.server.transport_security import TransportSecuritySettings

from mcrit.mcp.config import McpSettings, allowed_hosts_and_origins

LOGGER = logging.getLogger("mcrit.mcp")
# asymmetric algorithms only: an HS* token would be checked with a key the JWKS publishes, and "none" is no signature
JWT_ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]
_SAFE_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,63}$")


class StaticTokenVerifier:
    """The SDK's TokenVerifier for one shared bearer token.

    Only a SHA-256 digest of the token is kept, and digests are compared with hmac.compare_digest,
    so the comparison takes the same time whatever the presented token is.
    """

    def __init__(self, token: str):
        self._digest = hashlib.sha256(token.encode("utf-8")).digest()

    async def verify_token(self, token: str) -> Optional[AccessToken]:
        if hmac.compare_digest(hashlib.sha256(token.encode("utf-8")).digest(), self._digest):
            # the AccessToken does not carry the secret: nothing downstream needs it
            return AccessToken(token="static", client_id="mcrit-mcp-static-token", scopes=[])
        return None


class JwtTokenVerifier:
    """The SDK's TokenVerifier for JWT access tokens signed by keys from a JWKS (an OAuth authorization server).

    Signature, expiry, issuer and audience are all required; keys are fetched on demand and cached by
    PyJWKClient, in a worker thread so the event loop never waits on the network.
    """

    def __init__(self, jwks_url: str, issuer: str, audience: str, required_scopes: Sequence[str] = ()):
        import jwt

        self._jwt = jwt
        self._jwks = jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=300, timeout=10)
        self._issuer = issuer
        self._audience = audience
        self._required_scopes = list(required_scopes)

    async def verify_token(self, token: str) -> Optional[AccessToken]:
        jwt = self._jwt
        try:
            signing_key = await anyio.to_thread.run_sync(self._jwks.get_signing_key_from_jwt, token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=JWT_ALGORITHMS,
                audience=self._audience,
                issuer=self._issuer,
                leeway=30,
                options={"require": ["exp", "iss", "aud"]},
            )
        except jwt.PyJWTError as error:
            LOGGER.info("bearer token refused: %s", type(error).__name__)
            return None
        scope = claims.get("scope")
        scopes = scope.split() if isinstance(scope, str) else [str(item) for item in claims.get("scp") or []]
        return AccessToken(
            token="jwt",
            client_id=str(claims.get("client_id") or claims.get("azp") or claims.get("sub") or "unknown"),
            scopes=scopes,
            expires_at=int(claims["exp"]),
            resource=self._audience,
            subject=str(claims["sub"]) if claims.get("sub") is not None else None,
            claims={"iss": claims.get("iss")},
        )


def transport_security(settings: McpSettings) -> TransportSecuritySettings:
    """DNS-rebinding protection, always on: Host and Origin must be ones this server is reached by."""
    hosts, origins = allowed_hosts_and_origins(settings)
    return TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins)


def auth_parts(settings: McpSettings):
    """(AuthSettings, TokenVerifier) for the SDK's resource-server auth, or (None, None) without auth."""
    if settings.uses_jwt:
        assert settings.jwks_url and settings.jwt_issuer and settings.jwt_audience
        verifier: Any = JwtTokenVerifier(settings.jwks_url, settings.jwt_issuer, settings.jwt_audience, settings.required_scopes)
        auth = AuthSettings.model_validate(
            {
                "issuer_url": settings.jwt_issuer,
                "resource_server_url": settings.public_url,
                "required_scopes": list(settings.required_scopes) or None,
                # the verifier checks the audience itself
                "validate_token_resource": False if settings.public_url else None,
            }
        )
        return auth, verifier
    if settings.token is not None:
        # no authorization server: the issuer URL is required by AuthSettings but only read for OAuth metadata, which is not served
        auth = AuthSettings.model_validate({"issuer_url": f"http://127.0.0.1:{settings.port}", "resource_server_url": None})
        return auth, StaticTokenVerifier(settings.token)
    return None, None


class CallLogMiddleware:
    """Logs each tools/call: the tool, the operation for call_operation, the duration and the outcome.

    Arguments are never logged: they may hold search terms, paths or names a user considers private.
    Tokens never reach this layer. The operation id is logged only when it looks like one.
    """

    async def __call__(self, ctx: ServerRequestContext[Any, Any], call_next: CallNext) -> HandlerResult:
        if ctx.method != "tools/call":
            return await call_next(ctx)
        params = ctx.params or {}
        tool = params.get("name") if isinstance(params.get("name"), str) else "?"
        tool = tool if _SAFE_NAME.match(tool) else "<invalid name>"
        operation = ""
        arguments = params.get("arguments")
        if tool == "call_operation" and isinstance(arguments, dict):
            candidate = arguments.get("operation_id")
            if isinstance(candidate, str) and _SAFE_NAME.match(candidate):
                operation = f" operation={candidate}"
        started = time.perf_counter()
        outcome = "error"
        try:
            result = await call_next(ctx)
            outcome = _outcome(result)
            return result
        except BaseException as error:
            outcome = f"protocol_error:{type(error).__name__}"
            raise
        finally:
            LOGGER.info("tool=%s%s duration_ms=%.1f outcome=%s", tool, operation, (time.perf_counter() - started) * 1000, outcome)


def _outcome(result: Any) -> str:
    if isinstance(result, dict):
        if result.get("resultType") == "task":
            return "task"
        return "tool_error" if result.get("isError") else "ok"
    is_error = getattr(result, "is_error", None)
    return "tool_error" if is_error else "ok"


def describe_auth(settings: McpSettings) -> List[str]:
    if settings.uses_jwt:
        return [f"bearer JWTs from {settings.jwt_issuer} for audience {settings.jwt_audience}"]
    if settings.token is not None:
        return ["a static bearer token"]
    return ["NO authentication"]
