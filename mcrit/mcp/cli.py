"""`mcrit mcp`: run the MCP server over stdio (the default) or streamable HTTP."""

import argparse
import os
import sys
from typing import List, Optional

DEFAULT_SERVER = "http://127.0.0.1:8000"
DEFAULT_PORT = 8337
MISSING_SDK = "The MCP server needs the MCP SDK, an optional dependency: pip install 'mcrit[mcp]'"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcrit mcp",
        description="Serve read-only MCRIT tools to an MCP client (an LLM agent). Speaks MCP over stdio unless --http is given.",
        epilog="The API token is read from MCRIT_CLI_APITOKEN, as for `mcrit client`; it is never taken from the command line.",
    )
    parser.add_argument("--server", default=None, help=f"MCRIT server, or MCRITweb's /api, to query (default: MCRIT_CLI_SERVER, else {DEFAULT_SERVER})")
    parser.add_argument("--http", action="store_true", help="serve streamable HTTP instead of stdio; requires MCRIT_CLI_APITOKEN, which clients then send as bearer token")
    parser.add_argument("--host", default="127.0.0.1", help="address to bind with --http (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"port to bind with --http (default: {DEFAULT_PORT})")
    parser.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        metavar="HOST[:PORT]",
        help="a further Host header value to answer with --http, as clients send it (repeatable); required when --host is not loopback",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        import mcp  # noqa: F401
    except ImportError:
        print(MISSING_SDK, file=sys.stderr)
        return 1
    from mcrit.mcp.http import allowed_hosts_and_origins, is_loopback
    from mcrit.mcp.server import build_server, make_client

    server_url = args.server or os.environ.get("MCRIT_CLI_SERVER") or DEFAULT_SERVER
    apitoken = os.environ.get("MCRIT_CLI_APITOKEN") or None
    if not args.http:
        # stdout carries the protocol; everything else this process prints goes to stderr
        build_server(make_client(server_url, apitoken)).run("stdio")
        return 0
    if not apitoken:
        print("--http needs the API token in MCRIT_CLI_APITOKEN: clients have to send it as bearer token, an open HTTP server is not started.", file=sys.stderr)
        return 1
    if not is_loopback(args.host) and not args.allowed_host:
        print("--host is not a loopback address: name the host clients reach this server by with --allowed-host, and put TLS in front of it.", file=sys.stderr)
        return 1
    hosts, origins = allowed_hosts_and_origins(args.host, args.port, args.allowed_host)
    serve_http(build_server(make_client(server_url, apitoken)), apitoken, args.host, args.port, hosts, origins)
    return 0


def build_http_app(mcp_server, token: str, host: str, hosts: List[str], origins: List[str]):
    """The ASGI application of the HTTP transport: the SDK's app behind HttpGuard.

    Stateless and answering in JSON: every request stands for itself, so there is no session to steal
    and no stream to keep open. The SDK checks Host and Origin as well, with the same lists.
    """
    from mcp.server.transport_security import TransportSecuritySettings

    from mcrit.mcp.http import HttpGuard

    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins)
    app = mcp_server.streamable_http_app(stateless_http=True, json_response=True, transport_security=security, host=host)
    return HttpGuard(app, token, hosts, origins)


def serve_http(mcp_server, token: str, host: str, port: int, hosts: List[str], origins: List[str]) -> None:
    import uvicorn

    print(f"MCRIT MCP server on http://{host}:{port}/mcp, bearer token required; answering Host {', '.join(hosts)}", file=sys.stderr)
    # no access log: nothing a client sends is written anywhere
    uvicorn.run(build_http_app(mcp_server, token, host, hosts, origins), host=host, port=port, log_level="warning", access_log=False)
