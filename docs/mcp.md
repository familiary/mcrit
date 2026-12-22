# MCRIT MCP server

`mcrit mcp` lets an LLM agent query MCRIT over the [Model Context Protocol](https://modelcontextprotocol.io).
It wraps `McritClient` and ships with mcrit as an optional extra, so the core install does not grow:

```bash
pip install "mcrit[mcp]"
```

It is built on the official MCP Python SDK (`mcp` 2.x) and written against the 2026-07-28 revision
of the specification; the SDK also serves clients that speak an older revision.

## What an agent can do

This first set of tools only reads. Every tool is annotated `readOnlyHint`, declares an
`outputSchema` and answers with structured content (and the same JSON as text).

| Tool | Answers |
| --- | --- |
| `get_status` | server version, number of families, samples and functions |
| `search` | one page of families, samples or functions for a search term, with a cursor for the next |
| `get_family` | a family and its first samples |
| `get_sample` | a sample by id or sha256 |
| `get_function` | a function: name, labels, sample, family, size, pichash |
| `find_similar_functions` | the most similar functions of other samples for a function id, with scores |
| `get_sample_matches` | best matching families and samples of a sample, from its newest finished matching job |
| `get_job` | status and progress of a job |
| `get_job_result` | the summary of a finished matching job |

Results are kept small: lists are cut to a `limit` (10 by default, at most 50) and say so with
`truncated` or `has_more` next to the total where MCRIT counts one. A matching report is summarised to
its top families and samples; the per-function matches stay in MCRIT.

**No tool starts a job.** Matching a sample against the corpus schedules a job, which writes to
the queue and occupies a worker, so it is left to the write tier that comes later.
`get_sample_matches` reads what a finished job left behind and returns an error that says so when
there is none; run the matching in MCRITweb or with `mcrit client` first. `find_similar_functions`
is the one tool that computes: it sends a function the corpus already holds to MCRIT's synchronous
function query (`POST /query/function`), which stores nothing.

**Names are untrusted.** Function names, labels, filenames, family names and versions were written
by malware authors or by other users, and an agent reads them. They are only ever returned as
values of their own fields, cut to 200 characters with a `[truncated]` mark, on one line and
without control or invisible characters. The server's instructions tell the client to treat them as
data. That lowers the risk of a prompt injection through the corpus; it cannot remove it, so keep a
human in the loop for anything an agent does with what it read here.

## Running it

The server and token are read from the environment, as for `mcrit client`:

| Variable | Meaning |
| --- | --- |
| `MCRIT_CLI_SERVER` | the MCRIT server, or MCRITweb's `/api` (default `http://127.0.0.1:8000`); `--server` overrides it |
| `MCRIT_CLI_APITOKEN` | the API token: MCRIT's, or your personal MCRITweb token |

The token is never taken from the command line and never logged. With your MCRITweb token the
agent can see what you can see, and nothing more. MCRITweb forwards only part of the API, so a tool
whose request it does not forward answers with an error there.

### stdio (a local agent)

The default. The MCP client starts the server as a subprocess, for example:

```json
{
  "mcpServers": {
    "mcrit": {
      "command": "mcrit",
      "args": ["mcp"],
      "env": {"MCRIT_CLI_SERVER": "http://127.0.0.1:8000", "MCRIT_CLI_APITOKEN": "<token>"}
    }
  }
}
```

### Streamable HTTP (next to the server)

```bash
MCRIT_CLI_APITOKEN=<token> mcrit mcp --http          # http://127.0.0.1:8337/mcp
```

- It binds to 127.0.0.1 unless `--host` says otherwise.
- Every request needs `Authorization: Bearer <token>`, the same token the server itself uses
  against MCRIT. Without `MCRIT_CLI_APITOKEN` the HTTP transport does not start; there is no open mode.
- Against DNS rebinding, a request is only answered when its `Host` header is one the server is
  known by (the loopback names with the port, plus each `--allowed-host`) and its `Origin`, when a
  browser sent one, belongs to those hosts. Anything else gets 421 or 403 before the token is looked at.
- `--host` with a non-loopback address requires `--allowed-host`. The server speaks plain HTTP, so
  put TLS in front of it (a reverse proxy) before it leaves the machine.
- It is stateless: no sessions, one JSON answer per request.

One server process serves one token. A deployment where each user brings their own token to a
shared MCP endpoint is not part of this first set.
