MCP brief notes (for when #335 lands):
- target MCP spec 2026-07-28 (stateless revision; server/discover) via the official `mcp` Python SDK latest that supports it; check pip index.
- extra mcrit[mcp]; `mcrit mcp` CLI: stdio default; --http binds 127.0.0.1 by default; DNS-rebinding protection (Host/Origin allowlist, TransportSecuritySettings; CVE-2025-66416).
- HTTP auth: bearer token required (MCRIT_MCP_TOKEN), constant-time compare, refuse to start --http on non-loopback without a token; no token passthrough to mcrit (MCP server uses its own configured MCRIT apitoken).
- fixed tools (outputSchema + structuredContent, annotations readOnly/idempotent/openWorld=false), errors as tool execution errors (SEP-1303), capped/trimmed output, pagination.
- generic: list_operations(tag), describe_operation(id), call_operation(id, params) from bundled spec; GET non-job only by default; --allow-jobs; --allow-writes; params validated against spec, path built from spec template w/ encoding (no arbitrary URL).
- fast: one McritClient/session pooled, spec loaded once, sync calls in worker thread, timeouts.
- untrusted corpus strings returned as data fields; size caps.
- test: drift test (fixed tools' operationIds exist in spec), in-memory client tests, importorskip mcp.

UPGRADED (user: best possible):
- official SDK mcp 2.3.0 (MCPServer; supports handshake versions AND modern stateless 2026-07-28; transport_security.TransportSecuritySettings; tasks extension io.modelcontextprotocol/tasks; caching for server/discover). Pin mcp>=2.3,<3 in extra.
- tools: status, search(kind, query, cursor), get_sample/get_family/get_function, find_similar_functions, lookup_hash(pichash|picblockhash), match_sample(job, tasks ext + bounded wait w/ progress), compare_samples, get_job, get_job_result(summary/top_n, compact). Opt-in: query_binary(path) only with --allow-files DIR (realpath under dir), rename_function with --allow-writes.
- generic: list_operations/describe_operation/call_operation from spec; jsonschema-validated params; GET non-job default; --allow-jobs; --allow-writes; DELETE/maintenance need --allow-admin.
- resources: mcrit://openapi.json, templates mcrit://samples/{id}, mcrit://functions/{id}; prompts: identify sample, triage new build.
- security: loopback default, DNS-rebinding settings, HTTP requires bearer (TokenVerifier: static token const-time; optional JWT/JWKS), refuse non-loopback w/o auth, no token passthrough, semaphore concurrency cap, timeouts, output caps, audit log w/o secrets, username header "mcp".
- speed: shared pooled McritClient in anyio threads; spec once; compact results.
- tests: in-memory client, mocks, drift, security (host/origin, 401, refuse bind), outputSchema validation, generic refuses writes.
- docs: README client config (stdio JSON, HTTP), CHANGELOG.
- after: fable adversarial review.
