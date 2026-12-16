import ast
import copy
import functools
import hashlib
import json
import logging
import os
import re
import unittest
from unittest.mock import MagicMock, patch

import falcon
import falcon.inspect
import falcon.testing
import pytest

from mcrit.config.McritConfig import McritConfig
from mcrit.server import api_reference, application_routes
from mcrit.server.DocumentationResource import CONTENT_SECURITY_POLICY, DocumentationResource, _static

logging.disable(logging.CRITICAL)

# tests/fixtures/openapi-3.2-schema.json is the OAI's published OpenAPI 3.2 schema, dated 2025-09-17, vendored
# unchanged from https://spec.openapis.org/oas/3.2/schema/2025-09-17 (Apache-2.0). It describes the document's
# structure and leaves the Schema Objects to the JSON Schema 2020-12 meta-schema, which the test checks them against.
OAS_SCHEMA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "openapi-3.2-schema.json")
DOCUMENTATION_PATHS = ("/openapi.json", "/docs", "/docs/docs.css", "/docs/docs.js")


class ApiReferenceTest(unittest.TestCase):
    """docs/api_reference.md is generated from the route table (#54): it must match the code and
    every responder must carry a docstring for it to describe"""

    def setUp(self):
        from mcrit.server import application_routes

        # the route table only: create_index() would build a MinHashIndex on the default config,
        # i.e. a MongoDB storage and queue at 127.0.0.1:27017
        with patch.object(application_routes, "create_index", return_value=MagicMock()):
            self.entries = api_reference.routes(application_routes.get_app())

    def test_every_route_is_documented(self):
        undocumented = ["%s %s" % (entry["method"], entry["path"]) for entry in self.entries if not entry["doc"]]
        self.assertEqual([], undocumented)
        self.assertGreaterEqual(len(self.entries), 54)

    def test_the_client_is_cross_referenced(self):
        by_route = {(entry["method"], entry["path"]): entry["clients"] for entry in self.entries}
        self.assertEqual(["getFamily", "isFamilyId"], by_route[("GET", "/families/{family_id:int}")])
        self.assertEqual(["getMatchesForPicHash"], by_route[("GET", "/query/pichash/{pichash}/summary")])
        self.assertEqual(["searchFamilies", "search_families"], by_route[("GET", "/search/families")])
        self.assertEqual(["searchFunctions", "search_functions"], by_route[("GET", "/search/functions")])
        self.assertEqual(["deleteQueueData"], by_route[("DELETE", "/jobs")])
        self.assertEqual(["deleteJob"], by_route[("DELETE", "/jobs/{job_id}")])
        self.assertEqual(["getJobData"], by_route[("GET", "/jobs/{job_id}")])
        self.assertEqual(["getQueueStatistics"], by_route[("GET", "/jobs/stats")])
        # only endpoints without a client method may be left blank
        self.assertEqual(
            [
                "GET /",
                "GET /config",
                "GET /matches/function/{function_id:int}",
                "GET /openapi.json",
                "GET /samples/{sample_id:int}/functions/{function_id:int}",
            ],
            sorted("%s %s" % (entry["method"], entry["path"]) for entry in self.entries if not entry["clients"]),
        )

    def test_the_committed_reference_is_current(self):
        with open(api_reference.DEFAULT_OUTPUT) as handle:
            committed = handle.read()
        self.assertEqual(api_reference.render(self.entries), committed, "docs/api_reference.md is stale: python -m mcrit.server.api_reference")
        self.assertTrue(os.path.exists(api_reference.CLIENT_SOURCE))


def _client_methods():
    with open(api_reference.CLIENT_SOURCE) as handle:
        tree = ast.parse(handle.read())
    client = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "McritClient")
    return [node for node in client.body if isinstance(node, ast.FunctionDef)]


def _sends_a_request(method):
    for node in ast.walk(method):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            target = node.func.value
            if isinstance(target, ast.Name) and target.id == "requests":
                return True
            # self._session.<verb>(...), which every call goes through since #254
            if isinstance(target, ast.Attribute) and target.attr == "_session" and isinstance(target.value, ast.Name) and target.value.id == "self":
                return True
            if isinstance(target, ast.Name) and target.id == "self" and node.func.attr == "_search_request":
                return True
    return False


class ClientSurfaceTest(unittest.TestCase):
    """The client half of #54: every public McritClient method is typed and documented, and every
    one that sends a request honours raw_responses through _passthrough. Read off the source, so a
    method added later - on main or on another branch - cannot quietly go without."""

    def test_every_public_client_method_is_typed_and_documented(self):
        missing = [
            "%s (%s)" % (method.name, ", ".join(what for what, absent in (("docstring", not ast.get_docstring(method)), ("return annotation", method.returns is None)) if absent))
            for method in _client_methods()
            if not method.name.startswith("_") and (not ast.get_docstring(method) or method.returns is None)
        ]
        self.assertEqual([], missing)

    def test_every_request_method_honours_raw_responses(self):
        sending = [method.name for method in _client_methods() if _sends_a_request(method)]
        # a matcher that stops recognising the client's calls would pass the checks below over
        # nothing: the client sends requests from several dozen methods
        self.assertGreaterEqual(len(sending), 50, sending)
        # _search_request hands the response to the methods that do the checking; _search_base,
        # behind search_families/samples/functions, answers parsed data in raw mode as it does on
        # main (tests/testSearchResult.py)
        exempt = {"_search_request", "_search_base"}
        ignoring_raw = [
            method.name
            for method in _client_methods()
            if method.name not in exempt and _sends_a_request(method) and not any(isinstance(node, ast.Attribute) and node.attr == "raw" for node in ast.walk(method))
        ]
        self.assertEqual([], ignoring_raw)
        # and answers the response through _passthrough, which is what keeps the annotations honest
        bare = [
            method.name
            for method in _client_methods()
            if method.name != "_passthrough" and any(isinstance(node, ast.Return) and isinstance(node.value, ast.Name) and node.value.id == "response" for node in ast.walk(method))
        ]
        self.assertEqual([], bare)


def _references(node):
    if isinstance(node, dict):
        if isinstance(node.get("$ref"), str):
            yield node["$ref"]
        for value in node.values():
            yield from _references(value)
    elif isinstance(node, list):
        for item in node:
            yield from _references(item)


def _schema_objects(node):
    """The Schema Objects inside a document: the schema of each media type or parameter, and the reusable ones."""
    if isinstance(node, dict):
        if isinstance(node.get("schema"), dict):
            yield node["schema"]
        for value in node.values():
            yield from _schema_objects(value)
    elif isinstance(node, list):
        for item in node:
            yield from _schema_objects(item)


def _concrete(route_path):
    """A route with each placeholder filled by a value of its kind; the auth check runs before any of them is read."""

    def fill(match):
        name, converter = match.group(1), match.group(2)
        if converter == "int":
            return "1"
        if name in ("job_id", "result_id"):
            return "0" * 24
        if name in ("pichash", "picblockhash"):
            return "0" * 16
        if name == "sample_sha256":
            return "a" * 64
        if name in ("sample_ids", "comma_separated_sample_ids"):
            return "1,2"
        if name == "base_address":
            return "0x400000"
        return "x"

    return re.sub(r"\{(\w+)(?::(\w+))?\}", fill, route_path)


@functools.cache
def _committed_bytes(path):
    with open(path, "rb") as handle:
        return handle.read()


class OpenApiDocumentTest(unittest.TestCase):
    """docs/openapi.json (#335) is generated from the route table that docs/api_reference.md is, and is shipped
    in the package as the copy GET /openapi.json serves. It must match the code, describe every route once with a
    unique operationId, and validate against the OAI's schema."""

    @classmethod
    def setUpClass(cls):
        cls.entries = api_reference.routes(api_reference.route_app())
        cls.committed = json.loads(_committed_bytes(api_reference.OPENAPI_OUTPUT))
        cls.operations = [(path, method, operation) for path, item in cls.committed["paths"].items() for method, operation in item.items()]

    def test_the_committed_files_are_current(self):
        # what python -m mcrit.server.api_reference --check compares: every generated file, and the Markdown one
        documents = api_reference.generated_documents(self.entries)
        self.assertEqual({api_reference.DEFAULT_OUTPUT, api_reference.OPENAPI_OUTPUT, api_reference.PACKAGED_OPENAPI_OUTPUT, api_reference.ARAZZO_OUTPUT}, set(documents))
        for path, text in documents.items():
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(text, handle.read(), "%s is stale: python -m mcrit.server.api_reference" % path)

    def test_the_package_copy_is_the_committed_spec(self):
        self.assertEqual(_committed_bytes(api_reference.OPENAPI_OUTPUT), _committed_bytes(api_reference.PACKAGED_OPENAPI_OUTPUT))

    def test_every_route_is_described_once(self):
        described = {(method.upper(), path) for path, method, _ in self.operations}
        expected = {(entry["method"], api_reference._openapi_path(entry["path"])) for entry in self.entries}
        self.assertEqual(expected, described)
        self.assertEqual(len(self.entries), len(self.operations))
        self.assertNotIn("/docs", self.committed["paths"])

    def test_operation_ids_are_unique_and_named_like_code(self):
        ids = [operation["operationId"] for _, _, operation in self.operations]
        self.assertEqual(len(ids), len(set(ids)), [name for name in ids if ids.count(name) > 1])
        self.assertEqual([], [name for name in ids if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name)])

    def test_every_path_parameter_is_declared_once(self):
        for path, method, operation in self.operations:
            placeholders = re.findall(r"\{(\w+)\}", path)
            declared = [parameter["name"] for parameter in operation["parameters"] if parameter.get("in") == "path"]
            self.assertEqual(sorted(placeholders), sorted(declared), "%s %s" % (method, path))

    def test_every_reference_resolves(self):
        references = list(_references(self.committed))
        self.assertTrue(references)
        for reference in references:
            self.assertTrue(reference.startswith("#/"), reference)
            node = self.committed
            for part in reference[2:].split("/"):
                try:
                    node = node[part.replace("~1", "/").replace("~0", "~")]
                except (KeyError, TypeError):
                    self.fail("%s does not resolve" % reference)

    def test_job_scheduling_operations_are_marked_and_link_their_result(self):
        flagged = {(path, method) for path, method, operation in self.operations if operation.get("x-mcrit-job") is True}
        expected = {(api_reference._openapi_path(entry["path"]), entry["method"].lower()) for entry in self.entries if api_reference.schedules_job(entry["doc"])}
        self.assertEqual(expected, flagged)
        self.assertEqual(24, len(flagged))
        self.assertIn(("/matches/sample/{sample_id}", "get"), flagged)
        self.assertIn(("/query/binary", "post"), flagged)
        for path, method, operation in self.operations:
            if operation.get("x-mcrit-job") is True:
                self.assertIn("(#getResultForJob)", operation["description"], "%s %s" % (method, path))

    def test_query_parameters_are_unique_typed_and_described(self):
        for path, method, operation in self.operations:
            query = [parameter for parameter in operation["parameters"] if parameter.get("in") == "query"]
            names = [parameter["name"] for parameter in query]
            self.assertEqual(len(names), len(set(names)), "%s %s" % (method, path))
            for parameter in query:
                self.assertIn(parameter["schema"].get("type"), ("integer", "boolean", "string"), "%s %s %s" % (method, path, parameter["name"]))
                self.assertTrue(parameter.get("description"), "%s %s %s" % (method, path, parameter["name"]))
        required = sorted(
            "%s %s %s" % (method.upper(), path, parameter["name"])
            for path, method, operation in self.operations
            for parameter in operation["parameters"]
            if parameter.get("in") == "query" and parameter.get("required")
        )
        # the responders refuse a request without these (a search without its term, a sweep without dry_run)
        self.assertEqual(
            [
                "GET /search/families query",
                "GET /search/functions query",
                "GET /search/samples query",
                "POST /delete_orphaned_queue_files dry_run",
                "POST /delete_orphaned_sample_binaries dry_run",
            ],
            required,
        )

    def test_the_shared_matching_knobs_are_read_by_every_matching_route(self):
        knobs = {"band_df_cutoff", "band_matches_required", "force_recalculation", "minhash_score", "pichash_size", "preset", "shortlist_size"}
        for operation_id in ("requestMatchesForSample", "requestMatchesCross", "requestMatchesForSampleVs", "requestMatchesForSmdaReport", "requestMatchesForUnmappedBinary"):
            operation = next(op for _, _, op in self.operations if op["operationId"] == operation_id)
            names = {parameter["name"] for parameter in operation["parameters"] if parameter.get("in") == "query"}
            self.assertTrue(knobs <= names, operation_id)
        # the knobs' names are what utils.py reads, so a rename there fails here
        with open(api_reference.UTILS_SOURCE, encoding="utf-8") as handle:
            source = handle.read()
        for name in knobs | {"sample_group_only"}:
            self.assertIn('"%s"' % name, source)

    def test_every_body_is_declared_and_its_media_type_is_known(self):
        bodies = [(path, method, operation["requestBody"]) for path, method, operation in self.operations if "requestBody" in operation]
        self.assertEqual(len(api_reference.REQUEST_BODIES), len(bodies))
        for path, method, body in bodies:
            self.assertTrue(set(body["content"]) <= {"application/json", "application/octet-stream", "text/plain"}, path)
            self.assertIn((method.upper(), path), api_reference.REQUEST_BODIES)
        binary = [path for path, _, body in bodies if "application/octet-stream" in body["content"]]
        self.assertEqual(["/query/binary", "/query/binary/mapped/{base_address}", "/samples/binary"], sorted(binary))

    def test_the_raw_binary_route_answers_octet_stream(self):
        binary = next(operation for path, _, operation in self.operations if path == "/samples/{sample_id}/binary")
        self.assertEqual(["application/octet-stream"], list(binary["responses"]["200"]["content"]))

    def test_every_operation_has_one_declared_tag_and_nested_tags_have_their_parent(self):
        declared = {tag["name"]: tag for tag in self.committed["tags"]}
        for path, method, operation in self.operations:
            self.assertEqual(1, len(operation["tags"]), "%s %s" % (method, path))
            self.assertIn(operation["tags"][0], declared)
        self.assertEqual("Matching", declared["Query"]["parent"])
        self.assertEqual("Jobs", declared["Results"]["parent"])
        for tag in declared.values():
            if "parent" in tag:
                self.assertIn(tag["parent"], declared)

    def test_the_document_validates_against_the_oai_schema(self):
        jsonschema = pytest.importorskip("jsonschema")
        with open(OAS_SCHEMA, encoding="utf-8") as handle:
            schema = json.load(handle)
        validator = jsonschema.Draft202012Validator(schema)
        self.assertEqual([], [error.message for error in validator.iter_errors(self.committed)])
        # the Schema Objects are JSON Schema 2020-12 documents in their own right
        for schema_object in list(_schema_objects(self.committed)) + list(self.committed["components"]["schemas"].values()):
            jsonschema.Draft202012Validator.check_schema(schema_object)
        # and the validator is not idle: a document without a title is refused
        broken = copy.deepcopy(self.committed)
        del broken["info"]["title"]
        self.assertTrue(list(validator.iter_errors(broken)))

    def test_the_arazzo_workflows_follow_the_spec(self):
        with open(api_reference.ARAZZO_OUTPUT, encoding="utf-8") as handle:
            arazzo = json.load(handle)
        self.assertEqual("1.0.1", arazzo["arazzo"])
        self.assertEqual([{"name": "mcrit", "type": "openapi", "url": "./openapi.json"}], arazzo["sourceDescriptions"])
        self.assertTrue(os.path.exists(os.path.join(os.path.dirname(api_reference.ARAZZO_OUTPUT), "openapi.json")))
        operation_ids = {operation["operationId"] for _, _, operation in self.operations}
        workflows = {workflow["workflowId"]: workflow for workflow in arazzo["workflows"]}
        self.assertEqual({"match-a-stored-sample", "query-a-binary"}, set(workflows))
        for workflow in workflows.values():
            step_ids = [step["stepId"] for step in workflow["steps"]]
            self.assertEqual(len(step_ids), len(set(step_ids)))
            inputs = set(workflow["inputs"]["properties"])
            for index, step in enumerate(workflow["steps"]):
                prefix = "$sourceDescriptions.mcrit."
                self.assertTrue(step["operationId"].startswith(prefix), step["operationId"])
                self.assertIn(step["operationId"][len(prefix) :], operation_ids)
                references = [parameter["value"] for parameter in step.get("parameters", [])] + list(step.get("outputs", {}).values())
                for reference in references:
                    if reference.startswith("$inputs."):
                        self.assertIn(reference[len("$inputs.") :], inputs, reference)
                    if reference.startswith("$steps."):
                        self.assertIn(reference.split(".")[1], step_ids[:index], reference)
                for action in step.get("onFailure", []):
                    self.assertIn(action["type"], ("end", "retry", "goto"))
            for output in workflow["outputs"].values():
                self.assertIn(output.split(".")[1], step_ids)
        self.assertEqual(
            ["requestMatchesForSample", "getJobData", "getResultForJob"],
            [step["operationId"].split(".")[-1] for step in workflows["match-a-stored-sample"]["steps"]],
        )
        self.assertEqual(
            ["requestMatchesForUnmappedBinary", "getJobData", "getResultForJob"],
            [step["operationId"].split(".")[-1] for step in workflows["query-a-binary"]["steps"]],
        )


class DocumentationRoutesTest(unittest.TestCase):
    """GET /openapi.json and the page that renders it (#335), as the server answers them: the bytes of the package
    copy with a strong ETag that answers 304 once the client holds them, the security headers these routes alone carry,
    and the only routes that answer without the apitoken."""

    def setUp(self):
        self.index = MagicMock()
        self.spec = _committed_bytes(api_reference.PACKAGED_OPENAPI_OUTPUT)
        self.files = {
            "/openapi.json": ("application/json", self.spec),
            "/docs": ("text/html; charset=utf-8", _committed_bytes(os.path.join(os.path.dirname(api_reference.PACKAGED_OPENAPI_OUTPUT), "docs.html"))),
            "/docs/docs.css": ("text/css; charset=utf-8", _committed_bytes(os.path.join(os.path.dirname(api_reference.PACKAGED_OPENAPI_OUTPUT), "docs.css"))),
            "/docs/docs.js": ("text/javascript; charset=utf-8", _committed_bytes(os.path.join(os.path.dirname(api_reference.PACKAGED_OPENAPI_OUTPUT), "docs.js"))),
        }

    def client(self, token=""):
        patcher = patch.object(McritConfig, "AUTH_TOKEN", token)
        patcher.start()
        self.addCleanup(patcher.stop)
        return falcon.testing.TestClient(application_routes.get_app(index=self.index))

    def test_the_spec_and_the_page_files_are_served_with_their_types(self):
        client = self.client()
        for path, (content_type, body) in self.files.items():
            response = client.simulate_get(path)
            self.assertEqual(200, response.status_code, path)
            self.assertEqual(content_type, response.headers["content-type"], path)
            self.assertEqual(body, response.content, path)

    def test_each_answer_carries_a_strong_etag_and_asks_to_be_revalidated(self):
        client = self.client()
        for path, (_, body) in self.files.items():
            response = client.simulate_get(path)
            self.assertEqual('"%s"' % hashlib.sha256(body).hexdigest(), response.headers["etag"], path)
            self.assertEqual("no-cache", response.headers["cache-control"], path)

    def test_a_current_etag_answers_304_without_a_body(self):
        client = self.client()
        for path, (_, body) in self.files.items():
            etag = '"%s"' % hashlib.sha256(body).hexdigest()
            for value in (etag, "W/" + etag, "*", '"stale", ' + etag):
                response = client.simulate_get(path, headers={"If-None-Match": value})
                self.assertEqual(304, response.status_code, (path, value))
                self.assertEqual(b"", response.content, (path, value))
                self.assertEqual(etag, response.headers["etag"], path)
                self.assertEqual("no-cache", response.headers["cache-control"], path)
            # a stale tag, or none, gets the whole answer again
            response = client.simulate_get(path, headers={"If-None-Match": '"stale"'})
            self.assertEqual(200, response.status_code, path)
            self.assertEqual(body, response.content, path)

    def test_the_304_carries_the_security_headers_too(self):
        client = self.client()
        etag = '"%s"' % hashlib.sha256(self.spec).hexdigest()
        response = client.simulate_get("/openapi.json", headers={"If-None-Match": etag})
        self.assertEqual(CONTENT_SECURITY_POLICY, response.headers["content-security-policy"])

    def test_the_security_headers_are_on_the_documentation_routes_only(self):
        client = self.client()
        for path in self.files:
            response = client.simulate_get(path)
            self.assertEqual(CONTENT_SECURITY_POLICY, response.headers["content-security-policy"], path)
            self.assertEqual("nosniff", response.headers["x-content-type-options"], path)
            self.assertEqual("no-referrer", response.headers["referrer-policy"], path)
        for path in ("/", "/status", "/families"):
            response = client.simulate_get(path)
            for header in ("content-security-policy", "x-content-type-options", "referrer-policy"):
                self.assertNotIn(header, response.headers, path)

    def test_the_policy_is_the_one_specified(self):
        self.assertEqual(
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            CONTENT_SECURITY_POLICY,
        )

    def test_the_files_are_read_once_per_process(self):
        self.client()
        _static.cache_clear()
        DocumentationResource()
        self.assertEqual(0, _static.cache_info().currsize, "constructing the resource must not read the files")
        client = self.client()
        client.simulate_get("/openapi.json")
        misses = _static.cache_info().misses
        for _ in range(3):
            client.simulate_get("/openapi.json")
            client.simulate_get("/openapi.json", headers={"If-None-Match": "*"})
        self.assertEqual(misses, _static.cache_info().misses)

    def test_the_documentation_routes_answer_without_the_token_and_the_rest_still_ask(self):
        client = self.client(token="secret")
        for path in DOCUMENTATION_PATHS:
            self.assertEqual(200, client.simulate_get(path).status_code, path)
        app = application_routes.get_app(index=self.index)
        checked = 0
        for route in falcon.inspect.inspect_app(app).routes:
            for method_info in route.methods:
                if method_info.function_name in api_reference.FALCON_DEFAULT_RESPONDERS:
                    continue
                if method_info.method == "GET" and route.path in DOCUMENTATION_PATHS:
                    continue
                response = client.simulate_request(method_info.method, _concrete(route.path))
                self.assertEqual("401 Unauthorized", response.status, "%s %s" % (method_info.method, route.path))
                checked += 1
        self.assertGreater(checked, 60)

    def test_near_miss_paths_still_need_the_token(self):
        client = self.client(token="secret")
        near_misses = [
            "/docsX",
            "/docs.js",
            "/docs/docs.css.map",
            "/docs/docs.js.bak",
            "/docs/../status",
            "/docs/..%2Fstatus",
            "/docs//docs.js",
            "/samples/../docs",
            "/openapi",
            "/openapi.jsonX",
            "/openapi.json.bak",
            "/Docs",
            "/DOCS",
            "/docs/docs.CSS",
            "/status",
        ]
        for path in near_misses:
            self.assertEqual("401 Unauthorized", client.simulate_get(path).status, path)
        # the exemption is for GET only, and for no other method on the same paths
        for path in DOCUMENTATION_PATHS + ("/docs",):
            self.assertEqual("401 Unauthorized", client.simulate_post(path).status, path)
            self.assertEqual("401 Unauthorized", client.simulate_request("PUT", path).status, path)
            self.assertEqual("401 Unauthorized", client.simulate_request("HEAD", path).status, path)

    def test_a_trailing_slash_names_the_same_resource(self):
        # Falcon strips it for routing (strip_url_path_trailing_slash), so these are the same answers
        client = self.client(token="secret")
        self.assertEqual(200, client.simulate_get("/docs/").status_code)
        self.assertEqual(200, client.simulate_get("/openapi.json/").status_code)

    def test_cross_site_browser_requests_are_still_refused(self):
        client = self.client()
        self.assertEqual(403, client.simulate_get("/openapi.json", headers={"Sec-Fetch-Site": "cross-site"}).status_code)
        self.assertEqual(403, client.simulate_get("/docs", headers={"Origin": "https://evil.example"}).status_code)


class ApiReferenceGeneratorTest(unittest.TestCase):
    """The generator's own rules, which the committed files cannot show on their own."""

    def test_a_responder_that_reads_a_body_must_declare_it(self):
        entries = api_reference.routes(api_reference.route_app())
        reads = {(entry["method"], api_reference._openapi_path(entry["path"])) for entry in entries if entry["facts"]["sets_body"]}
        self.assertEqual(set(api_reference.REQUEST_BODIES), reads)


if __name__ == "__main__":
    unittest.main()
