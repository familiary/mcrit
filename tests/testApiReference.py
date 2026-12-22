import ast
import json
import logging
import os
import re
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from falcon import testing
from jsonschema import Draft202012Validator

from mcrit.config.McritConfig import McritConfig
from mcrit.server import api_reference, openapi_spec
from mcrit.server.StatusResource import OPENAPI_DOCUMENT

logging.disable(logging.CRITICAL)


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
            ["GET /", "GET /config", "GET /matches/function/{function_id:int}", "GET /openapi.json", "GET /samples/{sample_id:int}/functions/{function_id:int}"],
            sorted("%s %s" % (entry["method"], entry["path"]) for entry in self.entries if not entry["clients"]),
        )

    def test_the_committed_reference_is_current(self):
        with open(api_reference.DEFAULT_OUTPUT) as handle:
            committed = handle.read()
        self.assertEqual(api_reference.render(self.entries), committed, "docs/api_reference.md is stale: python -m mcrit.server.api_reference")
        self.assertTrue(os.path.exists(api_reference.CLIENT_SOURCE))


def _get_app():
    from mcrit.server import application_routes

    with patch.object(application_routes, "create_index", return_value=MagicMock()):
        return application_routes.get_app()


def _read_json(*path):
    with open(os.path.join(*path), encoding="utf-8") as handle:
        return json.load(handle)


def _schema_errors(schema, instance):
    return ["%s: %s" % ("/".join(map(str, error.absolute_path)), error.message) for error in Draft202012Validator(schema).iter_errors(instance)]


def _fixture(name):
    return _read_json(os.path.dirname(os.path.abspath(__file__)), "fixtures", name)


class OpenApiDocumentTest(unittest.TestCase):
    """mcrit/server/openapi.json is generated from the same routes (#335)"""

    @classmethod
    def setUpClass(cls):
        cls.entries = api_reference.routes(_get_app())
        cls.spec = openapi_spec.build_spec(cls.entries, api_reference.RESOURCE_CLASSES)
        cls.operations = {(method.upper(), path): operation for path, item in cls.spec["paths"].items() for method, operation in item.items()}

    def _parameters(self, method, path, location):
        return {p["name"]: p for p in self.operations[(method, path)]["parameters"] if p.get("in") == location}

    def _resolve(self, node):
        """node with its local $refs replaced by what they point to"""
        if isinstance(node, list):
            return [self._resolve(item) for item in node]
        if not isinstance(node, dict):
            return node
        if "$ref" in node:
            target = self.spec
            for part in node["$ref"].lstrip("#/").split("/"):
                target = target[part]
            return self._resolve(target)
        return {key: self._resolve(value) for key, value in node.items()}

    def test_the_committed_document_is_current(self):
        with open(api_reference.DEFAULT_SPEC_OUTPUT, encoding="utf-8") as handle:
            committed = handle.read()
        self.assertEqual(openapi_spec.render(self.spec), committed, "mcrit/server/openapi.json is stale: python -m mcrit.server.api_reference")

    def test_the_document_is_valid_openapi_3_2(self):
        self.assertEqual([], _schema_errors(_fixture("openapi-3.2-schema-2026-11-12.json"), self.spec))

    def test_the_schemas_and_examples_agree(self):
        """the OAI schema leaves Schema Objects and examples unchecked"""
        checked = 0
        pending = [self._resolve(self.spec["paths"])]
        while pending:
            node = pending.pop()
            if isinstance(node, list):
                pending.extend(node)
                continue
            if not isinstance(node, dict):
                continue
            if "schema" in node:
                Draft202012Validator.check_schema(node["schema"])
                if "example" in node:
                    self.assertEqual([], _schema_errors(node["schema"], node["example"]), node)
                    checked += 1
            pending.extend(value for key, value in node.items() if key not in ("schema", "example"))
        self.assertGreater(checked, 100)

    def test_every_route_is_an_operation_with_its_own_id(self):
        self.assertEqual(len(self.entries), len(self.operations))
        ids = [operation["operationId"] for operation in self.operations.values()]
        self.assertEqual(len(ids), len(set(ids)))
        client = {method.name for method in _client_methods()}
        unknown = {i for i in ids if i not in client} - set(openapi_spec.OPERATION_IDS.values())
        self.assertEqual(set(), unknown)

    def test_two_routes_may_not_share_an_operation_id(self):
        with patch.dict(openapi_spec.OPERATION_IDS, {("GET", "/status"): "getVersion"}):
            with self.assertRaisesRegex(ValueError, "share an operationId"):
                openapi_spec.build_spec(self.entries, api_reference.RESOURCE_CLASSES)

    def test_the_tables_name_routes_that_exist(self):
        routes = {(entry["method"], entry["path"]) for entry in self.entries}
        for table in (openapi_spec.REQUEST_BODIES, openapi_spec.RESPONSE_DATA, openapi_spec.JOB_SCHEDULING_ROUTES, openapi_spec.UNNAMED_JOB_ROUTES):
            self.assertEqual(set(), set(table) - routes)
        self.assertEqual(set(), set(openapi_spec.OPERATION_IDS) - set(self.operations))
        # and no responder reads a query parameter, or answers data, that the tables do not know
        queried = {name for operation in self.operations.values() for name in (p.get("name") for p in operation["parameters"] if p.get("in") == "query")}
        self.assertEqual(set(openapi_spec.QUERY_PARAMETERS), queried)
        answering = {
            (e["method"], e["path"])
            for e in self.entries
            if e["path"] not in ("/openapi.json", "/config", "/matches/function/{function_id:int}", "/samples/{sample_id:int}/binary")
        }
        self.assertEqual(set(), answering - set(openapi_spec.RESPONSE_DATA) - openapi_spec.JOB_SCHEDULING_ROUTES)

    def test_a_route_that_says_it_answers_a_job_id_is_linked_to_its_result(self):
        for entry in self.entries:
            if re.search(r"Answers the (new job's|job) id", entry["doc"]):
                self.assertIn((entry["method"], entry["path"]), openapi_spec.JOB_SCHEDULING_ROUTES)
        for method, path in openapi_spec.JOB_SCHEDULING_ROUTES:
            responses = self.operations[(method, re.sub(r":int\}", "}", path))]["responses"]
            success = responses["202" if "202" in responses else "200"]
            self.assertEqual("getResultForJob", success["links"]["jobResult"]["operationId"], path)

    def test_query_parameters_follow_the_responders(self):
        self.assertEqual({"with_samples"}, set(self._parameters("GET", "/families/{family_id}", "query")))
        self.assertEqual({"ascending", "filter", "job_ids", "limit", "method", "sample_ids", "start", "state", "username"}, set(self._parameters("GET", "/jobs", "query")))
        self.assertEqual({"created_before", "finished_before", "method"}, set(self._parameters("DELETE", "/jobs", "query")))
        self.assertTrue(self._parameters("GET", "/search/samples", "query")["query"]["required"])
        self.assertTrue(self._parameters("POST", "/delete_orphaned_queue_files", "query")["dry_run"]["required"])
        knobs = {"band_df_cutoff", "band_matches_required", "force_recalculation", "minhash_score", "pichash_size", "preset"}
        self.assertEqual(knobs | {"shortlist_size"}, set(self._parameters("GET", "/matches/sample/{sample_id}", "query")))
        self.assertEqual(knobs, set(self._parameters("GET", "/matches/sample/{sample_id}/{sample_id_b}", "query")))
        self.assertEqual(knobs | {"sample_group_only"}, set(self._parameters("GET", "/matches/sample/cross/{sample_ids}", "query")))
        self.assertEqual(knobs | {"shortlist_size", "exclude_self_matches"}, set(self._parameters("POST", "/query/function", "query")))

    def test_statuses_follow_the_responders(self):
        expected = {
            ("GET", "/config"): {"501"},
            ("GET", "/version"): {"200"},
            ("GET", "/samples/sha256/{sample_sha256}"): {"200", "400", "404"},
            ("PUT", "/samples/{sample_id}"): {"202", "400", "415"},
            ("PUT", "/functions/{function_id}"): {"200", "400", "404", "415"},
            ("DELETE", "/families/{family_id}"): {"202", "404", "503"},
            ("POST", "/samples/binary"): {"202", "400", "409"},
            ("POST", "/jobs/{job_id}/rerun"): {"200", "400", "404", "409"},
            ("GET", "/samples/{sample_id}/binary"): {"200", "403", "404"},
            ("GET", "/samples/{sample_id}/smda"): {"200", "404", "503"},
            ("GET", "/uniqueblocks/family/{family_id}"): {"200"},
        }
        for (method, path), statuses in expected.items():
            # every operation can be refused by the middleware with 401 or 403
            own = set(self.operations[(method, path)]["responses"])
            self.assertEqual(statuses | {"401", "403"}, own, "%s %s" % (method, path))
        self.assertIn("Retry-After", self.operations[("GET", "/samples/{sample_id}/smda")]["responses"]["503"]["headers"])

    def test_job_operations_and_client_methods_are_marked(self):
        marked = {key for key, operation in self.operations.items() if operation.get("x-mcrit-job")}
        self.assertEqual({(method, re.sub(r":int\}", "}", path)) for method, path in openapi_spec.JOB_SCHEDULING_ROUTES}, marked)
        client = {method.name for method in _client_methods()}
        self.assertLessEqual({operation["x-mcrit-client"] for operation in self.operations.values() if "x-mcrit-client" in operation}, client)
        self.assertEqual("getExportData", self.operations[("GET", "/export/{comma_separated_sample_ids}")]["x-mcrit-client"])

    def test_a_summary_opens_its_description(self):
        for operation in self.operations.values():
            self.assertTrue(operation["description"].startswith(operation["summary"]), operation["operationId"])

    def test_a_responder_that_reads_a_body_has_one_declared(self):
        bodies = dict(openapi_spec.REQUEST_BODIES)
        del bodies[("POST", "/import")]
        with patch.object(openapi_spec, "REQUEST_BODIES", bodies):
            with self.assertRaisesRegex(ValueError, "POST /import"):
                openapi_spec.build_spec(self.entries, api_reference.RESOURCE_CLASSES)

    def test_every_operation_has_an_example(self):
        without = [key for key, operation in self.operations.items() if '"example"' not in json.dumps(operation)]
        # answers 501 with an empty body and takes nothing
        self.assertEqual([("GET", "/config")], without)

    def test_the_tags_are_nested_and_known(self):
        names = {tag["name"] for tag in self.spec["tags"]}
        self.assertTrue({tag["parent"] for tag in self.spec["tags"] if "parent" in tag} <= names)
        self.assertEqual(set(), {tag for operation in self.operations.values() for tag in operation["tags"]} - names)

    def test_check_reports_a_stale_document(self):
        with tempfile.TemporaryDirectory() as directory:
            out, spec_out = os.path.join(directory, "api.md"), os.path.join(directory, "openapi.json")
            with patch.object(api_reference, "build", return_value=("markdown", "spec")):
                self.assertEqual(0, api_reference.main(["--out", out, "--spec-out", spec_out]))
                self.assertEqual(0, api_reference.main(["--out", out, "--spec-out", spec_out, "--check"]))
                with open(spec_out, "a") as handle:
                    handle.write("edited")
                self.assertEqual(1, api_reference.main(["--out", out, "--spec-out", spec_out, "--check"]))


class OpenApiRouteTest(unittest.TestCase):
    def test_the_server_answers_the_shipped_document(self):
        with patch.object(McritConfig, "AUTH_TOKEN", ""):
            response = testing.TestClient(_get_app()).simulate_get("/openapi.json")
        self.assertEqual(200, response.status_code)
        self.assertEqual("application/json", response.headers["content-type"])
        self.assertEqual(_read_json(OPENAPI_DOCUMENT), response.json)

    def test_a_current_copy_is_not_sent_again(self):
        with patch.object(McritConfig, "AUTH_TOKEN", ""):
            client = testing.TestClient(_get_app())
            etag = client.simulate_get("/openapi.json").headers["etag"]
            for value in (etag, "W/" + etag, '"other", ' + etag, "*"):
                response = client.simulate_get("/openapi.json", headers={"If-None-Match": value})
                self.assertEqual((304, b""), (response.status_code, response.content), value)
                self.assertEqual(etag, response.headers["etag"])
            self.assertEqual(200, client.simulate_get("/openapi.json", headers={"If-None-Match": '"other"'}).status_code)

    def test_the_document_needs_the_token_when_one_is_set(self):
        with patch.object(McritConfig, "AUTH_TOKEN", "secret"):
            client = testing.TestClient(_get_app())
            self.assertEqual(401, client.simulate_get("/openapi.json").status_code)
            self.assertEqual(401, client.simulate_get("/openapi.json", headers={"apitoken": "wrong"}).status_code)
            self.assertEqual(200, client.simulate_get("/openapi.json", headers={"apitoken": "secret"}).status_code)


class ArazzoWorkflowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.arazzo = _read_json(os.path.dirname(OPENAPI_DOCUMENT), "openapi.arazzo.json")
        spec = _read_json(OPENAPI_DOCUMENT)
        cls.operations = {operation["operationId"]: operation for item in spec["paths"].values() for operation in item.values()}

    def test_it_is_valid_arazzo(self):
        self.assertEqual([], _schema_errors(_fixture("arazzo-1.1-schema-2026-04-15.json"), self.arazzo))

    def test_its_steps_fit_the_api(self):
        workflows = {workflow["workflowId"] for workflow in self.arazzo["workflows"]}
        for workflow in self.arazzo["workflows"]:
            for step in workflow["steps"]:
                for name in re.findall(r"\$steps\.(\w+)", json.dumps(step) + json.dumps(workflow["outputs"])):
                    self.assertIn(name, [other["stepId"] for other in workflow["steps"]])
                if "workflowId" in step:
                    self.assertIn(step["workflowId"], workflows)
                    continue
                operation = self.operations[step["operationId"]]
                required = {p["name"] for p in operation["parameters"] if p.get("required")}
                self.assertEqual(required, {p["name"] for p in step.get("parameters", [])})
                if "requestBody" in step:
                    self.assertIn(step["requestBody"]["contentType"], operation["requestBody"]["content"])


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


if __name__ == "__main__":
    unittest.main()
