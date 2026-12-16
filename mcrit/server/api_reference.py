#!/usr/bin/env python3
"""Generate the REST API documents from the running route table.

Every route the Falcon app registers is listed with its HTTP methods, the responder that serves it,
the responder's docstring and the McritClient method that calls it, so the documents cannot drift
from the code: tests/testApiReference.py regenerates them and compares.

One walk of the route table writes three files:

- docs/api_reference.md, the Markdown reference (#54);
- docs/openapi.json, the OpenAPI 3.2 document (#335), and its copy in the package at
  mcrit/server/static/openapi.json, which the server answers at GET /openapi.json;
- docs/mcrit.arazzo.json, Arazzo 1.0.1 workflows over that document (#335).

Usage:
    python -m mcrit.server.api_reference            # rewrite the generated files
    python -m mcrit.server.api_reference --check    # exit 1 when one of them is stale
"""

import argparse
import ast
import copy
import functools
import inspect
import json
import os
import re
import sys
import tomllib
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, TypeGuard

import falcon
import falcon.inspect

from mcrit.config.McritConfig import McritConfig
from mcrit.index.MatchingParameters import MATCHING_PRESETS
from mcrit.server import application_routes
from mcrit.server.BlocksResource import BlocksResource
from mcrit.server.DocumentationResource import DocumentationResource
from mcrit.server.FamilyResource import FamilyResource
from mcrit.server.FunctionResource import FunctionResource
from mcrit.server.JobResource import JobResource
from mcrit.server.MatchResource import MatchResource
from mcrit.server.QueryResource import QueryResource
from mcrit.server.SampleResource import SampleResource
from mcrit.server.StatusResource import StatusResource
from mcrit.storage.StorageInterface import BAND_DF_CUTOFF_MAX

RESOURCE_CLASSES = {
    cls.__name__: cls
    for cls in (StatusResource, FamilyResource, SampleResource, FunctionResource, MatchResource, BlocksResource, QueryResource, JobResource, DocumentationResource)
}
# responders Falcon adds on its own for every route
FALCON_DEFAULT_RESPONDERS = ("method_not_allowed", "options_responder")
SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOCS_DIR = os.path.join(REPO_ROOT, "docs")
DEFAULT_OUTPUT = os.path.join(DOCS_DIR, "api_reference.md")
OPENAPI_OUTPUT = os.path.join(DOCS_DIR, "openapi.json")
# the copy the package ships, which the server answers at GET /openapi.json
PACKAGED_OPENAPI_OUTPUT = os.path.join(SERVER_DIR, "static", "openapi.json")
ARAZZO_OUTPUT = os.path.join(DOCS_DIR, "mcrit.arazzo.json")
PYPROJECT = os.path.join(REPO_ROOT, "pyproject.toml")
CLIENT_SOURCE = os.path.join(os.path.dirname(SERVER_DIR), "client", "McritClient.py")
UTILS_SOURCE = os.path.join(SERVER_DIR, "utils.py")


def _is_placeholder(segment: str) -> bool:
    return segment.startswith("{") and segment.endswith("}")


def _match_quality(route_path: str, client_path: str) -> int:
    """0 = no match; otherwise 1 plus the number of segments where a placeholder on one side
    stands for a literal on the other (getJobData's /jobs/{job_id} also fits /jobs/stats and
    getQueueStatistics' /jobs/stats also fits /jobs/{job_id}; the exact pairing wins)."""
    route_segments = route_path.strip("/").split("/")
    client_segments = client_path.strip("/").split("/")
    if len(route_segments) != len(client_segments):
        return 0
    crossings = 0
    for route_segment, client_segment in zip(route_segments, client_segments):
        if route_segment == client_segment or (_is_placeholder(route_segment) and _is_placeholder(client_segment)):
            continue
        if _is_placeholder(client_segment) or _is_placeholder(route_segment):
            # one side names a literal the other leaves open: a match, but a weaker one
            crossings += 1
        else:
            return 0
    return crossings + 1


def _clients_for_route(route_path: str, method: str, calls: List[Tuple[str, str, str]]) -> List[str]:
    """The client methods calling a route; a call that fits some route without crossing a
    literal is not also attributed to the routes it only fits through a placeholder."""
    names = set()
    for verb, path, name in calls:
        if verb != method:
            continue
        quality = _match_quality(route_path, path)
        if quality == 0:
            continue
        best = min(q for q in (_match_quality(other, path) for other in _ROUTE_PATHS) if q)
        if quality == best:
            names.add(name)
    return sorted(names)


_ROUTE_PATHS: List[str] = []


# f-string placeholders the client appends for query parameters rather than path segments
_QUERY_PLACEHOLDER = re.compile(r"\{[^}]*(query|param|uri)[^}]*\}$")


def _public_names(
    method_name: str,
    callers: Dict[str, List[Tuple[str, Dict[str, str]]]],
    partials: Dict[str, List[Tuple[str, Dict[str, str]]]],
    seen: Optional[Set[str]] = None,
) -> List[Tuple[str, Dict[str, str]]]:
    """The public methods a request made in method_name is attributed to, with the helper parameters they bind.

    A private helper may itself be reached through another private helper (search_families ->
    _search_base -> _search_request), so the attribution follows private callers until it reaches
    public methods; a partialmethod binding found on the way is kept for the path substitution.
    """
    if not method_name.startswith("_"):
        return [(method_name, {})]
    seen = set() if seen is None else seen
    if method_name in seen:
        return []
    seen.add(method_name)
    names = list(partials.get(method_name, []))
    for caller, bound in callers.get(method_name, []):
        # a binding made further up reaches this helper when the parameter keeps its name
        for name, outer in _public_names(caller, callers, partials, set(seen)):
            entry = (name, {**outer, **bound})
            if entry not in names:
                names.append(entry)
    return names


def _is_request_call(node: ast.AST) -> TypeGuard[ast.Call]:
    """``requests.<verb>(...)`` or ``self._session.<verb>(...)``: the two ways McritClient sends a request (#254)."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
        return False
    target = node.func.value
    if isinstance(target, ast.Name):
        return target.id == "requests"
    return isinstance(target, ast.Attribute) and target.attr == "_session" and isinstance(target.value, ast.Name) and target.value.id == "self"


def client_calls() -> List[Tuple[str, str, str]]:
    """(HTTP method, path as the client writes it, McritClient method) for every request in McritClient."""
    with open(CLIENT_SOURCE, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    calls = []
    client = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "McritClient")
    methods = [node for node in client.body if isinstance(node, ast.FunctionDef)]
    # a request made in a private helper is attributed to the public methods that call the helper
    # searchFamilies calls self._typed_search("families", ...): a constant argument binds the
    # helper's parameter the same way a partialmethod does
    by_name = {method.name: method for method in methods}
    callers: Dict[str, List[Tuple[str, Dict[str, str]]]] = {}
    for method in methods:
        for node in ast.walk(method):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "self":
                callee = by_name.get(node.func.attr)
                params = callee.args.args[1:] if callee is not None else []
                bound = {param.arg: str(value.value) for param, value in zip(params, node.args) if isinstance(value, ast.Constant)}
                callers.setdefault(node.func.attr, []).append((method.name, bound))
    # search_families = functools.partialmethod(_search_base, "families") binds the helper's
    # first parameter after self to a constant, which names the path segment
    partials: Dict[str, List[Tuple[str, Dict[str, str]]]] = {}
    for node in client.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and ast.unparse(node.value.func).endswith("partialmethod"):
            helper_name = ast.unparse(node.value.args[0])
            helper = next((m for m in methods if m.name == helper_name), None)
            if helper is None or len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
                continue
            bound = {param.arg: str(value.value) for param, value in zip(helper.args.args[1:], node.value.args[1:]) if isinstance(value, ast.Constant)}
            partials.setdefault(helper_name, []).append((node.targets[0].id, bound))
    for method in methods:
        for node in ast.walk(method):
            if not _is_request_call(node) or not isinstance(node.func, ast.Attribute):
                continue
            verb = node.func.attr
            url = node.args[0] if node.args else None
            if not isinstance(url, ast.JoinedStr):
                continue
            # f"{self.mcrit_server}/families/{family_id}{query_params}" -> "/families/{family_id}"
            path = ""
            for part in url.values:
                if isinstance(part, ast.Constant):
                    path += str(part.value)
                elif isinstance(part, ast.FormattedValue):
                    path += "{%s}" % ast.unparse(part.value)
            path = path.replace("{self.mcrit_server}", "")
            path = _QUERY_PLACEHOLDER.sub("", path).split("?")[0]
            variants = [path]
            if path.endswith("{summary_string}"):
                # "/summary" or nothing: the method serves the endpoint and its summary variant
                variants = [path[: -len("{summary_string}")], path[: -len("{summary_string}")] + "/summary"]
            names = _public_names(method.name, callers, partials)
            for variant in variants:
                for name, bound in names:
                    bound_variant = variant
                    for parameter, value in bound.items():
                        bound_variant = bound_variant.replace("{%s}" % parameter, value)
                    calls.append((verb.upper(), bound_variant.rstrip("/") or "/", name))
    return calls


###########################################
### The responders, read from their source
###########################################

# the matching knobs getMatchingParams reads from every matching request (mcrit/server/utils.py); the
# schema is what the knob accepts, the description what it does (docs/TUNING.md)
MATCHING_PARAMETERS: Dict[str, Dict[str, Any]] = {
    "band_df_cutoff": {
        "schema": {"type": "integer", "minimum": 0, "maximum": BAND_DF_CUTOFF_MAX},
        "description": "Skip band hashes that more samples share than this; 0 turns the cutoff off. Left out, the configured STORAGE_BAND_DF_CUTOFF applies. Not an integer answers 400.",
    },
    "band_matches_required": {
        "schema": {"type": "integer", "minimum": 0},
        "description": "How many LSH bands two functions must share before they become a candidate match. Left out, the configured BAND_MATCHES_REQUIRED applies.",
    },
    "force_recalculation": {
        "schema": {"type": "boolean"},
        "description": "Ignore a stored result for these parameters and run the job again.",
    },
    "minhash_score": {
        "schema": {"type": "integer"},
        "description": "The minhash score a match needs, from 0 to 100; other values are clamped to that range.",
    },
    "pichash_size": {
        "schema": {"type": "integer", "minimum": 0},
        "description": "The minimum size of a function for PicHash matching. Left out, the configured PICHASH_SIZE applies.",
    },
    "preset": {
        "schema": {"type": "string", "enum": sorted(MATCHING_PRESETS)},
        "description": "A bundle of knobs: hunt looks for every related sample, identification for what a sample is. A knob the request sets itself keeps its value.",
    },
    "sample_group_only": {
        "schema": {"type": "boolean"},
        "description": "Match only among the samples the request names (a cross compare); no shortlist applies then.",
    },
    "shortlist_size": {
        "schema": {"type": "integer", "minimum": 0, "maximum": 2**63 - 1},
        "description": "How many corpus samples the exact matching stage looks at; 0 turns the shortlist off. Left out, the configured MINHASH_MATCHING_SHORTLIST_SIZE applies. Not an integer answers 400.",
    },
}

# the knobs of GET /uniqueblocks/... and POST /uniqueblocks/..., read by getUniqueBlocksParams (#283)
UNIQUE_BLOCKS_PARAMETERS: Dict[str, Dict[str, Any]] = {
    "covers_required": {
        "schema": {"type": "integer", "minimum": 1},
        "description": "k of the k-of-n cover: every sample must be reached by this many of the selected blocks.",
    },
    "demote_generic_blocks": {
        "schema": {"type": "boolean"},
        "description": "Opt-in, off by default: demote generic blocks in the cover (#283).",
    },
    "gentle_length_score": {
        "schema": {"type": "boolean"},
        "description": "Opt-in, off by default: a gentler length score for the blocks (#283).",
    },
    "max_blocks_per_function": {
        "schema": {"type": "integer", "minimum": 0},
        "description": "Opt-in cap on the blocks one function contributes; 0, or left out, is no cap (#283).",
    },
    "min_instructions": {
        "schema": {"type": "integer", "minimum": 0},
        "description": "Blocks with fewer instructions than this are dropped before the cover is chosen.",
    },
}

# the shared helpers of mcrit/server/utils.py whose query parameters the AST pass cannot see, since
# they loop over the request's params (a repeat of a helper's name in a responder adds its parameters)
SHARED_HELPER_PARAMETERS: Dict[str, Dict[str, Dict[str, Any]]] = {
    "getMatchingParams": MATCHING_PARAMETERS,
    "getUniqueBlocksParams": UNIQUE_BLOCKS_PARAMETERS,
    "readMatchingParams": MATCHING_PARAMETERS,
}


def _is_name(node: ast.AST, names: Set[str]) -> bool:
    return isinstance(node, ast.Name) and node.id in names


def _is_params(node: ast.AST, request_names: Set[str], params_names: Set[str]) -> bool:
    """``req.params`` or a name bound to it."""
    if isinstance(node, ast.Name):
        return node.id in params_names
    return isinstance(node, ast.Attribute) and node.attr == "params" and _is_name(node.value, request_names)


def _constant_str(node: ast.AST) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _callee_name(call: ast.Call) -> Optional[str]:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None


def _is_static(function: ast.FunctionDef) -> bool:
    return any(isinstance(decorator, ast.Name) and decorator.id == "staticmethod" for decorator in function.decorator_list)


def _names_in(node: ast.AST, loop_values: Dict[str, List[str]]) -> List[str]:
    """The parameter names a key expression stands for: a string, or the loop variable of a constant tuple."""
    constant = _constant_str(node)
    if constant is not None:
        return [constant]
    if isinstance(node, ast.Name):
        return list(loop_values.get(node.id, []))
    return []


def _loop_constants(nodes: List[ast.AST]) -> Dict[str, List[str]]:
    """The loop variables that run over a tuple of string constants, e.g. `for name in ("created_before", "finished_before")`."""
    values: Dict[str, List[str]] = {}
    for node in nodes:
        if isinstance(node, ast.For) and isinstance(node.target, ast.Name) and isinstance(node.iter, (ast.Tuple, ast.List)):
            constants = [_constant_str(element) for element in node.iter.elts]
            if constants and all(constant is not None for constant in constants):
                values[node.target.id] = [constant for constant in constants if constant is not None]
    return values


def _evidence(node: ast.AST, parents: Dict[ast.AST, ast.AST]) -> Tuple[Set[str], Optional[List[str]]]:
    """What the expression a parameter is read in says of its type: the kinds it is converted to, and
    the strings it is compared against (an enum). Climbs to the statement that holds the read."""
    kinds: Set[str] = set()
    enum: Optional[List[str]] = None
    child, parent = node, parents.get(node)
    while parent is not None and not isinstance(parent, ast.stmt):
        if isinstance(parent, ast.Call) and parent.args and parent.args[0] is child and _callee_name(parent) == "int":
            # int(value, 16) reads a hexadecimal string, not an integer
            kinds.add("string" if len(parent.args) > 1 else "integer")
        if isinstance(parent, ast.Compare) and len(parent.ops) == 1:
            op, other = parent.ops[0], parent.comparators[0]
            if isinstance(op, (ast.Eq, ast.NotEq)):
                literal = _constant_str(other) if child is parent.left else _constant_str(parent.left)
                if literal is not None and literal.lower() in ("true", "false"):
                    kinds.add("boolean")
            elif isinstance(op, (ast.In, ast.NotIn)) and child is parent.left and isinstance(other, (ast.List, ast.Tuple, ast.Set)):
                values = [_constant_str(element) for element in other.elts]
                if values and all(value is not None for value in values):
                    enum = [value for value in values if value is not None]
            break
        child, parent = parent, parents.get(parent)
    return kinds, enum


def _status_code(expression: ast.AST) -> Optional[int]:
    """The status a falcon constant (falcon.HTTP_400) or an error class (falcon.HTTPBadRequest) names."""
    if isinstance(expression, ast.Attribute):
        name = expression.attr
    elif isinstance(expression, ast.Name):
        name = expression.id
    else:
        return None
    if name.startswith("HTTP_"):
        value = getattr(falcon, name, None)
        return int(value.split(" ", 1)[0]) if isinstance(value, str) else None
    error_class = getattr(falcon, name, None)
    if isinstance(error_class, type) and issubclass(error_class, falcon.HTTPError):
        return int(error_class().status.split(" ", 1)[0])
    return None


class _ResponderWalk:
    """What a responder answers and what it takes from the request, following the helpers it calls.

    The helpers are the resource's own methods (self.<name>) and the module functions of
    mcrit/server/utils.py. The request, or its params, handed to a helper is followed to the name
    the helper gives it, so the parameters a helper reads belong to the route that calls it.
    """

    def __init__(self, class_methods: Dict[str, ast.FunctionDef], module_functions: Dict[str, ast.FunctionDef]):
        self.class_methods = class_methods
        self.module_functions = module_functions
        self.visited: Set[Tuple[int, frozenset, frozenset]] = set()
        self.reads: Dict[str, Dict[str, Any]] = {}
        self.subscripted: Set[str] = set()
        self.guarded: Set[str] = set()
        self.shared: Dict[str, Dict[str, Any]] = {}
        self.statuses: Set[int] = set()
        self.sets_body = False
        self.sets_data = False
        self.content_type: Optional[str] = None

    def visit(self, function: ast.FunctionDef, request_names: Set[str], params_names: Set[str]) -> None:
        key = (id(function), frozenset(request_names), frozenset(params_names))
        if key in self.visited:
            return
        self.visited.add(key)
        nodes = list(ast.walk(function))
        parents = {child: node for node in nodes for child in ast.iter_child_nodes(node)}
        loop_values = _loop_constants(nodes)
        for node in nodes:
            if isinstance(node, ast.Assign):
                self._assignment(node)
            elif isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
                self._status(node.exc.func)
            elif isinstance(node, ast.Attribute) and node.attr in ("media", "stream") and _is_name(node.value, request_names):
                self.sets_body = True
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get_media" and _is_name(node.func.value, request_names):
                self.sets_body = True
            elif isinstance(node, ast.Subscript) and _is_params(node.value, request_names, params_names):
                for name in _names_in(node.slice, loop_values):
                    self.subscripted.add(name)
                    self._read(name, node, parents)
            elif (
                isinstance(node, ast.Compare)
                and len(node.ops) == 1
                and isinstance(node.ops[0], (ast.In, ast.NotIn))
                and _is_params(node.comparators[0], request_names, params_names)
            ):
                for name in _names_in(node.left, loop_values):
                    self.guarded.add(name)
                    self._note(name)
            elif isinstance(node, ast.Call):
                self._call(node, request_names, params_names, parents, loop_values)

    def _assignment(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Attribute) and _is_name(target.value, {"resp"}):
                if target.attr == "status":
                    self._status(node.value)
                elif target.attr in ("data", "stream", "media"):
                    self.sets_data = True
                elif target.attr == "content_type" and _constant_str(node.value) is not None:
                    self.content_type = _constant_str(node.value)

    def _status(self, expression: ast.AST) -> None:
        code = _status_code(expression)
        if code is not None:
            self.statuses.add(code)

    def _note(self, name: str, kinds: Iterable[str] = (), enum: Optional[List[str]] = None) -> None:
        entry = self.reads.setdefault(name, {"kinds": set(), "enum": None})
        entry["kinds"].update(kinds)
        if enum is not None:
            entry["enum"] = list(dict.fromkeys((entry["enum"] or []) + enum))

    def _read(self, name: str, node: ast.AST, parents: Dict[ast.AST, ast.AST]) -> None:
        kinds, enum = _evidence(node, parents)
        self._note(name, kinds, enum)

    def _call(self, node: ast.Call, request_names: Set[str], params_names: Set[str], parents: Dict[ast.AST, ast.AST], loop_values: Dict[str, List[str]]) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "get" and _is_params(func.value, request_names, params_names) and node.args:
            # params.get("name") answers None when the parameter is absent, so a later params["name"] is guarded
            for name in _names_in(node.args[0], loop_values):
                self.guarded.add(name)
                self._read(name, node, parents)
        elif isinstance(func, ast.Attribute) and func.attr.startswith("get_param") and _is_name(func.value, request_names) and node.args:
            kinds = {"integer"} if func.attr == "get_param_as_int" else {"boolean"} if func.attr == "get_param_as_bool" else set()
            for name in _names_in(node.args[0], loop_values):
                self._note(name, kinds)
        elif isinstance(func, ast.Attribute) and _is_name(func.value, {"self"}) and func.attr in self.class_methods:
            self._follow(self.class_methods[func.attr], node, request_names, params_names, is_method=True)
        elif isinstance(func, ast.Name) and func.id in self.module_functions:
            self._follow(self.module_functions[func.id], node, request_names, params_names, is_method=False)
            passes_request = any(_is_name(argument, request_names) or _is_params(argument, request_names, params_names) for argument in node.args)
            if func.id in SHARED_HELPER_PARAMETERS and passes_request:
                self.shared.update(SHARED_HELPER_PARAMETERS[func.id])

    def _follow(self, helper: ast.FunctionDef, call: ast.Call, request_names: Set[str], params_names: Set[str], is_method: bool) -> None:
        parameters = [argument.arg for argument in helper.args.args]
        if is_method and not _is_static(helper):
            parameters = parameters[1:]
        helper_requests: Set[str] = set()
        helper_params: Set[str] = set()
        for index, argument in enumerate(call.args):
            if index >= len(parameters):
                break
            if _is_name(argument, request_names):
                helper_requests.add(parameters[index])
            elif _is_params(argument, request_names, params_names):
                helper_params.add(parameters[index])
        # followed even when no request is handed over: the helper may still answer a status or a body
        self.visit(helper, helper_requests, helper_params)

    def summary(self) -> Dict[str, Any]:
        return {
            "reads": {name: {"kinds": sorted(entry["kinds"]), "enum": entry["enum"]} for name, entry in sorted(self.reads.items())},
            "subscripted": sorted(self.subscripted),
            "guarded": sorted(self.guarded),
            "shared": copy.deepcopy(dict(sorted(self.shared.items()))),
            "statuses": sorted(self.statuses),
            "sets_body": self.sets_body,
            "sets_data": self.sets_data,
            "content_type": self.content_type,
        }


@functools.cache
def _module_tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _responder_facts(resource_class: type, responder_name: str) -> Dict[str, Any]:
    """The parameters, statuses and body facts of one responder, from its source and the helpers it reaches."""
    module = _module_tree(inspect.getsourcefile(resource_class))
    class_node = next(node for node in module.body if isinstance(node, ast.ClassDef) and node.name == resource_class.__name__)
    class_methods = {node.name: node for node in class_node.body if isinstance(node, ast.FunctionDef)}
    utils = {node.name: node for node in _module_tree(UTILS_SOURCE).body if isinstance(node, ast.FunctionDef)}
    responder = class_methods[responder_name]
    walk = _ResponderWalk(class_methods, utils)
    # (self, req, resp, ...): the request is the second parameter
    walk.visit(responder, {responder.args.args[1].arg}, set())
    return walk.summary()


def _tag_of(path: str) -> str:
    """The tag an operation is grouped under: the area of the API its route belongs to."""
    if path in ("/", "/status", "/version", "/config", "/openapi.json"):
        return "Status"
    if path.startswith("/export") or path == "/import":
        return "Import & export"
    if path.startswith("/search/"):
        return "Search"
    if path.startswith("/samples"):
        return "Samples"
    if path.startswith("/families"):
        return "Families"
    if path.startswith("/functions"):
        return "Functions"
    if path.startswith("/matches/"):
        return "Matching"
    if path.startswith("/query"):
        return "Query"
    if path.startswith("/results/") or path.endswith("/result"):
        return "Results"
    if path.startswith("/jobs"):
        return "Jobs"
    if path.startswith("/uniqueblocks/"):
        return "Blocks"
    return "Maintenance"


def _is_documentation_route(path: str) -> bool:
    """The page and its files are not part of the API description (GET /openapi.json is)."""
    return path == "/docs" or path.startswith("/docs/")


def schedules_job(doc: str) -> bool:
    """Whether a responder's docstring says it schedules a job that the answer names: such operations carry x-mcrit-job."""
    return bool(re.search(r"^Schedule |Answers the (?:new )?job(?:'s)? id", doc, re.MULTILINE))


def routes(app) -> List[Dict]:
    info = falcon.inspect.inspect_app(app)
    calls = client_calls()
    _ROUTE_PATHS[:] = [route.path for route in info.routes]
    result = []
    for route in info.routes:
        if _is_documentation_route(route.path):
            continue
        for method_info in route.methods:
            if method_info.function_name in FALCON_DEFAULT_RESPONDERS:
                continue
            resource_class = RESOURCE_CLASSES.get(route.class_name)
            responder = getattr(resource_class, method_info.function_name, None) if resource_class else None
            doc = inspect.getdoc(responder) if responder else None
            clients = _clients_for_route(route.path, method_info.method, calls)
            result.append(
                {
                    "path": route.path,
                    "method": method_info.method,
                    "resource": route.class_name,
                    "responder": method_info.function_name,
                    "doc": doc or "",
                    "clients": clients,
                    "facts": _responder_facts(resource_class, method_info.function_name) if resource_class else None,
                }
            )
    return sorted(result, key=lambda entry: (entry["path"], entry["method"]))


def render(entries: List[Dict]) -> str:
    lines = [
        "# MCRIT REST API reference",
        "",
        "Generated by `python -m mcrit.server.api_reference` from the route table in `mcrit/server/application_routes.py`; do not edit by hand.",
        "",
        'Every response but the raw bytes of `GET /samples/{sample_id}/binary` is a JSON document `{"status": "successful" | "failed", "data": ...}`. Requests carry the optional headers '
        "`apitoken` (required when the server was started with `MCRIT_AUTH_TOKEN`) and `username` (recorded with the jobs it creates). "
        "Endpoints described as scheduling a job answer the job id; fetch the outcome via `GET /jobs/{job_id}/result`. The Python client "
        "`mcrit.client.McritClient` wraps every endpoint; the *Client* column names the method.",
        "",
        "A query parameter given more than once answers 400 naming it (`RepeatedParameterMiddleware`), except the comma-list selectors "
        "`sample_ids` and `job_ids`, whose repeats read as their comma-joined form. Job and result ids in the paths of `/jobs/{job_id}` "
        "and `/results/{result_id}` are 24 hex digits in either case.",
        "",
        "The same endpoints as OpenAPI 3.2 are in `docs/openapi.json`, which the server answers at `GET /openapi.json`; `GET /docs` renders it as a page.",
        "",
        "| Method | Path | Description | Client |",
        "|---|---|---|---|",
    ]
    for entry in entries:
        description = entry["doc"].replace("\n", " ").replace("|", "\\|") or "_undocumented_"
        clients = ", ".join("`%s`" % name for name in entry["clients"]) or "-"
        lines.append("| `%s` | `%s` | %s | %s |" % (entry["method"], entry["path"], description, clients))
    lines.append("")
    return "\n".join(lines)


class _RoutesOnlyIndex:
    """The index the route table is read with. The routes and their responders do not depend on the index,
    and generating the documents must not open storage, so nothing here is ever asked of it."""


def route_app():
    return application_routes.get_app(index=_RoutesOnlyIndex())


def build(app=None) -> str:
    return render(routes(app if app is not None else route_app()))


###########################################
### OpenAPI 3.2
###########################################

OPENAPI_VERSION = "3.2.0"
ARAZZO_VERSION = "1.0.1"
ENVELOPE_REF = {"$ref": "#/components/schemas/Envelope"}
HTTP_ERROR_REF = {"$ref": "#/components/schemas/HttpError"}

INFO_DESCRIPTION = (
    'The REST API of an MCRIT instance. Every JSON answer is an envelope `{"status": "successful" | "failed", "data": ...}`; the raw bytes of '
    "`GET /samples/{sample_id}/binary` are the one exception. Send the `apitoken` header when the server runs with `MCRIT_AUTH_TOKEN`; "
    "`GET /openapi.json` and the `/docs` page are readable without it. An operation that schedules a job answers its job id in `data`, and "
    "`GET /jobs/{job_id}/result` returns the outcome once the job has finished."
)

# the tags, in the order the page lists them; a tag with a parent is nested under it (OpenAPI 3.2)
TAGS = (
    ("Status", None, "Welcome, version, configuration and statistics of the instance, and this API description."),
    ("Samples", None, "Submit, read, modify and delete samples, and read their functions, SMDA reports and binaries."),
    ("Families", None, "Families of samples: lookup, renaming, the library flag and actors, and deletion."),
    ("Functions", None, "Functions by id: lookup, renaming and batch lookups."),
    ("Matching", None, "Schedule matching jobs of stored samples, and compare two functions directly."),
    ("Query", "Matching", "Matching of reports and binaries that are not stored, and lookups by PicHash or PicBlockHash."),
    ("Jobs", None, "The job queue: listing, counting, deleting and rerunning jobs."),
    ("Results", "Jobs", "The results of finished jobs, by job id or by result id."),
    ("Search", None, "Search families, samples and functions with the query syntax, one page at a time."),
    ("Blocks", None, "Basic blocks unique to a set of samples or to a family, computed as jobs."),
    ("Import & export", None, "Export the whole instance or selected samples, and import an export."),
    ("Maintenance", None, "Index rebuilds, recalculations, orphan sweeps and the reset of the instance."),
)

# the path parameters that are 24 hex digits: the server matches them with a fullmatch (JobResource)
PATH_ID_PATTERNS = {"job_id": "^[0-9a-fA-F]{24}$", "result_id": "^[0-9a-fA-F]{24}$"}
PATH_DESCRIPTIONS = {
    "base_address": "The load address of the dump, as int(value, 0) reads it: 0x-prefixed hexadecimal or decimal.",
    "comma_separated_sample_ids": "Comma-separated sample ids.",
    "family_id": "The family id.",
    "function_id": "The function id.",
    "function_id_b": "The id of the second function.",
    "job_id": "The job id: 24 hex digits.",
    "pichash": "The PicHash: 16 hex digits.",
    "picblockhash": "The PicBlockHash: 16 hex digits.",
    "result_id": "The result id: 24 hex digits.",
    "sample_id": "The sample id.",
    "sample_id_b": "The id of the second sample.",
    "sample_ids": "Comma-separated sample ids.",
    "sample_sha256": "The sha256 of the sample: 64 hex digits.",
}
SHA256_EXAMPLE = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
JOB_ID_EXAMPLE = "6761f0c2a4e1b93d2c0f8a17"
PARAMETER_EXAMPLES: Dict[str, Any] = {
    "base_address": "0x400000",
    "band_matches_required": 2,
    "comma_separated_sample_ids": "812,813",
    "family_id": 7,
    "function_id": 10001,
    "function_id_b": 10002,
    "job_id": JOB_ID_EXAMPLE,
    "minhash_score": 50,
    "pichash": "0123456789abcdef",
    "picblockhash": "0123456789abcdef",
    "preset": "hunt",
    "query": "name:?emotet",
    "result_id": "6761f0c2a4e1b93d2c0f8a18",
    "sample_id": 812,
    "sample_id_b": 813,
    "sample_ids": "812,813",
    "sample_sha256": SHA256_EXAMPLE,
    "shortlist_size": 100,
    "username": "analyst",
}

# the query parameters the responders read, described once for every route that reads them (the
# shared matching knobs and unique-blocks knobs carry their own); a route-specific text wins
PARAMETER_DESCRIPTIONS: Dict[str, str] = {
    "ascending": "Oldest first when true; newest first by default.",
    "base_addr": "The load address of a memory dump, in hexadecimal.",
    "bitness": "The bitness of a memory dump: 32 or 64.",
    "band_df_cutoff": "A cutoff to measure instead of the configured STORAGE_BAND_DF_CUTOFF.",
    "compact": "Strip the per-function matches from the result when true.",
    "compress": "Compress the function entries of each sample when true.",
    "created_before": "Only jobs created before this date: YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS.",
    "cursor": "The cursor of the previous page, forward or backward, as the answer gave it.",
    "dry_run": "Required: true to only count what would be deleted, false to delete it.",
    "exclude_self_matches": "Drop the matches with the same sample when true.",
    "family": "The family the sample is filed under: at most 64 characters, no control characters.",
    "filename": "The file name of the binary: at most 255 characters, no control characters.",
    "filter": "Only jobs whose descriptor contains this text.",
    "finished_before": "Only jobs finished before this date: YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS.",
    "is_ascending": "Ascending when true, the default; descending when false.",
    "is_dump": "Whether the binary is a memory dump: true, 1, false or 0.",
    "job_ids": "Comma-separated job ids.",
    "keep_samples": "Move the family's samples to the unknown family instead of deleting them when true.",
    "method": "Only jobs of this method name.",
    "query": "Required: the search term, for example name:?emotet.",
    "sample_ids": "Comma-separated sample ids. With method, which it requires, the jobs of that method whose first argument is one of them.",
    "sort_by": "The field to sort the results by.",
    "state": "Only jobs in this state: queued, in_progress, finished, failed or terminated.",
    "username": "Only jobs requested by this user (the username header is a different parameter).",
    "version": "The version the sample is recorded with: at most 64 characters, no control characters.",
    "with_label_only": "Only the functions that carry a label when true.",
    "with_pichash": "Also count the unique pichashes, which is expensive on a large corpus, when true.",
    "with_refresh": "Recount the queue statistics instead of answering the cached numbers when true.",
    "with_samples": "Include the sample list when true, the default; false leaves it out.",
    "with_xcfg": "Include the disassembly of the function when true.",
}
# a route that reads one of the generic parameters with another meaning
ROUTE_PARAMETER_DESCRIPTIONS: Dict[Tuple[str, str, str], str] = {
    ("GET", "/band_df_cutoff_coverage", "band_df_cutoff"): "The cutoff to measure, instead of the configured STORAGE_BAND_DF_CUTOFF: 0 to %d." % BAND_DF_CUTOFF_MAX,
    ("GET", "/families", "limit"): "Families per page; 0, or left out, answers all of them.",
    ("GET", "/families", "start"): "Position in the listing to start from; 0, or left out, is the first family.",
    ("GET", "/functions", "limit"): "Functions per page: at most, and by default, 1000.",
    ("GET", "/functions", "start"): "Position in the function collection to start from; 0, or left out, is the first.",
    ("GET", "/jobs", "limit"): "Jobs per page; 0, or left out, answers all of them.",
    ("GET", "/jobs", "start"): "Position in the job listing to start from; 0, or left out, is the first job.",
    ("GET", "/samples", "limit"): "Samples per page; 0, or left out, answers all of them.",
    ("GET", "/samples", "start"): "Position in the listing to start from; 0, or left out, is the first sample.",
    ("GET", "/search/families", "limit"): "Results per page.",
    ("GET", "/search/functions", "limit"): "Results per page.",
    ("GET", "/search/samples", "limit"): "Results per page.",
    ("GET", "/search/families", "query"): "Required: the search term, for example name:?emotet.",
    ("GET", "/search/functions", "query"): "Required: the search term, for example pichash:0123456789abcdef.",
    ("GET", "/search/samples", "query"): "Required: the search term, for example a file name or a sha256 prefix of 3 or more characters.",
    ("GET", "/matches/sample/cross/{sample_ids}", "shortlist_size"): "Refused with 400 here: a match restricted to the samples it names takes no shortlist.",
    ("GET", "/matches/sample/{sample_id}/{sample_id_b}", "shortlist_size"): "Refused with 400 here: a match of one sample against another takes no shortlist.",
}
# the answers that are not the envelope: the spec document itself, served as the file it is, with the ETag
# that lets a client revalidate it (a 304 once If-None-Match names it), by response code
NON_ENVELOPE_ANSWERS: Dict[Tuple[str, str], Dict[str, Dict[str, Any]]] = {
    ("GET", "/openapi.json"): {
        "200": {
            "description": "The OpenAPI 3.2 document of this API.",
            "headers": {"ETag": {"description": "A strong ETag of the document's bytes, which If-None-Match can send back.", "schema": {"type": "string"}}},
            "content": {"application/json": {"schema": {"type": "object", "description": "An OpenAPI 3.2 document (this one)."}}},
        },
        "304": {
            "description": "Not modified: the ETag in If-None-Match is current, so the document is not sent again.",
            "headers": {"ETag": {"description": "The current strong ETag.", "schema": {"type": "string"}}},
        },
    },
}
# query parameters whose schema the AST pass cannot infer, or whose requirement the responder enforces itself
PARAMETER_OVERRIDES: Dict[str, Dict[str, Any]] = {
    "dry_run": {"schema": {"type": "boolean"}, "required": True},
}

# the frames a response code is described with; a route can say more in its own description
RESPONSE_DESCRIPTIONS: Dict[int, str] = {
    200: "The answer; `data` holds the result.",
    202: "Accepted: the change or the job is queued; `data` says which.",
    400: "The request is refused: a malformed or repeated parameter, or a body that cannot be used. `data.message` says which.",
    403: "The server refuses the request; `data.message` says why.",
    404: "The id is unknown.",
    409: "The request conflicts with the state of the instance; `data.message` says why.",
    501: "Not implemented; the answer has no body.",
    503: "Temporarily unavailable: retry later, as the Retry-After header says.",
}
JOB_ANSWER_DESCRIPTION = "The job is scheduled: `data` is its job id."
JOB_NOTE = "This operation schedules a job. Its outcome is served by [GET /jobs/{job_id}/result](#%s) once the job has finished."
BROWSER_REFUSED_DESCRIPTION = (
    "A browser request the server refuses. Without MCRIT_AUTH_TOKEN a job-scheduling GET cannot come from a browser (CrossSiteRequestMiddleware): use McritClient or curl."
)

COMMA_SEPARATED_IDS_PATTERN = r"^\d+(?:\s*,\s*\d+)*$"
COMMA_SEPARATED_SIGNED_IDS_PATTERN = r"^-?\d+(?:\s*,\s*-?\d+)*$"
FAMILY_NAME_PATTERN = r"^(?![\-_.])(?!.*[\-_.]{2})(?!.*[\-_.]$)[a-zA-Z0-9._\-]{0,64}$"
LOOSE_BOOLEAN_SCHEMA = {
    "anyOf": [
        {"type": "boolean"},
        {"type": "string", "enum": ["True", "False", "true", "false", "0", "1"]},
        {"type": "integer", "enum": [0, 1]},
    ],
    "description": "A boolean. The server also reads the strings True, False, true, false, 0 and 1, and the integers 0 and 1, as booleans.",
}
ACTORS_SCHEMA = {
    "anyOf": [{"type": "array", "items": {"type": "string"}}, {"type": "string"}],
    "description": "The actors as a list of names, or as one comma-separated string.",
}
SMDA_REPORT_SCHEMA = {
    "type": "object",
    "description": "An SMDA disassembly report as smda writes it. A report smda refuses answers 400.",
}
BINARY_SCHEMA = {"type": "string", "format": "binary", "description": "The raw bytes of the binary."}
EXCLUDE_BODY_SCHEMA = {
    "type": "object",
    "required": ["exclude_picblockhashes"],
    "additionalProperties": False,
    "properties": {
        "exclude_picblockhashes": {
            "type": "array",
            "items": {"type": "string"},
            "description": "PicBlockHashes to leave out of the cover, each as parseBlockHash reads it (16 hex digits).",
        }
    },
}


def _body(content_type: str, schema: Dict[str, Any], required: bool = True, description: str = "", example: Any = None) -> Dict[str, Any]:
    return {"content_type": content_type, "schema": schema, "required": required, "description": description, "example": example}


# the request bodies of the responders that read one (POST and PUT), by method and OpenAPI path; a
# responder that reads a body without an entry here fails the generator
REQUEST_BODIES: Dict[Tuple[str, str], Dict[str, Any]] = {
    ("POST", "/functions"): _body(
        "text/plain",
        {"type": "string", "pattern": COMMA_SEPARATED_IDS_PATTERN, "description": "Comma-separated function ids, at most 10000."},
        example="1,2,3",
    ),
    ("POST", "/families/ids"): _body(
        "text/plain",
        {"type": "string", "pattern": COMMA_SEPARATED_IDS_PATTERN, "description": "Comma-separated family ids."},
        example="7,8",
    ),
    ("POST", "/samples"): _body("application/json", SMDA_REPORT_SCHEMA, description="The SMDA report of the sample to submit."),
    ("POST", "/samples/binary"): _body("application/octet-stream", BINARY_SCHEMA, description="The binary to disassemble and store; its metadata goes in the query."),
    ("POST", "/samples/ids"): _body(
        "text/plain",
        {"type": "string", "pattern": COMMA_SEPARATED_SIGNED_IDS_PATTERN, "description": "Comma-separated sample ids; negative ids resolve against query samples."},
        example="812,813",
    ),
    ("POST", "/import"): _body("application/json", {"type": "object", "description": "An export as GET /export writes it."}),
    ("POST", "/query"): _body("application/json", SMDA_REPORT_SCHEMA, description="The SMDA report to match; it is not stored."),
    ("POST", "/query/binary"): _body("application/octet-stream", BINARY_SCHEMA, description="The binary to disassemble and match; it is not stored."),
    ("POST", "/query/binary/mapped/{base_address}"): _body(
        "application/octet-stream", BINARY_SCHEMA, description="The memory dump to disassemble and match, mapped at base_address; it is not stored."
    ),
    ("POST", "/query/function"): _body(
        "application/json",
        {"type": "object", "description": "An SMDA report holding one function."},
        description="The SMDA report of one function, matched synchronously.",
    ),
    ("POST", "/uniqueblocks/family/{family_id}"): _body("application/json", EXCLUDE_BODY_SCHEMA, required=False, description="The negative set, optional."),
    ("POST", "/uniqueblocks/samples/{comma_separated_sample_ids}"): _body("application/json", EXCLUDE_BODY_SCHEMA, required=False, description="The negative set, optional."),
    ("PUT", "/families/{family_id}"): _body(
        "application/json",
        {
            "type": "object",
            "properties": {
                "actors": ACTORS_SCHEMA,
                "family_name": {"type": "string", "pattern": FAMILY_NAME_PATTERN},
                "is_library": LOOSE_BOOLEAN_SCHEMA,
            },
        },
        example={"family_name": "win.emotet", "is_library": False},
    ),
    ("PUT", "/functions/{function_id}"): _body(
        "application/json",
        {
            "type": "object",
            "required": ["function_name"],
            "properties": {"function_name": {"type": "string", "pattern": r"^[ -~]{0,256}$"}},
        },
        example={"function_name": "decrypt_config"},
    ),
    ("PUT", "/samples/{sample_id}"): _body(
        "application/json",
        {
            "type": "object",
            "properties": {
                "component": {"type": "string", "pattern": r"^[ -~]{0,64}$"},
                "family_name": {"type": "string", "pattern": FAMILY_NAME_PATTERN},
                "is_library": LOOSE_BOOLEAN_SCHEMA,
                "version": {"type": "string", "pattern": r"^[ -~]{0,64}$"},
            },
        },
        example={"family_name": "win.emotet", "version": "2.1"},
    ),
}


def _schema_of(kinds: List[str], enum: Optional[List[str]]) -> Dict[str, Any]:
    if enum is not None:
        if "integer" in kinds and all(value.isdigit() for value in enum):
            return {"type": "integer", "enum": [int(value) for value in enum]}
        return {"type": "string", "enum": list(enum)}
    if "integer" in kinds:
        return {"type": "integer"}
    if "boolean" in kinds:
        return {"type": "boolean"}
    return {"type": "string"}


def _openapi_path(route_path: str) -> str:
    """{family_id:int} becomes {family_id}; the converter moves into the parameter's schema."""
    return re.sub(r"\{(\w+)(?::\w+)?\}", r"{\1}", route_path)


def _describe(table: Dict[str, str], name: str, what: str) -> str:
    if name not in table:
        raise ValueError("no description for the %s %r: add it to mcrit/server/api_reference.py" % (what, name))
    return table[name]


def _path_parameters(route_path: str) -> List[Dict[str, Any]]:
    parameters = []
    for match in re.finditer(r"\{(\w+)(?::(\w+))?\}", route_path):
        name, converter = match.group(1), match.group(2)
        schema: Dict[str, Any] = {"type": "integer"} if converter == "int" else {"type": "string"}
        if name in PATH_ID_PATTERNS:
            schema["pattern"] = PATH_ID_PATTERNS[name]
        parameter = {
            "name": name,
            "in": "path",
            "required": True,
            "description": _describe(PATH_DESCRIPTIONS, name, "path parameter"),
            "schema": schema,
        }
        if name in PARAMETER_EXAMPLES:
            parameter["example"] = PARAMETER_EXAMPLES[name]
        parameters.append(parameter)
    return parameters


def _query_parameters(method: str, route_path: str, facts: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The query parameters of one operation: what its responder reads, and what the helpers it calls read."""
    found: Dict[str, Dict[str, Any]] = {}
    required = {name for name in facts["subscripted"] if name not in facts["guarded"]}
    for name, read in facts["reads"].items():
        found[name] = {"schema": _schema_of(read["kinds"], read["enum"]), "required": name in required}
    for name, shared in facts["shared"].items():
        found[name] = {"schema": copy.deepcopy(shared["schema"]), "description": shared["description"], "required": False}
    for name, override in PARAMETER_OVERRIDES.items():
        if name in found:
            found[name]["schema"] = copy.deepcopy(override["schema"])
            found[name]["required"] = override.get("required", found[name]["required"])
    parameters = []
    for name in sorted(found):
        entry = found[name]
        route_text = ROUTE_PARAMETER_DESCRIPTIONS.get((method, route_path, name))
        description = route_text or entry.get("description") or _describe(PARAMETER_DESCRIPTIONS, name, "query parameter")
        parameter = {"name": name, "in": "query", "required": entry["required"], "description": description, "schema": entry["schema"]}
        if name in PARAMETER_EXAMPLES:
            parameter["example"] = PARAMETER_EXAMPLES[name]
        parameters.append(parameter)
    return parameters


def _summary(doc: str) -> str:
    """The first sentence of a docstring."""
    return re.split(r"(?<=[.!?])\s+(?=[A-Z`])", doc.strip(), maxsplit=1)[0]


def _fallback_operation_id(method: str, route_path: str) -> str:
    """A stable name for an operation no McritClient method can name: the method and the literal segments of the path."""
    words = [re.sub(r"[^0-9A-Za-z]+", "_", segment).strip("_") for segment in re.sub(r"\{[^}]*\}", "", route_path).split("/") if segment]
    words = [word for word in words if word]
    return "_".join([method.lower()] + words) if words else method.lower() + "_root"


def _operation_ids(entries: List[Dict]) -> Dict[Tuple[str, str], str]:
    """A unique operationId per operation: the first McritClient method of its route that no earlier operation
    already took, else the fallback name. Entries are visited in route order, so the choice is deterministic."""
    taken: Set[str] = set()
    names: Dict[Tuple[str, str], str] = {}
    for entry in entries:
        key = (entry["method"], entry["path"])
        chosen = next((name for name in entry["clients"] if name not in taken), None) or _fallback_operation_id(*key)
        taken.add(chosen)
        names[key] = chosen
    if len(set(names.values())) != len(names):
        raise ValueError("operationIds are not unique")
    return names


def _request_body(method: str, route_path: str, facts: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    declared = REQUEST_BODIES.get((method, route_path))
    if facts["sets_body"] != (declared is not None):
        raise ValueError("%s %s %s a request body: declare it in REQUEST_BODIES" % (method, route_path, "reads" if facts["sets_body"] else "has no"))
    if declared is None:
        return None
    media_type: Dict[str, Any] = {"schema": declared["schema"]}
    if declared["example"] is not None:
        media_type["example"] = declared["example"]
    body: Dict[str, Any] = {"content": {declared["content_type"]: media_type}, "required": declared["required"]}
    if declared["description"]:
        body["description"] = declared["description"]
    return body


def _responses(facts: Dict[str, Any], has_query: bool, job: bool, authenticated: bool, browser_refused: bool) -> Dict[str, Any]:
    """The responses of an operation: the codes its responder sets, a 400 for repeated parameters, and the 401 of
    AuthMiddleware and the 403 of CrossSiteRequestMiddleware (#335)."""
    responses: Dict[str, Any] = {}
    statuses = facts["statuses"]
    success = [code for code in statuses if 200 <= code < 300]
    if not success and facts["sets_data"]:
        success = [200]
    for code in success:
        if facts["content_type"] == "application/octet-stream" and code == 200:
            content = {"application/octet-stream": {"schema": BINARY_SCHEMA}}
            description = "The raw binary the sample was submitted as."
        elif facts["sets_data"]:
            content = {"application/json": {"schema": ENVELOPE_REF}}
            if job:
                content["application/json"]["example"] = {"status": "successful", "data": JOB_ID_EXAMPLE}
            description = JOB_ANSWER_DESCRIPTION if job else RESPONSE_DESCRIPTIONS.get(code, RESPONSE_DESCRIPTIONS[200])
        else:
            content = None
            description = RESPONSE_DESCRIPTIONS.get(code, RESPONSE_DESCRIPTIONS[200])
        responses[str(code)] = {"description": description, **({"content": content} if content else {})}
    for code in sorted(code for code in statuses if code >= 400):
        response: Dict[str, Any] = {"description": RESPONSE_DESCRIPTIONS.get(code, "The request is refused.")}
        if facts["sets_data"]:
            response["content"] = {"application/json": {"schema": ENVELOPE_REF}}
        responses[str(code)] = response
    if has_query and "400" not in responses:
        responses["400"] = {"description": RESPONSE_DESCRIPTIONS[400], "content": {"application/json": {"schema": ENVELOPE_REF}}}
    if authenticated:
        responses["401"] = {"$ref": "#/components/responses/Unauthorized"}
    if browser_refused:
        responses["403"] = {"$ref": "#/components/responses/BrowserRefused"}
    return {code: responses[code] for code in sorted(responses)}


def _components() -> Dict[str, Any]:
    return {
        "parameters": {
            "username": {
                "name": "username",
                "in": "header",
                "required": False,
                "description": "Who the request is made for; the jobs it creates are recorded with this name. MCRITweb and McritClient send it.",
                "schema": {"type": "string"},
                "example": "analyst",
            }
        },
        "responses": {
            "BrowserRefused": {"description": BROWSER_REFUSED_DESCRIPTION, "content": {"application/json": {"schema": HTTP_ERROR_REF}}},
            "Unauthorized": {
                "description": "The apitoken header is missing or not valid. Only a server started with MCRIT_AUTH_TOKEN asks for it.",
                "content": {"application/json": {"schema": HTTP_ERROR_REF}},
            },
        },
        "schemas": {
            "Envelope": {
                "type": "object",
                "required": ["status", "data"],
                "properties": {
                    "status": {"type": "string", "enum": ["successful", "failed"]},
                    "data": {"description": "The result on success; on failure an object whose message says why."},
                },
            },
            "HttpError": {
                "type": "object",
                "description": "The body the web framework answers a refused request with, for the refusals made before a responder runs.",
                "required": ["title"],
                "properties": {"title": {"type": "string"}, "description": {"type": "string"}},
            },
        },
        "securitySchemes": {
            "apitoken": {
                "type": "apiKey",
                "in": "header",
                "name": "apitoken",
                "description": "Required only when the server runs with MCRIT_AUTH_TOKEN. GET /openapi.json and the /docs page never need it.",
            }
        },
    }


def _project_metadata() -> Dict[str, Any]:
    with open(PYPROJECT, "rb") as handle:
        return tomllib.load(handle)["project"]


def openapi_document(entries: List[Dict]) -> Dict[str, Any]:
    """The OpenAPI 3.2 document of the routes in entries (see routes); the same entries give the same document."""
    project = _project_metadata()
    operation_ids = _operation_ids(entries)
    job_result_id = operation_ids[("GET", "/jobs/{job_id}/result")]
    paths: Dict[str, Dict[str, Any]] = {}
    for entry in entries:
        method, route_path, facts = entry["method"], entry["path"], entry["facts"]
        if facts is None:
            raise ValueError("no responder facts for %s %s" % (method, route_path))
        path = _openapi_path(route_path)
        job = schedules_job(entry["doc"])
        unauthenticated = route_path in application_routes.UNAUTHENTICATED_ROUTES and method == "GET"
        description = entry["doc"]
        if job:
            description = "%s\n\n%s" % (entry["doc"], JOB_NOTE % job_result_id)
        query = _query_parameters(method, path, facts)
        responses = _responses(
            facts,
            has_query=bool(query),
            job=job,
            authenticated=not unauthenticated,
            browser_refused=(method == "GET" and route_path in application_routes.JOB_SCHEDULING_GET_ROUTES),
        )
        responses.update(copy.deepcopy(NON_ENVELOPE_ANSWERS.get((method, route_path), {})))
        operation: Dict[str, Any] = {
            "operationId": operation_ids[(method, route_path)],
            "summary": _summary(entry["doc"]),
            "description": description,
            "tags": [_tag_of(route_path)],
            "parameters": _path_parameters(route_path) + query + [{"$ref": "#/components/parameters/username"}],
            "responses": responses,
        }
        body = _request_body(method, path, facts)
        if body is not None:
            operation["requestBody"] = body
        if entry["clients"]:
            operation["x-mcrit-client"] = entry["clients"][0]
        if job:
            operation["x-mcrit-job"] = True
        if unauthenticated:
            operation["security"] = []
        paths.setdefault(path, {})[method.lower()] = operation
    document: Dict[str, Any] = {
        "openapi": OPENAPI_VERSION,
        "info": {
            "title": "MCRIT",
            "version": McritConfig.VERSION,
            "description": INFO_DESCRIPTION,
            "license": {"name": project["license"], "identifier": project["license"]},
        },
        "servers": [{"url": "/"}],
        "externalDocs": {
            "description": "The Markdown reference, with the McritClient method of every endpoint.",
            "url": project["urls"]["Repository"] + "/blob/main/docs/api_reference.md",
        },
        "tags": [{"name": name, **({"parent": parent} if parent else {}), "summary": description.split(".")[0], "description": description} for name, parent, description in TAGS],
        "security": [{"apitoken": []}],
        "paths": {path: {method: paths[path][method] for method in sorted(paths[path])} for path in sorted(paths)},
        "components": _components(),
    }
    _check_tags(document)
    return document


def _check_tags(document: Dict[str, Any]) -> None:
    declared = {tag["name"] for tag in document["tags"]}
    used = {tag for item in document["paths"].values() for operation in item.values() for tag in operation["tags"]}
    if used - declared:
        raise ValueError("operations use undeclared tags: %s" % ", ".join(sorted(used - declared)))
    for tag in document["tags"]:
        if "parent" in tag and tag["parent"] not in declared:
            raise ValueError("tag %s has an undeclared parent %s" % (tag["name"], tag["parent"]))


def _dump(document: Dict[str, Any]) -> str:
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


###########################################
### Arazzo 1.0.1 workflows over the spec
###########################################


def _operation_name(document: Dict[str, Any], method: str, route_path: str) -> str:
    """The operationId of a route in the spec, as the workflows name it: `$sourceDescriptions.mcrit.<operationId>`."""
    return "$sourceDescriptions.mcrit.%s" % document["paths"][route_path][method]["operationId"]


def _job_wait_step(submit_job_id: str) -> Dict[str, Any]:
    return {
        "stepId": "wait-for-job",
        "description": "Poll the job until it has a result. A job still queued or running is asked again every 2 seconds, up to 300 times; a job that failed or was terminated ends the workflow.",
        "operationId": None,  # filled in by the caller: GET /jobs/{job_id}
        "parameters": [{"name": "job_id", "in": "path", "value": submit_job_id}],
        "successCriteria": [{"condition": "$statusCode == 200 && $response.body#/data/result != null"}],
        "onFailure": [
            {
                "name": "still-running",
                "type": "retry",
                "retryAfter": 2,
                "retryLimit": 300,
                "criteria": [{"condition": "$statusCode == 200 && $response.body#/data/terminated == false && $response.body#/data/attempts_left > 0"}],
            },
            {"name": "job-failed-or-gone", "type": "end"},
        ],
    }


def _fetch_result_step(submit_job_id: str) -> Dict[str, Any]:
    return {
        "stepId": "fetch-result",
        "description": "Fetch the result the finished job stored.",
        "operationId": None,  # filled in by the caller: GET /jobs/{job_id}/result
        "parameters": [{"name": "job_id", "in": "path", "value": submit_job_id}],
        "successCriteria": [{"condition": "$statusCode == 200"}],
        "outputs": {"result": "$response.body#/data"},
    }


def arazzo_document(openapi: Dict[str, Any]) -> Dict[str, Any]:
    """The two workflows of #335: match a stored sample, and query an unmapped binary; each submits a job, polls it and fetches the result."""
    job_status = _operation_name(openapi, "get", "/jobs/{job_id}")
    job_result = _operation_name(openapi, "get", "/jobs/{job_id}/result")
    wait = _job_wait_step("$steps.submit.outputs.job_id")
    wait["operationId"] = job_status
    fetch = _fetch_result_step("$steps.submit.outputs.job_id")
    fetch["operationId"] = job_result
    match_stored = {
        "workflowId": "match-a-stored-sample",
        "summary": "Match a stored sample against the corpus, and fetch the matches.",
        "description": "Schedules the matching job of a sample already in the instance, waits for it to finish and returns its result. GET /matches/sample/{sample_id} answers the job id that the later steps use.",
        "inputs": {
            "type": "object",
            "required": ["sample_id"],
            "properties": {"sample_id": {"type": "integer", "description": "The id of the stored sample to match."}},
        },
        "steps": [
            {
                "stepId": "submit",
                "description": "Schedule the matching job of the sample.",
                "operationId": _operation_name(openapi, "get", "/matches/sample/{sample_id}"),
                "parameters": [{"name": "sample_id", "in": "path", "value": "$inputs.sample_id"}],
                "successCriteria": [{"condition": "$statusCode == 200"}],
                "outputs": {"job_id": "$response.body#/data"},
            },
            wait,
            fetch,
        ],
        "outputs": {"matches": "$steps.fetch-result.outputs.result"},
    }
    query_binary = {
        "workflowId": "query-a-binary",
        "summary": "Disassemble and match an unmapped binary that is not stored, and fetch the matches.",
        "description": "Uploads the binary, schedules its disassembly and matching, waits for the job to finish and returns its result. The binary is not kept.",
        "inputs": {
            "type": "object",
            "required": ["binary"],
            "properties": {"binary": {"type": "string", "format": "binary", "description": "The binary to match."}},
        },
        "steps": [
            {
                "stepId": "submit",
                "description": "Upload the binary and schedule its matching job.",
                "operationId": _operation_name(openapi, "post", "/query/binary"),
                "requestBody": {"contentType": "application/octet-stream", "payload": "$inputs.binary"},
                "successCriteria": [{"condition": "$statusCode == 200"}],
                "outputs": {"job_id": "$response.body#/data"},
            },
            copy.deepcopy(wait),
            copy.deepcopy(fetch),
        ],
        "outputs": {"matches": "$steps.fetch-result.outputs.result"},
    }
    return {
        "arazzo": ARAZZO_VERSION,
        "info": {
            "title": "MCRIT workflows",
            "version": McritConfig.VERSION,
            "description": "Two job flows over the MCRIT API: submit, poll until the job has a result, fetch the result. The operations are those of openapi.json, next to this file.",
        },
        "sourceDescriptions": [{"name": "mcrit", "url": "./openapi.json", "type": "openapi"}],
        "workflows": [match_stored, query_binary],
    }


###########################################
### The files, and the command line
###########################################


def generated_documents(entries: Optional[List[Dict]] = None, markdown_path: str = DEFAULT_OUTPUT) -> Dict[str, str]:
    """Every generated file, by path, with the text it must hold."""
    entries = routes(route_app()) if entries is None else entries
    openapi_text = _dump(openapi_document(entries))
    return {
        markdown_path: render(entries),
        OPENAPI_OUTPUT: openapi_text,
        PACKAGED_OPENAPI_OUTPUT: openapi_text,
        ARAZZO_OUTPUT: _dump(arazzo_document(json.loads(openapi_text))),
    }


def _read(path: str) -> str:
    if not os.path.exists(path):
        return ""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=DEFAULT_OUTPUT, help="the Markdown reference to write or check")
    parser.add_argument("--check", action="store_true", help="do not write; exit 1 when a generated file differs from what the code generates")
    args = parser.parse_args(argv)
    entries = routes(route_app())
    documents = generated_documents(entries, markdown_path=args.out)
    if args.check:
        stale = [path for path, text in documents.items() if _read(path) != text]
        if stale:
            for path in stale:
                print("%s is stale" % path)
            print("regenerate with: python -m mcrit.server.api_reference")
            return 1
        print("%s are up to date" % ", ".join(documents))
        return 0
    for path, text in documents.items():
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
    print("wrote %d files (%d endpoints)" % (len(documents), documents[args.out].count("\n| `")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
