"""The OpenAPI 3.2 description of the REST API, written by ``python -m mcrit.server.api_reference``.

What the code states is read from it: routes and path converters from Falcon's route table,
query parameters and response statuses from the responders' syntax trees (following the helpers
they hand ``req`` to), operation ids from McritClient and the descriptions from the responder
docstrings. What it does not state - parameter types, request bodies, response data, examples -
is written down in the tables below, and left general where the code does not settle it.
"""

import ast
import inspect
import json
import re
import textwrap
from typing import Any, Dict, List, Optional, Set

import falcon

from mcrit.config.McritConfig import McritConfig
from mcrit.index.MatchingParameters import MATCHING_PRESETS
from mcrit.server import utils
from mcrit.server.application_routes import JOB_SCHEDULING_GET_ROUTES

STRING = {"type": "string"}
INTEGER = {"type": "integer"}
BOOLEAN = {"type": "boolean"}
OBJECT = {"type": "object"}
OBJECT_ID = {"type": "string", "pattern": "^[0-9a-fA-F]{24}$"}
ID_LIST = {"type": "array", "items": {"type": "integer"}, "minItems": 1}
UNSIGNED_ID_LIST = {"type": "array", "items": {"type": "integer", "minimum": 0}, "minItems": 1}
ID_MAP = {"type": "object", "additionalProperties": {"type": "object"}}

# nested tags: (name, parent, description); the name is what tools show
TAGS = [
    ("Samples", None, "Submit, read, modify and delete samples, and read their SMDA reports and binaries."),
    ("Functions", "Samples", "Functions by id or by sample: lookup, batch lookup and renaming."),
    ("Families", None, "Families of samples: lookup, renaming, the library flag and actors, and deletion."),
    ("Matching", None, "Schedule matching jobs of stored samples, and compare two functions."),
    ("Queries", "Matching", "Match reports, binaries and single functions that are not stored."),
    ("Unique blocks", "Matching", "Basic blocks unique to a set of samples or to a family."),
    ("Jobs", None, "The job queue: listing, counting, deleting and rerunning jobs."),
    ("Results", "Jobs", "The stored results of jobs, by result id."),
    ("Search", None, "Search families, samples and functions, and look up PicHashes and PicBlockHashes."),
    ("Maintenance", None, "Index rebuilds, recalculations, orphan sweeps and the reset of the instance."),
    ("Status", "Maintenance", "Version and statistics of the instance, and this description of its API."),
    ("Export and import", "Maintenance", "Export the instance or selected samples, and import an export."),
]
# the first prefix that fits a path names its tag; anything else is Maintenance
TAG_PREFIXES = [
    (r"/samples/\{sample_id\}/functions", "Functions"),
    (r"/samples\b", "Samples"),
    (r"/functions\b", "Functions"),
    (r"/families\b", "Families"),
    (r"/matches\b", "Matching"),
    (r"/query/(pichash|picblockhash)\b", "Search"),
    (r"/query\b", "Queries"),
    (r"/uniqueblocks\b", "Unique blocks"),
    (r"/jobs\b", "Jobs"),
    (r"/results\b", "Results"),
    (r"/search\b", "Search"),
    (r"/(export|import)\b", "Export and import"),
    (r"/(status|version|config|openapi\.json)?$", "Status"),
]

# where no McritClient method, or no single one, names the operation
OPERATION_IDS = {
    ("GET", "/"): "getWelcome",
    ("GET", "/config"): "getConfig",
    ("GET", "/openapi.json"): "getOpenApiDocument",
    ("GET", "/export/{comma_separated_sample_ids}"): "getExportDataBySampleIds",
    ("GET", "/jobs"): "getQueueData",
    ("GET", "/matches/function/{function_id}"): "getMatchesForFunction",
    ("GET", "/query/pichash/{pichash}/summary"): "getMatchesForPicHashSummary",
    ("GET", "/query/picblockhash/{picblockhash}/summary"): "getMatchesForPicBlockHashSummary",
    ("GET", "/samples/{sample_id}/functions/{function_id}"): "getSampleFunction",
    ("POST", "/uniqueblocks/family/{family_id}"): "requestUniqueBlocksForFamilyExcluding",
    ("POST", "/uniqueblocks/samples/{comma_separated_sample_ids}"): "requestUniqueBlocksForSamplesExcluding",
}

# path parameters without a converter; {name:int} ones are integers
PATH_PARAMETERS = {
    "base_address": (STRING, "Address the dump is mapped at, decimal or 0x-prefixed hex; 0 to have it determined.", "0x400000"),
    "comma_separated_sample_ids": (UNSIGNED_ID_LIST, "Sample ids, comma separated.", [1, 2]),
    "sample_ids": (ID_LIST, "Sample ids, comma separated.", [1, 2]),
    "job_id": (OBJECT_ID, "Job id.", "65f0c0ffee0000000000beef"),
    "result_id": (OBJECT_ID, "Result id.", "65f0c0ffee0000000000cafe"),
    "sample_sha256": (STRING, "SHA256 of the sample, 64 hex digits.", "a" * 64),
    "pichash": (STRING, "PicHash, 16 hex digits.", "0123456789abcdef"),
    "picblockhash": (STRING, "PicBlockHash, 16 hex digits.", "0123456789abcdef"),
}
PATH_INTEGER_EXAMPLES = {"family_id": 1, "sample_id": 1, "sample_id_b": 2, "function_id": 1, "function_id_b": 2}

# query parameters by name: (schema, description, example)
QUERY_PARAMETERS = {
    "ascending": (BOOLEAN, "Oldest first.", True),
    "band_df_cutoff": ({"type": "integer", "minimum": 0}, "Skip bands whose posting list is longer than this; 0 is off.", 0),
    "band_matches_required": (INTEGER, "Bands a candidate has to share; negative values count as 0.", 1),
    "base_addr": (STRING, "Base address of a memory dump, hex.", "0x400000"),
    "bitness": ({"type": "integer", "enum": [32, 64]}, "Bitness of a memory dump.", 64),
    "compact": (BOOLEAN, "Leave the per-function matches out.", True),
    "compress": (BOOLEAN, "Compress the function entries per sample.", True),
    "covers_required": (INTEGER, "k of the k-of-n cover; values below 1 count as 1.", 1),
    "created_before": (STRING, "YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS.", "2026-01-31"),
    "cursor": (STRING, "Forward or backward cursor of a previous page.", "cursor-of-the-previous-page"),
    "demote_generic_blocks": (BOOLEAN, "Opt in to demoting generic blocks.", True),
    "dry_run": (BOOLEAN, "Only count what would be deleted.", True),
    "exclude_self_matches": (BOOLEAN, "Drop matches with the sample the function is from.", True),
    "family": (STRING, "Family name, at most 64 characters.", "example_family"),
    "filename": (STRING, "File name, at most 255 characters.", "sample.exe"),
    "filter": (STRING, "Substring of the job descriptor.", "getMatchesForSample"),
    "finished_before": (STRING, "YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS.", "2026-01-31"),
    "force_recalculation": (BOOLEAN, "Run a new job instead of answering a cached one.", True),
    "gentle_length_score": (BOOLEAN, "Opt in to the gentler penalty for long blocks.", True),
    "is_ascending": ({"type": "boolean", "default": True}, "Sort order.", False),
    "is_dump": (BOOLEAN, "The binary is a memory dump.", False),
    "job_ids": ({"type": "array", "items": {"type": "string"}}, "Job ids, comma separated.", ["65f0c0ffee0000000000beef"]),
    "keep_samples": (BOOLEAN, "Move the samples to the unknown family instead of deleting them.", True),
    "limit": (INTEGER, "Most entries to answer.", 50),
    "max_blocks_per_function": (INTEGER, "Opt-in cap of blocks per function; 0 is no cap.", 3),
    "method": (STRING, "Job method name.", "getMatchesForSample"),
    "min_instructions": (INTEGER, "Drop blocks with fewer instructions.", 4),
    "minhash_score": (INTEGER, "Matching threshold, clamped to 0-100.", 50),
    "pichash_size": (INTEGER, "Function size from which PicHash matches count; negative values count as 0.", 10),
    "preset": ({"type": "string", "enum": sorted(MATCHING_PRESETS)}, "A bundle of matching options.", "hunt"),
    "query": (STRING, "Search term.", "name:?emotet"),
    "sample_group_only": (BOOLEAN, "Match the named samples against each other only.", True),
    "sample_ids": ({"type": "array", "items": {"type": "integer"}}, "Sample ids, comma separated; requires method.", [1, 2]),
    "shortlist_size": ({"type": "integer", "minimum": 0}, "Samples to shortlist before matching; 0 is off.", 100),
    "sort_by": (STRING, "Field to sort by.", "num_functions"),
    "start": (INTEGER, "Where the page starts, see the operation.", 0),
    "state": (STRING, "Job state: queued, in_progress, finished, failed or terminated.", "finished"),
    "username": (STRING, "Who requested the job.", "analyst"),
    "version": (STRING, "Version, at most 64 characters.", "1.0"),
    "with_label_only": (BOOLEAN, "Only functions carrying a label.", True),
    "with_pichash": (BOOLEAN, "Also count unique PicHashes (expensive).", True),
    "with_refresh": (BOOLEAN, "Recount instead of answering cached numbers.", True),
    "with_samples": ({"type": "boolean", "default": True}, "Include the family's samples.", False),
    "with_xcfg": (BOOLEAN, "Include the disassembly.", True),
}
# where a generic parameter means something particular (route path as Falcon writes it)
_PAGE = "{what} to answer; 0, or left out, answers all."
ROUTE_PARAMETER_DESCRIPTIONS = {
    ("GET", "/families", "start"): "Position in the listing to start from, 0 for the first.",
    ("GET", "/families", "limit"): _PAGE.format(what="Most families"),
    ("GET", "/samples", "start"): "Position in the listing to start from, 0 for the first.",
    ("GET", "/samples", "limit"): _PAGE.format(what="Most samples"),
    ("GET", "/jobs", "start"): "Position in the job listing to start from, 0 for the first.",
    ("GET", "/jobs", "limit"): _PAGE.format(what="Most jobs"),
    ("GET", "/functions", "start"): "Position in the function collection to start from, 0 for the first.",
    ("GET", "/functions", "limit"): "Most functions to answer: at most, and by default, 1000.",
}
# comma lists go into one value, not one parameter per item
COMMA_LIST_PARAMETERS = ("sample_ids", "job_ids")
REQUIRED_QUERY_PARAMETERS = {"dry_run", "query"}

# (method, path) of the operations that queue a job and answer its id; JOB_SCHEDULING_GET_ROUTES adds the GETs
JOB_SCHEDULING_ROUTES = {
    ("DELETE", "/families/{family_id:int}"),
    ("DELETE", "/samples/{sample_id:int}"),
    ("POST", "/delete_orphaned_queue_files"),
    ("POST", "/delete_orphaned_sample_binaries"),
    ("POST", "/jobs/{job_id}/rerun"),
    ("POST", "/query"),
    ("POST", "/query/binary"),
    ("POST", "/query/binary/mapped/{base_address}"),
    ("POST", "/recompute_family_stats"),
    ("POST", "/repair_minhashes"),
    ("POST", "/samples/binary"),
    ("POST", "/uniqueblocks/family/{family_id:int}"),
    ("POST", "/uniqueblocks/samples/{comma_separated_sample_ids}"),
} | {("GET", path) for path in JOB_SCHEDULING_GET_ROUTES}
# these queue a job too, but do not answer its id
UNNAMED_JOB_ROUTES = {("PUT", "/families/{family_id:int}"), ("PUT", "/samples/{sample_id:int}")}


def _ids_body(pattern: str, example: str) -> Dict:
    return {"text/plain": {"schema": {"type": "string", "pattern": pattern}, "example": example}}


def _json_body(schema: Dict, example: Any) -> Dict:
    return {"application/json": {"schema": schema, "example": example}}


_SMDA_REPORT = _json_body(OBJECT, {"architecture": "intel", "bitness": 64, "sha256": "a" * 64, "xcfg": {}})
_BINARY = {"application/octet-stream": {}}
_NAME = {"type": "string", "maxLength": 64}
# as the PUT responders check it
_FAMILY_NAME = {"type": "string", "pattern": r"^(?![\-_.])(?!.*[\-_.]{2})(?!.*[\-_.]$)[a-zA-Z0-9._\-]{0,64}$"}
_PRINTABLE = {"type": "string", "pattern": "^[ -~]{0,64}$"}
_IS_LIBRARY = {"type": "boolean"}
_EXCLUDE = _json_body(
    {
        "type": "object",
        "required": ["exclude_picblockhashes"],
        "additionalProperties": False,
        "properties": {
            "exclude_picblockhashes": {
                "type": "array",
                "items": {"anyOf": [{"type": "integer", "minimum": 0}, {"type": "string"}]},
                "description": "64-bit picblockhashes, as integers or as strings of decimal or 0x-prefixed hex digits.",
            }
        },
    },
    {"exclude_picblockhashes": ["0x0123456789abcdef"]},
)

REQUEST_BODIES = {
    ("POST", "/families/ids"): _ids_body(r"^\d+(\s*,\s*\d+)*$", "1,2"),
    ("POST", "/samples/ids"): _ids_body(r"^-?\d+(\s*,\s*-?\d+)*$", "1,2"),
    ("POST", "/functions"): _ids_body(r"^\d+(\s*,\s*\d+)*$", "1,2"),
    ("POST", "/samples"): _SMDA_REPORT,
    ("POST", "/query"): _SMDA_REPORT,
    ("POST", "/query/function"): _SMDA_REPORT,
    ("POST", "/samples/binary"): _BINARY,
    ("POST", "/query/binary"): _BINARY,
    ("POST", "/query/binary/mapped/{base_address}"): _BINARY,
    ("POST", "/import"): _json_body(OBJECT, {"config": {}, "content": {}}),
    ("POST", "/uniqueblocks/family/{family_id:int}"): _EXCLUDE,
    ("POST", "/uniqueblocks/samples/{comma_separated_sample_ids}"): _EXCLUDE,
    ("PUT", "/families/{family_id:int}"): _json_body(
        {"type": "object", "properties": {"family_name": _FAMILY_NAME, "is_library": _IS_LIBRARY, "actors": {"anyOf": [{"type": "array", "items": _NAME}, STRING]}}},
        {"family_name": "example_family", "is_library": False},
    ),
    ("PUT", "/samples/{sample_id:int}"): _json_body(
        {"type": "object", "properties": {"family_name": _FAMILY_NAME, "version": _PRINTABLE, "component": _PRINTABLE, "is_library": _IS_LIBRARY}},
        {"family_name": "example_family", "version": "1.0"},
    ),
    ("PUT", "/functions/{function_id:int}"): _json_body(
        {"type": "object", "required": ["function_name"], "properties": {"function_name": {"type": "string", "pattern": "^[ -~]{0,256}$"}}},
        {"function_name": "decrypt_config"},
    ),
}

_JOB_ID_EXAMPLE = "65f0c0ffee0000000000beef"
_MESSAGE = {"type": "object", "properties": {"message": STRING}}
_NUM_DELETED = {"type": "object", "properties": {"num_deleted": INTEGER}}
_HASH_SUMMARY = {"type": "object", "properties": {"families": INTEGER, "samples": INTEGER, "functions": INTEGER}}
_TUPLES = {"type": "array", "items": {"type": "array"}}
_SEARCH = {"type": "object", "properties": {"search_results": OBJECT, "cursor": OBJECT}}
_SAMPLE_EXAMPLE = {"sample_id": 1, "sha256": "a" * 64}
_FUNCTION_EXAMPLE = {"function_id": 1, "sample_id": 1}
_FAMILY_EXAMPLE = {"family_id": 1, "family_name": "example_family"}

# the "data" of a successful answer: (schema, example); job scheduling operations answer a job id instead
RESPONSE_DATA = {
    ("GET", "/"): (_MESSAGE, {"message": "Welcome to MCRIT"}),
    ("GET", "/status"): (OBJECT, {"status": {"num_samples": 2}}),
    ("GET", "/version"): ({"type": "object", "properties": {"version": STRING}}, {"version": McritConfig.VERSION}),
    ("GET", "/export"): (OBJECT, {"content": {}}),
    ("GET", "/export/{comma_separated_sample_ids}"): (OBJECT, {"content": {}}),
    ("POST", "/import"): (OBJECT, {"num_samples_imported": 1}),
    ("POST", "/respawn"): (_MESSAGE, {"message": "Successfully performed reset of MCRIT instance."}),
    ("GET", "/families"): (ID_MAP, {"1": _FAMILY_EXAMPLE}),
    ("POST", "/families/ids"): (ID_MAP, {"1": _FAMILY_EXAMPLE}),
    ("GET", "/families/{family_id:int}"): (OBJECT, _FAMILY_EXAMPLE),
    ("PUT", "/families/{family_id:int}"): (_MESSAGE, {"message": "Family modified."}),
    ("GET", "/samples"): (ID_MAP, {"1": _SAMPLE_EXAMPLE}),
    ("POST", "/samples"): (
        {"type": "object", "properties": {"existed": BOOLEAN, "sample_info": OBJECT, "job_id": {"type": ["string", "null"]}}},
        {"existed": False, "sample_info": _SAMPLE_EXAMPLE, "job_id": _JOB_ID_EXAMPLE},
    ),
    ("POST", "/samples/ids"): (ID_MAP, {"1": _SAMPLE_EXAMPLE}),
    ("GET", "/samples/{sample_id:int}"): (OBJECT, _SAMPLE_EXAMPLE),
    ("PUT", "/samples/{sample_id:int}"): (_MESSAGE, {"message": "Sample modified."}),
    ("GET", "/samples/sha256/{sample_sha256}"): (OBJECT, _SAMPLE_EXAMPLE),
    ("GET", "/samples/{sample_id:int}/functions"): (ID_MAP, {"1": _FUNCTION_EXAMPLE}),
    ("GET", "/samples/{sample_id:int}/functions/{function_id:int}"): (OBJECT, _FUNCTION_EXAMPLE),
    ("GET", "/samples/{sample_id:int}/smda"): (
        {"type": ["object", "null"]},
        {"smda_report": {}, "complete": True, "incomplete_reasons": [], "num_functions_without_disassembly": 0},
    ),
    ("GET", "/functions"): (ID_MAP, {"1": _FUNCTION_EXAMPLE}),
    ("POST", "/functions"): (ID_MAP, {"1": _FUNCTION_EXAMPLE}),
    ("GET", "/functions/{function_id:int}"): (OBJECT, _FUNCTION_EXAMPLE),
    ("PUT", "/functions/{function_id:int}"): (_MESSAGE, {"message": "Function modified."}),
    ("GET", "/matches/function/{function_id:int}/{function_id_b:int}"): (OBJECT, {"function_entry_a": _FUNCTION_EXAMPLE, "match_entry": {}}),
    ("POST", "/query/function"): (OBJECT, {"info": {}, "matches": {}}),
    ("GET", "/query/pichash/{pichash}"): (_TUPLES, [[1, 1, 1]]),
    ("GET", "/query/pichash/{pichash}/summary"): (_HASH_SUMMARY, {"families": 1, "samples": 1, "functions": 1}),
    ("GET", "/query/picblockhash/{picblockhash}"): (_TUPLES, [[1, 1, 1, 4096]]),
    ("GET", "/query/picblockhash/{picblockhash}/summary"): (
        {"type": "object", "properties": {**_HASH_SUMMARY["properties"], "offsets": INTEGER}},
        {"families": 1, "samples": 1, "functions": 1, "offsets": 1},
    ),
    ("GET", "/search/families"): (_SEARCH, {"search_results": {"1": _FAMILY_EXAMPLE}, "cursor": {}}),
    ("GET", "/search/samples"): (_SEARCH, {"search_results": {"1": _SAMPLE_EXAMPLE}, "cursor": {}}),
    ("GET", "/search/functions"): (_SEARCH, {"search_results": {"1": _FUNCTION_EXAMPLE}, "cursor": {}}),
    ("GET", "/jobs"): ({"type": "array", "items": {"type": "object"}}, [{"number": 1}]),
    ("DELETE", "/jobs"): (_NUM_DELETED, {"num_deleted": 3}),
    ("GET", "/jobs/count"): ({"type": "object", "properties": {"count": INTEGER}}, {"count": 3}),
    ("GET", "/jobs/stats"): ({}, {}),
    ("GET", "/jobs/{job_id}"): (OBJECT, {"number": 1}),
    ("DELETE", "/jobs/{job_id}"): (_NUM_DELETED, {"num_deleted": 1}),
    ("GET", "/jobs/{job_id}/result"): ({"description": "The stored result, whose shape depends on the job; null while the job has none."}, None),
    ("GET", "/results/{result_id}"): ({"description": "The stored result, whose shape depends on the job."}, {"info": {}}),
    ("GET", "/results/{result_id}/job"): (OBJECT, {"number": 1}),
}

STATUS_DESCRIPTIONS = {
    200: "Success. Read `status` in the body: a few failures answer 200 with `failed`.",
    202: "Accepted.",
    304: "Not modified: If-None-Match names the current document.",
    400: "The request cannot be served as sent; some such answers have an empty body.",
    401: "The server requires a token and the `apitoken` header is missing or wrong.",
    403: "Refused.",
    404: "Not found.",
    409: "Conflicts with the current state.",
    415: "The body's Content-Type is not one the server reads as JSON.",
    501: "Not implemented; the body is empty.",
    503: "Not possible right now.",
}
_ETAG_HEADER = {"ETag": {"description": "Names these bytes; send it back in If-None-Match.", "schema": STRING}}
_ENVELOPE_REF = {"$ref": "#/components/schemas/Envelope"}
_HTTP_ERROR_REF = {"$ref": "#/components/schemas/HttpError"}


class ResponderFacts:
    """What a responder and the helpers it hands the request to do with it."""

    def __init__(self):
        self.query_parameters: Set[str] = set()
        self.statuses: Set[int] = set()
        self.reads_media = False
        self.reads_body = False
        self.sets_retry_after = False
        self.without_shortlist = False


def _parse_function(function) -> ast.FunctionDef:
    node = ast.parse(textwrap.dedent(inspect.getsource(function))).body[0]
    assert isinstance(node, ast.FunctionDef)
    return node


def _scan(owner, function, requests: Set[str], params: Set[str], facts: ResponderFacts) -> None:
    """Add to facts what function does with the request, which it knows by the names in requests,
    and with the query parameters, known by the names in params (or as ``<request>.params``)."""
    tree = _parse_function(function)

    def is_params(node) -> bool:
        if isinstance(node, ast.Name):
            return node.id in params
        return isinstance(node, ast.Attribute) and node.attr == "params" and isinstance(node.value, ast.Name) and node.value.id in requests

    # "for name in ('a', 'b')" reads both; "for key, value in params.items()" reads whatever key is compared with
    loop_values: Dict[str, List[str]] = {}
    keys: Set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.For):
            continue
        if isinstance(node.target, ast.Name) and isinstance(node.iter, (ast.Tuple, ast.List)):
            loop_values[node.target.id] = [item.value for item in node.iter.elts if isinstance(item, ast.Constant) and isinstance(item.value, str)]
        if isinstance(node.iter, ast.Call) and isinstance(node.iter.func, ast.Attribute) and node.iter.func.attr == "items" and is_params(node.iter.func.value):
            if isinstance(node.target, ast.Tuple) and isinstance(node.target.elts[0], ast.Name):
                keys.add(node.target.elts[0].id)

    def names(node) -> List[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if isinstance(node, (ast.Tuple, ast.List)):
            return [name for item in node.elts for name in names(item)]
        return loop_values.get(node.id, []) if isinstance(node, ast.Name) else []

    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and is_params(node.value):
            facts.query_parameters.update(names(node.slice))
        elif isinstance(node, ast.Compare) and isinstance(node.ops[0], (ast.In, ast.NotIn)) and is_params(node.comparators[0]):
            facts.query_parameters.update(names(node.left))
        elif isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id in keys:
            facts.query_parameters.update(names(node.comparators[0]))
        elif isinstance(node, ast.Attribute) and node.attr in ("media", "stream", "get_media") and isinstance(node.value, ast.Name) and node.value.id in requests:
            facts.reads_body = True
            facts.reads_media |= node.attr == "media"
        elif isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Attribute):
            if node.targets[0].attr == "retry_after":
                facts.sets_retry_after = True
            if node.targets[0].attr == "status" and isinstance(node.value, ast.Attribute):
                facts.statuses.add(int(getattr(falcon, node.value.attr).split()[0]))
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "get" and is_params(node.func.value):
                facts.query_parameters.update(names(node.args[0]))
                continue
            _follow(owner, node, requests, is_params, facts)


def _follow(owner, call: ast.Call, requests: Set[str], is_params, facts: ResponderFacts) -> None:
    """Scan a helper of the resource or of server.utils that is given the request or its parameters."""
    target, bound_to_instance = None, False
    if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name) and call.func.value.id == "self":
        raw = inspect.getattr_static(owner, call.func.attr, None)
        bound_to_instance = not isinstance(raw, staticmethod)
        target = getattr(owner, call.func.attr, None)
    elif isinstance(call.func, ast.Name):
        target = getattr(utils, call.func.id, None)
    if not inspect.isfunction(target):
        return
    parameters = list(inspect.signature(target).parameters)[1 if bound_to_instance else 0 :]
    callee_requests = {name for name, value in zip(parameters, call.args) if isinstance(value, ast.Name) and value.id in requests}
    callee_params = {name for name, value in zip(parameters, call.args) if is_params(value)}
    if not callee_requests and not callee_params:
        return
    if any(keyword.arg == "with_shortlist" and isinstance(keyword.value, ast.Constant) and keyword.value.value is False for keyword in call.keywords):
        facts.without_shortlist = True
    _scan(owner, target, callee_requests, callee_params, facts)


def responder_facts(resource_class, responder_name: str) -> ResponderFacts:
    facts = ResponderFacts()
    _scan(resource_class, getattr(resource_class, responder_name), {"req"}, set(), facts)
    return facts


def _template(route_path: str) -> str:
    return re.sub(r"\{(\w+):\w+\}", r"{\1}", route_path)


def _operation_id(method: str, path: str, clients: List[str]) -> str:
    if (method, path) in OPERATION_IDS:
        return OPERATION_IDS[(method, path)]
    if not clients:
        raise ValueError(f"{method} {path} has no McritClient method, name it in OPERATION_IDS")
    # getFamily over isFamilyId, searchFamilies over search_families
    return min(clients, key=lambda name: (name.startswith("is"), "_" in name, name))


def _tag(path: str) -> str:
    return next((tag for prefix, tag in TAG_PREFIXES if re.match(prefix, path)), "Maintenance")


def _client_method(operation_id: str, clients: List[str]) -> Optional[str]:
    if not clients or operation_id in clients:
        return operation_id if clients else None
    return min(clients, key=lambda name: (name.startswith("is"), "_" in name, name))


def _parameters(entry: Dict, facts: ResponderFacts) -> List[Dict]:
    parameters = []
    for name, converter in re.findall(r"\{(\w+)(?::(\w+))?\}", entry["path"]):
        if converter == "int":
            schema, description, example = INTEGER, name.replace("_", " ").capitalize() + ".", PATH_INTEGER_EXAMPLES[name]
        else:
            schema, description, example = PATH_PARAMETERS[name]
        parameter = {"name": name, "in": "path", "required": True, "description": description, "schema": schema, "example": example}
        if schema.get("type") == "array":
            parameter.update(style="simple", explode=False)
        parameters.append(parameter)
    names = set(facts.query_parameters)
    if facts.without_shortlist:
        names.discard("shortlist_size")
    # getMatchingParams reads it for every match, only the cross compare's jobs take it
    if "/matches/sample/cross/" not in entry["path"]:
        names.discard("sample_group_only")
    for name in sorted(names):
        schema, description, example = QUERY_PARAMETERS.get(name, (STRING, "", None))
        description = ROUTE_PARAMETER_DESCRIPTIONS.get((entry["method"], entry["path"], name), description)
        parameter: Dict[str, Any] = {"name": name, "in": "query", "schema": schema}
        if description:
            parameter["description"] = description
        if name in REQUIRED_QUERY_PARAMETERS:
            parameter["required"] = True
        if name in COMMA_LIST_PARAMETERS:
            parameter.update(style="form", explode=False)
        if example is not None:
            parameter["example"] = example
        parameters.append(parameter)
    parameters.append({"$ref": "#/components/parameters/username"})
    return parameters


def _envelope_content(data_schema: Optional[Dict], example: Any, status: str) -> Dict:
    schema: Dict = _ENVELOPE_REF
    if data_schema:
        schema = {"allOf": [_ENVELOPE_REF, {"type": "object", "properties": {"data": data_schema}}]}
    return {"application/json": {"schema": schema, "example": {"status": status, "data": example}}}


def _success_response(entry: Dict, key, status: int, schedules_job: bool) -> Dict:
    response: Dict[str, Any] = {"description": STATUS_DESCRIPTIONS[status]}
    path = _template(entry["path"])
    if path == "/openapi.json":
        response["content"] = _json_body(OBJECT, {"openapi": "3.2.0"})
        response["headers"] = _ETAG_HEADER
    elif path == "/samples/{sample_id}/binary":
        response["content"] = _BINARY
    elif schedules_job:
        response["description"] = "The id of the queued job."
        response["content"] = _envelope_content(STRING, _JOB_ID_EXAMPLE, "successful")
        response["links"] = {"jobResult": {"operationId": "getResultForJob", "parameters": {"job_id": "$response.body#/data"}}}
    else:
        data_schema, example = RESPONSE_DATA.get(key, ({}, {}))
        response["content"] = _envelope_content(data_schema, example, "successful")
        if key == ("POST", "/samples"):
            response["links"] = {"jobResult": {"operationId": "getResultForJob", "parameters": {"job_id": "$response.body#/data/job_id"}}}
    return response


def _failure_response(status: int, facts: ResponderFacts) -> Dict:
    response: Dict[str, Any] = {"description": STATUS_DESCRIPTIONS[status]}
    if status == 304:
        response["headers"] = _ETAG_HEADER
        return response
    if status == 501:
        return response
    schema: Dict = _ENVELOPE_REF
    # Falcon refuses a body it cannot parse by itself, and the cross-site check comes before the responder
    if (status == 400 and facts.reads_media) or status == 403:
        schema = {"anyOf": [_ENVELOPE_REF, _HTTP_ERROR_REF]}
    response["content"] = {"application/json": {"schema": schema}}
    if status == 503 and facts.sets_retry_after:
        response["headers"] = {"Retry-After": {"description": "Seconds to wait before retrying.", "schema": INTEGER}}
    return response


def _responses(entry: Dict, facts: ResponderFacts, schedules_job: bool) -> Dict:
    statuses = set(facts.statuses)
    if not any(200 <= status < 300 for status in statuses) and 501 not in statuses:
        statuses.add(200)
    if facts.reads_media:
        statuses.update((400, 415))
    key = (entry["method"], entry["path"])
    responses = {}
    for status in sorted(statuses | {401, 403}):
        if status in (200, 202):
            responses[str(status)] = _success_response(entry, key, status, schedules_job)
        elif status == 401:
            responses["401"] = {"$ref": "#/components/responses/Unauthorized"}
        elif status == 403 and status not in facts.statuses:
            responses["403"] = {"$ref": "#/components/responses/Forbidden"}
        elif status == 415:
            responses["415"] = {"$ref": "#/components/responses/UnsupportedMediaType"}
        else:
            responses[str(status)] = _failure_response(status, facts)
    return responses


def _operation(entry: Dict, resource_class) -> Dict:
    method, path = entry["method"], _template(entry["path"])
    facts = responder_facts(resource_class, entry["responder"])
    if facts.reads_body != ((method, entry["path"]) in REQUEST_BODIES):
        raise ValueError(f"{method} {entry['path']}: the responder and REQUEST_BODIES disagree on whether there is a request body")
    doc = " ".join(entry["doc"].split())
    schedules_job = (method, entry["path"]) in JOB_SCHEDULING_ROUTES
    description = doc
    if schedules_job:
        description += " Schedules a job; fetch its outcome with `GET /jobs/{job_id}/result`."
    if (method, entry["path"]) in UNNAMED_JOB_ROUTES:
        description += " The change is queued as a job whose id is not answered."
    if method == "GET" and entry["path"] in JOB_SCHEDULING_GET_ROUTES:
        description += " On a server without a token, a request a browser sends is refused."
    summary = re.split(r"(?<=\.)\s(?=[A-Z])|;\s", doc)[0].rstrip(".")
    operation: Dict[str, Any] = {
        "operationId": _operation_id(method, path, entry["clients"]),
        "tags": [_tag(path)],
        "summary": summary,
        "description": description,
        "parameters": _parameters(entry, facts),
    }
    # for tools that call the API through McritClient, MCRITweb's API reference among them
    client = _client_method(operation["operationId"], entry["clients"])
    if client:
        operation["x-mcrit-client"] = client
    if schedules_job:
        operation["x-mcrit-job"] = True
    body = REQUEST_BODIES.get((method, entry["path"]))
    if body:
        operation["requestBody"] = {"required": True, "content": body}
    operation["responses"] = _responses(entry, facts, schedules_job)
    return operation


def build_spec(entries: List[Dict], resource_classes: Dict) -> Dict:
    """The OpenAPI document of the routes api_reference.routes() found."""
    paths: Dict[str, Dict] = {}
    operation_ids: Dict[str, str] = {}
    for entry in entries:
        operation = _operation(entry, resource_classes[entry["resource"]])
        route = f"{entry['method']} {entry['path']}"
        if operation["operationId"] in operation_ids:
            raise ValueError(f"{route} and {operation_ids[operation['operationId']]} share an operationId, set one in OPERATION_IDS")
        operation_ids[operation["operationId"]] = route
        paths.setdefault(_template(entry["path"]), {})[entry["method"].lower()] = operation
    tags = []
    for name, parent, description in TAGS:
        tag = {"name": name, "summary": name, "description": description}
        if parent:
            tag["parent"] = parent
        tags.append(tag)
    refusal = {"application/json": {"schema": _HTTP_ERROR_REF}}
    return {
        "openapi": "3.2.0",
        "info": {
            "title": "MCRIT REST API",
            "version": McritConfig.VERSION,
            "description": "Generated by `python -m mcrit.server.api_reference`. Answers are a JSON envelope `{status, data}` unless an operation says otherwise. "
            "A query parameter given more than once answers 400, except `sample_ids` and `job_ids`, whose repeats read as their comma-joined form. "
            "Without `MCRIT_AUTH_TOKEN` the server answers 403 to requests a browser sends from another site or under a host name it does not allow.",
            "license": {"name": "GPL-3.0-only", "identifier": "GPL-3.0-only"},
        },
        # relative to where the document was fetched from, so a path prefix of a proxy is kept
        "servers": [{"url": "./"}],
        # the empty requirement: a server started without a token asks for none
        "security": [{"apitoken": []}, {}],
        "tags": tags,
        "paths": paths,
        "components": {
            "securitySchemes": {"apitoken": {"type": "apiKey", "in": "header", "name": "apitoken", "description": "Required when the server was started with MCRIT_AUTH_TOKEN."}},
            "parameters": {
                "username": {"name": "username", "in": "header", "required": False, "description": "Who the request is made for; recorded in logs and jobs.", "schema": STRING}
            },
            "schemas": {
                "Envelope": {"type": "object", "required": ["status", "data"], "properties": {"status": {"type": "string", "enum": ["successful", "failed"]}, "data": {}}},
                "HttpError": {"type": "object", "required": ["title"], "properties": {"title": STRING, "description": STRING}},
            },
            "responses": {
                "Unauthorized": {"description": STATUS_DESCRIPTIONS[401], "content": refusal},
                "Forbidden": {"description": "A browser request the server refuses (no token configured).", "content": refusal},
                "UnsupportedMediaType": {"description": STATUS_DESCRIPTIONS[415], "content": refusal},
            },
        },
    }


def render(spec: Dict) -> str:
    return json.dumps(spec, indent=2) + "\n"
