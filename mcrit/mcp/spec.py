"""The OpenAPI document of the MCRIT REST API (#335), indexed once for the generic MCP tools.

`list_operations`, `describe_operation` and `call_operation` are driven by this index, so an
endpoint added to the API reaches MCP clients without a change here. What a client may call is
decided by the permission tiers below, computed from the document itself (method, tags and
`x-mcrit-job`) and the flags the server runs with.
"""

import dataclasses
import enum
import functools
import importlib.resources
import json
import re
import urllib.parse
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple

import jsonschema

HTTP_METHODS = ("get", "post", "put", "patch", "delete")
JSON_CONTENT = "application/json"
TEXT_CONTENT = "text/plain"


class SpecUnavailable(Exception):
    """No OpenAPI document could be loaded; the generic tools are then left out."""


class OperationRefused(Exception):
    """The operation is unknown, outside the permission tiers, or cannot be called over MCP."""


class ParameterError(Exception):
    """The arguments do not satisfy the operation's parameter schemas; the message lists every problem."""


class Tier(enum.IntEnum):
    """What an operation may do, from least to most. A server runs with a set of tiers."""

    READ = 0
    JOBS = 1
    WRITES = 2
    ADMIN = 3


# Tags whose every operation is an administrator's: maintenance runs against the whole corpus, and
# import/export move all of it at once.
ADMIN_TAGS: FrozenSet[str] = frozenset({"Maintenance", "Import & export"})
# POSTs that only read: they take a list of ids or a function as the body because it would not fit
# a URL, and change nothing.
READ_ONLY_POSTS: FrozenSet[str] = frozenset({"getFamiliesByIds", "getSamplesByIds", "getFunctionsByIds", "getMatchesForSmdaFunction"})


def tier_of(method: str, tags: List[str], operation_id: str, is_job: bool) -> Tier:
    """The tier of one operation: DELETE and the admin tags first, then job scheduling, then reads."""
    if method == "DELETE" or ADMIN_TAGS.intersection(tags):
        return Tier.ADMIN
    if is_job:
        return Tier.JOBS
    if method == "GET" or operation_id in READ_ONLY_POSTS:
        return Tier.READ
    return Tier.WRITES


def allowed_tiers(allow_jobs: bool = False, allow_writes: bool = False, allow_admin: bool = False) -> FrozenSet[Tier]:
    tiers = {Tier.READ}
    if allow_jobs:
        tiers.add(Tier.JOBS)
    if allow_writes:
        tiers.add(Tier.WRITES)
    if allow_admin:
        tiers.add(Tier.ADMIN)
    return frozenset(tiers)


def _packaged_spec_text() -> str:
    resource = importlib.resources.files("mcrit.server").joinpath("static", "openapi.json")
    if not resource.is_file():
        raise SpecUnavailable("this mcrit installation ships no OpenAPI document (mcrit/server/static/openapi.json)")
    return resource.read_text(encoding="utf-8")


@functools.lru_cache(maxsize=4)
def load_spec(path: Optional[str] = None) -> Dict[str, Any]:
    """The OpenAPI document: the file at `path`, or the copy shipped in the package. Read and parsed once per path."""
    try:
        if path is None:
            text = _packaged_spec_text()
        else:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        document = json.loads(text)
    except OSError as error:
        raise SpecUnavailable(f"cannot read the OpenAPI document: {error.strerror}") from None
    except ValueError as error:
        raise SpecUnavailable(f"the OpenAPI document is not JSON: {error}") from None
    if not isinstance(document, dict) or not isinstance(document.get("paths"), dict):
        raise SpecUnavailable("the OpenAPI document has no paths")
    return document


def _resolve(document: Mapping[str, Any], node: Any, seen: Tuple[str, ...] = ()) -> Any:
    """`node` with every local `$ref` inlined, so a parameter schema validates on its own."""
    if isinstance(node, dict):
        reference = node.get("$ref")
        if isinstance(reference, str) and reference.startswith("#/"):
            if reference in seen:
                return {}
            target: Any = document
            for part in reference[2:].split("/"):
                target = target[part.replace("~1", "/").replace("~0", "~")]
            return _resolve(document, target, seen + (reference,))
        return {key: _resolve(document, value, seen) for key, value in node.items()}
    if isinstance(node, list):
        return [_resolve(document, value, seen) for value in node]
    return node


_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
# what JSON Schema keywords a parameter description keeps when shown to a client
_SCHEMA_KEYS = ("type", "enum", "pattern", "minimum", "maximum", "minLength", "maxLength", "format", "items", "default")


def _short(text: Optional[str], limit: int = 240) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


@dataclasses.dataclass(frozen=True)
class Parameter:
    name: str
    location: str
    required: bool
    schema: Dict[str, Any]
    description: str


@dataclasses.dataclass(frozen=True)
class Operation:
    operation_id: str
    method: str
    path: str
    tags: Tuple[str, ...]
    summary: str
    description: str
    parameters: Tuple[Parameter, ...]
    body_content_type: Optional[str]
    body_schema: Optional[Dict[str, Any]]
    body_required: bool
    is_job: bool
    tier: Tier

    @property
    def path_parameters(self) -> Tuple[Parameter, ...]:
        return tuple(parameter for parameter in self.parameters if parameter.location == "path")

    @property
    def query_parameters(self) -> Tuple[Parameter, ...]:
        return tuple(parameter for parameter in self.parameters if parameter.location == "query")

    @functools.cached_property
    def arguments_schema(self) -> Dict[str, Any]:
        """One JSON Schema for {path_params, query, body}: unknown names are refused, required ones enforced."""

        def group(parameters: Tuple[Parameter, ...]) -> Dict[str, Any]:
            return {
                "type": "object",
                "properties": {parameter.name: parameter.schema for parameter in parameters},
                "required": [parameter.name for parameter in parameters if parameter.required],
                "additionalProperties": False,
            }

        properties: Dict[str, Any] = {"path_params": group(self.path_parameters), "query": group(self.query_parameters)}
        required = []
        if any(parameter.required for parameter in self.path_parameters):
            required.append("path_params")
        if any(parameter.required for parameter in self.query_parameters):
            required.append("query")
        if self.body_content_type is not None:
            properties["body"] = self.body_schema or {}
            if self.body_required:
                required.append("body")
        return {"type": "object", "properties": properties, "required": required}

    @functools.cached_property
    def _validator(self) -> Any:
        validator_class = jsonschema.validators.validator_for(self.arguments_schema, default=jsonschema.Draft202012Validator)
        return validator_class(self.arguments_schema)

    def validate(self, path_params: Mapping[str, Any], query: Mapping[str, Any], body: Any) -> None:
        arguments: Dict[str, Any] = {"path_params": dict(path_params), "query": dict(query)}
        if body is not None:
            if self.body_content_type is None:
                raise ParameterError(f"{self.operation_id} takes no body")
            arguments["body"] = body
        problems = []
        for error in sorted(self._validator.iter_errors(arguments), key=lambda error: list(error.absolute_path)):
            where = "/".join(str(part) for part in error.absolute_path) or "arguments"
            problems.append(f"{where}: {_short(error.message, 200)}")
        if problems:
            raise ParameterError(f"invalid arguments for {self.operation_id}: " + "; ".join(problems[:10]))

    def build_path(self, path_params: Mapping[str, Any]) -> str:
        """The request path: the spec's template with each placeholder replaced by its percent-encoded value.

        Every reserved character is encoded, `/`, `?`, `#` and `%` included, so a value can never add a
        segment, a query or a fragment; a value of `.` or `..` is refused, as a server or proxy may
        resolve it as a dot segment.
        """

        def substitute(match: "re.Match[str]") -> str:
            value = path_params[match.group(1)]
            text = ("true" if value else "false") if isinstance(value, bool) else str(value)
            if text in ("", ".", ".."):
                raise ParameterError(f"path parameter {match.group(1)!r} cannot be {text!r}")
            return urllib.parse.quote(text, safe="")

        return _PLACEHOLDER.sub(substitute, self.path)

    def describe(self) -> Dict[str, Any]:
        """What a client needs to call the operation, compactly."""

        def show(parameter: Parameter) -> Dict[str, Any]:
            entry: Dict[str, Any] = {"name": parameter.name, "required": parameter.required}
            entry.update({key: parameter.schema[key] for key in _SCHEMA_KEYS if key in parameter.schema})
            if parameter.description:
                entry["description"] = _short(parameter.description, 300)
            return entry

        description: Dict[str, Any] = {
            "operation_id": self.operation_id,
            "method": self.method,
            "path": self.path,
            "tags": list(self.tags),
            "tier": self.tier.name.lower(),
            "schedules_job": self.is_job,
            "description": _short(self.description or self.summary, 1200),
            "path_params": [show(parameter) for parameter in self.path_parameters],
            "query": [show(parameter) for parameter in self.query_parameters],
        }
        if self.body_content_type is not None:
            description["body"] = {"content_type": self.body_content_type, "required": self.body_required, "schema": self.body_schema or {}}
        if self.is_job:
            description["note"] = "answers a job id; follow it with get_job / get_job_result"
        return description


def _json_only_responses(responses: Mapping[str, Any]) -> bool:
    """Whether every 2xx answer the operation documents is JSON, and there is at least one."""
    success = [response for code, response in responses.items() if str(code).startswith("2")]
    if not success:
        return False
    for response in success:
        content = response.get("content") or {}
        if not content or any(content_type != JSON_CONTENT for content_type in content):
            return False
    return True


@dataclasses.dataclass(frozen=True)
class OperationIndex:
    """Every operation of the document an MCP client could call, by operation id; built once."""

    operations: Mapping[str, Operation]
    excluded: Mapping[str, str]
    tags: Tuple[str, ...]
    api_version: str

    @classmethod
    def from_spec(cls, document: Mapping[str, Any]) -> "OperationIndex":
        operations: Dict[str, Operation] = {}
        excluded: Dict[str, str] = {}
        for path, item in (document.get("paths") or {}).items():
            shared_parameters = item.get("parameters", [])
            for method in HTTP_METHODS:
                raw = item.get(method)
                if not isinstance(raw, dict) or not raw.get("operationId"):
                    continue
                operation_id = raw["operationId"]
                responses = _resolve(document, raw.get("responses") or {})
                if not _json_only_responses(responses):
                    excluded[operation_id] = "does not answer JSON"
                    continue
                body_content_type = None
                body_schema = None
                body_required = False
                if "requestBody" in raw:
                    body = _resolve(document, raw["requestBody"])
                    content = body.get("content") or {}
                    usable = [content_type for content_type in (JSON_CONTENT, TEXT_CONTENT) if content_type in content]
                    if not usable or len(content) != len(usable):
                        excluded[operation_id] = "takes a binary body (query_binary covers matching a file)"
                        continue
                    body_content_type = usable[0]
                    body_schema = content[body_content_type].get("schema")
                    body_required = bool(body.get("required"))
                parameters = []
                for parameter in _resolve(document, shared_parameters + raw.get("parameters", [])):
                    # headers (username, apitoken) are the server's to set, never the client's
                    if parameter.get("in") not in ("path", "query"):
                        continue
                    parameters.append(
                        Parameter(
                            name=parameter["name"],
                            location=parameter["in"],
                            required=bool(parameter.get("required")) or parameter["in"] == "path",
                            schema=parameter.get("schema") or {},
                            description=parameter.get("description", ""),
                        )
                    )
                tags = tuple(raw.get("tags") or ())
                is_job = raw.get("x-mcrit-job") is True
                operations[operation_id] = Operation(
                    operation_id=operation_id,
                    method=method.upper(),
                    path=path,
                    tags=tags,
                    summary=_short(raw.get("summary") or raw.get("description"), 200),
                    description=raw.get("description") or raw.get("summary") or "",
                    parameters=tuple(parameters),
                    body_content_type=body_content_type,
                    body_schema=body_schema,
                    body_required=body_required,
                    is_job=is_job,
                    tier=tier_of(method.upper(), list(tags), operation_id, is_job),
                )
        tag_names = tuple(tag["name"] for tag in document.get("tags", []) if isinstance(tag, dict) and "name" in tag)
        return cls(operations=operations, excluded=excluded, tags=tag_names, api_version=str((document.get("info") or {}).get("version", "")))

    def operation_ids(self) -> FrozenSet[str]:
        return frozenset(self.operations).union(self.excluded)

    def visible(self, tiers: FrozenSet[Tier], tag: Optional[str] = None) -> List[Operation]:
        return [
            operation
            for operation in sorted(self.operations.values(), key=lambda operation: (operation.tags, operation.path, operation.method))
            if operation.tier in tiers and (tag is None or tag in operation.tags)
        ]

    def get(self, operation_id: str, tiers: FrozenSet[Tier]) -> Operation:
        """The operation, if this server lets a client call it; OperationRefused otherwise.

        An operation outside the tiers is reported the same way as an unknown one, by design: a client
        learns nothing about what a more privileged configuration could do.
        """
        operation = self.operations.get(operation_id)
        if operation is not None and operation.tier in tiers:
            return operation
        if operation_id in self.excluded:
            raise OperationRefused(f"{operation_id} cannot be called over MCP: {self.excluded[operation_id]}")
        raise OperationRefused(f"unknown or not permitted operation {operation_id!r}; list_operations shows what this server allows")
