"""Turn MCRIT's answers into the compact models the MCP tools return. Pure functions, no I/O."""

import json
import unicodedata
from typing import Any, Dict, Iterable, List, Literal, Mapping, Optional, Tuple

from mcrit.matchers.MatcherFlags import IS_LIBRARY_FLAG, IS_PICHASH_FLAG
from mcrit.mcp.models import (
    FamilyOut,
    FamilyScore,
    FunctionOut,
    JobOut,
    JobStatus,
    Label,
    MatchSummaryOut,
    SampleOut,
    SampleRef,
    SampleScore,
    SearchHit,
    SimilarFunction,
    StatusOut,
)

# job methods whose result is a matching report, and what the summary calls them
MATCH_KINDS: Dict[str, Literal["sample", "vs", "query"]] = {
    "getMatchesForSample": "sample",
    "getMatchesForSampleVs": "vs",
    "getMatchesForUnmappedBinary": "query",
    "getMatchesForMappedBinary": "query",
    "getMatchesForSmdaReport": "query",
}
# longest corpus string handed to a client, and how many labels or actors of one entry
MAX_TEXT = 200
MAX_LIST = 20
TRUNCATION_MARK = " [truncated]"
_UINT64 = (1 << 64) - 1
# control characters and line separators become a space, so words stay apart
_SPACED = {"Cc", "Zl", "Zp"}
# invisible format characters (bidi overrides, zero width), surrogates, private use, unassigned: dropped
_DROPPED = {"Cf", "Cs", "Co", "Cn"}


def clean(value: Any, limit: int = MAX_TEXT) -> Optional[str]:
    """A corpus string as a client may read it: one line, no control or invisible characters, at most
    `limit` characters and marked when it was longer. None for nothing or an empty string.

    Names, labels, filenames and family names are written by whoever built or submitted a binary,
    so they may be made to look like instructions or like more output. This keeps them short and on
    one line; that they are data is said by the field they are in and the server's instructions.
    """
    if value is None:
        return None
    text = value if isinstance(value, str) else str(value)
    # look at a bounded prefix only: the string may be megabytes long
    characters = []
    for character in text[: limit * 4]:
        category = unicodedata.category(character)
        if category in _SPACED:
            characters.append(" ")
        elif category not in _DROPPED:
            characters.append(character)
    cleaned = " ".join("".join(characters).split())
    if len(cleaned) > limit or len(text) > limit * 4:
        cleaned = cleaned[:limit] + TRUNCATION_MARK
    return cleaned or None


def _int(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _hex(value: Any) -> Optional[str]:
    """An address or offset in hex; MCRIT stores 64 bit values signed."""
    return f"0x{value & _UINT64:x}" if _int(value) is not None else None


def _sha256(value: Any) -> Optional[str]:
    text = clean(value, 64)
    return text if text and len(text) == 64 and all(character in "0123456789abcdefABCDEF" for character in text) else None


def _date(value: Any) -> Optional[str]:
    """A date as MongoDB extended JSON or a plain string."""
    if isinstance(value, dict):
        value = value.get("$date")
    return clean(value, 40)


def status_out(status: Any, version: Any) -> StatusOut:
    data = status.get("status", status) if isinstance(status, dict) else {}
    if isinstance(version, dict):
        version = version.get("version")
    return StatusOut(
        server_version=clean(version, 40),
        num_families=_int(data.get("num_families")),
        num_samples=_int(data.get("num_samples")),
        num_functions=_int(data.get("num_functions")),
        db_state=_int(data.get("db_state")),
        storage_type=clean(data.get("storage_type"), 40),
    )


def _sample_fields(entry: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "sample_id": int(entry["sample_id"]),
        "family_id": _int(entry.get("family_id")),
        "family": clean(entry.get("family")),
        "version": clean(entry.get("version")),
        "filename": clean(entry.get("filename")),
        "sha256": _sha256(entry.get("sha256")),
        "is_library": entry.get("is_library") if isinstance(entry.get("is_library"), bool) else None,
    }


def sample_ref(entry: Mapping[str, Any]) -> SampleRef:
    return SampleRef(**_sample_fields(entry))


def _num_functions(entry: Mapping[str, Any]) -> Optional[int]:
    statistics = entry.get("statistics")
    return _int(statistics.get("num_functions")) if isinstance(statistics, dict) else None


def sample_out(entry: Mapping[str, Any]) -> SampleOut:
    return SampleOut(
        **_sample_fields(entry),
        component=clean(entry.get("component")),
        architecture=clean(entry.get("architecture"), 40),
        bitness=_int(entry.get("bitness")),
        base_addr=_hex(entry.get("base_addr")),
        binary_size=_int(entry.get("binary_size")),
        num_functions=_num_functions(entry),
        timestamp=clean(entry.get("timestamp"), 40),
    )


def family_out(entry: Mapping[str, Any], max_samples: int) -> FamilyOut:
    samples = entry.get("samples")
    listed = sorted(samples.values(), key=lambda sample: sample["sample_id"]) if isinstance(samples, dict) else []
    num_samples = _int(entry.get("num_samples"))
    return FamilyOut(
        family_id=int(entry["family_id"]),
        family=clean(entry.get("family_name")),
        num_samples=num_samples,
        num_library_samples=_int(entry.get("num_library_samples")),
        num_functions=_int(entry.get("num_functions")),
        actors=[actor for actor in (clean(actor) for actor in (entry.get("actors") or [])[:MAX_LIST]) if actor],
        samples=[sample_ref(sample) for sample in listed[:max_samples]],
        samples_truncated=max(len(listed), num_samples or 0) > min(len(listed), max_samples),
    )


def _labels(entry: Mapping[str, Any]) -> Tuple[List[Label], int]:
    labels = [label for label in entry.get("function_labels") or [] if isinstance(label, dict)]
    listed = []
    for label in labels[:MAX_LIST]:
        text = clean(label.get("function_label"))
        if text:
            listed.append(Label(label=text, username=clean(label.get("username"), 64), timestamp=_date(label.get("timestamp"))))
    return listed, len(labels)


def function_out(entry: Mapping[str, Any], sample: Optional[Mapping[str, Any]] = None) -> FunctionOut:
    labels, num_labels = _labels(entry)
    pichash = _int(entry.get("pichash"))
    return FunctionOut(
        function_id=int(entry["function_id"]),
        name=clean(entry.get("function_name")),
        labels=labels,
        num_labels=num_labels,
        sample=sample_ref(sample) if sample else None,
        sample_id=_int(entry.get("sample_id")),
        family_id=_int(entry.get("family_id")),
        offset=_hex(entry.get("offset")),
        architecture=clean(entry.get("architecture"), 40),
        num_blocks=_int(entry.get("num_blocks")),
        num_instructions=_int(entry.get("num_instructions")),
        binweight=entry.get("binweight") if isinstance(entry.get("binweight"), (int, float)) else None,
        # 0 is a function without a pichash
        pichash=f"{pichash & _UINT64:016x}" if pichash else None,
    )


def search_hit(kind: str, entry: Mapping[str, Any]) -> SearchHit:
    if kind == "families":
        return SearchHit(
            id=int(entry["family_id"]),
            name=clean(entry.get("family_name")),
            family_id=_int(entry.get("family_id")),
            family=clean(entry.get("family_name")),
            num_samples=_int(entry.get("num_samples")),
            num_functions=_int(entry.get("num_functions")),
        )
    if kind == "samples":
        fields = _sample_fields(entry)
        return SearchHit(
            id=fields["sample_id"],
            name=fields["filename"],
            family_id=fields["family_id"],
            family=fields["family"],
            sample_id=fields["sample_id"],
            version=fields["version"],
            sha256=fields["sha256"],
            is_library=fields["is_library"],
            num_functions=_num_functions(entry),
        )
    return SearchHit(
        id=int(entry["function_id"]),
        name=clean(entry.get("function_name")),
        family_id=_int(entry.get("family_id")),
        sample_id=_int(entry.get("sample_id")),
        offset=_hex(entry.get("offset")),
        num_instructions=_int(entry.get("num_instructions")),
        num_labels=len(entry.get("function_labels") or []),
    )


def job_status(job: Any) -> JobStatus:
    """The state of a client Job, by the rule McritClient.awaitResult waits on: a result means finished."""
    if job.result is not None:
        return "finished"
    if job.is_terminated:
        return "terminated"
    if job.is_failed:
        return "failed"
    return "running" if job.started_at is not None else "queued"


def _job_arguments(job: Any) -> List[str]:
    params = job.payload.get("params") if isinstance(job.payload, dict) else None
    if isinstance(params, str):
        try:
            params = json.loads(params)
        except ValueError:
            params = None
    if not isinstance(params, dict):
        return []
    positions = sorted((int(key) for key in params if str(key).isdigit()))[:MAX_LIST]
    return [clean(json.dumps(params[str(position)]), 80) or "" for position in positions]


def job_out(job: Any) -> JobOut:
    status = job_status(job)
    progress = job.progress if isinstance(job.progress, (int, float)) else 0
    return JobOut(
        job_id=str(job.job_id),
        status=status,
        progress=1.0 if status == "finished" else max(0.0, min(1.0, float(progress))),
        method=clean(job.method, 64),
        arguments=_job_arguments(job),
        created_at=_date(job.created_at),
        started_at=_date(job.started_at),
        finished_at=_date(job.finished_at),
        has_result=job.result is not None,
        last_error=clean(job.last_error, 300),
    )


def _sample_score(entry: Mapping[str, Any]) -> SampleScore:
    matched = entry.get("matched") or {}
    percent = matched.get("percent") or {}
    functions = matched.get("functions") or {}
    return SampleScore(
        **_sample_fields(entry),
        score=round(float(percent.get("nonlib_score_weighted", 0.0)), 3),
        score_with_library=round(float(percent.get("score_weighted", 0.0)), 3),
        matched_functions=int(functions.get("combined", 0)),
        matched_by_minhash=_int(functions.get("minhashes")),
        matched_by_pichash=_int(functions.get("pichashes")),
        matched_as_library=_int(functions.get("library")),
        num_functions=_int(entry.get("num_functions")),
    )


def rank_samples(samples: Iterable[Mapping[str, Any]]) -> List[SampleScore]:
    scores = [_sample_score(entry) for entry in samples]
    scores.sort(key=lambda score: (-score.score, -score.score_with_library, -score.matched_functions, score.sample_id))
    return scores


def rank_families(scores: List[SampleScore]) -> List[FamilyScore]:
    """One entry per family from samples ranked best first: the first sample seen is the family's best."""
    families: Dict[Any, FamilyScore] = {}
    for score in scores:
        key = score.family_id if score.family_id is not None else score.family
        family = families.get(key)
        if family is None:
            families[key] = FamilyScore(family_id=score.family_id, family=score.family, score=score.score, best_sample_id=score.sample_id, num_samples_matched=1)
        else:
            family.num_samples_matched += 1
    return list(families.values())


def match_summary(job_id: str, method: Optional[str], finished_at: Any, report: Mapping[str, Any], limit: int) -> MatchSummaryOut:
    info = report.get("info") or {}
    scores = rank_samples((report.get("matches") or {}).get("samples") or [])
    families = rank_families(scores)
    reference = info.get("sample")
    return MatchSummaryOut(
        job_id=job_id,
        kind=MATCH_KINDS[method or ""],
        finished_at=_date(finished_at),
        reference=sample_ref(reference) if isinstance(reference, dict) and "sample_id" in reference else None,
        num_samples_matched=len(scores),
        num_families_matched=len(families),
        top_families=families[:limit],
        top_samples=scores[:limit],
        truncated=len(scores) > limit or len(families) > limit,
    )


def function_matches(report: Mapping[str, Any]) -> List[Tuple[int, int, int, float, int]]:
    """(family_id, sample_id, function_id, score, flags) of every match in a function query report, best first."""
    tuples = []
    for entry in (report.get("matches") or {}).get("functions") or []:
        for match in entry.get("matches") or []:
            family_id, sample_id, function_id, score, flags = (list(match) + [0] * 5)[:5]
            tuples.append((int(family_id), int(sample_id), int(function_id), float(score or 0), int(flags)))
    # an exact pichash match first, then by score
    tuples.sort(key=lambda match: (-(1 if match[4] & IS_PICHASH_FLAG else 0), -match[3], match[2]))
    return tuples


def similar_function(match: Tuple[int, int, int, float, int], name: Any, sample: Optional[Mapping[str, Any]]) -> SimilarFunction:
    family_id, sample_id, function_id, score, flags = match
    return SimilarFunction(
        function_id=function_id,
        name=clean(name),
        score=round(score, 3),
        pichash_match=bool(flags & IS_PICHASH_FLAG),
        is_library=bool(flags & IS_LIBRARY_FLAG),
        sample=sample_ref(sample) if sample else SampleRef(sample_id=sample_id, family_id=family_id),
    )
