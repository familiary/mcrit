"""Turn MCRIT's answers into the compact models the MCP tools return. Pure functions, no I/O."""

from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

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
    UnmatchedFunction,
)

MATCH_METHODS = {"getMatchesForSample": "sample", "getMatchesForSampleVs": "vs"}
QUERY_METHODS = {"getMatchesForUnmappedBinary", "getMatchesForMappedBinary", "getMatchesForSmdaReport"}
_UINT64 = (1 << 64) - 1


def hex_or_none(value: Any) -> Optional[str]:
    return f"0x{value:x}" if isinstance(value, int) and value >= 0 else None


def hash_hex(value: Any) -> Optional[str]:
    """A 64-bit hash as MCRIT's query routes take it: 16 hex digits (stored signed, so masked first)."""
    return f"{value & _UINT64:016x}" if isinstance(value, int) else None


def sample_ref(entry: Mapping[str, Any]) -> SampleRef:
    return SampleRef(
        sample_id=int(entry.get("sample_id", -1)),
        family_id=entry.get("family_id"),
        family=entry.get("family"),
        version=entry.get("version") or None,
        filename=entry.get("filename") or None,
        sha256=entry.get("sha256"),
    )


def sample_out(entry: Mapping[str, Any]) -> SampleOut:
    statistics = entry.get("statistics") or {}
    base_addr = entry.get("base_addr")
    if isinstance(base_addr, int) and base_addr < 0:
        base_addr &= _UINT64
    return SampleOut(
        **sample_ref(entry).model_dump(),
        component=entry.get("component") or None,
        architecture=entry.get("architecture"),
        bitness=entry.get("bitness"),
        base_addr=hex_or_none(base_addr),
        binary_size=entry.get("binary_size"),
        is_library=entry.get("is_library"),
        num_functions=statistics.get("num_functions") if isinstance(statistics, dict) else None,
        smda_version=entry.get("smda_version"),
        timestamp=entry.get("timestamp"),
    )


def family_out(entry: Mapping[str, Any], max_samples: int) -> FamilyOut:
    samples = entry.get("samples") or {}
    listed = sorted(samples.values(), key=lambda sample: sample.get("sample_id", 0)) if isinstance(samples, dict) else []
    return FamilyOut(
        family_id=int(entry["family_id"]),
        family=entry.get("family_name"),
        num_samples=entry.get("num_samples"),
        num_library_samples=entry.get("num_library_samples"),
        num_functions=entry.get("num_functions"),
        actors=[str(actor) for actor in entry.get("actors") or []],
        samples=[sample_ref(sample) for sample in listed[:max_samples]],
        samples_truncated=len(listed) > max_samples,
    )


def labels_of(entry: Mapping[str, Any]) -> List[Label]:
    return [
        Label(label=str(label.get("function_label", "")), username=label.get("username"), timestamp=label.get("timestamp"))
        for label in entry.get("function_labels") or []
        if isinstance(label, dict)
    ]


def disassembly_of(xcfg: Mapping[str, Any], max_instructions: int) -> Tuple[List[str], bool]:
    """The instructions of a stored xcfg, block by block in address order, at most max_instructions of them."""
    lines: List[str] = []
    blocks = xcfg.get("blocks") or {}
    for _, instructions in sorted(blocks.items(), key=lambda item: int(item[0])):
        for instruction in instructions:
            if len(lines) >= max_instructions:
                return lines, True
            # [offset, bytes, mnemonic, operands]
            offset, _, mnemonic, operands = (list(instruction) + [None] * 4)[:4]
            lines.append(f"0x{int(offset):x}: {mnemonic} {operands or ''}".rstrip())
    return lines, False


def function_out(entry: Mapping[str, Any], sample: Optional[Mapping[str, Any]] = None, include_disassembly: bool = False, max_instructions: int = 200) -> FunctionOut:
    offset = entry.get("offset")
    if isinstance(offset, int) and offset < 0:
        offset &= _UINT64
    out = FunctionOut(
        function_id=int(entry["function_id"]),
        name=entry.get("function_name") or None,
        labels=labels_of(entry),
        sample_id=entry.get("sample_id"),
        family_id=entry.get("family_id"),
        sample=sample_ref(sample) if sample else None,
        offset=hex_or_none(offset),
        architecture=entry.get("architecture"),
        num_blocks=entry.get("num_blocks"),
        num_instructions=entry.get("num_instructions"),
        binweight=entry.get("binweight"),
        pichash=hash_hex(entry.get("pichash")),
        num_picblockhashes=len(entry.get("picblockhashes") or []),
    )
    if include_disassembly:
        xcfg = entry.get("xcfg")
        if isinstance(xcfg, dict):
            out.disassembly, out.disassembly_truncated = disassembly_of(xcfg, max_instructions)
        else:
            out.disassembly, out.disassembly_truncated = [], False
    return out


def search_hit(kind: str, entry: Mapping[str, Any]) -> SearchHit:
    if kind == "families":
        return SearchHit(
            id=int(entry["family_id"]),
            name=entry.get("family_name"),
            family_id=entry.get("family_id"),
            family=entry.get("family_name"),
            num_samples=entry.get("num_samples"),
            num_functions=entry.get("num_functions"),
        )
    if kind == "samples":
        statistics = entry.get("statistics") or {}
        return SearchHit(
            id=int(entry["sample_id"]),
            name=entry.get("filename") or None,
            family_id=entry.get("family_id"),
            family=entry.get("family"),
            sample_id=entry.get("sample_id"),
            version=entry.get("version") or None,
            filename=entry.get("filename") or None,
            sha256=entry.get("sha256"),
            architecture=entry.get("architecture"),
            is_library=entry.get("is_library"),
            num_functions=statistics.get("num_functions") if isinstance(statistics, dict) else None,
        )
    offset = entry.get("offset")
    if isinstance(offset, int) and offset < 0:
        offset &= _UINT64
    return SearchHit(
        id=int(entry["function_id"]),
        name=entry.get("function_name") or None,
        family_id=entry.get("family_id"),
        sample_id=entry.get("sample_id"),
        offset=hex_or_none(offset),
        num_instructions=entry.get("num_instructions"),
        num_labels=len(entry.get("function_labels") or []),
    )


def _plain(value: Any) -> Optional[str]:
    """A date as MongoDB extended JSON or a plain string, as a string."""
    if isinstance(value, dict):
        value = value.get("$date", value.get("$oid"))
    return None if value is None else str(value)


def job_status(entry: Mapping[str, Any]) -> JobStatus:
    if entry.get("result") is not None:
        return "finished"
    if entry.get("terminated"):
        return "terminated"
    if entry.get("attempts_left") == 0:
        return "failed"
    if entry.get("started_at") is not None:
        return "running"
    return "queued"


def job_out(entry: Mapping[str, Any]) -> JobOut:
    payload = entry.get("payload") or {}
    method = payload.get("method") if isinstance(payload, dict) else None
    params = payload.get("params") if isinstance(payload, dict) else None
    parameters = None
    if method:
        arguments = []
        if isinstance(params, dict):
            arguments = [str(params[key]) for key in sorted(params, key=lambda key: int(key) if str(key).isdigit() else 0) if str(key).isdigit()]
        parameters = f"{method}({', '.join(arguments)})"[:300]
    last_error = entry.get("last_error")
    progress = entry.get("progress") or 0
    return JobOut(
        job_id=_plain(entry.get("_id")) or "",
        status=job_status(entry),
        progress=1.0 if entry.get("result") is not None else max(0.0, min(1.0, float(progress))),
        method=method,
        parameters=parameters,
        created_at=_plain(entry.get("created_at")),
        started_at=_plain(entry.get("started_at")),
        finished_at=_plain(entry.get("finished_at")),
        result_id=_plain(entry.get("result")),
        last_error=str(last_error)[:500] if last_error else None,
    )


def job_kind(method: Optional[str]) -> str:
    if method in MATCH_METHODS:
        return MATCH_METHODS[method]
    if method in QUERY_METHODS:
        return "query"
    return method or "unknown"


def _sample_score(entry: Mapping[str, Any], detail: bool) -> SampleScore:
    matched = entry.get("matched") or {}
    percent = matched.get("percent") or {}
    functions = matched.get("functions") or {}
    score = SampleScore(
        **sample_ref(entry).model_dump(),
        score=round(float(percent.get("nonlib_score_weighted", 0.0)), 3),
        score_with_library=round(float(percent.get("score_weighted", 0.0)), 3),
        matched_functions=int(functions.get("combined", 0)),
        matched_by_minhash=functions.get("minhashes"),
        matched_by_pichash=functions.get("pichashes"),
        matched_as_library=functions.get("library"),
        num_functions=entry.get("num_functions"),
    )
    if detail:
        score.bytes = {key: round(float(value), 3) for key, value in (matched.get("bytes") or {}).items()}
        score.percent = {key: round(float(value), 3) for key, value in percent.items()}
    return score


def rank_samples(samples: Iterable[Mapping[str, Any]], detail: bool) -> List[SampleScore]:
    scores = [_sample_score(entry, detail) for entry in samples]
    scores.sort(key=lambda score: (-score.score, -score.score_with_library, -score.matched_functions, score.sample_id))
    return scores


def rank_families(scores: List[SampleScore]) -> List[FamilyScore]:
    families: Dict[Any, FamilyScore] = {}
    for score in scores:
        key = score.family_id if score.family_id is not None else score.family
        family = families.get(key)
        if family is None:
            families[key] = FamilyScore(family_id=score.family_id, family=score.family, score=score.score, best_sample_id=score.sample_id, num_samples_matched=1)
        else:
            family.num_samples_matched += 1
    return sorted(families.values(), key=lambda family: (-family.score, -family.num_samples_matched))


def match_summary(job_id: str, method: Optional[str], report: Mapping[str, Any], top_n: int, detail: bool) -> MatchSummaryOut:
    info = report.get("info") or {}
    matches = report.get("matches") or {}
    scores = rank_samples(matches.get("samples") or [], detail)
    aggregation = matches.get("aggregation") or {}
    stats = {kind: {key: float(value) for key, value in values.items() if isinstance(value, (int, float))} for kind, values in aggregation.items() if isinstance(values, dict)}
    job_info = info.get("job") or {}
    summary = MatchSummaryOut(
        job_id=job_id,
        kind=job_kind(method),
        reference=sample_ref(info["sample"]) if isinstance(info.get("sample"), dict) else None,
        other=sample_ref(report["other_sample_info"]) if isinstance(report.get("other_sample_info"), dict) else None,
        parameters=str(job_info.get("parameters"))[:300] if job_info.get("parameters") else None,
        method_stats=stats,
        num_samples_matched=len(scores),
        top_families=rank_families(scores)[:top_n],
        top_samples=scores[:top_n],
    )
    summary.truncated = len(scores) > top_n
    return summary


def matched_function_ids(report: Mapping[str, Any]) -> Set[int]:
    """The reference sample's functions that have a match in a (full, not compact) report."""
    return {abs(int(entry["fid"])) for entry in (report.get("matches") or {}).get("functions") or [] if entry.get("matches")}


def only_in_reference(functions: Iterable[Mapping[str, Any]], matched: Set[int], limit: int) -> Tuple[List[UnmatchedFunction], int]:
    unmatched = [entry for entry in functions if int(entry.get("function_id", -1)) not in matched]
    unmatched.sort(key=lambda entry: (-(entry.get("num_instructions") or 0), entry.get("function_id", 0)))
    listed = []
    for entry in unmatched[:limit]:
        offset = entry.get("offset")
        if isinstance(offset, int) and offset < 0:
            offset &= _UINT64
        listed.append(
            UnmatchedFunction(
                function_id=int(entry["function_id"]),
                name=entry.get("function_name") or None,
                offset=hex_or_none(offset),
                num_instructions=entry.get("num_instructions"),
            )
        )
    return listed, len(unmatched)


def function_matches(report: Mapping[str, Any]) -> List[Tuple[int, int, int, float, int]]:
    """(family_id, sample_id, function_id, score, flags) of every match in a function query report, best first."""
    tuples = []
    for entry in (report.get("matches") or {}).get("functions") or []:
        for match in entry.get("matches") or []:
            family_id, sample_id, function_id, score, flags = (list(match) + [0] * 5)[:5]
            tuples.append((int(family_id), int(sample_id), int(function_id), float(score), int(flags)))
    # an exact pichash match first, then by score
    tuples.sort(key=lambda match: (-(1 if match[4] & IS_PICHASH_FLAG else 0), -match[3], match[2]))
    return tuples


def is_library_match(flags: int) -> bool:
    return bool(flags & IS_LIBRARY_FLAG)


def is_pichash_match(flags: int) -> bool:
    return bool(flags & IS_PICHASH_FLAG)
