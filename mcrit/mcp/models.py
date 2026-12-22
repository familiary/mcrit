"""The structured output of the MCP tools: each tool's outputSchema is generated from one of these models.

Every string that comes from the corpus (names, labels, filenames, family names, versions) is data
that an analysed binary or another user put there. It sits in a field of its own, shortened and
without control characters (summaries.clean), and is never part of a sentence this server writes.
"""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, model_serializer

JobStatus = Literal["queued", "running", "finished", "failed", "terminated"]


class Out(BaseModel):
    """Base of every result: a field without a value is left out instead of sent as null, to keep results small."""

    @model_serializer(mode="wrap")
    def _without_nulls(self, handler: Any) -> Dict[str, Any]:
        return {name: value for name, value in handler(self).items() if value is not None}


class StatusOut(Out):
    server_version: Optional[str] = Field(None, description="MCRIT version of the server")
    num_families: Optional[int] = None
    num_samples: Optional[int] = None
    num_functions: Optional[int] = None
    db_state: Optional[int] = Field(None, description="counter that changes whenever the corpus changes")
    storage_type: Optional[str] = None


class SampleRef(Out):
    sample_id: int
    family_id: Optional[int] = None
    family: Optional[str] = None
    version: Optional[str] = None
    filename: Optional[str] = None
    sha256: Optional[str] = None
    is_library: Optional[bool] = None


class SampleOut(SampleRef):
    component: Optional[str] = None
    architecture: Optional[str] = None
    bitness: Optional[int] = None
    base_addr: Optional[str] = Field(None, description="hex")
    binary_size: Optional[int] = None
    num_functions: Optional[int] = None
    timestamp: Optional[str] = None


class FamilyOut(Out):
    family_id: int
    family: Optional[str] = None
    num_samples: Optional[int] = Field(None, description="samples in the family, all of them counted")
    num_library_samples: Optional[int] = None
    num_functions: Optional[int] = None
    actors: List[str] = Field(default_factory=list)
    samples: List[SampleRef] = Field(default_factory=list, description="the samples with the lowest ids, at most max_samples of them")
    samples_truncated: bool = Field(False, description="true when the family has more samples than listed")


class Label(Out):
    label: str
    username: Optional[str] = None
    timestamp: Optional[str] = None


class FunctionOut(Out):
    function_id: int
    name: Optional[str] = None
    labels: List[Label] = Field(default_factory=list)
    num_labels: int = Field(0, description="labels on the function, all of them counted")
    sample: Optional[SampleRef] = Field(None, description="the sample the function is part of")
    sample_id: Optional[int] = None
    family_id: Optional[int] = None
    offset: Optional[str] = Field(None, description="hex")
    architecture: Optional[str] = None
    num_blocks: Optional[int] = None
    num_instructions: Optional[int] = None
    binweight: Optional[float] = Field(None, description="size of the function's code in bytes")
    pichash: Optional[str] = Field(None, description="position independent hash, 16 hex digits")


class SearchHit(Out):
    id: int = Field(description="family_id, sample_id or function_id, by the kind searched")
    name: Optional[str] = Field(None, description="family name, sample filename or function name")
    family_id: Optional[int] = None
    family: Optional[str] = None
    sample_id: Optional[int] = None
    version: Optional[str] = None
    sha256: Optional[str] = None
    is_library: Optional[bool] = None
    num_samples: Optional[int] = None
    num_functions: Optional[int] = None
    offset: Optional[str] = None
    num_instructions: Optional[int] = None
    num_labels: Optional[int] = None


class SearchOut(Out):
    kind: Literal["families", "samples", "functions"]
    hits: List[SearchHit] = Field(description="one page of results; MCRIT does not count the total")
    has_more: bool = Field(description="true when next_cursor leads to further hits")
    next_cursor: Optional[str] = Field(None, description="pass as cursor, with the same query and kind, for the next page")
    id_match: Optional[SearchHit] = Field(None, description="the entry whose id (or sha256) the query is, when it is one")


class SimilarFunction(Out):
    function_id: int
    name: Optional[str] = None
    score: float = Field(description="minhash similarity, 0 to 100")
    pichash_match: bool = Field(False, description="the position independent hashes are equal")
    is_library: bool = False
    sample: SampleRef


class SimilarFunctionsOut(Out):
    function_id: int
    name: Optional[str] = None
    num_matches: int = Field(description="similar functions found in total, before the limit")
    matches: List[SimilarFunction] = Field(description="best first: pichash matches, then by score")
    truncated: bool = Field(description="true when num_matches is more than the matches listed")


class JobOut(Out):
    job_id: str
    status: JobStatus
    progress: float = Field(description="0 to 1")
    method: Optional[str] = None
    arguments: List[str] = Field(default_factory=list, description="the job's positional arguments, for example a sample id")
    created_at: Optional[str] = None
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    has_result: bool = False
    last_error: Optional[str] = None


class SampleScore(SampleRef):
    score: float = Field(description="percent of the reference sample's code matched, weighted by score, library code left out")
    score_with_library: float = Field(description="the same with library code counted")
    matched_functions: int
    matched_by_minhash: Optional[int] = None
    matched_by_pichash: Optional[int] = None
    matched_as_library: Optional[int] = None
    num_functions: Optional[int] = None


class FamilyScore(Out):
    family_id: Optional[int] = None
    family: Optional[str] = None
    score: float = Field(description="the best sample score within the family")
    best_sample_id: int
    num_samples_matched: int


class MatchSummaryOut(Out):
    job_id: str
    kind: Literal["sample", "vs", "query"] = Field(description="sample against the corpus, sample against one other sample, or a submitted binary against the corpus")
    finished_at: Optional[str] = Field(None, description="when the job finished; the corpus may have changed since")
    reference: Optional[SampleRef] = Field(None, description="the sample that was matched")
    num_samples_matched: int = Field(description="samples with at least one matching function, all of them counted")
    num_families_matched: int = Field(description="families of those samples, all of them counted")
    top_families: List[FamilyScore] = Field(description="best first, at most limit")
    top_samples: List[SampleScore] = Field(description="best first, at most limit")
    truncated: bool = Field(description="true when there are more samples or families than listed")
