"""The structured output of the MCP tools: each tool's outputSchema is generated from one of these models.

Every string that comes from the corpus (names, labels, filenames, versions) is data an analyst or
a submitted binary put there; it sits in its own field and is never meant as an instruction.
"""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

JobStatus = Literal["queued", "running", "finished", "failed", "terminated"]


class Out(BaseModel):
    pass


class StatusOut(Out):
    server_version: Optional[str] = Field(None, description="MCRIT version of the backend")
    mcp_server: str = Field(description="name and version of this MCP server")
    num_samples: Optional[int] = None
    num_families: Optional[int] = None
    num_functions: Optional[int] = None
    db_state: Optional[int] = Field(None, description="counter that changes whenever the corpus changes")
    db_timestamp: Optional[str] = None
    storage_type: Optional[str] = None
    permissions: List[str] = Field(description="what this MCP server lets a client do: read, jobs, writes, admin, files")


class SampleRef(Out):
    sample_id: int
    family_id: Optional[int] = None
    family: Optional[str] = None
    version: Optional[str] = None
    filename: Optional[str] = None
    sha256: Optional[str] = None


class SampleOut(SampleRef):
    component: Optional[str] = None
    architecture: Optional[str] = None
    bitness: Optional[int] = None
    base_addr: Optional[str] = Field(None, description="hex")
    binary_size: Optional[int] = None
    is_library: Optional[bool] = None
    num_functions: Optional[int] = None
    smda_version: Optional[str] = None
    timestamp: Optional[str] = None


class FamilyOut(Out):
    family_id: int
    family: Optional[str] = None
    num_samples: Optional[int] = None
    num_library_samples: Optional[int] = None
    num_functions: Optional[int] = None
    actors: List[str] = Field(default_factory=list)
    samples: List[SampleRef] = Field(default_factory=list, description="the family's samples, at most max_samples of them")
    samples_truncated: bool = False


class Label(Out):
    label: str
    username: Optional[str] = None
    timestamp: Optional[str] = None


class FunctionOut(Out):
    function_id: int
    name: Optional[str] = None
    labels: List[Label] = Field(default_factory=list)
    sample_id: Optional[int] = None
    family_id: Optional[int] = None
    sample: Optional[SampleRef] = None
    offset: Optional[str] = Field(None, description="hex")
    architecture: Optional[str] = None
    num_blocks: Optional[int] = None
    num_instructions: Optional[int] = None
    binweight: Optional[float] = None
    pichash: Optional[str] = Field(None, description="16 hex digits; look it up with lookup_hash")
    num_picblockhashes: Optional[int] = None
    disassembly: Optional[List[str]] = Field(None, description="one instruction per line, in block order; only when include_disassembly")
    disassembly_truncated: Optional[bool] = None


class SearchHit(Out):
    id: int
    name: Optional[str] = None
    family_id: Optional[int] = None
    family: Optional[str] = None
    sample_id: Optional[int] = None
    version: Optional[str] = None
    filename: Optional[str] = None
    sha256: Optional[str] = None
    architecture: Optional[str] = None
    is_library: Optional[bool] = None
    num_samples: Optional[int] = None
    num_functions: Optional[int] = None
    offset: Optional[str] = None
    num_instructions: Optional[int] = None
    num_labels: Optional[int] = None


class SearchOut(Out):
    kind: Literal["samples", "families", "functions"]
    hits: List[SearchHit]
    next_cursor: Optional[str] = Field(None, description="pass as cursor, with the same query, for the next page")
    previous_cursor: Optional[str] = None
    id_match: Optional[SearchHit] = Field(None, description="the entry whose id the query is, when it is one")


class SimilarFunction(Out):
    function_id: int
    name: Optional[str] = None
    score: float = Field(description="minhash similarity 0-100; 100 for an exact pichash match")
    pichash_match: bool = False
    is_library: bool = False
    sample: SampleRef


class SimilarFunctionsOut(Out):
    function_id: int
    name: Optional[str] = None
    num_matches: int = Field(description="matches found in total, before the limit")
    matches: List[SimilarFunction]
    families: Dict[str, int] = Field(default_factory=dict, description="family name -> matches in that family, all matches counted")


class HashHit(Out):
    function_id: int
    name: Optional[str] = None
    offset: Optional[str] = Field(None, description="hex offset of the block, for a picblockhash")
    sample: SampleRef


class HashLookupOut(Out):
    hash_kind: Literal["pichash", "picblockhash"]
    hash: str
    num_families: int
    num_samples: int
    num_functions: int
    hits: List[HashHit]


class JobOut(Out):
    job_id: str
    status: JobStatus
    progress: float = Field(description="0 to 1")
    method: Optional[str] = None
    parameters: Optional[str] = None
    created_at: Optional[str] = None
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    result_id: Optional[str] = None
    last_error: Optional[str] = None


class SampleScore(SampleRef):
    score: float = Field(description="percent of the reference sample's code matched, weighted by score, library matches left out")
    score_with_library: float
    matched_functions: int
    matched_by_minhash: Optional[int] = None
    matched_by_pichash: Optional[int] = None
    matched_as_library: Optional[int] = None
    num_functions: Optional[int] = None
    bytes: Optional[Dict[str, float]] = None
    percent: Optional[Dict[str, float]] = None


class FamilyScore(Out):
    family_id: Optional[int] = None
    family: Optional[str] = None
    score: float = Field(description="the best sample score within the family")
    best_sample_id: int
    num_samples_matched: int


class UnmatchedFunction(Out):
    function_id: int
    name: Optional[str] = None
    offset: Optional[str] = None
    num_instructions: Optional[int] = None


class MatchSummaryOut(Out):
    job_id: str
    kind: str = Field(description="sample (against the corpus), vs (two samples), query (a binary), or the job's method")
    reference: Optional[SampleRef] = None
    other: Optional[SampleRef] = None
    parameters: Optional[str] = None
    method_stats: Dict[str, Dict[str, float]] = Field(default_factory=dict, description="minhash and pichash aggregation of the report")
    num_samples_matched: int = 0
    top_families: List[FamilyScore] = Field(default_factory=list)
    top_samples: List[SampleScore] = Field(default_factory=list)
    only_in_reference: Optional[List[UnmatchedFunction]] = Field(
        None, description="detail only, vs jobs: the reference sample's functions without a match in the other sample, largest first"
    )
    num_only_in_reference: Optional[int] = None
    result: Optional[Any] = Field(None, description="for a job that is not a matching job: its result, when it fits the size cap")
    truncated: bool = False


class JobTicketOut(JobOut):
    summary: Optional[MatchSummaryOut] = Field(None, description="the result summary, once the job finished within wait_seconds")
    next_step: str = ""


class OperationEntry(Out):
    operation_id: str
    method: str
    path: str
    tags: List[str]
    summary: str
    schedules_job: bool


class OperationsOut(Out):
    api_version: str
    operations: List[OperationEntry]
    tags: List[str]


class OperationDescription(Out):
    operation: Dict[str, Any]


class OperationResult(Out):
    operation_id: str
    http_status: int
    data: Any = None


class RenameOut(Out):
    function_id: int
    name: str
    message: Optional[Any] = None
