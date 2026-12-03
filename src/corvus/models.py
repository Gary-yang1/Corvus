"""Frozen core data models for corvus (aligned with docs/data-model.md).

All JSON-ish columns are modelled as native Python containers; `store.py`
serialises them to `*_json` TEXT columns.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class _Model(BaseModel):
    model_config = ConfigDict(use_enum_values=True, extra="forbid")


# ---------------------------------------------------------------- enums

class UnitMode(StrEnum):
    entry = "entry"
    sink = "sink"
    config = "config"


class RunStatus(StrEnum):
    initialized = "initialized"
    recon_pending = "recon_pending"
    ready = "ready"
    running = "running"
    review_pending = "review_pending"
    closed = "closed"


class UnitStatus(StrEnum):
    not_applicable = "not_applicable"
    inherited = "inherited"
    pending = "pending"
    in_progress = "in_progress"
    complete = "complete"
    partial = "partial"
    failed = "failed"
    skipped_budget = "skipped_budget"


class UnitConclusion(StrEnum):
    verified_safe = "verified_safe"
    has_hypothesis = "has_hypothesis"
    incomplete = "incomplete"


class TaskType(StrEnum):
    tool_prepare = "tool_prepare"
    env_attach = "env_attach"
    recon = "recon"
    rank = "rank"
    summarize = "summarize"
    analyze = "analyze"
    followup = "followup"
    challenge = "challenge"
    verify = "verify"


class TaskStatus(StrEnum):
    pending = "pending"
    running = "running"
    succeeded = "succeeded"
    failed = "failed"
    blocked = "blocked"
    cancelled = "cancelled"


class EvidenceKind(StrEnum):
    code = "code"
    config = "config"
    tool = "tool"
    runtime = "runtime"


class Stance(StrEnum):
    support = "support"
    refute = "refute"
    context = "context"


class HypStatus(StrEnum):
    draft = "draft"
    pending_challenge = "pending_challenge"
    pending_verify = "pending_verify"
    pending_review = "pending_review"
    confirmed = "confirmed"
    dismissed = "dismissed"
    inconclusive = "inconclusive"
    stale = "stale"


class ReviewVerdict(StrEnum):
    confirmed = "confirmed"
    dismissed = "dismissed"
    inconclusive = "inconclusive"


class ChallengeVerdict(StrEnum):
    refuted = "refuted"
    not_found = "not_found"
    undetermined = "undetermined"


class SummaryControlStatus(StrEnum):
    applied = "applied"
    absent = "absent"
    delegated = "delegated"
    unknown = "unknown"


# ---------------------------------------------------------------- symbol ids

def java_symbol_id(fqcn: str, method: str | None = None, params: list[str] | tuple[str, ...] = ()) -> str:
    if method is None:
        return f"java:{fqcn}"
    return f"java:{fqcn}#{method}({','.join(params)})"


def mybatis_symbol_id(namespace: str, stmt_id: str) -> str:
    return f"mybatis:{namespace}.{stmt_id}"


def table_symbol_id(table: str) -> str:
    return f"table:{table}"


def dep_symbol_id(group_id: str, artifact_id: str, version: str) -> str:
    return f"dep:{group_id}:{artifact_id}:{version}"


def config_symbol_id(rel_path: str, key_or_line: str | int) -> str:
    return f"config:{rel_path}#{key_or_line}"


def gap_symbol_id(symbol_or_interface: str) -> str:
    return f"gap:{symbol_or_interface}"


# ---------------------------------------------------------------- skill spec

class GraphColumn(_Model):
    title: str
    sub: str = ""


class RequiredStep(_Model):
    id: str
    title: str
    ask: str = ""                      # T02 contract supplement: the step's question (docs/check-spec.md §2.1)
    accepts: list[str] = Field(default_factory=list)


class PrefilterRule(_Model):
    model_config = ConfigDict(extra="allow")
    mode: str = ""
    entry_annotations: list[str] = Field(default_factory=list)
    sink_patterns: list[str] = Field(default_factory=list)
    config_patterns: list[str] = Field(default_factory=list)
    fallback_patterns: list[str] = Field(default_factory=list)


class ReferenceDoc(_Model):
    path: str
    title: str = ""
    sha256: str
    content: str


class SkillSpec(_Model):
    id: str
    version: str
    title: str
    severity_default: str = "medium"
    tier: str | None = None
    tags: list[str] = Field(default_factory=list)
    unit_mode: UnitMode
    skill_path: str
    sha256: str
    raw_markdown: str
    graph_columns: list[GraphColumn] = Field(default_factory=list)
    requires_conventions: list[str] = Field(default_factory=list)
    optional_conventions: list[str] = Field(default_factory=list)
    prefilter: PrefilterRule = Field(default_factory=PrefilterRule)
    required_steps: list[RequiredStep] = Field(default_factory=list)
    confirm_when: str = ""
    dismiss_when: str = ""
    summary_schema: dict[str, Any] = Field(default_factory=dict)
    incremental_global_sensitive: list[str] = Field(default_factory=list)
    cost_defaults: dict[str, dict[str, int]] = Field(default_factory=dict)
    max_followup_depth: int = 2
    sections: dict[str, str] = Field(default_factory=dict)
    references: dict[str, ReferenceDoc] = Field(default_factory=dict)


# ---------------------------------------------------------------- core records

class Project(_Model):
    id: str
    repo_identity: str
    created_at: str


class AuditRun(_Model):
    id: str
    project_id: str
    base_run_id: str | None = None
    commit_oid: str = ""
    manifest_sha256: str = ""
    skills_lock: dict[str, Any] = Field(default_factory=dict)
    tools_lock_sha256: str = ""
    agents: dict[str, Any] = Field(default_factory=dict)
    budget: dict[str, Any] = Field(default_factory=dict)
    status: RunStatus = RunStatus.initialized


class Artifact(_Model):
    id: str
    filename: str
    sha256: str
    role: Literal["app", "dependency"]
    in_scope: bool = True
    provenance: str = ""
    dependencies: list[dict[str, Any]] = Field(default_factory=list)
    consistency: dict[str, Any] = Field(default_factory=dict)


class SnapshotFile(_Model):
    path: str
    origin: str = "source"            # source | decompiled | runtime
    blob_oid_or_sha256: str
    artifact_id: str | None = None
    engine: str | None = None
    engine_version: str | None = None
    class_sha256: str | None = None
    in_scope: bool = True


class SymbolRecord(_Model):
    id: str
    kind: str                          # class | method | field | sql | table | dep | config
    path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    signature: str = ""


class EdgeRecord(_Model):
    src: str
    dst: str
    kind: str                          # call | impl | mapper | include | reads_table | ...
    resolved: bool = True


class TargetSymbol(_Model):
    id: str
    symbol_id: str
    target_kind: UnitMode
    protocol_or_category: str = ""
    path_or_pattern: str = ""
    source: str = "index"
    enabled: bool = True


class Convention(_Model):
    key: str
    value: str
    source: str = "recon"              # recon | user | inherited
    status: Literal["proposed", "confirmed", "rejected"] = "proposed"
    evidence_ids: list[str] = Field(default_factory=list)
    active_refs: list[str] = Field(default_factory=list)
    inherited_from: str | None = None


class AuditUnit(_Model):
    id: str
    unit_mode: UnitMode
    target_id: str
    skill_id: str
    applicable: bool = True
    prefilter: dict[str, Any] = Field(default_factory=dict)
    status: UnitStatus = UnitStatus.pending
    conclusion: UnitConclusion | None = None
    reason: str = ""
    dep_files: list[str] = Field(default_factory=list)
    inherited_from: str | None = None


class MethodSummary(_Model):
    id: str
    symbol_id: str
    skill_id: str
    facts: list[dict[str, Any]] = Field(default_factory=list)
    taint_flows: list[dict[str, Any]] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    validity_key: str = ""
    status: Literal["valid", "disputed", "superseded"] = "valid"
    producer_attempt: str | None = None
    inherited_from: str | None = None


class SummaryUse(_Model):
    summary_id: str
    unit_id: str | None = None
    hyp_id: str | None = None
    step_id: str | None = None


class SharedFact(_Model):
    id: str
    scope_symbol_or_path: str
    skill_id: str
    kind: str
    fact: dict[str, Any] = Field(default_factory=dict)
    evidence_ids: list[str] = Field(default_factory=list)
    producer_attempt: str | None = None
    status: Literal["valid", "disputed", "superseded"] = "valid"


class TaskRecord(_Model):
    id: str
    type: TaskType
    unit_id: str | None = None
    symbol_id: str | None = None
    parent_id: str | None = None
    depth: int = 0
    question: str = ""
    dedup_key: str
    status: TaskStatus = TaskStatus.pending
    attempts_left: int = 2


class AttemptRecord(_Model):
    task_id: str
    no: int
    agent_role: str
    model: str = ""
    lease_until: str | None = None
    status: str = "running"
    idem_key: str = ""
    receipt: str = ""
    tokens_in: int = 0
    tokens_out: int = 0
    cost: float = 0.0


class ToolCallRecord(_Model):
    id: str
    attempt_ref: str | None = None     # "<task_id>#<no>"; None for manual `corvus tool`
    tool: str
    version: str = ""
    op: str
    args_norm: str = ""
    result_sha256: str = ""
    cache_hit: bool = False
    duration_ms: int = 0
    env_id: str | None = None
    policy_decision: Literal["allow", "deny"] = "allow"
    policy_reason: str = ""


class EvidenceRecord(_Model):
    id: str
    kind: EvidenceKind
    path: str | None = None
    blob_oid: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    sha256: str | None = None
    quote: str = ""
    role: str = ""
    observation: str = ""
    tool_call_id: str | None = None
    exchange_id: str | None = None
    item: str | None = None
    producer: str = ""
    attempt_ref: str | None = None
    status: Literal["pending", "verified", "rejected"] = "pending"
    relocated: bool = False
    relevant: bool = False
    inherited_from: str | None = None


class HypothesisRecord(_Model):
    id: str
    unit_id: str
    path_key: str
    root_key: str
    claim: str
    missing_control: str = ""
    agent_confidence: float | None = None
    score: float = 0.0
    status: HypStatus = HypStatus.draft


class HypEvidenceLink(_Model):
    hyp_id: str
    evidence_id: str
    stance: Stance


class StepAnswerRecord(_Model):
    unit_id: str
    step_id: str
    answer: str
    evidence_ids: list[str] = Field(default_factory=list)
    summary_ids: list[str] = Field(default_factory=list)
    shared_fact_ids: list[str] = Field(default_factory=list)
    gap_id: str | None = None
    attempt_ref: str | None = None
    revoked: bool = False


class ChallengeRecord(_Model):
    id: str
    target_type: Literal["hypothesis", "summary"]
    target_id: str
    attempt_ref: str | None = None
    model: str = ""
    verdict: ChallengeVerdict
    counter_claim: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    searched_tool_calls: list[str] = Field(default_factory=list)


class VerificationRecord(_Model):
    id: str
    hyp_id: str
    attempt_ref: str | None = None
    env_id: str | None = None
    verdict: Literal["reproduced", "not_reproduced", "unverified"]
    evidence_ids: list[str] = Field(default_factory=list)


class ReviewRecord(_Model):
    id: int | None = None              # autoincrement; also the revision number
    hyp_id: str
    reviewer: str
    verdict: ReviewVerdict
    reason: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    prev_review_id: int | None = None
    inherited_from: str | None = None


class FindingRecord(_Model):
    id: str
    root_key: str
    skill_id: str
    severity: str
    title: str
    impact: str = ""
    remediation: str = ""
    first_seen_run: str


class GapRecord(_Model):
    id: str
    unit_id: str | None = None
    hyp_id: str | None = None
    step_id: str | None = None
    type: str                          # out_of_scope | missing_artifact | external_config | tool_unavailable | ...
    need: str = ""


class LeadRecord(_Model):
    id: str
    tool_call_id: str
    kind: str
    symbols: list[str] = Field(default_factory=list)
    unit_id: str | None = None


class ExploreEvent(_Model):
    id: int | None = None
    run_id: str
    seq: int
    stage: str
    event_type: str
    agent_role: str
    task_id: str | None = None
    attempt_no: int | None = None
    skill_id: str | None = None
    src_symbol: str | None = None
    dst_symbol: str | None = None
    state: str | None = None
    badge: str | None = None
    detail: dict[str, Any] = Field(default_factory=dict)
    created_at: str


class UsageStat(_Model):
    skill_id: str
    task_type: TaskType
    model: str
    tokens_p50: int
    tokens_p90: int
    samples: int
