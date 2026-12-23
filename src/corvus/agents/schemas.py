"""Strict structured output contracts of the six LLM agent roles (docs/analysis.md §5)."""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..deps_fetcher import DependencyJarRequest
from ..discovery import DiscoveryRules
from ..goals import AuthBypassPrimitive, EntryAuthVerdict, RoutingSemantics
from ..models import ChallengeVerdict, EvidenceKind, Stance, UnitConclusion, UnitMode

_JSON_FENCE_RE = re.compile(r"```(?:json|JSON)?\s*\n(.*?)\n\s*```", re.S)


class _Out(BaseModel):
    model_config = ConfigDict(extra="forbid", use_enum_values=True, populate_by_name=True)


class EvidenceItem(_Out):
    key: str
    kind: EvidenceKind = Field(
        description="code/config 需要 path+start_line+end_line+quote；tool 必须填写 corvus-mcp 返回的真实 tool_call_id"
    )
    path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    quote: str = ""
    role: str = ""
    observation: str = ""
    tool_call_id: str | None = Field(
        default=None,
        description="kind='tool' 时必填：corvus-mcp 工具调用返回的真实 tool_call_id（不可留空或自造）",
    )
    item: str | None = None


class StepAnswer(_Out):
    answer: str
    evidence: list[str] = Field(default_factory=list, description="本输出 evidence 数组中对应条目的 key 列表")
    summaries: list[str] = Field(
        default_factory=list,
        description="只能填写提示词中已提供的方法摘要 ID（如 'S-001'）；若无可用摘要必须为空数组 []，禁止填文字总结或自造 ID",
    )
    conventions: list[str] = Field(default_factory=list, description="已确认的项目约定键名列表，无则 []")
    shared_facts: list[str] = Field(default_factory=list, description="提示词中已提供的共享事实 ID 列表，无则 []")
    searched: list[str] = Field(
        default_factory=list,
        description="否定性检索的真实 tool_call_id 列表（来自本轮 corvus-mcp 返回值，例如 q.filters/fs.grep）",
    )
    gap: str | None = Field(default=None, description="本输出 gaps 数组中对应缺口的 key，无缺口时为 null")


class TaintFlow(_Out):
    from_: str = Field(alias="from")
    to: str
    transform: str = ""
    sanitized: bool
    evidence: list[str] = Field(default_factory=list)


class HypothesisOut(_Out):
    chain: list[str]
    sink: str
    missing_control: str
    claim: str
    stances: dict[str, Stance] = Field(default_factory=dict)   # evidence key or summary id -> stance
    confidence: Literal["low", "medium", "high"] = "medium"


class SharedFactOut(_Out):
    scope: str
    kind: str
    fact: dict[str, Any] = Field(default_factory=dict)
    evidence: list[str] = Field(default_factory=list)


class SummaryDispute(_Out):
    summary: str
    reason: str
    evidence: list[str] = Field(default_factory=list)


class GapOut(_Out):
    key: str | None = None
    step: str | None = None
    type: str
    need: str


class FollowupRequest(_Out):
    type: str
    target_symbol: str
    question: str
    step: str | None = None


class ConventionCandidate(_Out):
    key: str
    value: str
    evidence: list[str] = Field(default_factory=list)
    confidence: Literal["low", "medium", "high"] = "medium"


class ExtraTarget(_Out):
    symbol: str
    kind: UnitMode
    reason: str = ""
    skill_id: str | None = None
    path: str | None = None
    line: int | None = None


# ------------------------------------------------------------ role outputs

class ReconOutput(_Out):
    conventions: list[ConventionCandidate] = Field(default_factory=list)
    active_references: dict[str, list[str]] = Field(default_factory=dict)   # skill_id -> references/*.md
    extra_targets: list[ExtraTarget] = Field(default_factory=list)
    discovery_rules: DiscoveryRules = Field(default_factory=DiscoveryRules)
    missing_dependency_jars: list[DependencyJarRequest] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)


class ReconAuditOutput(_Out):
    extra_targets: list[ExtraTarget] = Field(default_factory=list)
    extra_rules: DiscoveryRules = Field(default_factory=DiscoveryRules)
    missing_dependency_jars: list[DependencyJarRequest] = Field(default_factory=list)
    coverage_notes: list[str] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)


class AuthSurfaceOutput(_Out):
    routing_semantics: RoutingSemantics = Field(default_factory=RoutingSemantics)
    bypass_primitives: list[AuthBypassPrimitive] = Field(default_factory=list)
    entry_verdicts: list[EntryAuthVerdict] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique_evidence_keys(self) -> "AuthSurfaceOutput":
        keys = [e.key for e in self.evidence]
        if len(keys) != len(set(keys)):
            raise ValueError(f"duplicate evidence keys: {keys}")
        return self


class RankOutput(_Out):
    score: int = Field(ge=0, le=3)
    reason: str


class SummarizeOutput(_Out):
    facts: dict[str, Any]
    taint_flows: list[TaintFlow] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    uses: list[str] = Field(default_factory=list)


class AnalyzeOutput(_Out):
    steps: dict[str, StepAnswer] = Field(default_factory=dict)
    conclusion: UnitConclusion
    evidence: list[EvidenceItem] = Field(default_factory=list)
    hypotheses: list[HypothesisOut] = Field(default_factory=list)
    shared_facts: list[SharedFactOut] = Field(default_factory=list)
    summary_disputes: list[SummaryDispute] = Field(default_factory=list)
    gaps: list[GapOut] = Field(default_factory=list)
    followups: list[FollowupRequest] = Field(default_factory=list)

    @model_validator(mode="after")
    def _conclusion_matches_hypotheses(self) -> "AnalyzeOutput":
        if self.conclusion == UnitConclusion.verified_safe and self.hypotheses:
            raise ValueError("conclusion 'verified_safe' must not carry hypotheses")
        if self.conclusion == UnitConclusion.has_hypothesis and not self.hypotheses:
            raise ValueError("conclusion 'has_hypothesis' requires at least one hypothesis")
        keys = [e.key for e in self.evidence]
        if len(keys) != len(set(keys)):
            raise ValueError(f"duplicate evidence keys: {keys}")
        return self


class FollowupOutput(_Out):
    steps: dict[str, StepAnswer] = Field(default_factory=dict)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    hypotheses: list[HypothesisOut] = Field(default_factory=list)
    gaps: list[GapOut] = Field(default_factory=list)
    followups: list[FollowupRequest] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique_evidence_keys(self) -> "FollowupOutput":
        keys = [e.key for e in self.evidence]
        if len(keys) != len(set(keys)):
            raise ValueError(f"duplicate evidence keys: {keys}")
        return self


class ChallengeOutput(_Out):
    verdict: ChallengeVerdict = Field(
        description="refuted（找到可校验源码/配置反证推翻假设）| not_found（独立检索后未发现有效反证）| undetermined（材料不足无法判断）"
    )
    counter_claim: str = Field(description="一句简洁明确的盲审结论与反证/检索依据说明")
    evidence: list[EvidenceItem] = Field(
        default_factory=list,
        description="verdict='refuted' 时必填：能够推翻假设的真实源码/配置/工具反证列表",
    )
    searched: list[str] = Field(
        default_factory=list,
        description="verdict='not_found' 时必填：本轮独立调用 corvus-mcp 返回的真实 tool_call_id 列表",
    )

    @model_validator(mode="after")
    def _verdict_backed(self) -> "ChallengeOutput":
        if self.verdict == ChallengeVerdict.refuted and not self.evidence:
            raise ValueError("verdict 'refuted' requires counter-evidence")
        if self.verdict == ChallengeVerdict.not_found and not self.searched:
            raise ValueError("verdict 'not_found' requires the searched tool_call ids")
        return self


ROLE_SCHEMAS: dict[str, type[_Out]] = {
    "recon": ReconOutput,
    "recon_audit": ReconAuditOutput,
    "auth_recon": AuthSurfaceOutput,
    "rank": RankOutput,
    "summarize": SummarizeOutput,
    "analyze": AnalyzeOutput,
    "followup": FollowupOutput,
    "challenge": ChallengeOutput,
}


def parse_output(role: str, payload: dict) -> BaseModel:
    """Validate a decoded JSON payload against the role schema (pydantic ValidationError is a ValueError)."""
    return ROLE_SCHEMAS[role].model_validate(payload)


def parse_and_validate(role: str, raw: dict[str, Any] | str) -> BaseModel:
    """Decode (when `raw` is JSON or fenced text) and validate against `ROLE_SCHEMAS[role]`."""
    if isinstance(raw, dict):
        return parse_output(role, raw)
    if not isinstance(raw, str):
        raise ValueError(f"expected dict or JSON string for role {role!r}, got {type(raw).__name__}")
    candidates = [m.group(1) for m in _JSON_FENCE_RE.finditer(raw)] + [raw]
    decoder = json.JSONDecoder()
    for chunk in candidates:
        for idx, ch in enumerate(chunk):
            if ch != "{":
                continue
            try:
                obj, _ = decoder.raw_decode(chunk, idx)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                return parse_output(role, obj)
    raise ValueError(f"no JSON object found in agent output: {raw[:200]!r}")
