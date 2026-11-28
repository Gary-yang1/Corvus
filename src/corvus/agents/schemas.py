"""Strict structured output contracts of the six LLM agent roles (docs/analysis.md §5)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..models import ChallengeVerdict, EvidenceKind, Stance, UnitConclusion, UnitMode


class _Out(BaseModel):
    model_config = ConfigDict(extra="forbid", use_enum_values=True, populate_by_name=True)


class EvidenceItem(_Out):
    key: str
    kind: EvidenceKind
    path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    quote: str = ""
    role: str = ""
    observation: str = ""
    tool_call_id: str | None = None
    item: str | None = None


class StepAnswer(_Out):
    answer: str
    evidence: list[str] = Field(default_factory=list)
    summaries: list[str] = Field(default_factory=list)
    conventions: list[str] = Field(default_factory=list)
    shared_facts: list[str] = Field(default_factory=list)
    searched: list[str] = Field(default_factory=list)     # tool_call ids (negative index proof)
    gap: str | None = None                                # key of an entry in `gaps`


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


class CandidateSummary(_Out):
    symbol: str
    facts: dict[str, Any] = Field(default_factory=dict)
    taint_flows: list[TaintFlow] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    uses: list[str] = Field(default_factory=list)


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


# ------------------------------------------------------------ role outputs

class ReconOutput(_Out):
    conventions: list[ConventionCandidate] = Field(default_factory=list)
    active_references: dict[str, list[str]] = Field(default_factory=dict)   # skill_id -> references/*.md
    extra_targets: list[ExtraTarget] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)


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
    candidate_summaries: list[CandidateSummary] = Field(default_factory=list)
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
    gaps: list[GapOut] = Field(default_factory=list)


class ChallengeOutput(_Out):
    verdict: ChallengeVerdict
    counter_claim: str
    evidence: list[EvidenceItem] = Field(default_factory=list)
    searched: list[str] = Field(default_factory=list)
    refutes_summary_facts: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _verdict_backed(self) -> "ChallengeOutput":
        if self.verdict == ChallengeVerdict.refuted and not self.evidence:
            raise ValueError("verdict 'refuted' requires counter-evidence")
        if self.verdict == ChallengeVerdict.not_found and not self.searched:
            raise ValueError("verdict 'not_found' requires the searched tool_call ids")
        return self


ROLE_SCHEMAS: dict[str, type[_Out]] = {
    "recon": ReconOutput,
    "rank": RankOutput,
    "summarize": SummarizeOutput,
    "analyze": AnalyzeOutput,
    "followup": FollowupOutput,
    "challenge": ChallengeOutput,
}


def parse_output(role: str, payload: dict) -> BaseModel:
    """Validate a decoded JSON payload against the role schema (pydantic ValidationError is a ValueError)."""
    return ROLE_SCHEMAS[role].model_validate(payload)
