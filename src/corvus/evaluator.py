"""Benchmark evaluation engine (`corvus eval`) over the labelled `fixtures/` (docs/roadmap.md §1, §3).

Per fixture: freeze a read-only snapshot (``ground_truth.yaml`` is never part of it) → build the index →
seed the ground-truth conventions as confirmed → deterministic prefilter → optional hot-method
Summarize → one Analyze task per retained unit. Every agent output runs through the real evidence
validator and `derive_unit_status`; metrics are computed from the derived blackboard state only.

With ``adapter_name="mock"`` the Analyze/Summarize agents are an *oracle* scripted from the ground
truth (an ideal-agent baseline that exercises the whole pipeline: evidence anchors are quoted from
the snapshot and must verify). Prefilter recall is never oracle-driven. Real recall/false-positive
numbers require a real adapter (``claude`` / ``codex``).
"""

from __future__ import annotations

import hashlib
import json
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Literal

import yaml
from lxml import etree
from pydantic import BaseModel, ConfigDict, Field, model_validator
from tree_sitter import Language, Parser
import tree_sitter_java

from .agents import AgentAdapter, AgentRequest, MockAgentAdapter, build_analyze_prompt, build_summarize_prompt, \
    make_adapter, wrap_untrusted_code
from .agents.mock_adapter import _default_output
from .agents.schemas import AnalyzeOutput, EvidenceItem, SummarizeOutput
from .indexer.query import build_index
from .models import AttemptRecord, AuditRun, AuditUnit, Convention, EvidenceRecord, GapRecord, HypEvidenceLink, \
    HypothesisRecord, HypStatus, MethodSummary, Project, SkillSpec, StepAnswerRecord, SummaryUse, TaskRecord, \
    UnitConclusion, UnitStatus
from .planner import find_hot_methods
from .prefilter import generate_and_prefilter_units, unit_closure_symbols
from .scoring import compute_hypothesis_score, compute_path_key, compute_root_key
from .skills import discover_skills
from .snapshot import freeze_source_snapshot
from .store import BlackboardStore
from .validator import EvidenceInput, Rejection, derive_unit_status, verify_evidence

GROUND_TRUTH = "ground_truth.yaml"
MAX_ATTEMPTS = 3            # first attempt + at most 2 correction retries (docs/architecture.md §3)
MAX_EVIDENCE_LINES = 80
MAX_CONTEXT_SPAN = 200

# Gate thresholds (docs/roadmap.md §1, "进入 v1 的条件"); Gap blocking is a hard product contract.
GATES = {
    "prefilter_recall": (">=", 1.0),
    "vuln_recall": (">=", 0.8),
    "fp_per_vuln": ("<=", 2.0),
    "safe_zero_noise": (">=", 1.0),
    "gap_accuracy": (">=", 1.0),
}

_JAVA = Language(tree_sitter_java.language())


# ---------------------------------------------------------------- ground truth

class GroundTruthCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    title: str = ""
    skill: str | None = None
    entry: str
    sink: str | None = None
    expected_prefilter: Literal["keep", "exclude"]
    expected_conclusion: Literal["vulnerable", "verified_safe", "gap"]
    expected_root_group: str | None = None
    defect: str = ""
    gap_type: str = "out_of_scope"

    @model_validator(mode="after")
    def _consistent(self) -> "GroundTruthCase":
        if self.expected_conclusion == "vulnerable":
            if self.expected_prefilter != "keep":
                raise ValueError(f"{self.id}: a vulnerable case must be kept by the prefilter")
            if not self.expected_root_group:
                raise ValueError(f"{self.id}: vulnerable cases need expected_root_group")
        elif self.expected_root_group:
            raise ValueError(f"{self.id}: only vulnerable cases carry expected_root_group")
        if self.expected_conclusion == "gap" and self.expected_prefilter != "keep":
            raise ValueError(f"{self.id}: a gap case must be kept by the prefilter")
        return self


class GroundTruth(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fixture: str
    description: str = ""
    skills: list[str]
    conventions: dict[str, str] = Field(default_factory=dict)
    active_references: dict[str, list[str]] = Field(default_factory=dict)
    injection_markers: list[str] = Field(default_factory=list)
    cases: list[GroundTruthCase]

    @model_validator(mode="after")
    def _resolve_case_skills(self) -> "GroundTruth":
        ids = [c.id for c in self.cases]
        if len(ids) != len(set(ids)):
            raise ValueError(f"{self.fixture}: duplicate case ids")
        for case in self.cases:
            if case.skill is None:
                if len(self.skills) != 1:
                    raise ValueError(f"{case.id}: case.skill is required in a multi-skill fixture")
                case.skill = self.skills[0]
            if case.skill not in self.skills:
                raise ValueError(f"{case.id}: skill '{case.skill}' not declared in fixture skills")
        return self


def load_ground_truth(fixture_dir: Path) -> GroundTruth:
    gt = GroundTruth.model_validate(yaml.safe_load((Path(fixture_dir) / GROUND_TRUTH).read_text(encoding="utf-8")))
    if gt.fixture != Path(fixture_dir).name:
        raise ValueError(f"ground truth fixture name '{gt.fixture}' != directory '{Path(fixture_dir).name}'")
    return gt


def discover_fixtures(fixtures_root: Path) -> list[Path]:
    return sorted(p for p in Path(fixtures_root).iterdir() if (p / GROUND_TRUTH).is_file())


def validate_fixture_sources(fixture_dir: Path) -> list[str]:
    """Syntax problems in the fixture's Java (tree-sitter) and XML/POM (lxml) files; empty = clean."""
    problems: list[str] = []
    parser = Parser(_JAVA)
    root = Path(fixture_dir)
    for path in sorted(root.rglob("*.java")):
        tree = parser.parse(path.read_bytes())
        if tree.root_node.has_error:
            problems.append(f"{path.relative_to(root)}: Java syntax error")
    for path in sorted(root.rglob("*.xml")):
        try:
            etree.parse(str(path), etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False))
        except etree.XMLSyntaxError as e:
            problems.append(f"{path.relative_to(root)}: XML syntax error: {e}")
    if not (root / "pom.xml").is_file():
        problems.append("pom.xml missing")
    return problems


# ---------------------------------------------------------------- report models

class CaseResult(BaseModel):
    fixture: str
    case_id: str
    skill: str
    title: str = ""
    expected_prefilter: str
    expected_conclusion: str
    expected_root_group: str | None = None
    unit_id: str | None = None
    actual_prefilter: Literal["keep", "exclude", "missing"] = "missing"
    unit_status: str | None = None
    conclusion: str | None = None
    hypotheses: int = 0
    root_keys: list[str] = Field(default_factory=list)
    max_score: float = 0.0

    @property
    def prefilter_ok(self) -> bool:
        return self.actual_prefilter == self.expected_prefilter

    @property
    def detected(self) -> bool:
        return self.unit_status == UnitStatus.complete and self.conclusion == UnitConclusion.has_hypothesis

    @property
    def outcome_ok(self) -> bool:
        if self.expected_conclusion == "vulnerable":
            return self.detected
        if self.expected_conclusion == "gap":
            return self.unit_status == UnitStatus.partial
        return self.hypotheses == 0 and (self.actual_prefilter == "exclude"
                                         or self.conclusion == UnitConclusion.verified_safe)


class Metrics(BaseModel):
    cases: int = 0
    keep_cases: int = 0
    exclude_cases: int = 0
    vulnerable_cases: int = 0
    safe_cases: int = 0
    gap_cases: int = 0
    prefilter_recall: float = 1.0
    prefilter_exclusion_accuracy: float = 1.0
    vuln_recall: float = 1.0
    false_positives: int = 0
    fp_per_vuln: float = 0.0
    safe_zero_noise: float = 1.0
    safe_verified: float = 1.0
    gap_accuracy: float = 1.0
    root_group_accuracy: float = 1.0
    tokens_in: int = 0
    tokens_out: int = 0

    @property
    def tokens_total(self) -> int:
        return self.tokens_in + self.tokens_out


class FixtureResult(BaseModel):
    fixture: str
    skills: list[str]
    units_total: int = 0
    units_retained: int = 0
    unmatched_units: list[str] = Field(default_factory=list)
    summaries: int = 0
    rejected_attempts: int = 0
    tokens_by_role: dict[str, int] = Field(default_factory=dict)
    cases: list[CaseResult] = Field(default_factory=list)
    false_positive_hyps: dict[str, list[str]] = Field(default_factory=dict)   # skill -> hypothesis ids


class GateResult(BaseModel):
    metric: str
    op: str
    threshold: float
    value: float
    passed: bool


class EvalReport(BaseModel):
    adapter: str
    skill_filter: str
    no_summaries: bool
    oracle: bool
    fixtures: list[FixtureResult] = Field(default_factory=list)
    overall: Metrics = Field(default_factory=Metrics)
    by_skill: dict[str, Metrics] = Field(default_factory=dict)
    tokens_by_role: dict[str, int] = Field(default_factory=dict)
    gates: list[GateResult] = Field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(g.passed for g in self.gates)

    @property
    def cases(self) -> list[CaseResult]:
        return [c for f in self.fixtures for c in f.cases]


# ---------------------------------------------------------------- unit ↔ case matching

def _sink_candidates(unit: AuditUnit) -> list[str]:
    p = unit.prefilter
    return [*p.get("sinks", []), p.get("sink_caller") or "", p.get("sink_symbol") or "", *p.get("chain", [])]


def _case_matches(case: GroundTruthCase, unit: AuditUnit) -> bool:
    if unit.skill_id != case.skill or case.entry not in str(unit.prefilter.get("entry_symbol", "")):
        return False
    return case.sink is None or any(case.sink in s for s in _sink_candidates(unit) if s)


def match_cases(gt: GroundTruth, units: list[AuditUnit]) -> dict[str, AuditUnit | None]:
    """case id -> the single unit it labels (None if the prefilter produced no such unit)."""
    matched: dict[str, AuditUnit | None] = {}
    for case in gt.cases:
        hits = [u for u in units if _case_matches(case, u)]
        if len(hits) > 1:
            raise ValueError(f"{case.id}: ambiguous ground truth, matches {len(hits)} units "
                             f"({', '.join(u.id for u in hits)})")
        matched[case.id] = hits[0] if hits else None
    return matched


# ---------------------------------------------------------------- snapshot helpers

def _snapshot_lines(src: Path, rel: str) -> list[str]:
    return (src / rel).read_text(encoding="utf-8").splitlines()


def _span_text(src: Path, rel: str, start: int, end: int, numbered: bool = False) -> str:
    lines = _snapshot_lines(src, rel)[start - 1:end]
    if not numbered:
        return "\n".join(lines)
    return "\n".join(f"{n:>5}| {line}" for n, line in zip(range(start, end + 1), lines))


def _short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:10]


def _code_context(store: BlackboardStore, src: Path, symbol_ids: list[str], skip: set[str]) -> str:
    """Numbered snapshot source of the unit's closure (symbols covered by a valid summary are skipped)."""
    blocks = []
    for sid in symbol_ids:
        sym = store.get_symbol(sid)
        if sid in skip or sym is None or not sym.path or not sym.start_line or not sym.end_line:
            continue
        if sym.end_line - sym.start_line + 1 > MAX_CONTEXT_SPAN:
            continue
        blocks.append(f"// {sid}  ({sym.path}:{sym.start_line}-{sym.end_line})\n"
                      + _span_text(src, sym.path, sym.start_line, sym.end_line, numbered=True))
    return "\n\n".join(blocks)


def _closure_order(store: BlackboardStore, unit: AuditUnit) -> list[str]:
    chain = [s for s in unit.prefilter.get("chain", []) if isinstance(s, str)]
    rest = sorted(unit_closure_symbols(store, unit) - set(chain))
    return [*chain, *rest]


# ---------------------------------------------------------------- mock oracle (ideal-agent baseline)

def _evidence_for(store: BlackboardStore, src: Path, symbol_ids: list[str]) -> list[dict[str, Any]]:
    out, seen = [], set()
    for sid in symbol_ids:
        sym = store.get_symbol(sid)
        if sym is None or not sym.path or not sym.start_line or not sym.end_line or sid in seen:
            continue
        if sym.end_line - sym.start_line + 1 > MAX_EVIDENCE_LINES:
            continue
        seen.add(sid)
        out.append({"key": f"e{len(out) + 1}", "kind": "code", "path": sym.path, "start_line": sym.start_line,
                    "end_line": sym.end_line, "quote": _span_text(src, sym.path, sym.start_line, sym.end_line),
                    "role": "path", "observation": f"snapshot source of {sid}"})
    return out


def _resolve_symbol(store: BlackboardStore, pattern: str | None, candidates: list[str]) -> str | None:
    if not pattern:
        return None
    for sid in candidates:
        if sid == pattern or pattern in sid:
            return sid
    return next((s.id for s in store.list_symbols() if s.id == pattern or pattern in s.id), None)


def _oracle_analyze(case: GroundTruthCase | None, unit: AuditUnit, skill: SkillSpec, store: BlackboardStore,
                    src: Path, summary_ids: list[str]) -> dict[str, Any] | None:
    if case is None:
        return None          # unlabelled unit: the mock default output (incomplete + gaps) applies
    chain = [s for s in unit.prefilter.get("chain", []) if isinstance(s, str)]
    sink = _resolve_symbol(store, case.sink, [*chain, *sorted(unit_closure_symbols(store, unit))]) or chain[-1]
    entry = str(unit.prefilter.get("entry_symbol"))
    evidence = _evidence_for(store, src, [entry, *chain, sink])
    keys = [e["key"] for e in evidence]
    steps, gaps, hypotheses = {}, [], []
    for i, step in enumerate(skill.required_steps):
        if case.expected_conclusion == "gap" and i == 0:
            gaps.append({"key": "g1", "step": step.id, "type": case.gap_type,
                         "need": f"implementation of {sink} is outside the audited snapshot"})
            steps[step.id] = {"answer": "implementation not available in snapshot", "gap": "g1"}
            continue
        steps[step.id] = {"answer": f"oracle answer for {step.id}", "evidence": keys, "summaries": summary_ids}
    if case.expected_conclusion == "vulnerable":
        hypotheses.append({"chain": chain, "sink": sink, "missing_control": case.defect or "missing control",
                           "claim": case.title or case.id, "stances": {k: "support" for k in keys},
                           "confidence": "high"})
    conclusion = {"vulnerable": "has_hypothesis", "verified_safe": "verified_safe", "gap": "incomplete"}
    return {"steps": steps, "conclusion": conclusion[case.expected_conclusion], "evidence": evidence,
            "hypotheses": hypotheses, "gaps": gaps}


def _oracle_summarize(store: BlackboardStore, src: Path, symbol_id: str) -> dict[str, Any]:
    return {"facts": {"summary_of": symbol_id, "control_status": "unknown"}, "taint_flows": [],
            "evidence": _evidence_for(store, src, [symbol_id]), "uses": []}


# ---------------------------------------------------------------- agent execution

def _run_agent(adapter: AgentAdapter, store: BlackboardStore, task: TaskRecord, role: str, prompt_fn: Callable,
               context: dict[str, Any], run_dir: Path, verify: Callable, oracle: Callable | None,
               stats: dict[str, Any]) -> tuple[Any, list[tuple[str, Any]], int]:
    """Run one task with up to MAX_ATTEMPTS validator-driven correction rounds.

    Returns (parsed output, [(key, VerifiedEvidence|Rejection)], attempt_no) of the last attempt.
    """
    store.enqueue_task(task)
    rejection, parsed, checked, no = None, None, [], 0
    for no in range(1, MAX_ATTEMPTS + 1):
        prompt = prompt_fn(rejection)
        if oracle is not None and isinstance(adapter, MockAgentAdapter):
            adapter.add(role, oracle)
        request = AgentRequest(role=role, system=prompt.system, user=prompt.user, run_dir=run_dir,
                               attempt_token=f"{task.id}#{no}", attempt_no=no, context=context)
        try:
            response = adapter.run(request)
        except ValueError as e:          # unparseable / schema-violating output (adapters validate on return)
            parsed, checked = None, []
            rejection = f"输出不符合 {role} 输出契约：{e}"
            tokens_in, tokens_out, cost = (len(prompt.system) + len(prompt.user)) // 4, 0, 0.0
        else:
            parsed, tokens_in, tokens_out, cost = response.parsed, response.tokens_in, response.tokens_out, response.cost
            checked = [(ev.key, verify(ev)) for ev in parsed.evidence]
            bad = [f"- 证据 {k}: {r.code}: {r.reason}" for k, r in checked if isinstance(r, Rejection)]
            rejection = "\n".join(bad) or None
        stats["tokens"][role] += tokens_in + tokens_out
        stats["tokens_in"] += tokens_in
        stats["tokens_out"] += tokens_out
        status = "rejected" if rejection else "verified"
        store.insert_attempt(AttemptRecord(task_id=task.id, no=no, agent_role=role, model=adapter.name, status=status,
                                           tokens_in=tokens_in, tokens_out=tokens_out, cost=cost))
        if rejection is None:
            break
        stats["rejected_attempts"] += 1
    store.update_task_status(task.id, "succeeded" if parsed is not None else "failed", attempts_left=MAX_ATTEMPTS - no)
    return parsed, checked, no


def _evidence_input(ev: EvidenceItem) -> EvidenceInput:
    return EvidenceInput(id=ev.key, kind=ev.kind, path=ev.path, start_line=ev.start_line, end_line=ev.end_line,
                         quote=ev.quote, role=ev.role, observation=ev.observation, tool_call_id=ev.tool_call_id,
                         item=ev.item)


def _store_evidence(store: BlackboardStore, prefix: str, attempt_ref: str, items: list[EvidenceItem],
                    checked: list[tuple[str, Any]]) -> dict[str, str]:
    """Persist verified (and rejected) evidence; returns key -> evidence id for verified items only."""
    ids: dict[str, str] = {}
    results = dict(checked)
    for ev in items:
        eid = f"E-{prefix}-{ev.key}"
        res = results[ev.key]
        if isinstance(res, Rejection):
            store.insert_evidence(EvidenceRecord(id=eid, kind=ev.kind, path=ev.path, start_line=ev.start_line,
                                                 end_line=ev.end_line, quote=ev.quote, role=ev.role,
                                                 observation=ev.observation, producer="eval",
                                                 attempt_ref=attempt_ref, status="rejected"))
            continue
        store.insert_evidence(res.to_evidence_record(eid, producer="eval", attempt_ref=attempt_ref))
        ids[ev.key] = eid
    return ids


def _summarize_hot_methods(store: BlackboardStore, run_id: str, src: Path, skills: list[SkillSpec],
                           refs: dict[str, list[str]], adapter: AgentAdapter, run_dir: Path, hot_threshold: int,
                           stats: dict[str, Any]) -> dict[str, dict[str, MethodSummary]]:
    by_skill: dict[str, dict[str, MethodSummary]] = defaultdict(dict)
    skill_map = {s.id: s for s in skills}
    for hot in find_hot_methods(store, skills, hot_threshold=hot_threshold):
        skill, sym = skill_map[hot.skill_id], store.get_symbol(hot.symbol_id)
        code = _span_text(src, sym.path, sym.start_line, sym.end_line, numbered=True)
        sid = f"S-{skill.id}-{_short(hot.symbol_id)}"
        task = TaskRecord(id=f"T-summarize-{sid}", type="summarize", symbol_id=hot.symbol_id,
                          dedup_key=f"summarize|{skill.id}|{hot.symbol_id}")
        parsed, checked, no = _run_agent(
            adapter, store, task, "summarize",
            lambda rej: build_summarize_prompt(skill, refs.get(skill.id, []),
                                               f"// {hot.symbol_id}  ({sym.path})\n{code}", []),
            {"symbol_id": hot.symbol_id, "skill_id": skill.id}, run_dir,
            lambda ev: verify_evidence(src, store, run_id, _evidence_input(ev)),
            (lambda req: _oracle_summarize(store, src, hot.symbol_id)), stats)
        if not isinstance(parsed, SummarizeOutput):
            continue
        ev_ids = _store_evidence(store, f"{sid}-{no}", f"{task.id}#{no}", parsed.evidence, checked)
        if not ev_ids:
            continue         # a summary without verified code evidence is never reusable
        summary = MethodSummary(id=sid, symbol_id=hot.symbol_id, skill_id=skill.id, facts=[parsed.facts],
                                taint_flows=[f.model_dump(by_alias=True) for f in parsed.taint_flows],
                                evidence_ids=list(ev_ids.values()), validity_key=_short(code),
                                producer_attempt=f"{task.id}#{no}")
        store.upsert_summary(summary)
        by_skill[skill.id][hot.symbol_id] = summary
    return by_skill


def _analyze_unit(store: BlackboardStore, run_id: str, src: Path, unit: AuditUnit, skill: SkillSpec,
                  refs: list[str], case: GroundTruthCase | None, summaries: dict[str, MethodSummary],
                  adapter: AgentAdapter, run_dir: Path, stats: dict[str, Any]) -> None:
    closure = _closure_order(store, unit)
    path_summaries = [s for sym, s in summaries.items() if sym in closure]
    code = _code_context(store, src, closure, skip={s.symbol_id for s in path_summaries})
    conventions = store.list_conventions()
    summary_ids = [s.id for s in path_summaries]

    def prompt_fn(rejection: str | None):
        prompt = build_analyze_prompt(skill, refs, unit, conventions, path_summaries, [], prev_rejection=rejection)
        if not code:
            return prompt
        return type(prompt)(prompt.system, prompt.user + "\n\n"
                            + wrap_untrusted_code("审计单元闭包源码（带快照行号）", code))

    task = TaskRecord(id=f"T-analyze-{unit.id}", type="analyze", unit_id=unit.id, dedup_key=f"analyze|{unit.id}")
    parsed, checked, no = _run_agent(
        adapter, store, task, "analyze", prompt_fn,
        {"unit_id": unit.id, "skill_id": skill.id, "step_ids": [s.id for s in skill.required_steps]}, run_dir,
        lambda ev: verify_evidence(src, store, run_id, _evidence_input(ev), unit_id=unit.id),
        (lambda req: _oracle_analyze(case, unit, skill, store, src, summary_ids) or _default_output(req)), stats)
    if isinstance(parsed, AnalyzeOutput):
        _apply_analyze(store, unit, skill, parsed, checked, f"{task.id}#{no}", no)
    for summary in path_summaries:
        store.add_summary_use(SummaryUse(summary_id=summary.id, unit_id=unit.id))
    derive_unit_status(store, run_id, unit.id, skill)


def _apply_analyze(store: BlackboardStore, unit: AuditUnit, skill: SkillSpec, out: AnalyzeOutput,
                   checked: list[tuple[str, Any]], attempt_ref: str, no: int) -> None:
    prefix = f"{unit.id}-{no}"
    ev_ids = _store_evidence(store, prefix, attempt_ref, out.evidence, checked)
    gap_ids: dict[str, str] = {}
    for i, gap in enumerate(out.gaps, 1):
        gid = f"G-{prefix}-{i}"
        store.insert_gap(GapRecord(id=gid, unit_id=unit.id, step_id=gap.step, type=gap.type, need=gap.need))
        gap_ids[gap.key or f"#{i}"] = gid
    known_steps = {s.id for s in skill.required_steps}
    for step_id, ans in out.steps.items():
        if step_id not in known_steps:
            continue
        store.upsert_step_answer(StepAnswerRecord(
            unit_id=unit.id, step_id=step_id, answer=ans.answer,
            evidence_ids=[ev_ids[k] for k in ans.evidence if k in ev_ids] + list(ans.searched),
            summary_ids=list(ans.summaries),
            shared_fact_ids=[f"convention:{k}" for k in ans.conventions] + list(ans.shared_facts),
            gap_id=gap_ids.get(ans.gap) if ans.gap else None, attempt_ref=attempt_ref))
    target = str(unit.prefilter.get("entry_symbol", unit.target_id))
    confidence = {"low": 0.3, "medium": 0.6, "high": 0.9}
    for i, h in enumerate(out.hypotheses, 1):
        hyp = HypothesisRecord(id=f"H-{prefix}-{i}", unit_id=unit.id,
                               path_key=compute_path_key(skill.id, target, h.chain, h.sink),
                               root_key=compute_root_key(skill.id, h.sink, h.missing_control),
                               claim=h.claim, missing_control=h.missing_control,
                               agent_confidence=confidence[h.confidence], status=HypStatus.pending_review)
        store.upsert_hypothesis(hyp)
        linked = []
        for key, stance in h.stances.items():
            if key in ev_ids:
                store.link_hyp_evidence(HypEvidenceLink(hyp_id=hyp.id, evidence_id=ev_ids[key], stance=stance))
                linked.append(ev_ids[key])
        evidences = store.list_evidence(linked) if linked else []
        store.update_hypothesis(hyp.id, score=compute_hypothesis_score(hyp, evidences, has_gap=bool(gap_ids)))


# ---------------------------------------------------------------- per-fixture pipeline

def _seed_store(store: BlackboardStore, fixture: str, run_id: str, manifest: str, gt: GroundTruth) -> None:
    store.init_schema()
    store.create_project(Project(id=f"eval-{fixture}", repo_identity=f"fixtures/{fixture}", created_at="eval"))
    store.create_run(AuditRun(id=run_id, project_id=f"eval-{fixture}", manifest_sha256=manifest))
    for key, value in gt.conventions.items():
        store.upsert_convention(Convention(key=key, value=value, source="user", status="confirmed",
                                           active_refs=[r for refs in gt.active_references.values() for r in refs]))


def evaluate_fixture(fixture_dir: Path, skills: dict[str, SkillSpec], work_dir: Path, adapter: AgentAdapter,
                     skill_ids: list[str], no_summaries: bool = False, hot_threshold: int = 2) -> FixtureResult:
    fixture_dir = Path(fixture_dir)
    gt = load_ground_truth(fixture_dir)
    run_skills = [skills[s] for s in gt.skills if s in skill_ids]
    run_dir = Path(work_dir) / gt.fixture
    src = run_dir / "src"
    manifest, _ = freeze_source_snapshot(fixture_dir, src, exclude=[GROUND_TRUTH])
    run_id = f"eval-{gt.fixture}"
    stats: dict[str, Any] = {"tokens": defaultdict(int), "tokens_in": 0, "tokens_out": 0, "rejected_attempts": 0}
    result = FixtureResult(fixture=gt.fixture, skills=[s.id for s in run_skills])

    with BlackboardStore(run_dir / "run.db") as store:
        _seed_store(store, gt.fixture, run_id, manifest, gt)
        build_index(store, run_id, src)
        units = generate_and_prefilter_units(store, run_id, run_skills)
        cases = [c for c in gt.cases if c.skill in result.skills]
        sub_gt = gt.model_copy(update={"cases": cases})
        matched = match_cases(sub_gt, units)
        case_of_unit = {u.id: c for c in cases if (u := matched[c.id]) is not None}

        summaries = {} if no_summaries else _summarize_hot_methods(
            store, run_id, src, run_skills, gt.active_references, adapter, run_dir, hot_threshold, stats)
        retained = [u for u in units if u.applicable and u.status != UnitStatus.not_applicable]
        for unit in retained:
            skill = skills[unit.skill_id]
            _analyze_unit(store, run_id, src, unit, skill, gt.active_references.get(skill.id, []),
                          case_of_unit.get(unit.id), summaries.get(skill.id, {}), adapter, run_dir, stats)

        result.units_total, result.units_retained = len(units), len(retained)
        result.unmatched_units = sorted(u.id for u in retained if u.id not in case_of_unit)
        result.summaries = sum(len(v) for v in summaries.values())
        result.rejected_attempts = stats["rejected_attempts"]
        result.tokens_by_role = dict(stats["tokens"])
        result.cases = [_case_result(store, gt.fixture, c, matched[c.id]) for c in cases]
        for unit in retained:
            case = case_of_unit.get(unit.id)
            if case is not None and case.expected_conclusion != "verified_safe":
                continue
            fps = [h.id for h in store.list_hypotheses(unit_id=unit.id) if h.status != HypStatus.stale]
            if fps:
                result.false_positive_hyps.setdefault(unit.skill_id, []).extend(fps)
    result.tokens_by_role["_in"], result.tokens_by_role["_out"] = stats["tokens_in"], stats["tokens_out"]
    return result


def _case_result(store: BlackboardStore, fixture: str, case: GroundTruthCase, unit: AuditUnit | None) -> CaseResult:
    res = CaseResult(fixture=fixture, case_id=case.id, skill=case.skill or "", title=case.title,
                     expected_prefilter=case.expected_prefilter, expected_conclusion=case.expected_conclusion,
                     expected_root_group=case.expected_root_group)
    if unit is None:
        return res
    unit = store.get_unit(unit.id)
    hyps = [h for h in store.list_hypotheses(unit_id=unit.id) if h.status != HypStatus.stale]
    res.unit_id = unit.id
    res.actual_prefilter = "keep" if unit.applicable and unit.status != UnitStatus.not_applicable else "exclude"
    res.unit_status, res.conclusion = unit.status, unit.conclusion
    res.hypotheses = len(hyps)
    res.root_keys = sorted({h.root_key for h in hyps})
    res.max_score = max((h.score for h in hyps), default=0.0)
    return res


# ---------------------------------------------------------------- metrics

def _ratio(num: int, den: int) -> float:
    return round(num / den, 4) if den else 1.0


def _root_group_accuracy(cases: list[CaseResult]) -> float:
    """Fraction of expected root groups whose detected cases share exactly one root_key not used by any other group."""
    groups: dict[str, set[str]] = defaultdict(set)
    complete: dict[str, bool] = defaultdict(lambda: True)
    for c in cases:
        if c.expected_conclusion != "vulnerable":
            continue
        if not c.root_keys:
            complete[c.expected_root_group] = False
        groups[c.expected_root_group].update(c.root_keys)
    owners: dict[str, int] = defaultdict(int)
    for keys in groups.values():
        for k in keys:
            owners[k] += 1
    good = sum(1 for g, keys in groups.items()
               if complete[g] and len(keys) == 1 and owners[next(iter(keys))] == 1)
    return _ratio(good, len(groups))


def compute_metrics(cases: list[CaseResult], false_positives: int, tokens_in: int = 0, tokens_out: int = 0) -> Metrics:
    keep = [c for c in cases if c.expected_prefilter == "keep"]
    exclude = [c for c in cases if c.expected_prefilter == "exclude"]
    vuln = [c for c in cases if c.expected_conclusion == "vulnerable"]
    safe = [c for c in cases if c.expected_conclusion == "verified_safe"]
    gap = [c for c in cases if c.expected_conclusion == "gap"]
    return Metrics(
        cases=len(cases), keep_cases=len(keep), exclude_cases=len(exclude), vulnerable_cases=len(vuln),
        safe_cases=len(safe), gap_cases=len(gap),
        prefilter_recall=_ratio(sum(c.actual_prefilter == "keep" for c in keep), len(keep)),
        prefilter_exclusion_accuracy=_ratio(sum(c.actual_prefilter == "exclude" for c in exclude), len(exclude)),
        vuln_recall=_ratio(sum(c.detected for c in vuln), len(vuln)),
        false_positives=false_positives,
        fp_per_vuln=round(false_positives / len(vuln), 4) if vuln else float(false_positives),
        safe_zero_noise=_ratio(sum(c.hypotheses == 0 for c in safe), len(safe)),
        safe_verified=_ratio(sum(c.outcome_ok for c in safe), len(safe)),
        gap_accuracy=_ratio(sum(c.unit_status == UnitStatus.partial for c in gap), len(gap)),
        root_group_accuracy=_root_group_accuracy(cases),
        tokens_in=tokens_in, tokens_out=tokens_out,
    )


def _gates(m: Metrics) -> list[GateResult]:
    out = []
    for metric, (op, threshold) in GATES.items():
        value = getattr(m, metric)
        out.append(GateResult(metric=metric, op=op, threshold=threshold, value=value,
                              passed=value >= threshold if op == ">=" else value <= threshold))
    return out


def _skill_ids(skills: dict[str, SkillSpec], skill_filter: str | list[str]) -> list[str]:
    if skill_filter == "all":
        return sorted(skills)
    wanted = skill_filter.split(",") if isinstance(skill_filter, str) else list(skill_filter)
    unknown = [s for s in wanted if s.strip() not in skills]
    if unknown:
        raise KeyError(f"unknown skill(s) in filter: {', '.join(unknown)}")
    return [s.strip() for s in wanted]


def run_evaluation(fixtures_root: Path, skills_dir: Path, skill_filter: str | list[str] = "all",
                   adapter_name: str = "mock", no_summaries: bool = False, *, adapter: AgentAdapter | None = None,
                   work_dir: Path | None = None, hot_threshold: int = 2) -> EvalReport:
    """Run the benchmark over every fixture with a ``ground_truth.yaml`` under `fixtures_root`."""
    skills = discover_skills(Path(skills_dir))
    skill_ids = _skill_ids(skills, skill_filter)
    adapter = adapter or make_adapter(adapter_name)
    report = EvalReport(adapter=adapter.name, skill_filter=",".join(skill_ids) if skill_filter != "all" else "all",
                        no_summaries=no_summaries, oracle=isinstance(adapter, MockAgentAdapter))
    with tempfile.TemporaryDirectory(prefix="corvus-eval-") as tmp:
        base = Path(work_dir) if work_dir else Path(tmp)
        for fixture_dir in discover_fixtures(Path(fixtures_root)):
            if not set(load_ground_truth(fixture_dir).skills) & set(skill_ids):
                continue
            report.fixtures.append(evaluate_fixture(fixture_dir, skills, base, adapter, skill_ids,
                                                    no_summaries=no_summaries, hot_threshold=hot_threshold))

    tokens: dict[str, int] = defaultdict(int)
    for f in report.fixtures:
        for role, n in f.tokens_by_role.items():
            tokens[role] += n
    t_in, t_out = tokens.pop("_in", 0), tokens.pop("_out", 0)
    report.tokens_by_role = dict(tokens)
    fp_by_skill: dict[str, int] = defaultdict(int)
    for f in report.fixtures:
        for sid, hyps in f.false_positive_hyps.items():
            fp_by_skill[sid] += len(hyps)
    report.overall = compute_metrics(report.cases, sum(fp_by_skill.values()), t_in, t_out)
    for sid in sorted({c.skill for c in report.cases}):
        report.by_skill[sid] = compute_metrics([c for c in report.cases if c.skill == sid], fp_by_skill[sid])
    report.gates = _gates(report.overall)
    return report


def token_savings(with_summaries: EvalReport, without_summaries: EvalReport) -> float:
    """Relative token saving of enabling Summarize (positive = fewer tokens with summaries)."""
    base = without_summaries.overall.tokens_total
    return round(1 - with_summaries.overall.tokens_total / base, 4) if base else 0.0


# ---------------------------------------------------------------- formatting

def _pct(v: float) -> str:
    return f"{v * 100:.1f}%"


def format_eval_report(report: EvalReport, baseline: EvalReport | None = None) -> str:
    m = report.overall
    lines = [
        f"# corvus eval · adapter={report.adapter} · skills={report.skill_filter} · "
        f"summaries={'off' if report.no_summaries else 'on'}",
    ]
    if report.oracle:
        lines.append("> mock 适配器 = 按 ground truth 编排的理想 Agent 基线：验证评测管线与证据校验闭环；"
                     "预筛指标为真实测量，召回/误报的真实数值需使用 claude / codex 适配器。")
    lines += ["", "## 门禁指标", "| 指标 | 实测 | 阈值 | 结论 |", "|---|---|---|---|"]
    names = {"prefilter_recall": "预筛召回率", "vuln_recall": "漏洞召回率", "fp_per_vuln": "单漏洞平均误报",
             "safe_zero_noise": "安全单元零噪音率", "gap_accuracy": "Gap 拦截准确率"}
    for g in report.gates:
        shown = f"{g.value:.2f}" if g.metric == "fp_per_vuln" else _pct(g.value)
        limit = f"{g.op} {g.threshold:.0f}" if g.metric == "fp_per_vuln" else f"{g.op} {_pct(g.threshold)}"
        lines.append(f"| {names[g.metric]} | {shown} | {limit} | {'✅ 达标' if g.passed else '❌ 未达标'} |")
    lines += ["", "## 分技能指标",
              "| Skill | 用例 | 预筛召回 | 预筛排除准确 | 漏洞召回 | 误报/漏洞 | 安全零噪音 | Gap 拦截 | 根因归并 |",
              "|---|---|---|---|---|---|---|---|---|"]
    for sid, s in report.by_skill.items():
        lines.append(f"| {sid} | {s.cases} | {_pct(s.prefilter_recall)} | {_pct(s.prefilter_exclusion_accuracy)} | "
                     f"{_pct(s.vuln_recall)} | {s.fp_per_vuln:.2f} | {_pct(s.safe_zero_noise)} | "
                     f"{_pct(s.gap_accuracy)} | {_pct(s.root_group_accuracy)} |")
    lines += ["", "## 用例明细", "| 评测集 | 用例 | 期望预筛 | 实际预筛 | 期望结论 | 单元状态 | 假设 | 结果 |",
              "|---|---|---|---|---|---|---|---|"]
    for c in report.cases:
        state = f"{c.unit_status or '-'}/{c.conclusion or '-'}"
        ok = c.prefilter_ok and (c.actual_prefilter == "exclude" or c.outcome_ok)
        lines.append(f"| {c.fixture} | {c.case_id} | {c.expected_prefilter} | {c.actual_prefilter} | "
                     f"{c.expected_conclusion} | {state} | {c.hypotheses} | {'✅' if ok else '❌'} |")
    lines += ["", "## Token 用量",
              f"- 总计：{m.tokens_total}（输入 {m.tokens_in} / 输出 {m.tokens_out}）",
              "- 按角色：" + (", ".join(f"{r}={n}" for r, n in sorted(report.tokens_by_role.items())) or "无")]
    if baseline is not None:
        on, off = (report, baseline) if not report.no_summaries else (baseline, report)
        lines.append(f"- 摘要开启 {on.overall.tokens_total} vs 关闭 {off.overall.tokens_total}："
                     f"节省 {_pct(token_savings(on, off))}（v1.x 门槛 >= 40%）")
    rejected = sum(f.rejected_attempts for f in report.fixtures)
    lines += [f"- 证据校验拒收的尝试：{rejected}", "",
              f"## 结论：{'✅ 全部门禁达标' if report.passed else '❌ 存在未达标门禁'}"]
    return "\n".join(lines)


def report_json(report: EvalReport) -> str:
    data = report.model_dump(mode="json")
    data["passed"] = report.passed
    data["overall"]["tokens_total"] = report.overall.tokens_total
    return json.dumps(data, ensure_ascii=False, indent=2)
