"""Compare prepared snapshots and inherit traceable, still-valid audit results."""

from __future__ import annotations

from collections import defaultdict
from contextlib import closing
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
from typing import Iterable, Literal

from pydantic import BaseModel, Field

from .config import CorvusConfig, load_config
from .indexer.query import q_callees, q_callers, q_filters
from .models import AuditRun, AuditUnit, SkillSpec, SummaryUse, TargetSymbol
from .prefilter import ClosureGraph, build_closure_graph, unit_closure_symbols
from .review import confirmed_by_root, latest_reviews, sync_findings
from .snapshot import path_matches
from .store import BlackboardStore


class BaselineToolReference(BaseModel):
    owner_kind: str
    owner_id: str
    run_id: str
    tool_call_id: str
    result_sha256: str
    evidence_id: str | None = None
    stance: str | None = None


class PendingConvention(BaseModel):
    key: str
    value: str
    inherited_from: str
    status: Literal["inherited_pending"] = "inherited_pending"
    can_accept: bool
    evidence_ids: list[str] = Field(default_factory=list)
    active_refs: list[str] = Field(default_factory=list)


class FindingOrigin(BaseModel):
    unit_id: str
    entry_symbol: str
    entry_path: str | None = None


class FindingDelta(BaseModel):
    root_key: str
    finding_id: str
    first_seen_run: str
    status: Literal["new", "persisting", "possibly_fixed", "fixed", "entry_removed"]


class IncrementalPlan(BaseModel):
    run_id: str
    base_run_id: str
    base_commit: str
    current_commit: str
    base_revision: int
    created_at: datetime
    chain_depth: int = 0
    full_reaudit_reasons: dict[str, list[str]] = Field(default_factory=dict)
    inherited_units: list[str] = Field(default_factory=list)
    reanalyze_units: list[str] = Field(default_factory=list)
    new_units: list[str] = Field(default_factory=list)
    removed_units: list[str] = Field(default_factory=list)
    inherited_summaries: list[str] = Field(default_factory=list)
    inherited_hypotheses: list[str] = Field(default_factory=list)
    pending_conventions: list[PendingConvention] = Field(default_factory=list)
    baseline_tool_references: list[BaselineToolReference] = Field(default_factory=list)
    finding_origins: dict[str, list[FindingOrigin]] = Field(default_factory=dict)
    inherited_fixed_roots: list[str] = Field(default_factory=list)


def _table_exists(connection: sqlite3.Connection, name: str) -> bool:
    return connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,),
    ).fetchone() is not None


def get_incremental_plan(store: BlackboardStore, run_id: str) -> IncrementalPlan | None:
    if not _table_exists(store.conn, "incremental_plans"):
        return None
    row = store.conn.execute("SELECT plan FROM incremental_plans WHERE run_id=?", (run_id,)).fetchone()
    return IncrementalPlan.model_validate_json(row[0]) if row else None


def _config(store: BlackboardStore | None) -> CorvusConfig:
    path = store.db_path.parent / "corvus.yaml" if store is not None else None
    return load_config(path) if path is not None and path.is_file() else CorvusConfig()


def _scope(config: CorvusConfig) -> dict[str, frozenset[str]]:
    return {key: frozenset(patterns) for key, patterns in config.source.scope.items() if patterns}


def _version_group(version: str) -> tuple[str, ...]:
    parts = re.fullmatch(r"v?(\d+)\.(\d+)(?:\.\d+)?(?:[-+].*)?", version)
    return parts.groups() if parts else (version,)


def _utc(date: datetime) -> datetime:
    return date if date.tzinfo else date.replace(tzinfo=UTC)


def _created_at(store: BlackboardStore, run_id: str, plan: IncrementalPlan | None) -> datetime:
    event = store.conn.execute("SELECT MIN(created_at) FROM explore_events WHERE run_id=?", (run_id,)).fetchone()[0]
    if event:
        return _utc(datetime.fromisoformat(event))
    if plan:
        return plan.created_at
    info = store.db_path.stat()
    return datetime.fromtimestamp(getattr(info, "st_birthtime", info.st_mtime), UTC)


def _chain_depth(store: BlackboardStore, run: AuditRun, plan: IncrementalPlan | None) -> int | None:
    if plan:
        return plan.chain_depth
    depth, ancestor = 0, run.base_run_id
    seen = {run.id}
    while ancestor:
        if ancestor in seen or ancestor in {".", ".."} or Path(ancestor).name != ancestor:
            return None
        parent_db = store.db_path.parent.parent / ancestor / "run.db"
        if not parent_db.is_file():
            return None
        seen.add(ancestor)
        depth += 1
        with closing(sqlite3.connect(parent_db.resolve().as_uri() + "?mode=ro", uri=True)) as parent:
            row = parent.execute("SELECT base_run_id FROM runs WHERE id=? AND project_id=?", (ancestor, run.project_id)).fetchone()
            if row is None:
                return None
            if _table_exists(parent, "incremental_plans"):
                data = parent.execute("SELECT plan FROM incremental_plans WHERE run_id=?", (ancestor,)).fetchone()
                if data:
                    return depth + IncrementalPlan.model_validate_json(data[0]).chain_depth
        ancestor = row[0]
    return depth


def _full_reaudit_reasons(
    base_store: BlackboardStore, base_run_id: str, cur_run: AuditRun, skills: Iterable[SkillSpec],
    changed_files: Iterable[str], cur_global_filters: Iterable[TargetSymbol],
    cur_store: BlackboardStore | None, cur_config: CorvusConfig, now: datetime,
) -> dict[str, list[str]]:
    base_run = base_store.get_run(base_run_id)
    base_config = _config(base_store)
    specs = {skill.id: skill for skill in skills}
    shared = []
    if _scope(base_config) != _scope(cur_config):
        shared.append("scope_changed")
    if base_run.skills_lock.keys() != cur_run.skills_lock.keys() or set(specs) != base_run.skills_lock.keys():
        shared.append("enabled_skills_changed")

    old_conventions = {c.key: c for c in base_store.list_conventions(status="confirmed")}
    new_conventions = cur_store.list_conventions() if cur_store is not None else []
    if any(
        (conv.status == "confirmed" and (
            conv.key not in old_conventions
            or (conv.value, set(conv.active_refs)) !=
                (old_conventions[conv.key].value, set(old_conventions[conv.key].active_refs))
        ))
        or (conv.status == "rejected" and conv.key in old_conventions)
        for conv in new_conventions
    ) or any(
        base_config.conventions.get(key) != cur_config.conventions.get(key)
        for key in old_conventions
        if key in base_config.conventions or key in cur_config.conventions
    ):
        shared.append("confirmed_conventions_changed")

    def controls(filters: Iterable[TargetSymbol]) -> set[tuple[str, str]]:
        return {(f.symbol_id, f.protocol_or_category) for f in filters if f.source == "index"}

    if controls(q_filters(base_store)) != controls(cur_global_filters):
        shared.append("global_controls_changed")
    plan = get_incremental_plan(base_store, base_run_id)
    if now - _created_at(base_store, base_run_id, plan) > timedelta(days=cur_config.incremental.max_age_days):
        shared.append("baseline_too_old")
    chain = _chain_depth(base_store, base_run, plan)
    if chain is None:
        shared.append("inheritance_chain_unknown")
    elif chain >= cur_config.incremental.max_chain:
        shared.append("inheritance_chain_limit")

    changed = sorted(set(changed_files))
    if not specs:
        return {"*": shared} if shared else {}
    reasons = {}
    for skill in specs.values():
        skill_reasons = shared.copy()
        old = base_run.skills_lock.get(skill.id, {}).get("version")
        if old is not None and _version_group(old) != _version_group(skill.version):
            skill_reasons.append(f"skill_version_changed:{skill.id}")
        skill_reasons.extend(
            f"global_sensitive_file:{path}" for path in changed if path_matches(path, skill.incremental_global_sensitive)
        )
        if skill_reasons:
            reasons[skill.id] = skill_reasons
    return reasons


def check_full_reaudit_reasons(
    base_store: BlackboardStore, base_run_id: str, cur_run: AuditRun, skills: Iterable[SkillSpec],
    changed_files: Iterable[str], cur_global_filters: Iterable[TargetSymbol], *,
    cur_store: BlackboardStore | None = None, cur_config: CorvusConfig | None = None, now: datetime | None = None,
) -> list[str]:
    """Return distinct reasons. Pass the current store for confirmed convention and scope checks."""
    if cur_store is None and Path(cur_run.id).name == cur_run.id and cur_run.id not in {".", ".."}:
        sibling = base_store.db_path.parent.parent / cur_run.id / "run.db"
        if sibling.is_file() and sibling.resolve() != base_store.db_path.resolve():
            with BlackboardStore(sibling) as sibling_store:
                return check_full_reaudit_reasons(
                    base_store, base_run_id, cur_run, skills, changed_files, cur_global_filters,
                    cur_store=sibling_store, cur_config=cur_config, now=now,
                )
    reasons = _full_reaudit_reasons(
        base_store, base_run_id, cur_run, skills, changed_files, cur_global_filters,
        cur_store, cur_config or _config(cur_store), _utc(now or datetime.now(UTC)),
    )
    return list(dict.fromkeys(reason for group in reasons.values() for reason in group))


def _files(store: BlackboardStore) -> dict[str, str]:
    return {f.path: f.blob_oid_or_sha256 for f in store.list_files() if f.in_scope}


def compute_summary_validity_key(
    store: BlackboardStore, run_id: str, symbol_id: str, skill: SkillSpec, used_summary_ids: list[str],
) -> str:
    """Hash the file, exact Skill version and the validity keys of lower summaries."""
    store.get_run(run_id)
    symbol = store.get_symbol(symbol_id)
    blob = _files(store).get(symbol.path) if symbol else None
    deps = {s.id: s.validity_key for s in store.list_summaries(status="valid")}
    if not blob or any(not deps.get(sid) for sid in used_summary_ids):
        return ""
    payload = [blob, skill.version, sorted(deps[sid] for sid in set(used_summary_ids))]
    return sha256(json.dumps(payload, separators=(",", ":")).encode()).hexdigest()


def _summary_dependencies(uses: list[SummaryUse], summaries: dict) -> dict[str, set[str]]:
    result = defaultdict(set)
    for use in uses:
        if use.step_id and use.step_id.startswith("summary:"):
            result[use.step_id.removeprefix("summary:")].add(use.summary_id)
        elif use.unit_id in summaries or use.hyp_id in summaries:
            result[use.unit_id if use.unit_id in summaries else use.hyp_id].add(use.summary_id)
    for summary in summaries.values():
        for fact in summary.facts:
            result[summary.id].update(fact.get("uses", []))
    return result


class _Inheritance:
    def __init__(self, base: BlackboardStore, current: BlackboardStore, plan: IncrementalPlan):
        self.base, self.current, self.plan = base, current, plan
        self.old_files, self.new_files = _files(base), _files(current)
        self.evidence = {ev.id: ev for ev in base.list_evidence()}
        self.copied = {ev.id: ev for ev in current.list_evidence()}
        self.calls = {call.id: call for call in base.list_tool_calls() if call.policy_decision == "allow" and call.result_sha256}
        self.facts = {fact.id: fact for fact in base.list_shared_facts()}
        self.uses = base.list_summary_uses()
        self.old_edges = _outgoing(base)
        self.new_edges = _outgoing(current)
        self.old_graph = build_closure_graph(base)
        self.new_graph = build_closure_graph(current)
        self.hyp_ids = {hyp.id for hyp in current.list_hypotheses()}
        self.summary_files: dict[str, set[str]] = {}
        previous = get_incremental_plan(base, plan.base_run_id)
        self.previous_refs = defaultdict(list)
        for ref in previous.baseline_tool_references if previous else []:
            self.previous_refs[ref.owner_kind, ref.owner_id].append(ref)

    def same_file(self, path: str | None) -> bool:
        old = self.old_files.get(path)
        return bool(old) and old == self.new_files.get(path)

    def _tool_call(self, ref: str):
        evidence = self.evidence.get(ref)
        if evidence is None:
            return self.calls.get(ref)
        if evidence.kind == "tool" and evidence.status == "verified":
            call = self.calls.get(evidence.tool_call_id)
            if call is not None and (not evidence.sha256 or evidence.sha256 == call.result_sha256):
                return call
        return None

    def safe_ref(self, ref: str) -> bool:
        ev = self.evidence.get(ref)
        if ev is None:
            return self._tool_call(ref) is not None
        if ev.status != "verified":
            return True
        if ev.kind == "tool":
            return self._tool_call(ref) is not None
        if ev.kind in {"code", "config"}:
            return self.same_file(ev.path) and bool(ev.sha256) and (
                not ev.blob_oid or ev.blob_oid == self.old_files[ev.path]
            )
        return False

    def evidence_files(self, refs: Iterable[str]) -> set[str]:
        return {ev.path for ref in refs if (ev := self.evidence.get(ref)) is not None
                and ev.path and ev.status == "verified" and ev.kind in {"code", "config"}}

    def copy_refs(self, kind: str, old_id: str, new_id: str, refs: Iterable[str],
                  stances: dict[str, str] | None = None) -> list[str]:
        local = []
        tool_refs = [ref.model_copy(update={"owner_id": new_id}) for ref in self.previous_refs[kind, old_id]]
        for ref in dict.fromkeys(refs):
            ev = self.evidence.get(ref)
            if ev and ev.kind in {"code", "config"} and ev.status == "verified" and self.safe_ref(ref):
                clone = ev.model_copy(update={
                    "inherited_from": self.plan.base_run_id, "attempt_ref": None,
                    "tool_call_id": None, "exchange_id": None,
                })
                existing = self.copied.get(ref)
                if existing is not None and existing != clone:
                    raise ValueError(f"conflicting inherited evidence id: {ref}")
                if existing is None:
                    self.current.insert_evidence(clone)
                    self.copied[ref] = clone
                local.append(ref)
            elif (call := self._tool_call(ref)) is not None:
                tool_refs.append(BaselineToolReference(
                    owner_kind=kind, owner_id=new_id, run_id=self.plan.base_run_id,
                    evidence_id=ev.id if ev else None, tool_call_id=call.id,
                    result_sha256=call.result_sha256, stance=(stances or {}).get(ref),
                ))
        for ref in tool_refs:
            if ref not in self.plan.baseline_tool_references:
                self.plan.baseline_tool_references.append(ref)
        return local

    def copy_summaries(self, skills: dict[str, SkillSpec]) -> set[str]:
        old = {item.id: item for item in self.base.list_summaries(status="valid")}
        deps = _summary_dependencies(self.uses, old)
        current = {item.id: item for item in self.current.list_summaries()}
        inherited, examined = set(), set()
        try:
            from .summaries import compute_validity_key
        except ModuleNotFoundError as error:
            if error.name != f"{__package__}.summaries":
                raise
            compute_validity_key = None

        def copy(sid: str) -> bool:
            if sid in examined:
                return sid in inherited
            examined.add(sid)
            item = old.get(sid)
            skill_id = item.skill_id.split("@", 1)[0] if item else ""
            if skill_id not in skills or skill_id in self.plan.full_reaudit_reasons or sid in current:
                return False
            if not all(copy(dep) for dep in sorted(deps[sid])):
                return False
            if not all(self.safe_ref(eid) for eid in item.evidence_ids):
                return False
            args = (self.current, self.plan.run_id, item.symbol_id, skills[skill_id], sorted(deps[sid]))
            key = compute_summary_validity_key(*args)
            if compute_validity_key is not None and key != item.validity_key:
                key = compute_validity_key(*args)
            if not key or key != item.validity_key:
                return False
            evidence = self.copy_refs("summary", sid, sid, item.evidence_ids)
            self.current.upsert_summary(item.model_copy(update={
                "inherited_from": self.plan.base_run_id, "producer_attempt": None, "evidence_ids": evidence,
            }))
            inherited.add(sid)
            self.summary_files[sid] = self.evidence_files(item.evidence_ids)
            symbol = self.current.get_symbol(item.symbol_id)
            if symbol and symbol.path:
                self.summary_files[sid].add(symbol.path)
            for dep in sorted(deps[sid]):
                self.current.add_summary_use(SummaryUse(summary_id=dep, step_id=f"summary:{sid}"))
                self.summary_files[sid].update(self.summary_files[dep])
            return True

        for sid in old:
            copy(sid)
        self.plan.inherited_summaries = sorted(inherited)
        return inherited


def _closure(
    store: BlackboardStore, unit: AuditUnit, depth: int, skill: SkillSpec,
    *, graph: ClosureGraph | None = None,
) -> set[str]:
    symbols = unit_closure_symbols(store, unit, depth, graph=graph)
    if unit.unit_mode == "sink":
        entry = unit.prefilter.get("entry_symbol")
        caller = unit.prefilter.get("sink_caller")
        if entry and caller:
            depth = int((skill.prefilter.model_extra or {}).get("slice_depth", depth))
            forward = {entry, *(e.dst for e in q_callees(store, entry, depth))}
            backward = {caller, *(e.src for e in q_callers(store, caller, depth))}
            symbols.update(forward & backward)
    return symbols


def _outgoing(store: BlackboardStore) -> dict[str, set[tuple[str, str, bool]]]:
    edges = defaultdict(set)
    for edge in store.list_edges():
        if edge.kind in {"call", "dispatch", "mapper", "reads_table", "writes_table", "include"}:
            edges[edge.src].add((edge.dst, edge.kind, edge.resolved))
    return edges


def _unit_key(unit: AuditUnit, targets: dict[str, TargetSymbol]) -> tuple:
    return (
        unit.skill_id, unit.unit_mode, unit.prefilter.get("entry_symbol"),
        targets[unit.target_id].symbol_id, unit.prefilter.get("sink_caller"),
    )


def _in_scope(path: str | None, scope: dict[str, frozenset[str]]) -> bool:
    return not path or (
        not path_matches(path, sorted(scope.get("exclude", ())))
        and (not scope.get("include") or path_matches(path, sorted(scope["include"])))
    )


def _history(store: BlackboardStore, units: list[AuditUnit], reviews: dict, base_run_id: str) -> list[dict]:
    return [
        {"hypothesis_id": h.id, "path_key": h.path_key, "root_key": h.root_key, "claim": h.claim,
         "verdict": reviews[h.id].verdict if h.id in reviews else None, "base_run_id": base_run_id}
        for unit in units for h in store.list_hypotheses(unit_id=unit.id) if h.status != "stale"
    ]


def _copy_unit(
    state: _Inheritance, old: AuditUnit, new: AuditUnit, skill: SkillSpec, summaries: set[str],
    old_depth: int, new_depth: int, symbol_paths: dict[str, str | None],
    convention_keys: set[str], unsafe_conventions: set[str], reviews: dict, copied_facts: set[str],
) -> bool:
    base, cur, plan = state.base, state.current, state.plan
    if (
        old.status not in {"complete", "inherited"} or old.conclusion not in {"verified_safe", "has_hypothesis"}
        or not new.applicable or new.status != "pending" or base.list_gaps(unit_id=old.id)
    ):
        return False
    hyps = [hyp for hyp in base.list_hypotheses(unit_id=old.id) if hyp.status != "stale"]
    if (old.conclusion == "has_hypothesis" and not hyps) or any(base.list_gaps(hyp_id=hyp.id) for hyp in hyps):
        return False

    previous = _closure(base, old, old_depth, skill, graph=state.old_graph)
    current = _closure(cur, new, new_depth, skill, graph=state.new_graph)
    paths = set(old.dep_files) | set(new.dep_files) | {symbol_paths[s] for s in previous if symbol_paths.get(s)}
    if not paths or previous != current or not all(state.same_file(path) for path in paths):
        return False
    if any(state.old_edges[s] != state.new_edges[s] for s in previous):
        return False

    answers = base.list_step_answers(old.id)
    hyp_ids = {hyp.id for hyp in hyps}
    uses = [use for use in state.uses if use.unit_id == old.id or use.hyp_id in hyp_ids]
    used_summaries = {use.summary_id for use in uses} | {sid for step in answers for sid in step.summary_ids}
    if used_summaries - summaries:
        return False
    for sid in used_summaries:
        paths.update(state.summary_files[sid])
    links = {hyp.id: base.list_hyp_evidence(hyp.id) for hyp in hyps}
    active_reviews = {hyp.id: reviews[hyp.id] for hyp in hyps if hyp.id in reviews}
    fact_ids = {ref for step in answers for ref in step.shared_fact_ids if ref in state.facts}
    refs = {eid for step in answers for eid in step.evidence_ids}
    refs.update(link.evidence_id for group in links.values() for link in group)
    refs.update(eid for review in active_reviews.values() for eid in review.evidence_ids)
    convention_refs = {ref.removeprefix("convention:") for step in answers
                       for ref in (*step.evidence_ids, *step.shared_fact_ids)}
    if convention_refs & unsafe_conventions:
        return False
    for fid in fact_ids:
        fact = state.facts[fid]
        if fact.status != "valid" or not all(state.safe_ref(eid) for eid in fact.evidence_ids):
            return False
        paths.update(state.evidence_files(fact.evidence_ids))
    if any(not state.safe_ref(ref) and ref.removeprefix("convention:") not in convention_keys for ref in refs):
        return False
    paths.update(state.evidence_files(refs))

    for fid in sorted(fact_ids - copied_facts):
        fact = state.facts[fid]
        evidence = state.copy_refs("shared_fact", fid, fid, fact.evidence_ids)
        cur.insert_shared_fact(fact.model_copy(update={"producer_attempt": None, "evidence_ids": evidence}))
        copied_facts.add(fid)
    original = old.prefilter.get("inherited_status", old.status)
    cur.upsert_unit(new.model_copy(update={
        "status": "inherited", "conclusion": old.conclusion, "reason": old.reason, "inherited_from": plan.base_run_id,
        "dep_files": sorted(paths), "prefilter": {**new.prefilter, "inherited_status": original},
    }))
    for hyp in hyps:
        if hyp.id in state.hyp_ids:
            raise ValueError(f"conflicting inherited hypothesis id: {hyp.id}")
        review = active_reviews.get(hyp.id)
        cur.upsert_hypothesis(hyp.model_copy(update={"unit_id": new.id, "status": review.verdict if review else hyp.status}))
        state.hyp_ids.add(hyp.id)
        plan.inherited_hypotheses.append(hyp.id)
        group = links[hyp.id]
        evidence = state.copy_refs(
            "hypothesis", hyp.id, hyp.id, (link.evidence_id for link in group),
            {link.evidence_id: link.stance for link in group},
        )
        for link in group:
            if link.evidence_id in evidence:
                cur.link_hyp_evidence(link)
        if review:
            evidence = state.copy_refs("review", hyp.id, hyp.id, review.evidence_ids)
            cur.insert_review(review.model_copy(update={
                "id": None, "prev_review_id": None, "inherited_from": plan.base_run_id, "evidence_ids": evidence,
            }))
    for step in answers:
        evidence = state.copy_refs("step", f"{old.id}#{step.step_id}", f"{new.id}#{step.step_id}", step.evidence_ids)
        evidence += [ref for ref in step.evidence_ids if ref.removeprefix("convention:") in convention_keys]
        cur.upsert_step_answer(step.model_copy(update={
            "unit_id": new.id, "evidence_ids": list(dict.fromkeys(evidence)), "attempt_ref": None,
        }))
    for use in uses:
        cur.add_summary_use(use.model_copy(update={"unit_id": new.id if use.unit_id else None}))
    return True


def _prefill_conventions(state: _Inheritance) -> None:
    existing = {conv.key: conv for conv in state.current.list_conventions()}
    for conv in state.base.list_conventions(status="confirmed"):
        previous = existing.get(conv.key)
        if previous and (previous.status != "proposed" or (previous.value, previous.active_refs) != (conv.value, conv.active_refs)):
            continue
        evidence = state.copy_refs("convention", conv.key, conv.key, conv.evidence_ids)
        state.current.upsert_convention(conv.model_copy(update={
            "source": "inherited", "status": "proposed", "evidence_ids": evidence, "inherited_from": state.plan.base_run_id,
        }))
        state.plan.pending_conventions.append(PendingConvention(
            key=conv.key, value=conv.value, inherited_from=state.plan.base_run_id,
            can_accept=len(evidence) == len(set(conv.evidence_ids)) and not state.previous_refs["convention", conv.key],
            evidence_ids=evidence, active_refs=conv.active_refs,
        ))


def list_inherited_conventions(store: BlackboardStore, run_id: str) -> list[PendingConvention]:
    plan = get_incremental_plan(store, run_id)
    if plan is None:
        return []
    current = {conv.key: conv for conv in store.list_conventions(status="proposed") if conv.source == "inherited"}
    return [
        proposal.model_copy(update={
            "can_accept": proposal.can_accept and conv.value == proposal.value
            and set(conv.evidence_ids) == set(proposal.evidence_ids)
            and set(conv.active_refs) == set(proposal.active_refs),
        })
        for proposal in plan.pending_conventions
        if (conv := current.get(proposal.key)) is not None and conv.inherited_from == proposal.inherited_from
    ]


def accept_inherited_conventions(store: BlackboardStore, run_id: str) -> list[str]:
    """Confirm inherited proposals whose evidence files still match the baseline."""
    with store.transaction(immediate=True):
        eligible = {conv.key for conv in list_inherited_conventions(store, run_id) if conv.can_accept}
        for conv in store.list_conventions(status="proposed"):
            if conv.key in eligible:
                store.upsert_convention(conv.model_copy(update={"status": "confirmed"}))
        return sorted(eligible)


def _origins(store: BlackboardStore, run_id: str) -> dict[str, list[FindingOrigin]]:
    plan = get_incremental_plan(store, run_id)
    result = plan.finding_origins.copy() if plan else {}
    units = {item.id: item for item in store.list_units()}
    targets = {item.id: item for item in store.list_targets()}
    paths = {item.id: item.path for item in store.list_symbols()}
    for root, hyps in confirmed_by_root(store).items():
        members = []
        for hyp in hyps:
            if hyp.status != "stale":
                unit = units[hyp.unit_id]
                entry = unit.prefilter.get("entry_symbol") or targets[unit.target_id].symbol_id
                members.append(FindingOrigin(unit_id=unit.id, entry_symbol=entry, entry_path=paths.get(entry)))
        if members:
            result[root] = members
    return result


def apply_incremental_inheritance(
    cur_store: BlackboardStore, cur_run_id: str, base_store: BlackboardStore, base_run_id: str,
    skills: Iterable[SkillSpec], *, cur_config: CorvusConfig | None = None, now: datetime | None = None,
) -> IncrementalPlan:
    """Apply inheritance once, after indexing and prefiltering the new snapshot."""
    if cur_store.db_path.resolve() == base_store.db_path.resolve():
        raise ValueError("baseline and current batch must use different run databases")
    specs = {skill.id: skill for skill in skills}
    now = _utc(now or datetime.now(UTC))
    cur_config = cur_config or _config(cur_store)
    with base_store.transaction(), cur_store.transaction(immediate=True):
        base, current = base_store.get_run(base_run_id), cur_store.get_run(cur_run_id)
        if base.project_id != current.project_id or current.base_run_id not in {None, base_run_id}:
            raise ValueError("baseline must belong to the same project and match the selected base_run_id")
        reports = base_store.db_path.parent / "reports"
        if base.status != "closed" and not any(
            re.fullmatch(r"report-r\d+\.(md|json)", path.name) and path.is_file() for path in reports.glob("report-r*")
        ):
            raise ValueError("baseline must be closed or have an exported report")
        existing = get_incremental_plan(cur_store, cur_run_id)
        if existing:
            if existing.base_run_id != base_run_id:
                raise ValueError("incremental inheritance already used another baseline")
            return existing

        plan = IncrementalPlan(
            run_id=cur_run_id, base_run_id=base_run_id, base_commit=base.commit_oid,
            current_commit=current.commit_oid, base_revision=base_store.current_revision(), created_at=now,
        )
        state = _Inheritance(base_store, cur_store, plan)
        changes = {name for name in state.old_files.keys() | state.new_files.keys() if not state.same_file(name)}
        plan.full_reaudit_reasons = _full_reaudit_reasons(
            base_store, base_run_id, current, specs.values(), changes, q_filters(cur_store), cur_store, cur_config, now,
        )
        _prefill_conventions(state)
        inherited_summaries = state.copy_summaries(specs)
        base_targets = {t.id: t for t in base_store.list_targets()}
        cur_targets = {t.id: t for t in cur_store.list_targets()}
        old_units = {unit.id: unit for unit in base_store.list_units()}
        cur_units = {unit.id: unit for unit in cur_store.list_units()}
        old_keys, cur_keys = defaultdict(list), defaultdict(list)
        for unit in old_units.values():
            old_keys[_unit_key(unit, base_targets)].append(unit)
        for unit in cur_units.values():
            cur_keys[_unit_key(unit, cur_targets)].append(unit)
        old_paths = {s.id: s.path for s in base_store.list_symbols()}
        new_symbols = {s.id for s in cur_store.list_symbols()} | {t.symbol_id for t in cur_targets.values()}
        reviews = latest_reviews(base_store)
        current_findings = {f.root_key: f.id for f in cur_store.list_findings()}
        for finding in base_store.list_findings():
            if current_findings.get(finding.root_key) != finding.id:
                cur_store.upsert_finding(finding)
        conventions = base_store.list_conventions(status="confirmed")
        convention_keys = {conv.key for conv in conventions}
        unsafe_conventions = {
            conv.key for conv in conventions if any(
                (ev := state.evidence.get(ref)) is None or ev.kind not in {"code", "config"}
                or ev.status != "verified" or not state.safe_ref(ref) for ref in conv.evidence_ids
            ) or state.previous_refs["convention", conv.key]
        }
        copied_facts = {fact.id for fact in cur_store.list_shared_facts()}
        matched = defaultdict(set)
        old_config = _config(base_store)
        scope = _scope(cur_config) if _scope(old_config) != _scope(cur_config) else {}
        old_depth = old_config.prefilter.closure_depth
        new_depth = cur_config.prefilter.closure_depth
        for unit in cur_units.values():
            skill = specs.get(unit.skill_id)
            if skill is None:
                continue
            key = _unit_key(unit, cur_targets)
            old = old_units.get(unit.id)
            candidates = [old] if old else old_keys[key]
            if not candidates:
                plan.new_units.append(unit.id)
                continue
            for candidate in candidates:
                matched[candidate.id].add(unit.id)
            unambiguous = old is not None or len(candidates) == len(cur_keys[key]) == 1
            if unambiguous and unit.skill_id not in plan.full_reaudit_reasons and _copy_unit(
                state, candidates[0], unit, skill, inherited_summaries, old_depth, new_depth, old_paths,
                convention_keys, unsafe_conventions, reviews, copied_facts,
            ):
                plan.inherited_units.append(unit.id)
                continue
            if unit.applicable:
                plan.reanalyze_units.append(unit.id)
            history = _history(base_store, candidates, reviews, base_run_id)
            if history:
                cur_store.upsert_unit(unit.model_copy(update={"prefilter": {
                    **unit.prefilter, "historical_hypotheses": history, "history_note": "历史参考（代码已变更，必须重新取证）",
                }}))
        for old in old_units.values():
            entry = old.prefilter.get("entry_symbol") or base_targets[old.target_id].symbol_id
            if old.id not in matched and entry not in new_symbols and _in_scope(old_paths.get(entry), scope):
                plan.removed_units.append(old.id)
        for root, origins in _origins(base_store, base_run_id).items():
            plan.finding_origins[root] = [
                origin.model_copy(update={"unit_id": uid}) for origin in origins
                for uid in sorted(matched.get(origin.unit_id, {origin.unit_id}))
            ]
        prior = get_incremental_plan(base_store, base_run_id)
        fixed = _fixes(base_store) | set(prior.inherited_fixed_roots if prior else [])
        plan.inherited_fixed_roots = sorted(fixed - confirmed_by_root(base_store).keys())
        if plan.inherited_units or plan.inherited_summaries:
            plan.chain_depth = (_chain_depth(base_store, base, prior) or 0) + 1
        if confirmed_by_root(cur_store):
            sync_findings(cur_store, cur_run_id)
        cur_store.conn.execute("CREATE TABLE IF NOT EXISTS incremental_plans (run_id TEXT PRIMARY KEY, plan TEXT NOT NULL)")
        cur_store.conn.execute("INSERT INTO incremental_plans VALUES (?, ?)", (cur_run_id, plan.model_dump_json()))
        return plan


def _fixes(store: BlackboardStore) -> set[str]:
    if not _table_exists(store.conn, "incremental_fixes"):
        return set()
    return {row[0] for row in store.conn.execute("SELECT root_key FROM incremental_fixes")}


def compute_finding_deltas(
    cur_store: BlackboardStore, cur_run_id: str, base_store: BlackboardStore, base_run_id: str,
) -> list[FindingDelta]:
    """Report cross-run Finding states from live verdicts and explicit repair confirmation."""
    cur_run = cur_store.get_run(cur_run_id)
    base_store.get_run(base_run_id)
    old = {f.root_key: f for f in base_store.list_findings()}
    current = {f.root_key: f for f in cur_store.list_findings()}
    active = {root for root, hyps in confirmed_by_root(cur_store).items() if any(h.status != "stale" for h in hyps)}
    plan = get_incremental_plan(cur_store, cur_run_id)
    origins = plan.finding_origins if plan else _origins(base_store, base_run_id)
    local_fixes, historic_fixes = _fixes(cur_store), _fixes(base_store)
    if plan:
        historic_fixes = set(plan.inherited_fixed_roots)
    targets = {t.id: t for t in cur_store.list_targets()}
    symbols = {s.id for s in cur_store.list_symbols()} | {t.symbol_id for t in targets.values()}
    units = {unit.id: unit for unit in cur_store.list_units()}
    pending_entries = {
        unit.prefilter.get("entry_symbol") or targets[unit.target_id].symbol_id for unit in units.values()
        if unit.status not in {"complete", "inherited", "not_applicable"}
    }
    reviews = latest_reviews(cur_store)
    open_roots = {
        h.root_key for h in cur_store.list_hypotheses()
        if h.status != "stale" and (h.id not in reviews or reviews[h.id].verdict != "dismissed")
    }
    new_scope = _scope(_config(cur_store))
    scope = new_scope if _scope(_config(base_store)) != new_scope else {}
    result = []
    for key in sorted(set(old) | active):
        finding = old.get(key) or current[key]
        if key in active:
            status = "persisting" if key in old else "new"
        elif key in local_fixes or key in historic_fixes:
            status = "fixed"
        elif key not in origins or any(not _in_scope(origin.entry_path, scope) for origin in origins[key]):
            continue
        elif all(origin.entry_symbol not in symbols for origin in origins[key]):
            status = "entry_removed"
        elif finding.skill_id not in cur_run.skills_lock or key in open_roots or any(
            units[origin.unit_id].status not in {"complete", "inherited", "not_applicable"}
            if origin.unit_id in units else origin.entry_symbol in pending_entries
            for origin in origins[key]
        ):
            continue
        else:
            status = "possibly_fixed"
        result.append(FindingDelta(
            root_key=key, finding_id=finding.id, first_seen_run=finding.first_seen_run, status=status,
        ))
    return sorted(result, key=lambda item: item.finding_id)


def confirm_finding_fixed(
    cur_store: BlackboardStore, cur_run_id: str, base_store: BlackboardStore, base_run_id: str,
    root_key: str, *, reviewer: str, reason: str,
) -> None:
    """Append a human confirmation for a Finding that is a candidate for repair."""
    if not reviewer.strip() or not reason.strip():
        raise ValueError("reviewer and reason are required")
    with cur_store.transaction(immediate=True):
        status = next((delta.status for delta in compute_finding_deltas(
            cur_store, cur_run_id, base_store, base_run_id,
        ) if delta.root_key == root_key), None)
        if status != "possibly_fixed":
            raise ValueError("only a possibly fixed Finding can be confirmed as fixed")
        cur_store.conn.execute("""CREATE TABLE IF NOT EXISTS incremental_fixes (
            root_key TEXT PRIMARY KEY, reviewer TEXT NOT NULL, reason TEXT NOT NULL, confirmed_at TEXT NOT NULL
        )""")
        cur_store.conn.execute("INSERT INTO incremental_fixes VALUES (?, ?, ?, ?)",
                               (root_key, reviewer, reason, datetime.now(UTC).isoformat()))
