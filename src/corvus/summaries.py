"""Hot method summaries (inverse topological order), dispute re-evaluation, and cascading invalidation.

Aligns with docs/analysis.md §4 and T12 incremental validity_key / SummaryUse conventions.
"""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable
from hashlib import sha256
import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from .agents.base import AgentAdapter, AgentRequest
from .agents.prompts import build_summarize_prompt, wrap_untrusted_code
from .agents.schemas import SummarizeOutput, SummaryDispute
from .config import CorvusConfig, load_config, resolve_yasa
from .explore_events import ExploreEventRecorder
from .mcp_broker import ToolBroker
from .models import (
    AuditUnit,
    EvidenceRecord,
    HypStatus,
    MethodSummary,
    SkillSpec,
    SummaryUse,
    TaskRecord,
    TaskStatus,
    TaskType,
    UnitStatus,
)
from .prefilter import build_closure_graph, unit_closure_symbols
from .store import BlackboardStore
from .tools.yasa_mcp import yasa_cache_ready
from .validator import EvidenceInput, Rejection, VerifiedEvidence, resolve_evidence_file, verify_evidence

_CALL_EDGE_KINDS = frozenset({"call", "dispatch", "mapper", "include"})
_TASK_DEPS_DDL = (
    """
    CREATE TABLE IF NOT EXISTS scheduler_task_deps (
        task_id TEXT NOT NULL,
        depends_on_task_id TEXT NOT NULL,
        PRIMARY KEY (task_id, depends_on_task_id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_scheduler_task_deps_dep
    ON scheduler_task_deps(depends_on_task_id)
    """,
)


def ensure_task_deps_table(store: BlackboardStore) -> None:
    """Create `scheduler_task_deps` if not already initialized by BlackboardScheduler."""
    has = store.conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='scheduler_task_deps'"
    ).fetchone()
    if has is None:
        with store.transaction(immediate=True) as conn:
            for ddl in _TASK_DEPS_DDL:
                conn.execute(ddl)


def add_task_dependencies(store: BlackboardStore, deps: Iterable[tuple[str, str]]) -> None:
    """Persist `(task_id, depends_on_task_id)` DAG edges idempotently."""
    pairs = [(t, d) for t, d in deps if t and d and t != d]
    if not pairs:
        return
    ensure_task_deps_table(store)
    with store.transaction(immediate=True) as conn:
        conn.executemany(
            "INSERT OR IGNORE INTO scheduler_task_deps (task_id, depends_on_task_id) VALUES (?, ?)",
            pairs,
        )


def _downstream_callee_summaries(
    store: BlackboardStore,
    symbol_id: str,
    skill_id: str,
    *,
    exclude_id: str | None = None,
    closure_depth: int = 12,
) -> list[MethodSummary]:
    """Return valid summaries for `skill_id` strictly reachable downstream from `symbol_id`."""
    valid = [
        s for s in store.list_summaries(skill_id=skill_id, status="valid")
        if s.id != exclude_id
    ]
    if not valid:
        return []
    fwd: dict[str, set[str]] = defaultdict(set)
    for edge in store.list_edges():
        if edge.kind in _CALL_EDGE_KINDS:
            fwd[edge.src].add(edge.dst)
    callees: set[str] = set()
    visited: set[str] = {symbol_id}
    queue: deque[tuple[str, int]] = deque([(symbol_id, 0)])
    while queue:
        cur, depth = queue.popleft()
        if depth >= closure_depth:
            continue
        for nxt in fwd.get(cur, ()):
            if nxt != symbol_id:
                callees.add(nxt)
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, depth + 1))
    return [s for s in valid if s.symbol_id in callees]


class SummaryValidationError(ValueError):
    """Raised when a SummarizeOutput lacks valid verified evidence."""


class InvalidationReport(BaseModel):
    summary_id: str
    executed: bool
    needs_confirm: bool
    affected_summaries: list[str] = Field(default_factory=list)
    affected_units: list[str] = Field(default_factory=list)
    affected_hypotheses: list[str] = Field(default_factory=list)
    revoked_steps: list[tuple[str, str]] = Field(default_factory=list)
    reenqueued_tasks: list[str] = Field(default_factory=list)
    resummarized_tasks: list[str] = Field(default_factory=list)
    reason: str = ""
    actor: str = ""


class DisputeResolution(BaseModel):
    disputed_summary_id: str
    accepted: bool
    changed: bool
    new_summary_id: str | None = None
    invalidation: InvalidationReport | None = None
    reason: str = ""
    tokens_in: int = 0
    tokens_out: int = 0
    cost: float = 0.0


def _short_hash(*parts: str) -> str:
    return sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]


def _record_types(store: BlackboardStore) -> set[str]:
    """Return Java class FQCNs declared as `record` from T03 index_details (if present)."""
    has_table = store.conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='index_details'"
    ).fetchone()
    if has_table is None:
        return set()
    rows = store.conn.execute(
        "SELECT s.id, d.detail_json FROM symbols s JOIN index_details d ON s.id = d.id WHERE s.kind = 'class'"
    ).fetchall()
    records: set[str] = set()
    for row in rows:
        detail = json.loads(row["detail_json"])
        if detail.get("declaration_kind") == "record":
            records.add(row["id"].removeprefix("java:"))
    return records


def _is_record_accessor(symbol_id: str, record_classes: set[str], outgoing_map: dict[str, set[str]]) -> bool:
    if symbol_id in outgoing_map or not record_classes:
        return False
    owner = symbol_id.removeprefix("java:").partition("#")[0]
    return owner in record_classes


# ---------------------------------------------------------------- hot methods (inverse topo)

def find_hot_methods_topo(
    store: BlackboardStore,
    run_id: str,
    skill_id: str,
    hot_threshold: int = 3,
    *,
    closure_depth: int = 12,
) -> list[str]:
    """Identify hot methods traversed by >= `hot_threshold` applicable units in inverse topological order.

    Bottom-up ordering guarantees callees (e.g. DAO / Mapper / utility wrappers) come BEFORE
    their callers (e.g. Service methods). Mutual recursion cycles are broken deterministically.
    """
    store.get_run(run_id)
    if hot_threshold <= 0:
        return []

    symbols_by_id = {s.id: s for s in store.list_symbols()}
    targets_by_id = {t.id: t for t in store.list_targets()}
    edges = store.list_edges()
    closure_graph = build_closure_graph(store, edges=edges, targets_by_id=targets_by_id)

    fwd: dict[str, set[str]] = defaultdict(set)
    for e in edges:
        if e.kind in _CALL_EDGE_KINDS:
            fwd[e.src].add(e.dst)

    record_classes = _record_types(store)
    has_any_path = any(s.path for s in symbols_by_id.values() if s.kind == "method")

    units = [
        u for u in store.list_units(skill_id=skill_id)
        if u.applicable and u.status != UnitStatus.not_applicable
    ]

    counts: dict[str, set[str]] = defaultdict(set)
    for unit in units:
        closure = unit_closure_symbols(store, unit, closure_depth=closure_depth, graph=closure_graph)
        own_entry = unit.prefilter.get("entry_symbol")
        if not own_entry and unit.unit_mode == "entry":
            target = targets_by_id.get(unit.target_id)
            own_entry = target.symbol_id if target else None
        for sid in closure:
            if sid == own_entry:
                continue
            sym = symbols_by_id.get(sid)
            if sym is None or sym.kind != "method":
                continue
            if has_any_path and not sym.path:
                continue
            if _is_record_accessor(sid, record_classes, fwd):
                continue
            counts[sid].add(unit.id)

    hot_set = {sid for sid, uids in counts.items() if len(uids) >= hot_threshold}
    if not hot_set:
        return []

    # Build dependency graph among hot methods: callee -> caller (caller depends on callee)
    dependents: dict[str, set[str]] = {h: set() for h in hot_set}
    in_degree: dict[str, int] = dict.fromkeys(hot_set, 0)

    for caller in hot_set:
        visited: set[str] = {caller}
        queue: deque[tuple[str, int]] = deque([(caller, 0)])
        callees_hit: set[str] = set()
        while queue:
            cur, depth = queue.popleft()
            if depth >= closure_depth:
                continue
            for nxt in fwd.get(cur, ()):
                if nxt in hot_set and nxt != caller:
                    callees_hit.add(nxt)
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, depth + 1))
        for callee in callees_hit:
            dependents[callee].add(caller)
            in_degree[caller] += 1

    # Kahn's algorithm with deterministic cycle breaking
    order: list[str] = []
    remaining = set(hot_set)
    ready = sorted(n for n in remaining if in_degree[n] == 0)

    while remaining:
        if not ready:
            # Break cycle by choosing the remaining node with fewest unsatisfied callees
            pick = min(remaining, key=lambda n: (in_degree[n], n))
            ready = [pick]
        node = ready.pop(0)
        if node not in remaining:
            continue
        remaining.remove(node)
        order.append(node)
        for caller in sorted(dependents[node]):
            if caller in remaining:
                in_degree[caller] = max(0, in_degree[caller] - 1)
                if in_degree[caller] == 0 and caller not in ready:
                    ready.append(caller)
                    ready.sort()

    return order


# ---------------------------------------------------------------- validity_key & save_method_summary

def compute_validity_key(
    store: BlackboardStore,
    run_id: str,
    symbol_id: str,
    skill: SkillSpec,
    used_summary_ids: list[str],
    *,
    src_root: Path | None = None,
) -> str:
    """Compute summary validity key matching T12 `incremental.compute_summary_validity_key`."""
    store.get_run(run_id)
    symbol = store.get_symbol(symbol_id)
    files_map = {f.path: f.blob_oid_or_sha256 for f in store.list_files() if f.in_scope}
    blob = files_map.get(symbol.path) if (symbol and symbol.path) else None
    if not blob and src_root is not None and symbol and symbol.path:
        path = Path(src_root) / symbol.path
        if path.is_file():
            blob = sha256(path.read_bytes()).hexdigest()
    if not blob:
        blob = sha256((symbol.signature if symbol else symbol_id).encode("utf-8")).hexdigest()

    deps = {s.id: s.validity_key for s in store.list_summaries(status="valid")}
    dep_keys = sorted(deps.get(sid) or sid for sid in set(used_summary_ids))
    payload = [blob, skill.version, dep_keys]
    return sha256(json.dumps(payload, separators=(",", ":")).encode("utf-8")).hexdigest()


def _next_summary_id(store: BlackboardStore) -> str:
    existing = store.list_summaries()
    max_num = 0
    for s in existing:
        if s.id.startswith("S-") and s.id[2:].isdigit():
            max_num = max(max_num, int(s.id[2:]))
    return f"S-{max_num + 1:03d}"


def _potential_citation_count(
    store: BlackboardStore,
    summary_id: str,
    symbol_id: str,
    skill_id: str,
    closure_depth: int = 12,
) -> int:
    recorded_units = {
        u.unit_id for u in store.list_summary_uses(summary_id=summary_id)
        if u.unit_id
    }
    applicable_units = [
        unit for unit in store.list_units(skill_id=skill_id)
        if unit.applicable and unit.status != UnitStatus.not_applicable
    ]
    closure_graph = build_closure_graph(store) if applicable_units else None
    closure_units = {
        unit.id
        for unit in applicable_units
        if symbol_id in unit_closure_symbols(store, unit, closure_depth=closure_depth, graph=closure_graph)
    }
    return len(recorded_units | closure_units)


def save_method_summary(
    store: BlackboardStore,
    run_id: str,
    symbol_id: str,
    skill: SkillSpec,
    output: SummarizeOutput,
    attempt_ref: str | None = None,
    *,
    src_root: Path | None = None,
    run_dir: Path | None = None,
    summary_id: str | None = None,
    challenge_threshold: int = 10,
    citation_count: int | None = None,
    closure_depth: int = 12,
) -> MethodSummary:
    """Validate summary evidence, persist `MethodSummary`, and auto-enqueue challenge if high-citation."""
    store.get_run(run_id)
    in_scope = {f.path for f in store.list_files() if f.in_scope} or None

    # Verify evidence against disk before acquiring SQLite write lock (no orphan rows on rejection).
    verified_results: list[tuple[Any, VerifiedEvidence]] = []
    for item in output.evidence:
        if src_root is None and item.kind in ("code", "config"):
            raise SummaryValidationError("src_root is required to verify code/config summary evidence")
        res = verify_evidence(
            src_root or Path("."),
            store,
            run_id,
            EvidenceInput(**item.model_dump(mode="json")),
            in_scope_paths=in_scope,
            run_dir=run_dir,
        )
        if isinstance(res, Rejection):
            raise SummaryValidationError(f"summary evidence [{item.key}] rejected ({res.code}): {res.reason}")
        verified_results.append((item, res))

    # Allocate sequential ID and persist evidence/summary/uses atomically under BEGIN IMMEDIATE
    # so concurrent worker threads never collide on the same S-NNN id.
    with store.transaction(immediate=True):
        sid = summary_id or _next_summary_id(store)

        valid_summaries = store.list_summaries(status="valid")
        valid_lower_ids = {s.id for s in valid_summaries}
        used_lowers = [uid for uid in output.uses if uid in valid_lower_ids]
        if not verified_results and not used_lowers:
            raise SummaryValidationError(
                f"summary for '{symbol_id}' requires verified evidence or valid lower summaries"
            )

        verified_ev_ids: list[str] = []
        ev_key_to_id: dict[str, str] = {}
        for item, res in verified_results:
            ev_id = f"ev:sum:{sid}:{_short_hash(symbol_id, item.key, res.sha256)}"
            store.insert_evidence(res.to_evidence_record(
                ev_id, relevant=True, producer="summarize", attempt_ref=attempt_ref,
            ))
            verified_ev_ids.append(ev_id)
            ev_key_to_id[item.key] = ev_id

        # Transitive evidence from lower summaries when direct evidence list is empty
        if not verified_ev_ids and used_lowers:
            for lower in valid_summaries:
                if lower.id in used_lowers:
                    verified_ev_ids.extend(e for e in lower.evidence_ids if e not in verified_ev_ids)

        fact_entry = dict(output.facts)
        if used_lowers:
            fact_entry["uses"] = list(used_lowers)
        taint_flows = [
            {
                **tf.model_dump(mode="json", by_alias=True),
                "evidence": [ev_key_to_id.get(k, k) for k in tf.evidence],
            }
            for tf in output.taint_flows
        ]

        validity_key = compute_validity_key(store, run_id, symbol_id, skill, used_lowers, src_root=src_root)
        summary = MethodSummary(
            id=sid,
            symbol_id=symbol_id,
            skill_id=skill.id,
            facts=[fact_entry] if fact_entry else [],
            taint_flows=taint_flows,
            evidence_ids=verified_ev_ids,
            validity_key=validity_key,
            status="valid",
            producer_attempt=attempt_ref,
        )
        store.upsert_summary(summary)
        for lower_id in used_lowers:
            store.add_summary_use(SummaryUse(summary_id=lower_id, step_id=f"summary:{summary.id}"))

    # High-citation protection (docs/analysis.md §4.3): auto-enqueue blind challenge before consumption
    effective_citations = (
        citation_count if citation_count is not None
        else _potential_citation_count(store, summary.id, symbol_id, skill.id)
    )
    if challenge_threshold > 0 and effective_citations >= challenge_threshold:
        dedup_key = f"challenge:summary:{summary.id}"
        ch_task_id = f"T-chs-{_short_hash(dedup_key)}"
        store.enqueue_task(TaskRecord(
            id=ch_task_id,
            type=TaskType.challenge,
            symbol_id=summary.id,
            question=f"Blind-challenge high-citation summary {summary.id} ({symbol_id}, {effective_citations} uses)",
            dedup_key=dedup_key,
            status=TaskStatus.pending,
            attempts_left=1,
        ))
        # Block pending downstream analyze / upper summarize tasks until this high-citation summary
        # passes blind challenge (deps are written while the producing summarize task is still running).
        sum_dedup = f"summarize:{skill.id}:{symbol_id}"
        sum_task_id = f"T-sum-{_short_hash(sum_dedup)}"
        ensure_task_deps_table(store)
        dep_edges: list[tuple[str, str]] = []
        existing_dependents = [
            r["task_id"]
            for r in store.conn.execute(
                "SELECT d.task_id FROM scheduler_task_deps d "
                "JOIN tasks t ON t.id = d.task_id "
                "WHERE d.depends_on_task_id = ? AND t.status = 'pending'",
                (sum_task_id,),
            ).fetchall()
        ]
        for dep_tid in existing_dependents:
            dep_edges.append((dep_tid, ch_task_id))

        pending_analyzes = [
            t for t in store.list_tasks(status=TaskStatus.pending, type=TaskType.analyze)
            if t.unit_id
        ]
        if pending_analyzes:
            units_by_id = {u.id: u for u in store.list_units(skill_id=skill.id)}
            relevant_tasks = [t for t in pending_analyzes if t.unit_id in units_by_id]
            if relevant_tasks:
                graph = build_closure_graph(store)
                for t in relevant_tasks:
                    unit = units_by_id[t.unit_id]  # type: ignore[index]
                    if symbol_id in unit_closure_symbols(store, unit, closure_depth=closure_depth, graph=graph):
                        dep_edges.append((t.id, ch_task_id))
        add_task_dependencies(store, dep_edges)

    return summary


# ---------------------------------------------------------------- cascading invalidation

def _collect_invalidation_blast_radius(
    store: BlackboardStore,
    summary_id: str,
) -> tuple[MethodSummary, list[str], list[str], list[str], list[tuple[str, str]]]:
    """BFS through `summary_uses` and upper summaries' `uses` to locate all impacted records."""
    summaries_by_id = {s.id: s for s in store.list_summaries()}
    if summary_id not in summaries_by_id:
        raise KeyError(f"summary not found: {summary_id}")
    root_summary = summaries_by_id[summary_id]

    all_uses = store.list_summary_uses()

    # Map lower_summary_id -> set[upper_summary_id]
    upper_by_lower: dict[str, set[str]] = defaultdict(set)
    for use in all_uses:
        if use.step_id and use.step_id.startswith("summary:"):
            upper_id = use.step_id.removeprefix("summary:")
            if upper_id in summaries_by_id:
                upper_by_lower[use.summary_id].add(upper_id)
        elif use.unit_id and use.unit_id in summaries_by_id:
            upper_by_lower[use.summary_id].add(use.unit_id)
    for s in summaries_by_id.values():
        for fact in s.facts:
            for lower in fact.get("uses", ()):
                if isinstance(lower, str) and lower in summaries_by_id:
                    upper_by_lower[lower].add(s.id)

    # BFS upward through summary dependency graph
    affected_summaries: list[str] = []
    visited_sums: set[str] = {summary_id}
    queue: deque[str] = deque([summary_id])
    while queue:
        cur = queue.popleft()
        affected_summaries.append(cur)
        for upper in sorted(upper_by_lower.get(cur, ())):
            if upper not in visited_sums:
                visited_sums.add(upper)
                queue.append(upper)

    affected_sum_set = set(affected_summaries)
    hyps_by_id = {h.id: h for h in store.list_hypotheses()}
    hyps_by_unit: dict[str, list[str]] = defaultdict(list)
    for h in hyps_by_id.values():
        hyps_by_unit[h.unit_id].append(h.id)

    units_set: set[str] = set()
    hyps_set: set[str] = set()
    steps_set: set[tuple[str, str]] = set()

    for use in all_uses:
        if use.summary_id not in affected_sum_set:
            continue
        if use.step_id and use.step_id.startswith("summary:"):
            continue
        if use.unit_id and use.unit_id not in summaries_by_id:
            units_set.add(use.unit_id)
            if use.step_id:
                steps_set.add((use.unit_id, use.step_id))
        if use.hyp_id and use.hyp_id in hyps_by_id:
            hyps_set.add(use.hyp_id)
            units_set.add(hyps_by_id[use.hyp_id].unit_id)

    # Also scan active step_answers whose summary_ids reference any invalidated summary
    for unit in store.list_units():
        for ans in store.list_step_answers(unit.id, include_revoked=False):
            if affected_sum_set & set(ans.summary_ids):
                units_set.add(unit.id)
                steps_set.add((unit.id, ans.step_id))

    # Every hypothesis belonging to a unit whose steps were invalidated becomes stale
    for uid in list(units_set):
        for hid in hyps_by_unit.get(uid, ()):
            hyps_set.add(hid)

    return (
        root_summary,
        affected_summaries,
        sorted(units_set),
        sorted(hyps_set),
        sorted(steps_set),
    )


def invalidate_summary(
    store: BlackboardStore,
    run_id: str,
    summary_id: str,
    reason: str,
    actor: str,
    *,
    force: bool = False,
    confirm_over: int = 20,
    events: ExploreEventRecorder | None = None,
    enqueue_resummarize: bool = True,
) -> InvalidationReport:
    """Cascade-invalidate a summary, its upper summaries, dependent steps, and hypotheses.

    If `len(affected_units) > confirm_over` and `force=False`, returns `needs_confirm=True`
    without modifying the blackboard so CLI/UI can ask the user to confirm budget impact.
    """
    store.get_run(run_id)
    root_summary, affected_sums, affected_units, affected_hyps, affected_steps = (
        _collect_invalidation_blast_radius(store, summary_id)
    )

    if len(affected_units) > confirm_over and not force:
        return InvalidationReport(
            summary_id=summary_id,
            executed=False,
            needs_confirm=True,
            affected_summaries=affected_sums,
            affected_units=affected_units,
            affected_hypotheses=affected_hyps,
            revoked_steps=affected_steps,
            reenqueued_tasks=[],
            reason=reason,
            actor=actor,
        )

    recorder = events or ExploreEventRecorder(store, run_id)
    steps_by_unit: dict[str, list[str]] = defaultdict(list)
    for uid, step_id in affected_steps:
        steps_by_unit[uid].append(step_id)

    reenqueued: list[str] = []
    resummarized: list[str] = []
    with store.transaction(immediate=True):
        for sid in affected_sums:
            store.update_summary_status(sid, "superseded")
        if enqueue_resummarize:
            resum_dedup = f"resummarize:{root_summary.skill_id}:{root_summary.symbol_id}:after:{summary_id}"
            resum_tid = f"T-rsum-{_short_hash(resum_dedup)}"
            if store.enqueue_task(TaskRecord(
                id=resum_tid,
                type=TaskType.summarize,
                symbol_id=root_summary.symbol_id,
                question=root_summary.skill_id,
                dedup_key=resum_dedup,
                status=TaskStatus.pending,
                attempts_left=2,
            )):
                resummarized.append(resum_tid)
        for uid, step_ids in steps_by_unit.items():
            store.revoke_step_answers(uid, step_ids)
        for hid in affected_hyps:
            store.update_hypothesis(hid, status=HypStatus.stale)
        for uid in affected_units:
            store.update_unit_state(
                uid,
                UnitStatus.pending,
                reason=f"re-analyze after summary {summary_id} invalidated: {reason}",
            )
            dedup_key = f"reanalyze:{uid}:after:{summary_id}"
            tid = f"T-rean-{_short_hash(dedup_key)}"
            inserted = store.enqueue_task(TaskRecord(
                id=tid,
                type=TaskType.analyze,
                unit_id=uid,
                dedup_key=dedup_key,
                status=TaskStatus.pending,
                attempts_left=2,
            ))
            if inserted:
                reenqueued.append(tid)
        recorder.record_summary_superseded(
            summary_id=summary_id,
            reason=reason,
            actor=actor,
            skill_id=root_summary.skill_id,
            src_symbol=root_summary.symbol_id,
            affected_units=affected_units,
            store=store,
        )

    return InvalidationReport(
        summary_id=summary_id,
        executed=True,
        needs_confirm=False,
        affected_summaries=affected_sums,
        affected_units=affected_units,
        affected_hypotheses=affected_hyps,
        revoked_steps=affected_steps,
        reenqueued_tasks=reenqueued,
        resummarized_tasks=resummarized,
        reason=reason,
        actor=actor,
    )


def restore_summary(
    store: BlackboardStore,
    run_id: str,
    summary_id: str,
    *,
    actor: str = "web",
    reason: str = "restored via workbench",
) -> MethodSummary:
    """Restore a superseded summary back to `valid` and cancel pending recomputation tasks."""
    store.get_run(run_id)
    summaries = {s.id: s for s in store.list_summaries()}
    if summary_id not in summaries:
        raise KeyError(f"summary '{summary_id}' not found")

    _, affected_sums, affected_units, affected_hyps, affected_steps = (
        _collect_invalidation_blast_radius(store, summary_id)
    )
    restored_set = set(affected_sums)
    still_superseded = {
        s.id for s in summaries.values()
        if s.status == "superseded" and s.id not in restored_set
    }
    uses = store.list_summary_uses()

    with store.transaction(immediate=True) as conn:
        for sid in affected_sums:
            store.update_summary_status(sid, "valid")
        conn.execute(
            "UPDATE tasks SET status = 'cancelled' "
            "WHERE status = 'pending' AND (dedup_key LIKE ? OR dedup_key LIKE ?)",
            (f"resummarize:%:after:{summary_id}", f"reanalyze:%:after:{summary_id}"),
        )
        for uid, step_id in affected_steps:
            ans_list = [a for a in store.list_step_answers(uid, include_revoked=True) if a.step_id == step_id]
            for ans in ans_list:
                if ans.revoked and not (set(ans.summary_ids) & still_superseded):
                    conn.execute(
                        "UPDATE step_answers SET revoked = 0 WHERE unit_id = ? AND step_id = ?",
                        (uid, step_id),
                    )
        for hid in affected_hyps:
            hyp = store.get_hypothesis(hid)
            dep_sums = {u.summary_id for u in uses if u.hyp_id == hid or u.unit_id == hyp.unit_id}
            if hyp.status == HypStatus.stale and not (dep_sums & still_superseded):
                store.update_hypothesis(hid, status=HypStatus.pending_review)
        for uid in affected_units:
            unit = store.get_unit(uid)
            dep_sums = {u.summary_id for u in uses if u.unit_id == uid}
            if (
                unit.status == UnitStatus.pending
                and f"after summary {summary_id} invalidated" in (unit.reason or "")
                and not (dep_sums & still_superseded)
            ):
                has_gap = bool(store.list_gaps(unit_id=uid))
                store.update_unit_state(
                    uid,
                    UnitStatus.partial if has_gap else UnitStatus.complete,
                    reason=f"restored after summary {summary_id} ({actor}: {reason})",
                )

    return next(s for s in store.list_summaries() if s.id == summary_id)


# ---------------------------------------------------------------- dispute handling

def _read_symbol_source(
    store: BlackboardStore,
    src_root: Path,
    symbol_id: str,
    *,
    run_dir: Path | None = None,
) -> str:
    sym = store.get_symbol(symbol_id)
    if sym is None or not sym.path:
        return f"// symbol {symbol_id} source unavailable"
    try:
        _, path = resolve_evidence_file(
            Path(src_root),
            sym.path,
            run_dir=run_dir or (store.db_path.parent if getattr(store, "db_path", None) else None),
            require_registered_decompiled=False,
        )
    except (PermissionError, ValueError):
        return f"// file {sym.path} missing"
    if not path.is_file():
        return f"// file {sym.path} missing"
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(1, sym.start_line or 1)
    end = min(len(lines), sym.end_line or len(lines))
    return "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, end + 1))


def _summary_signature(facts: list[dict[str, Any]], taint_flows: list[dict[str, Any]]) -> str:
    cleaned_facts = [{k: v for k, v in f.items() if k != "uses"} for f in facts]
    cleaned_flows = [{k: v for k, v in tf.items() if k != "evidence"} for tf in taint_flows]
    return json.dumps({"facts": cleaned_facts, "taint_flows": cleaned_flows}, sort_keys=True, ensure_ascii=False)


def _resolve_run_dir(store: BlackboardStore, broker: ToolBroker | None) -> Path | None:
    if broker is not None:
        return broker.run.run_dir
    db_path = getattr(store, "db_path", None)
    if db_path is None or str(db_path) == ":memory:":
        return None
    return Path(db_path).parent


def _yasa_enabled_for_run(run_dir: Path | None, config: CorvusConfig | None = None) -> bool:
    if not yasa_cache_ready(run_dir):
        return False
    cfg = config
    if cfg is None and run_dir is not None:
        cfg_path = run_dir / "corvus.yaml"
        if cfg_path.is_file():
            try:
                cfg = load_config(cfg_path)
            except Exception:
                cfg = None
    return resolve_yasa(cfg).mode != "off"


def handle_summary_dispute(
    store: BlackboardStore,
    run_id: str,
    dispute: SummaryDispute,
    skill: SkillSpec,
    adapter: AgentAdapter,
    *,
    src_root: Path,
    active_refs: list[str] = (),
    ev_map: dict[str, str] | None = None,
    broker: ToolBroker | None = None,
    attempt_token: str = "",
    force_invalidate: bool = False,
    confirm_over: int = 20,
    events: ExploreEventRecorder | None = None,
    model: str = "",
    closure_depth: int = 12,
    attempt_ref: str | None = None,
    config: CorvusConfig | None = None,
) -> DisputeResolution:
    """Re-evaluate a disputed summary using verified dispute evidence; cascade-invalidate if changed."""
    store.get_run(run_id)
    summaries_by_id = {s.id: s for s in store.list_summaries()}
    old = summaries_by_id.get(dispute.summary)
    if old is None:
        raise KeyError(f"disputed summary not found: {dispute.summary}")

    # 1. Verify dispute carries at least one verified code/config evidence record
    mapped_ids = [(ev_map or {}).get(k, k) for k in dispute.evidence]
    dispute_evs = [
        ev for ev in store.list_evidence(mapped_ids)
        if ev.status == "verified" and ev.kind in ("code", "config")
    ]
    if not dispute_evs:
        return DisputeResolution(
            disputed_summary_id=old.id,
            accepted=False,
            changed=False,
            reason="dispute rejected: no verified code/config evidence provided",
        )

    # 2. Run an independent re-summarize attempt with the dispute evidence attached
    eff_run_dir = _resolve_run_dir(store, broker)
    code_snippet = _read_symbol_source(store, src_root, old.symbol_id, run_dir=eff_run_dir)
    callees = _downstream_callee_summaries(
        store, old.symbol_id, skill.id, exclude_id=old.id, closure_depth=closure_depth,
    )
    prompt = build_summarize_prompt(
        skill,
        list(active_refs),
        code_snippet,
        callees,
        yasa_enabled=_yasa_enabled_for_run(eff_run_dir, config),
    )
    dispute_block = wrap_untrusted_code(
        f"针对摘要 {old.id} 的异议与已校验代码证据",
        json.dumps(
            {
                "old_summary": {"id": old.id, "facts": old.facts, "taint_flows": old.taint_flows},
                "dispute_reason": dispute.reason,
                "dispute_evidence": [
                    {"id": e.id, "path": e.path, "lines": f"{e.start_line}-{e.end_line}", "quote": e.quote}
                    for e in dispute_evs
                ],
            },
            ensure_ascii=False,
            indent=2,
        ),
    )
    req = AgentRequest(
        role="summarize",
        system=prompt.system,
        user=f"{prompt.user}\n\n{dispute_block}",
        model=model or getattr(adapter, "name", ""),
        run_dir=eff_run_dir,
        attempt_token=attempt_token,
        context={"symbol_id": old.symbol_id, "skill_id": skill.id, "disputed_summary_id": old.id},
    )
    resp = adapter.run(req)
    new_out = SummarizeOutput.model_validate(resp.parsed.model_dump(mode="json"))

    # 3. Compare old vs new semantic conclusion
    new_sig = _summary_signature(
        [dict(new_out.facts)] if new_out.facts else [],
        [tf.model_dump(mode="json", by_alias=True) for tf in new_out.taint_flows],
    )
    old_sig = _summary_signature(old.facts, old.taint_flows)
    if new_sig == old_sig:
        return DisputeResolution(
            disputed_summary_id=old.id,
            accepted=True,
            changed=False,
            reason="re-evaluation confirmed original summary conclusion",
            tokens_in=resp.tokens_in,
            tokens_out=resp.tokens_out,
            cost=resp.cost,
        )

    # 4. Conclusion changed: cascade-invalidate old summary, then save new summary.
    # Pass enqueue_resummarize=False because we are immediately saving the revised replacement summary.
    # If running inside a queued dispute task, block re-enqueued analyze tasks until the new summary commits.
    dispute_task_id = attempt_ref.partition("#")[0] if (attempt_ref and "#" in attempt_ref) else ""
    inv = invalidate_summary(
        store,
        run_id,
        old.id,
        reason=f"dispute accepted: {dispute.reason}",
        actor="analyze_dispute",
        force=force_invalidate,
        confirm_over=confirm_over,
        events=events,
        enqueue_resummarize=False,
    )
    if inv.needs_confirm:
        store.update_summary_status(old.id, "disputed")
        return DisputeResolution(
            disputed_summary_id=old.id,
            accepted=True,
            changed=True,
            new_summary_id=None,
            invalidation=inv,
            reason=f"blast radius ({len(inv.affected_units)} units) exceeds confirm_over={confirm_over}; awaiting confirmation",
            tokens_in=resp.tokens_in,
            tokens_out=resp.tokens_out,
            cost=resp.cost,
        )
    if dispute_task_id and inv.reenqueued_tasks:
        add_task_dependencies(store, [(tid, dispute_task_id) for tid in inv.reenqueued_tasks])
    new_summary = save_method_summary(
        store,
        run_id,
        old.symbol_id,
        skill,
        new_out,
        attempt_ref=attempt_ref or f"dispute:{old.id}",
        src_root=src_root,
        run_dir=eff_run_dir,
        closure_depth=closure_depth,
    )
    return DisputeResolution(
        disputed_summary_id=old.id,
        accepted=True,
        changed=True,
        new_summary_id=new_summary.id,
        invalidation=inv,
        reason="summary updated and dependents cascade-invalidated",
        tokens_in=resp.tokens_in,
        tokens_out=resp.tokens_out,
        cost=resp.cost,
    )


# ---------------------------------------------------------------- scheduler integration helpers

def enqueue_hot_summary_tasks(
    store: BlackboardStore,
    run_id: str,
    skills: list[SkillSpec],
    *,
    hot_threshold: int = 3,
    closure_depth: int = 12,
) -> list[TaskRecord]:
    """Enqueue `summarize` tasks in inverse topological order and record DAG dependencies."""
    fwd: dict[str, set[str]] = defaultdict(set)
    for edge in store.list_edges():
        if edge.kind in _CALL_EDGE_KINDS:
            fwd[edge.src].add(edge.dst)

    enqueued: list[TaskRecord] = []
    dep_edges: list[tuple[str, str]] = []
    for skill in skills:
        ordered = find_hot_methods_topo(
            store, run_id, skill.id, hot_threshold=hot_threshold, closure_depth=closure_depth,
        )
        if not ordered:
            continue
        hot_set = set(ordered)
        rank = {sym: idx for idx, sym in enumerate(ordered)}
        task_id_by_sym: dict[str, str] = {}
        for symbol_id in ordered:
            dedup_key = f"summarize:{skill.id}:{symbol_id}"
            tid = f"T-sum-{_short_hash(dedup_key)}"
            task_id_by_sym[symbol_id] = tid
            task = TaskRecord(
                id=tid,
                type=TaskType.summarize,
                symbol_id=symbol_id,
                question=skill.id,
                dedup_key=dedup_key,
                status=TaskStatus.pending,
                attempts_left=2,
            )
            if store.enqueue_task(task):
                enqueued.append(task)

        # Record acyclic caller -> callee dependencies strictly respecting the topological rank
        # so mutual-recursion cycles broken by Kahn's algorithm can never deadlock the scheduler.
        for caller in ordered:
            caller_rank = rank[caller]
            visited: set[str] = {caller}
            queue: deque[tuple[str, int]] = deque([(caller, 0)])
            while queue:
                cur, depth = queue.popleft()
                if depth >= closure_depth:
                    continue
                for nxt in fwd.get(cur, ()):
                    if nxt in hot_set and nxt != caller and rank[nxt] < caller_rank:
                        dep_edges.append((task_id_by_sym[caller], task_id_by_sym[nxt]))
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append((nxt, depth + 1))

    add_task_dependencies(store, dep_edges)
    return enqueued


def make_dispute_handler(
    *,
    priority: int = 100,
):
    """Build a non-blocking `BlackboardScheduler(dispute_handler=...)` callback.

    Validates that the disputed summary exists and has verified code/config evidence, then enqueues
    a high-priority `summarize` dispute task (`dispute:<summary_id>:<hash>`) so re-evaluation runs
    with its own lease, worker slot, and token accounting outside the Analyze worker.
    """
    def handler(
        store: BlackboardStore,
        run_id: str,
        unit: AuditUnit,
        dispute: SummaryDispute,
        ev_map: dict[str, str],
    ) -> TaskRecord | None:
        summaries_by_id = {s.id: s for s in store.list_summaries()}
        old = summaries_by_id.get(dispute.summary)
        if old is None or old.status != "valid":
            return None
        mapped_ids = [ev_map.get(k, k) for k in dispute.evidence]
        verified_ev_ids = [
            ev.id for ev in store.list_evidence(mapped_ids)
            if ev.status == "verified" and ev.kind in ("code", "config")
        ]
        if not verified_ev_ids:
            return None

        payload = {
            "summary_id": old.id,
            "skill_id": old.skill_id or unit.skill_id,
            "unit_id": unit.id,
            "reason": dispute.reason,
            "evidence_ids": verified_ev_ids,
        }
        dedup_key = f"dispute:{old.id}:{_short_hash(dispute.reason, *sorted(verified_ev_ids))}"
        task = TaskRecord(
            id=f"T-dsp-{_short_hash(dedup_key)}",
            type=TaskType.summarize,
            symbol_id=old.id,
            question=json.dumps(payload, ensure_ascii=False),
            dedup_key=dedup_key,
            status=TaskStatus.pending,
            attempts_left=1,
        )
        if store.enqueue_task(task):
            has_prio = store.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='scheduler_priorities'"
            ).fetchone()
            if has_prio is not None:
                with store.transaction():
                    store.conn.execute(
                        "INSERT INTO scheduler_priorities (task_id, priority) VALUES (?, ?) "
                        "ON CONFLICT (task_id) DO UPDATE SET priority = excluded.priority",
                        (task.id, int(priority)),
                    )
            return task
        return None

    return handler


def make_summary_handler(
    src_root: Path,
    *,
    challenge_threshold: int = 10,
    model: str = "",
    closure_depth: int = 12,
    confirm_over: int = 20,
    config: CorvusConfig | None = None,
):
    """Build a T10 `BlackboardScheduler(summary_handler=...)` callback (supports queued disputes)."""
    def handler(
        *,
        store: BlackboardStore,
        run_id: str,
        task: TaskRecord,
        attempt_no: int,
        logical_attempt_no: int,
        attempt_token: str,
        broker: ToolBroker,
        adapter: AgentAdapter,
        skills: dict[str, SkillSpec],
        events: ExploreEventRecorder,
    ):
        assert task.symbol_id is not None
        if task.dedup_key.startswith("dispute:"):
            payload = json.loads(task.question or "{}")
            summary_id = str(payload.get("summary_id") or task.symbol_id)
            summaries_by_id = {s.id: s for s in store.list_summaries()}
            old = summaries_by_id.get(summary_id)
            if old is None or old.status != "valid":
                return DisputeResolution(
                    disputed_summary_id=summary_id,
                    accepted=False,
                    changed=False,
                    reason="summary no longer valid; skipping queued dispute",
                )
            skill_id = str(payload.get("skill_id") or old.skill_id)
            skill = skills[skill_id] if skill_id in skills else next(iter(skills.values()))
            active_refs = [
                rel
                for c in store.list_conventions()
                if c.status != "rejected"
                for rel in c.active_refs
                if rel in skill.references
            ]
            dispute = SummaryDispute(
                summary=summary_id,
                reason=str(payload.get("reason") or "disputed during analysis"),
                evidence=list(payload.get("evidence_ids") or []),
            )
            return handle_summary_dispute(
                store,
                run_id,
                dispute,
                skill,
                adapter,
                src_root=src_root,
                active_refs=list(dict.fromkeys(active_refs)),
                broker=broker,
                attempt_token=attempt_token,
                confirm_over=confirm_over,
                events=events,
                model=model,
                closure_depth=closure_depth,
                attempt_ref=f"{task.id}#{attempt_no}",
                config=config,
            )

        skill_id = task.question if task.question in skills else next(iter(skills))
        skill = skills[skill_id]
        active_refs = [
            rel
            for c in store.list_conventions()
            if c.status != "rejected"
            for rel in c.active_refs
            if rel in skill.references
        ]
        code_snippet = _read_symbol_source(store, src_root, task.symbol_id, run_dir=broker.run.run_dir)
        callees = _downstream_callee_summaries(
            store, task.symbol_id, skill.id, closure_depth=closure_depth,
        )
        prompt = build_summarize_prompt(
            skill,
            list(dict.fromkeys(active_refs)),
            code_snippet,
            callees,
            yasa_enabled=_yasa_enabled_for_run(broker.run.run_dir, config),
        )
        req = AgentRequest(
            role="summarize",
            system=prompt.system,
            user=prompt.user,
            model=model or getattr(adapter, "name", ""),
            run_dir=broker.run.run_dir,
            attempt_token=attempt_token,
            attempt_no=logical_attempt_no,
            context={"run_id": run_id, "task_id": task.id, "symbol_id": task.symbol_id, "skill_id": skill.id},
        )
        resp = adapter.run(req)
        out = SummarizeOutput.model_validate(resp.parsed.model_dump(mode="json"))
        summary = save_method_summary(
            store,
            run_id,
            task.symbol_id,
            skill,
            out,
            attempt_ref=f"{task.id}#{attempt_no}",
            src_root=src_root,
            run_dir=broker.run.run_dir,
            challenge_threshold=challenge_threshold,
            closure_depth=closure_depth,
        )
        events.record_attempt_verified(
            stage="summarize",
            agent_role="summarize",
            task_id=task.id,
            attempt_no=logical_attempt_no,
            skill_id=skill.id,
            src_symbol=task.symbol_id,
            summary_id=summary.id,
            store=store,
        )
        return resp

    return handler
