"""Multi-agent blackboard scheduler (docs/architecture.md §2-§4).

Coordinates Recon, Summarize (optional T11 hook), Analyze, Followup, Challenge (optional T11 hook),
and Ranker (optional T11 hook) over SQLite WAL + ThreadPoolExecutor with lease renewal, idempotent
commits, evidence validation retries (up to 2 rounds), 80%/100% budget control, and crash recovery.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
import logging
from pathlib import Path
import threading
import time
from typing import Any

from .agents.base import AgentAdapter, AgentRequest, AgentResponse
from .agents.mock_adapter import MockAgentAdapter
from .agents.prompts import (
    build_analyze_prompt,
    build_auth_recon_prompt,
    build_recon_audit_prompt,
    build_recon_prompt,
    build_simple_prompt,
)
from .agents.schemas import (
    AnalyzeOutput,
    AuthSurfaceOutput,
    EvidenceItem,
    ExtraTarget,
    FollowupOutput,
    ReconAuditOutput,
    ReconOutput,
    StepAnswer,
)
from .config import CorvusConfig, resolve_yasa
from .deps_fetcher import MaterializeReport, materialize_dependency_jars
from .discovery import (
    DiscoveryRules,
    SinkRule,
    analyze_coverage_anomalies,
    load_discovery_rules,
    merge_discovery_rules,
    resolve_target_symbols,
    save_discovery_rules,
    upsert_target_with_details,
    validate_discovery_rules,
)
from .explore_events import ExploreEventRecorder
from .goal_composer import (
    compose_goal_chain_units,
    extract_goal_candidate_chains,
    persist_auth_surface_facts,
)
from .goals import (
    BUILTIN_GOALS,
    ResolvedGoal,
    build_goal_skill_spec,
    is_goal_skill_id,
    resolve_goal,
    resolve_goal_reference_path,
)
from .indexer.query import build_index, q_deps, q_entries, q_filters, q_sinks
from .mcp_broker import ToolBroker
from .models import (
    AttemptRecord,
    AuditUnit,
    Convention,
    EvidenceRecord,
    GapRecord,
    HypEvidenceLink,
    HypothesisRecord,
    HypStatus,
    RunStatus,
    SharedFact,
    SkillSpec,
    Stance,
    StepAnswerRecord,
    SummaryUse,
    TargetSymbol,
    TaskRecord,
    TaskStatus,
    TaskType,
    UnitConclusion,
    UnitMode,
    UnitStatus,
)
from .planner import PlanEstimate, build_plan, record_usage_stats
from .prefilter import ClosureGraph, build_closure_graph, generate_and_prefilter_units, unit_closure_symbols
from .scoring import compute_hypothesis_score, compute_path_key, compute_root_key
from .skills import builtin_skills_dir, discover_skills
from .store import BlackboardStore
from .summaries import add_task_dependencies
from .tools.decompiler import DecompilerAdapter
from .tools.protocol import RunContext
from .tools.yasa_mcp import YasaMcpAdapter, yasa_cache_ready
from .validator import (
    EvidenceInput,
    Rejection,
    VerifiedEvidence,
    _is_config_or_dep_file,
    build_relevance_context,
    derive_unit_status,
    validate_step_answer,
    verify_evidence,
)

logger = logging.getLogger(__name__)

_SCHEDULER_TABLES = (
    """
    CREATE TABLE IF NOT EXISTS scheduler_leases (
        task_id TEXT PRIMARY KEY,
        attempt_no INTEGER NOT NULL,
        agent_role TEXT NOT NULL,
        lease_until TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scheduler_receipts (
        idem_key TEXT PRIMARY KEY,
        task_id TEXT NOT NULL,
        attempt_no INTEGER NOT NULL,
        receipt TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scheduler_priorities (
        task_id TEXT PRIMARY KEY,
        priority INTEGER NOT NULL DEFAULT 0
    )
    """,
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

_CLOSING_TASK_TYPES = (TaskType.followup, TaskType.challenge, TaskType.verify)
_ALL_TASK_TYPES = (
    TaskType.recon,
    TaskType.rank,
    TaskType.summarize,
    TaskType.followup,
    TaskType.analyze,
    TaskType.challenge,
    TaskType.verify,
)
_CONFIDENCE_MAP = {"low": 0.3, "medium": 0.6, "high": 0.9}


class GateBlockedError(RuntimeError):
    """Raised when human confirmation gate blocks `run()` (unconfirmed conventions or budget)."""

    def __init__(
        self,
        message: str,
        *,
        missing_conventions: list[str] | None = None,
        budget_exceeded: bool = False,
        plan: PlanEstimate | None = None,
    ):
        super().__init__(message)
        self.missing_conventions = list(missing_conventions or [])
        self.budget_exceeded = budget_exceeded
        self.plan = plan


class StaleAttemptError(RuntimeError):
    """Raised when committing an attempt whose lease has expired or been superseded."""


@dataclass
class ScheduleSummary:
    run_id: str
    status: str
    tasks_succeeded: int = 0
    tasks_failed: int = 0
    tasks_cancelled: int = 0
    units_complete: int = 0
    units_partial: int = 0
    units_skipped_budget: int = 0
    units_failed: int = 0
    tokens_used: int = 0
    budget_wind_down: bool = False
    budget_exhausted: bool = False
    recovered_tasks: list[str] = field(default_factory=list)


@dataclass
class ChallengeBatchSummary:
    run_id: str
    enqueued: int = 0
    succeeded: int = 0
    failed: int = 0
    refuted: int = 0
    not_found: int = 0
    undetermined: int = 0
    tokens_used: int = 0
    target_hyp_ids: list[str] = field(default_factory=list)
    recovered_tasks: list[str] = field(default_factory=list)


@dataclass
class ReconRunSummary:
    run_id: str
    conventions_proposed: int = 0
    rules_applied: dict[str, int] = field(default_factory=dict)
    rejected_rules: list[str] = field(default_factory=list)
    reindexed: bool = False
    audit_executed: bool = False
    targets_before: int = 0
    targets_after: int = 0
    units_before: int = 0
    units_after: int = 0
    retained_before: int = 0
    retained_after: int = 0
    added_extra_targets: list[str] = field(default_factory=list)
    rejected_extra_targets: list[str] = field(default_factory=list)
    materialized_jars: list[str] = field(default_factory=list)
    materialized_jar_details: list[dict[str, Any]] = field(default_factory=list)
    failed_dependency_jars: list[str] = field(default_factory=list)
    rejected_dependency_jars: list[str] = field(default_factory=list)
    dependency_gaps: list[str] = field(default_factory=list)
    rules_path: str | None = None
    goal_id: str | None = None
    auth_recon_executed: bool = False
    goal_funnel: dict[str, Any] = field(default_factory=dict)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    dt = datetime.fromisoformat(raw)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _short_hash(*parts: str) -> str:
    return sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _role_for_task(task_type: str) -> str:
    return "ranker" if task_type == TaskType.rank else str(task_type)


class BlackboardScheduler:
    """Thread-pool blackboard scheduler with leases, retries, budget caps, and v1 hooks."""

    def __init__(
        self,
        store: BlackboardStore,
        run_dir: Path,
        config: CorvusConfig,
        skills: list[SkillSpec] | dict[str, SkillSpec],
        adapters: dict[str, AgentAdapter],
        broker: ToolBroker,
        *,
        run_id: str | None = None,
        lease_ttl_s: float = 120.0,
        renew_interval_s: float = 30.0,
        summary_handler: Callable[..., Any] | None = None,
        challenge_handler: Callable[..., Any] | None = None,
        ranker_handler: Callable[..., Any] | None = None,
        dispute_handler: Callable[..., Any] | None = None,
    ):
        self.store = store
        self.db_path = store.db_path
        self.run_dir = Path(run_dir)
        self.src_root = broker.run.src_root
        self.run_id = run_id or broker.run.run_id
        self.config = config
        self.skills: dict[str, SkillSpec] = (
            dict(skills) if isinstance(skills, dict) else {s.id: s for s in skills}
        )
        self.adapters = dict(adapters)
        self.broker = broker
        self.lease_ttl_s = lease_ttl_s
        self.renew_interval_s = renew_interval_s
        self.summary_handler = summary_handler
        self.challenge_handler = challenge_handler
        self.ranker_handler = ranker_handler
        self.dispute_handler = dispute_handler
        self.events = ExploreEventRecorder(store, self.run_id)

        # Retain broker adapter instances so worker threads can build thread-local ToolBrokers.
        self._broker_adapters = list({id(a): a for a, _ in broker._operations.values()}.values())
        self._prev_rejections: dict[str, str] = {}
        self._rejection_lock = threading.Lock()
        self._closure_graph: ClosureGraph | None = None
        self._closure_lock = threading.Lock()
        self.last_recon_summary: ReconRunSummary | None = None

        store.get_run(self.run_id)
        with store.transaction() as conn:
            for ddl in _SCHEDULER_TABLES:
                conn.execute(ddl)

    # ---------------------------------------------------------------- helpers

    def _yasa_enabled(self) -> bool:
        return resolve_yasa(self.config).mode != "off" and yasa_cache_ready(self.run_dir)

    def _refresh_yasa_cache_if_enabled(
        self,
        on_progress: Callable[[str], None] | None = None,
    ) -> str | None:
        """Refresh `<run_dir>/.yasa/` after new decompiled JARs are indexed; never blocks recon."""
        def _emit(msg: str) -> None:
            if on_progress is not None:
                try:
                    on_progress(msg)
                except Exception:
                    pass

        try:
            if resolve_yasa(self.config).mode == "off":
                return None
            adapter = YasaMcpAdapter.from_config(self.config)
            if not adapter.doctor().available:
                return None
            for existing in self._broker_adapters:
                if isinstance(existing, YasaMcpAdapter):
                    existing.close()
            try:
                _emit("刷新 YASA 隔离缓存以同步新增反编译文件...")
                res = adapter.prepare(RunContext(self.store, self.run_id, self.src_root, self.run_dir))
                _emit(f"YASA 缓存已刷新（{res.files} 文件：{res.detail}）")
                return res.detail
            finally:
                adapter.close()
        except Exception as exc:
            logger.warning("YASA cache refresh failed for run %s: %s", self.run_id, exc)
            _emit(f"YASA 缓存刷新失败（已跳过，不阻断 recon）：{exc}")
            return None

    def _adapter_for(self, role: str) -> AgentAdapter:
        candidates = [role]
        if role in ("recon_audit", "auth_recon"):
            candidates.append("recon")
        elif role == "rank":
            candidates.append("ranker")
        elif role == "ranker":
            candidates.append("rank")
        candidates.append("default")
        for key in candidates:
            if key in self.adapters:
                return self.adapters[key]
        raise KeyError(f"no AgentAdapter registered for role '{role}'")

    def _model_for(self, role: str) -> str:
        cfg_key = "ranker" if role == "rank" else role
        agent_cfg = self.config.agents.get(cfg_key)
        if agent_cfg is None and role in ("recon_audit", "auth_recon"):
            agent_cfg = self.config.agents.get("recon")
        return agent_cfg.model if agent_cfg else ""

    def _timeout_for(self, role: str) -> int:
        cfg_key = "ranker" if role == "rank" else role
        agent_cfg = self.config.agents.get(cfg_key)
        if agent_cfg is None and role in ("recon_audit", "auth_recon"):
            agent_cfg = self.config.agents.get("recon")
        return agent_cfg.timeout_s if agent_cfg else 600

    def _make_worker_broker(self, worker_store: BlackboardStore) -> ToolBroker:
        ctx = RunContext(worker_store, self.run_id, self.src_root, self.run_dir)
        allowed = set(self.broker.allowed_operations) if self.broker.allowed_operations is not None else None
        return ToolBroker(
            ctx,
            adapters=self._broker_adapters,
            allowed_operations=allowed,
            max_calls=self.broker.max_calls,
            max_tool_seconds=self.broker.max_tool_seconds,
        )

    def _in_scope_paths(self, conn_store: BlackboardStore) -> set[str] | None:
        files = conn_store.list_files()
        if not files:
            return None
        return {f.path for f in files if f.in_scope}

    def _active_refs_for_skill(self, conn_store: BlackboardStore, skill: SkillSpec) -> list[str]:
        refs: list[str] = []
        for conv in conn_store.list_conventions():
            if conv.status == "rejected":
                continue
            for rel in conv.active_refs:
                if rel in skill.references and rel not in refs:
                    refs.append(rel)
        return refs

    def _used_tokens(self, conn_store: BlackboardStore) -> int:
        row = conn_store.conn.execute(
            "SELECT COALESCE(SUM(COALESCE(tokens_in, 0) + COALESCE(tokens_out, 0)), 0) FROM attempts"
        ).fetchone()
        return int(row[0])

    def _budget_max_tokens(self, conn_store: BlackboardStore) -> int:
        run = conn_store.get_run(self.run_id)
        return int(self.config.budget.get("max_tokens", run.budget.get("max_tokens", 0)) or 0)

    def _budget_max_hours(self, conn_store: BlackboardStore) -> float:
        run = conn_store.get_run(self.run_id)
        return float(self.config.budget.get("max_hours", run.budget.get("max_hours", 0)) or 0)

    def _set_task_priority(self, conn_store: BlackboardStore, task_id: str, priority: int) -> None:
        with conn_store.transaction():
            conn_store.conn.execute(
                "INSERT INTO scheduler_priorities (task_id, priority) VALUES (?, ?) "
                "ON CONFLICT (task_id) DO UPDATE SET priority = excluded.priority",
                (task_id, int(priority)),
            )

    def _next_attempt_no(self, conn_store: BlackboardStore, task_id: str) -> tuple[int, int]:
        """Return (next_db_attempt_no, logical_attempt_round)."""
        attempts = conn_store.list_attempts(task_id)
        next_db = (attempts[-1].no + 1) if attempts else 1
        logical_round = sum(1 for a in attempts if a.status == "running") + 1
        return next_db, logical_round

    def _get_closure_graph(self, conn_store: BlackboardStore) -> ClosureGraph:
        with self._closure_lock:
            if self._closure_graph is None:
                self._closure_graph = build_closure_graph(conn_store)
            return self._closure_graph

    def _invalidate_closure_graph(self) -> None:
        with self._closure_lock:
            self._closure_graph = None

    def _unit_closure_symbols(
        self,
        conn_store: BlackboardStore,
        unit: AuditUnit,
        target: TargetSymbol | None = None,
    ) -> set[str]:
        graph = self._get_closure_graph(conn_store)
        closure = set(unit_closure_symbols(
            conn_store, unit, self.config.prefilter.closure_depth, graph=graph,
        ))
        if target is not None and target.symbol_id:
            closure.add(target.symbol_id)
        for key in ("chain", "sinks", "entries", "symbols"):
            val = unit.prefilter.get(key)
            if isinstance(val, list):
                closure.update(x for x in val if isinstance(x, str))
        for key in ("entry_symbol", "sink_symbol", "sink_caller"):
            val = unit.prefilter.get(key)
            if isinstance(val, str) and val:
                closure.add(val)
        return closure

    def _resolve_active_goal_context(
        self,
    ) -> tuple[ResolvedGoal, SkillSpec, dict[str, SkillSpec]] | None:
        """Resolve `(ResolvedGoal, goal_skill_spec, impact_specs)` when goal mode is active, else None."""
        cfg_goal_id = (self.config.goal.id or "").strip() if self.config.goal else ""
        frozen_goal_sid = next((sid for sid in self.skills if is_goal_skill_id(sid)), None)
        if not cfg_goal_id and frozen_goal_sid is None:
            return None

        custom_dir = Path(self.config.skills.custom_dir) if self.config.skills.custom_dir else None
        catalog = discover_skills(builtin_skills_dir(), custom_dir=custom_dir)
        for sid, spec in self.skills.items():
            if not is_goal_skill_id(sid):
                catalog[sid] = spec

        if cfg_goal_id:
            goal = resolve_goal(self.config, available_skills=catalog)
        else:
            assert frozen_goal_sid is not None
            slug = frozen_goal_sid[len("goal-"):]
            if slug in BUILTIN_GOALS:
                goal = resolve_goal(self.config, available_skills=catalog, override_goal=slug)
            else:
                frozen_spec = self.skills[frozen_goal_sid]
                inferred_impacts: list[str] = []
                for rel in frozen_spec.references:
                    fname = Path(rel).name
                    if "--" in fname:
                        src_sid = fname.split("--", 1)[0]
                        if (
                            src_sid in catalog
                            and str(catalog[src_sid].unit_mode) == str(UnitMode.sink)
                            and src_sid not in inferred_impacts
                        ):
                            inferred_impacts.append(src_sid)
                if not inferred_impacts:
                    inferred_impacts = [
                        sid for sid, sp in catalog.items() if str(sp.unit_mode) == str(UnitMode.sink)
                    ][:1]
                goal = resolve_goal(
                    self.config,
                    available_skills=catalog,
                    override_goal=slug,
                    override_impact_skills=inferred_impacts,
                )

        if goal is None:
            return None
        goal_skill = self.skills.get(goal.skill_id)
        if goal_skill is None:
            goal_skill = build_goal_skill_spec(goal, catalog)
            self.skills[goal.skill_id] = goal_skill
        impact_specs = {sid: catalog[sid] for sid in goal.impact_skills}
        return goal, goal_skill, impact_specs

    def _normalize_active_references(
        self,
        raw_active_refs: dict[str, list[str]],
        goal_ctx: tuple[ResolvedGoal, SkillSpec, dict[str, SkillSpec]] | None,
    ) -> dict[str, list[str]]:
        """Validate `active_references` and normalize cross-skill cards onto `goal-<id>` when active."""
        valid_refs_by_skill: dict[str, list[str]] = {}
        for sid, rels in raw_active_refs.items():
            spec = self.skills.get(sid)
            if spec is not None:
                if is_goal_skill_id(sid):
                    bucket = valid_refs_by_skill.setdefault(sid, [])
                    for rel in rels:
                        mapped = rel if rel in spec.references else resolve_goal_reference_path(spec, sid, rel)
                        if mapped and mapped in spec.references and mapped not in bucket:
                            bucket.append(mapped)
                    if not bucket:
                        valid_refs_by_skill.pop(sid, None)
                else:
                    valid = [r for r in rels if r in spec.references]
                    if valid:
                        bucket = valid_refs_by_skill.setdefault(sid, [])
                        for r in valid:
                            if r not in bucket:
                                bucket.append(r)
                continue

            if goal_ctx is not None:
                _, goal_skill, _ = goal_ctx
                bucket = valid_refs_by_skill.setdefault(goal_skill.id, [])
                for rel in rels:
                    mapped = resolve_goal_reference_path(goal_skill, sid, rel)
                    if mapped and mapped in goal_skill.references and mapped not in bucket:
                        bucket.append(mapped)
                if not bucket:
                    valid_refs_by_skill.pop(goal_skill.id, None)
        return valid_refs_by_skill

    def _normalize_goal_discovery_rules(
        self,
        rules: DiscoveryRules,
        goal_ctx: tuple[ResolvedGoal, SkillSpec, dict[str, SkillSpec]] | None,
    ) -> DiscoveryRules:
        """Map `goal-<id>`-tagged dynamic sink/fallback rules onto an underlying impact sink skill."""
        if goal_ctx is None:
            return rules
        goal, goal_skill, impact_specs = goal_ctx
        default_impact = goal.impact_skills[0]
        norm_sinks: list[SinkRule] = []
        changed = False
        for r in rules.extra_sinks:
            if r.skill_id == goal_skill.id:
                target_sid = r.category.strip() if r.category.strip() in impact_specs else default_impact
                norm_sinks.append(
                    SinkRule(
                        owner=r.owner,
                        method=r.method,
                        skill_id=target_sid,
                        category=r.category or target_sid,
                        reason=r.reason,
                    )
                )
                changed = True
            else:
                norm_sinks.append(r)

        norm_kw = {k: list(v) for k, v in rules.fallback_keywords.items()}
        if goal_skill.id in norm_kw:
            pats = norm_kw.pop(goal_skill.id)
            merged_pats = list(dict.fromkeys([*norm_kw.get(default_impact, []), *pats]))
            if merged_pats:
                norm_kw[default_impact] = merged_pats
            changed = True

        if not changed:
            return rules
        return DiscoveryRules(
            frameworks=list(rules.frameworks),
            entry_annotations=list(rules.entry_annotations),
            entry_base_classes=list(rules.entry_base_classes),
            extra_sinks=norm_sinks,
            extra_controls=list(rules.extra_controls),
            fallback_keywords=norm_kw,
        )

    def _refresh_units_after_discovery(
        self,
        merged_rules: DiscoveryRules,
        goal_ctx: tuple[ResolvedGoal, SkillSpec, dict[str, SkillSpec]] | None,
    ) -> None:
        regular_skills = [s for s in self.skills.values() if not is_goal_skill_id(s.id)]
        if regular_skills:
            generate_and_prefilter_units(
                self.store,
                self.run_id,
                regular_skills,
                closure_depth=self.config.prefilter.closure_depth,
                src_root=self.src_root,
                discovery_rules=merged_rules,
            )
        if goal_ctx is not None:
            goal, goal_skill, impact_specs = goal_ctx
            compose_goal_chain_units(
                self.store,
                self.run_id,
                goal,
                goal_skill,
                impact_specs,
                closure_depth=self.config.prefilter.closure_depth,
                src_root=self.src_root,
                run_dir=self.run_dir,
            )

    def _filter_shared_facts_for_unit(
        self,
        conn_store: BlackboardStore,
        shared_facts: list[SharedFact],
        unit: AuditUnit,
        target: TargetSymbol | None,
        closure: set[str],
    ) -> list[SharedFact]:
        if not shared_facts:
            return []
        is_goal_unit = is_goal_skill_id(unit.skill_id)
        explicit_ids: set[str] = set()
        unit_entries: set[str] = set()
        if is_goal_unit:
            raw_sf_ids = unit.prefilter.get("shared_fact_ids")
            if isinstance(raw_sf_ids, list):
                explicit_ids = {str(x) for x in raw_sf_ids if isinstance(x, str) and x}
            raw_entries = unit.prefilter.get("entries")
            if isinstance(raw_entries, list):
                unit_entries = {str(x) for x in raw_entries if isinstance(x, str) and x}
            entry_sym = unit.prefilter.get("entry_symbol")
            if isinstance(entry_sym, str) and entry_sym:
                unit_entries.add(entry_sym)

        closure_owners = {
            sid.removeprefix("java:").partition("#")[0]
            for sid in closure
            if sid
        }
        unit_paths = {p.replace("\\", "/").lstrip("./") for p in unit.dep_files if p}
        if target is not None:
            sym = conn_store.get_symbol(target.symbol_id)
            if sym and sym.path:
                unit_paths.add(sym.path.replace("\\", "/").lstrip("./"))

        prioritized: list[SharedFact] = []
        filtered: list[SharedFact] = []
        for sf in shared_facts:
            if is_goal_unit and (sf.id in explicit_ids or sf.kind == "auth.routing_semantics"):
                prioritized.append(sf)
                continue
            if is_goal_unit and explicit_ids and sf.kind in ("auth.entry_surface", "auth.bypass_primitive"):
                if sf.kind == "auth.entry_surface" and sf.scope_symbol_or_path in unit_entries:
                    prioritized.append(sf)
                continue
            scope = (sf.scope_symbol_or_path or "").strip()
            if not scope or scope in ("*", "global", "project", "app"):
                filtered.append(sf)
                continue
            if scope in closure or f"java:{scope}" in closure:
                filtered.append(sf)
                continue
            owner = scope.removeprefix("java:").partition("#")[0]
            if owner and owner in closure_owners:
                filtered.append(sf)
                continue
            norm_path = scope.replace("\\", "/").lstrip("./")
            if norm_path in unit_paths or _is_config_or_dep_file(norm_path):
                filtered.append(sf)
        return [*prioritized, *filtered]

    def _task_skill_id(self, conn_store: BlackboardStore, task: TaskRecord) -> str | None:
        """Resolve which `skill_id` owns `task` (or None for run-level tasks like `recon`)."""
        if task.type == TaskType.recon:
            return None
        if task.unit_id:
            row = conn_store.conn.execute("SELECT skill_id FROM units WHERE id = ?", (task.unit_id,)).fetchone()
            return str(row["skill_id"]) if row else None
        if task.type == TaskType.summarize:
            if task.question in self.skills:
                return task.question
            if task.dedup_key.startswith(("summarize:", "resummarize:")):
                parts = task.dedup_key.split(":", 2)
                if len(parts) >= 2 and parts[1]:
                    return parts[1]
            if task.dedup_key.startswith("dispute:") and task.symbol_id:
                row = conn_store.conn.execute(
                    "SELECT skill_id FROM summaries WHERE id = ?", (task.symbol_id,),
                ).fetchone()
                if row:
                    return str(row["skill_id"])
            if task.question and task.question.startswith("{"):
                try:
                    data = json.loads(task.question)
                    if isinstance(data, dict) and data.get("skill_id"):
                        return str(data["skill_id"])
                except json.JSONDecodeError:
                    pass
        if task.type == TaskType.challenge and task.dedup_key.startswith("challenge:summary:") and task.symbol_id:
            row = conn_store.conn.execute(
                "SELECT skill_id FROM summaries WHERE id = ?", (task.symbol_id,),
            ).fetchone()
            return str(row["skill_id"]) if row else None
        return None

    def _claim_next_task(
        self,
        conn_store: BlackboardStore,
        allowed_types: tuple[TaskType, ...] = _ALL_TASK_TYPES,
        *,
        role_override: str | None = None,
    ) -> tuple[TaskRecord, int, int, str] | None:
        """Atomically claim the highest-priority ready pending task for active `self.skills`."""
        effective_types = [
            str(t) for t in allowed_types
            if not (self.summary_handler is None and t == TaskType.summarize)
        ]
        if not effective_types:
            return None

        placeholders = ",".join("?" * len(effective_types))
        params: list[Any] = list(effective_types)

        # Ignore pending summarize dependencies when summaries are disabled (`--no-summaries`),
        # so leftover summarize tasks from an earlier full run never deadlock analyze tasks.
        dep_blocker_extra = " AND dep.type != 'summarize'" if self.summary_handler is None else ""

        skill_ids = sorted(self.skills.keys())
        skill_filter_sql = ""
        if skill_ids:
            sk_ph = ",".join("?" * len(skill_ids))
            sum_like_sql = " OR ".join("t.dedup_key LIKE ?" for _ in skill_ids)
            skill_filter_sql = f"""
              AND (
                  t.type = 'recon'
                  OR (t.unit_id IS NOT NULL AND EXISTS (
                      SELECT 1 FROM units u WHERE u.id = t.unit_id AND u.skill_id IN ({sk_ph})
                  ))
                  OR (t.type = 'summarize' AND (
                      t.question IN ({sk_ph})
                      OR ({sum_like_sql})
                      OR (t.dedup_key LIKE 'dispute:%' AND EXISTS (
                          SELECT 1 FROM summaries ms WHERE ms.id = t.symbol_id AND ms.skill_id IN ({sk_ph})
                      ))
                      OR (
                          COALESCE(t.question, '') = ''
                          AND t.dedup_key NOT LIKE 'summarize:%'
                          AND t.dedup_key NOT LIKE 'resummarize:%'
                          AND t.dedup_key NOT LIKE 'dispute:%'
                      )
                  ))
                  OR (t.type = 'challenge' AND t.dedup_key LIKE 'challenge:summary:%' AND EXISTS (
                      SELECT 1 FROM summaries ms WHERE ms.id = t.symbol_id AND ms.skill_id IN ({sk_ph})
                  ))
              )
            """
            params.extend(skill_ids)
            params.extend(skill_ids)
            params.extend(f"summarize:{sid}:%" for sid in skill_ids)
            params.extend(skill_ids)
            params.extend(skill_ids)

        sql = f"""
            SELECT t.id
            FROM tasks t
            LEFT JOIN scheduler_priorities p ON p.task_id = t.id
            WHERE t.status = 'pending'
              AND t.type IN ({placeholders})
              {skill_filter_sql}
              AND NOT EXISTS (
                  SELECT 1
                  FROM scheduler_task_deps d
                  JOIN tasks dep ON dep.id = d.depends_on_task_id
                  WHERE d.task_id = t.id
                    AND dep.status IN ('pending', 'running'){dep_blocker_extra}
              )
            ORDER BY
                CASE
                    WHEN t.type = 'recon' THEN 0
                    WHEN t.type = 'rank' THEN 1
                    WHEN t.type = 'summarize' THEN 2
                    WHEN t.type = 'challenge' AND t.dedup_key LIKE 'challenge:summary:%' THEN 3
                    WHEN t.type = 'followup' THEN 4
                    WHEN t.type = 'analyze' THEN 5
                    WHEN t.type = 'challenge' THEN 6
                    WHEN t.type = 'verify' THEN 7
                    ELSE 9
                END ASC,
                COALESCE(p.priority, 0) DESC,
                t.seq ASC
            LIMIT 1
        """
        with conn_store.transaction(immediate=True) as conn:
            row = conn.execute(sql, params).fetchone()
            if row is None:
                return None
            task_id = row["id"]
            conn.execute("UPDATE tasks SET status = 'running' WHERE id = ?", (task_id,))
            task = conn_store.get_task(task_id)
            db_no, logical_no = self._next_attempt_no(conn_store, task_id)
            role = role_override or _role_for_task(task.type)
            model = self._model_for(role)
            lease_until = _iso(_utc_now() + timedelta(seconds=self.lease_ttl_s))
            conn_store.insert_attempt(AttemptRecord(
                task_id=task_id,
                no=db_no,
                agent_role=role,
                model=model,
                lease_until=lease_until,
                status="running",
            ))
            conn.execute(
                "INSERT INTO scheduler_leases (task_id, attempt_no, agent_role, lease_until) VALUES (?, ?, ?, ?) "
                "ON CONFLICT (task_id) DO UPDATE SET attempt_no=excluded.attempt_no, "
                "agent_role=excluded.agent_role, lease_until=excluded.lease_until",
                (task_id, db_no, role, lease_until),
            )
            if task.unit_id:
                unit = conn_store.get_unit(task.unit_id)
                if unit.status == UnitStatus.pending:
                    conn_store.update_unit_state(unit.id, UnitStatus.in_progress)
            return task, db_no, logical_no, lease_until

    def _effective_lease_until(self, conn_store: BlackboardStore, task_id: str, latest: AttemptRecord | None) -> datetime | None:
        row = conn_store.conn.execute(
            "SELECT lease_until FROM scheduler_leases WHERE task_id = ?",
            (task_id,),
        ).fetchone()
        lease_a = _parse_iso(row["lease_until"]) if row else None
        lease_b = _parse_iso(latest.lease_until) if latest else None
        if lease_a and lease_b:
            return max(lease_a, lease_b)
        return lease_a or lease_b

    def _start_lease_heartbeat(
        self,
        task_id: str,
        attempt_no: int,
        token: str,
    ) -> tuple[threading.Event, threading.Thread]:
        stop = threading.Event()
        token_digest = sha256(token.encode("utf-8")).hexdigest()

        def renew_once(hb_store: BlackboardStore) -> bool:
            """Atomically extend lease and MCP token; return False only if attempt ended or was superseded."""
            new_lease = _iso(_utc_now() + timedelta(seconds=self.lease_ttl_s))
            new_token_exp = time.time() + self.lease_ttl_s
            with hb_store.transaction(immediate=True) as conn:
                lease_row = conn.execute(
                    "SELECT attempt_no FROM scheduler_leases WHERE task_id = ?",
                    (task_id,),
                ).fetchone()
                if lease_row is None or int(lease_row["attempt_no"]) != attempt_no:
                    return False
                task_row = conn.execute(
                    "SELECT status FROM tasks WHERE id = ?",
                    (task_id,),
                ).fetchone()
                if task_row is None or task_row["status"] != TaskStatus.running:
                    return False
                conn.execute(
                    "UPDATE scheduler_leases SET lease_until = ? WHERE task_id = ? AND attempt_no = ?",
                    (new_lease, task_id, attempt_no),
                )
                conn.execute(
                    "UPDATE mcp_attempt_tokens SET expires_at = ? WHERE digest = ? AND run_id = ?",
                    (new_token_exp, token_digest, self.run_id),
                )
            return True

        def renew_loop() -> None:
            hb_store: BlackboardStore | None = None
            wait_s = self.renew_interval_s
            try:
                while not stop.wait(wait_s):
                    try:
                        if hb_store is None:
                            hb_store = BlackboardStore(self.db_path)
                        if not renew_once(hb_store):
                            return
                        wait_s = self.renew_interval_s
                    except Exception as exc:
                        logger.warning("lease heartbeat transient error for %s#%d: %s", task_id, attempt_no, exc)
                        if hb_store is not None:
                            try:
                                hb_store.close()
                            except Exception:
                                pass
                            hb_store = None
                        wait_s = min(5.0, max(0.05, self.renew_interval_s / 2.0))
            finally:
                if hb_store is not None:
                    try:
                        hb_store.close()
                    except Exception:
                        pass

        thread = threading.Thread(target=renew_loop, name=f"lease-{task_id}#{attempt_no}", daemon=True)
        thread.start()
        return stop, thread

    def check_idempotent_commit(
        self,
        conn_store: BlackboardStore,
        task_id: str,
        attempt_no: int,
        output_payload: dict[str, Any],
        *,
        now: datetime | None = None,
    ) -> tuple[str, str | None]:
        """Validate attempt ownership + lease and return `(idem_key, existing_receipt_or_None)`.

        If the same `(task_id, attempt_no, sha256(output))` was already committed, returns the
        previous receipt without mutating blackboard state. Raises `StaleAttemptError` if expired.
        """
        digest = sha256(_canonical_json(output_payload).encode("utf-8")).hexdigest()[:16]
        idem_key = f"{task_id}#{attempt_no}:{digest}"
        existing = conn_store.conn.execute(
            "SELECT receipt FROM scheduler_receipts WHERE idem_key = ?",
            (idem_key,),
        ).fetchone()
        if existing is not None:
            return idem_key, str(existing["receipt"])

        task = conn_store.get_task(task_id)
        attempts = conn_store.list_attempts(task_id)
        latest = attempts[-1] if attempts else None
        if task.status != TaskStatus.running or latest is None or latest.no != attempt_no or latest.status != "running":
            raise StaleAttemptError(f"attempt {task_id}#{attempt_no} is no longer the active running attempt")

        lease = self._effective_lease_until(conn_store, task_id, latest)
        current = now or _utc_now()
        if lease is not None and lease <= current:
            raise StaleAttemptError(f"attempt {task_id}#{attempt_no} lease expired at {lease.isoformat()}")

        return idem_key, None

    def _finish_attempt(
        self,
        conn_store: BlackboardStore,
        task_id: str,
        start_db_no: int,
        role: str,
        model: str,
        status: str,
        *,
        idem_key: str = "",
        receipt: str = "",
        tokens_in: int = 0,
        tokens_out: int = 0,
        cost: float = 0.0,
    ) -> None:
        """Append terminal AttemptRecord (preserving append-only table) and clear active lease."""
        with conn_store.transaction(immediate=True) as conn:
            attempts = conn_store.list_attempts(task_id)
            next_no = max(start_db_no + 1, (attempts[-1].no + 1) if attempts else start_db_no + 1)
            conn_store.insert_attempt(AttemptRecord(
                task_id=task_id,
                no=next_no,
                agent_role=role,
                model=model,
                status=status,
                idem_key=idem_key,
                receipt=receipt,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                cost=cost,
            ))
            conn.execute("DELETE FROM scheduler_leases WHERE task_id = ?", (task_id,))
            if idem_key and receipt:
                conn.execute(
                    "INSERT OR IGNORE INTO scheduler_receipts (idem_key, task_id, attempt_no, receipt, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (idem_key, task_id, start_db_no, receipt, _iso(_utc_now())),
                )

    # ---------------------------------------------------------------- recovery & gate

    def recover_stale_attempts(self, *, now: datetime | None = None) -> list[str]:
        """Mark expired `running` attempts as `abandoned` and re-queue tasks with retries left."""
        current = now or _utc_now()
        recovered: list[str] = []
        running_tasks = self.store.list_tasks(status=TaskStatus.running)
        for task in running_tasks:
            attempts = self.store.list_attempts(task.id)
            latest = attempts[-1] if attempts else None
            lease = self._effective_lease_until(self.store, task.id, latest)
            is_stale = latest is None or latest.status != "running" or lease is None or lease <= current
            if not is_stale:
                continue
            with self.store.transaction(immediate=True) as conn:
                next_no = (latest.no + 1) if latest else 1
                role = latest.agent_role if latest else _role_for_task(task.type)
                model = latest.model if latest else self._model_for(role)
                self.store.insert_attempt(AttemptRecord(
                    task_id=task.id,
                    no=next_no,
                    agent_role=role,
                    model=model,
                    status="abandoned",
                    receipt="lease expired; recovered on restart",
                ))
                conn.execute("DELETE FROM scheduler_leases WHERE task_id = ?", (task.id,))
                conn.execute(
                    "DELETE FROM mcp_attempt_tokens WHERE run_id = ? AND task_id = ?",
                    (self.run_id, task.id),
                )
                if task.attempts_left > 0:
                    self.store.update_task_status(task.id, TaskStatus.pending, attempts_left=task.attempts_left - 1)
                else:
                    self.store.update_task_status(task.id, TaskStatus.failed, attempts_left=0)
                    if task.unit_id and task.type == TaskType.analyze:
                        self.store.update_unit_state(task.unit_id, UnitStatus.failed, reason="attempts exhausted on recovery")
            recovered.append(task.id)
        return recovered

    def requeue_skipped_budget(self) -> tuple[int, int]:
        """Revive `skipped_budget` units and `cancelled` tasks scoped to `self.skills`.

        Skips cancelled `summarize` tasks when summaries are disabled (`self.summary_handler is None`)
        and cancelled `challenge` tasks when challenge is disabled (`self.challenge_handler is None`),
        and never revives cancelled tasks whose unit is already in a terminal non-skipped state.
        """
        units_by_id = {u.id: u for u in self.store.list_units()}
        revived_units = 0
        revived_tasks = 0
        with self.store.transaction(immediate=True):
            for unit in units_by_id.values():
                if unit.applicable and unit.status == UnitStatus.skipped_budget and unit.skill_id in self.skills:
                    self.store.update_unit_state(unit.id, UnitStatus.pending, reason="")
                    unit.status = UnitStatus.pending
                    revived_units += 1

            for task in self.store.list_tasks(status=TaskStatus.cancelled):
                sk = self._task_skill_id(self.store, task)
                if sk is None or sk not in self.skills:
                    continue
                if task.type == TaskType.summarize and self.summary_handler is None:
                    continue
                if task.type == TaskType.challenge and self.challenge_handler is None:
                    continue
                if task.unit_id:
                    unit = units_by_id.get(task.unit_id)
                    if unit is None or unit.status in (
                        UnitStatus.complete,
                        UnitStatus.not_applicable,
                        UnitStatus.inherited,
                        UnitStatus.failed,
                    ):
                        continue
                min_attempts = 2 if task.type == TaskType.analyze else 1
                self.store.update_task_status(
                    task.id,
                    TaskStatus.pending,
                    attempts_left=max(min_attempts, int(task.attempts_left or 0)),
                )
                revived_tasks += 1
        return revived_units, revived_tasks

    def check_gate(self, *, accept_plan: bool = False) -> PlanEstimate:
        """Enforce human confirmation gate (docs/architecture.md §3.1) before dispatching analysis."""
        confirmed_keys = {c.key for c in self.store.list_conventions(status="confirmed")}
        missing = sorted({
            key
            for skill in self.skills.values()
            for key in skill.requires_conventions
            if key not in confirmed_keys
        })
        plan = build_plan(self.store, self.run_id, self.config, list(self.skills.values()))

        if missing:
            self.store.update_run_status(self.run_id, RunStatus.recon_pending)
            raise GateBlockedError(
                f"run blocked at recon_pending: unconfirmed required conventions: {', '.join(missing)}. "
                "Confirm them with `corvus conventions` before running.",
                missing_conventions=missing,
                budget_exceeded=plan.budget_exceeded,
                plan=plan,
            )

        if plan.budget_exceeded and not accept_plan:
            self.store.update_run_status(self.run_id, RunStatus.recon_pending)
            raise GateBlockedError(
                f"run blocked at recon_pending: {plan.budget_warning}. Re-run with accept_plan=True / --accept-plan.",
                missing_conventions=[],
                budget_exceeded=True,
                plan=plan,
            )

        return plan

    # ---------------------------------------------------------------- recon

    def _build_recon_context(self) -> tuple[str, list[str], str]:
        entries = q_entries(self.store)
        sinks = q_sinks(self.store)
        filters = q_filters(self.store)
        files = [f.path for f in self.store.list_files()]
        if not files and self.src_root.is_dir():
            files = sorted(
                p.relative_to(self.src_root).as_posix()
                for p in self.src_root.rglob("*")
                if p.is_file() and not p.is_symlink()
            )
        java_count = sum(1 for p in files if p.endswith(".java"))
        overview = "\n".join([
            f"java_files: {java_count} (total_files: {len(files)})",
            f"entries: {len(entries)}",
            f"sinks: {len(sinks)}",
            f"filters/controls: {len(filters)}",
            *[f"  filter: {f.protocol_or_category} {f.symbol_id}" for f in filters[:30]],
            *[f"  entry: {e.protocol_or_category} {e.symbol_id}" for e in entries[:30]],
        ])
        deps = [d.signature for d in q_deps(self.store)]
        tree = "\n".join(files[:200])
        return overview, deps, tree

    def _persist_extra_targets(
        self,
        items: list[ExtraTarget],
        *,
        source: str,
        goal_ctx: tuple[ResolvedGoal, SkillSpec, dict[str, SkillSpec]] | None = None,
    ) -> tuple[list[str], list[str]]:
        """Validate `extra_targets` against snapshot symbols and persist valid ones with `index_details`."""
        added: list[str] = []
        rejected: list[str] = []
        allowed_skill_ids = set(self.skills)
        if goal_ctx is not None:
            allowed_skill_ids.update(goal_ctx[2])
        for item in items:
            kind = str(item.kind).strip().lower()
            if kind not in ("entry", "sink", "config"):
                rejected.append(f"{item.symbol}: invalid kind '{item.kind}'")
                continue
            skill_id = item.skill_id.strip() if item.skill_id else None
            if skill_id and skill_id not in allowed_skill_ids:
                rejected.append(f"{item.symbol}: unknown skill_id '{skill_id}'")
                continue
            if goal_ctx is not None and kind == "sink" and skill_id == goal_ctx[1].id:
                skill_id = goal_ctx[0].impact_skills[0]
            matches = resolve_target_symbols(self.store, item.symbol)
            if not matches:
                rejected.append(f"{item.symbol}: symbol not found in snapshot index")
                continue
            if item.path:
                by_path = [m for m in matches if m.path == item.path]
                if by_path:
                    matches = by_path
            for sym in matches:
                suffix = f"{source}:{skill_id}" if skill_id else source
                target = TargetSymbol(
                    id=f"{kind}:{sym.id}@{suffix}",
                    symbol_id=sym.id,
                    target_kind=UnitMode(kind),
                    protocol_or_category=suffix,
                    path_or_pattern=item.reason or sym.signature or sym.id,
                    source=source,
                    enabled=True,
                )
                details: dict[str, Any] = {"reason": item.reason}
                if skill_id:
                    details["skill_id"] = skill_id
                if kind == "sink":
                    details["caller_symbol"] = sym.id
                    details["all_args_constant"] = False
                path = item.path or sym.path
                if path:
                    details["path"] = path
                line = item.line or sym.start_line
                if line is not None:
                    details["line"] = line
                if sym.end_line is not None:
                    details["end_line"] = sym.end_line
                upsert_target_with_details(self.store, target, details)
                added.append(sym.id)
        return added, rejected

    def _run_recon_audit_phase(
        self,
        anomalies_report: str,
        merged_rules: DiscoveryRules,
        rejected_rules: list[str],
        *,
        goal_ctx: tuple[ResolvedGoal, SkillSpec, dict[str, SkillSpec]] | None = None,
        maven_mode: str | None = None,
        decompiler_adapter: DecompilerAdapter | None = None,
        skip_dep_coords: set[tuple[str, str]] | None = None,
        on_progress: Callable[[str], None] | None = None,
        on_stream: Callable[[str], None] | None = None,
    ) -> tuple[DiscoveryRules, Path | None, bool, list[str], list[str], MaterializeReport]:
        """Phase 3: run `recon_audit` agent on coverage anomalies and incrementally update deps/targets/units."""
        def _emit(msg: str) -> None:
            if on_progress is not None:
                try:
                    on_progress(msg)
                except Exception:
                    pass

        task_id = f"T-recon-audit-{self.run_id}"
        dedup_key = f"recon_audit:{self.run_id}"
        self.store.enqueue_task(TaskRecord(
            id=task_id,
            type=TaskType.recon,
            dedup_key=dedup_key,
            status=TaskStatus.pending,
            attempts_left=2,
        ))
        claimed = self._claim_next_task(self.store, (TaskType.recon,), role_override="recon_audit")
        if claimed is None:
            return merged_rules, None, False, [], [], MaterializeReport()
        task, db_no, logical_no, _ = claimed
        role = "recon_audit"
        model = self._model_for(role)
        token = self.broker.issue_attempt_token(task.id, db_no, role, ttl_s=self.lease_ttl_s)
        stop_hb, hb_thread = self._start_lease_heartbeat(task.id, db_no, token)
        rules_path: Path | None = None
        reindexed = False
        added_targets: list[str] = []
        rejected_targets: list[str] = []
        dep_report = MaterializeReport()
        try:
            _emit(f"Phase 3/3 · 覆盖率对账与盲区补漏 ({self._adapter_for(role).name})")
            prompt = build_recon_audit_prompt(
                list(self.skills.values()),
                anomalies_report,
                merged_rules,
                yasa_enabled=self._yasa_enabled(),
            )
            req = AgentRequest(
                role=role,
                system=prompt.system,
                user=prompt.user,
                model=model,
                timeout_s=self._timeout_for(role),
                run_dir=self.run_dir,
                attempt_token=token,
                attempt_no=logical_no,
                context={
                    "run_id": self.run_id,
                    "task_id": task.id,
                    "skill_ids": list(self.skills),
                    "coverage_report": anomalies_report,
                },
                on_status=on_stream,
            )
            resp = self._adapter_for(role).run(req)
            audit_parsed = ReconAuditOutput.model_validate(resp.parsed.model_dump(mode="json"))
            idem_key, existing = self.check_idempotent_commit(
                self.store, task.id, db_no, audit_parsed.model_dump(mode="json"),
            )
            if existing is None:
                in_scope = self._in_scope_paths(self.store)
                for item in audit_parsed.evidence:
                    vr = verify_evidence(
                        self.src_root, self.store, self.run_id,
                        EvidenceInput(**item.model_dump(mode="json")),
                        in_scope_paths=in_scope,
                        run_dir=self.run_dir,
                    )
                    if isinstance(vr, VerifiedEvidence):
                        ev_id = f"ev:recon_audit:{item.key}"
                        self.store.insert_evidence(vr.to_evidence_record(
                            ev_id, producer="recon_audit", attempt_ref=f"{task.id}#{db_no}",
                        ))

                if audit_parsed.missing_dependency_jars:
                    dep_report = materialize_dependency_jars(
                        self.store,
                        self.run_id,
                        self.run_dir,
                        self.src_root,
                        self.config,
                        audit_parsed.missing_dependency_jars,
                        mode_override=maven_mode,
                        decompiler_adapter=decompiler_adapter,
                        skip_coords=skip_dep_coords,
                        on_progress=on_progress,
                    )
                    if dep_report.materialized and audit_parsed.extra_rules.has_index_rules() and self.src_root.is_dir():
                        _emit(f"Phase 3/3 · 索引 {len(dep_report.materialized)} 个新物化依赖 JAR...")
                        build_index(
                            self.store, self.run_id, self.src_root,
                            extra_rules=merged_rules, run_dir=self.run_dir,
                        )
                        self._invalidate_closure_graph()
                        reindexed = True

                rule_skills = {**self.skills, **goal_ctx[2]} if goal_ctx is not None else self.skills
                norm_extra_rules = self._normalize_goal_discovery_rules(audit_parsed.extra_rules, goal_ctx)
                clean_extra, extra_rejected = validate_discovery_rules(
                    norm_extra_rules, self.store, rule_skills, src_root=self.src_root,
                )
                rejected_rules.extend(extra_rejected)
                if not clean_extra.is_empty():
                    merged_rules = merge_discovery_rules(merged_rules, clean_extra)
                    rules_path = save_discovery_rules(self.run_dir, merged_rules)
                audit_needs_reindex = bool(
                    clean_extra.entry_annotations
                    or clean_extra.entry_base_classes
                    or clean_extra.extra_sinks
                    or clean_extra.extra_controls
                    or (dep_report.materialized and not reindexed)
                )
                if audit_needs_reindex and self.src_root.is_dir():
                    _emit(
                        f"Phase 3/3 · 重索引全库（+{len(dep_report.materialized)} 依赖 / +{clean_extra.total_rules()} 规则）..."
                    )
                    build_index(
                        self.store, self.run_id, self.src_root,
                        extra_rules=merged_rules, run_dir=self.run_dir,
                    )
                    self._invalidate_closure_graph()
                    reindexed = True

                if dep_report.materialized and reindexed:
                    self._refresh_yasa_cache_if_enabled(on_progress=on_progress)

                added_targets, rejected_targets = self._persist_extra_targets(
                    audit_parsed.extra_targets, source="recon_audit", goal_ctx=goal_ctx,
                )
                if reindexed or clean_extra.fallback_keywords or added_targets:
                    _emit("Phase 3/3 · 增量预筛补充审计单元...")
                    self._refresh_units_after_discovery(merged_rules, goal_ctx)

                self.events.record_attempt_verified(
                    stage="recon",
                    agent_role="recon_audit",
                    task_id=task.id,
                    attempt_no=logical_no,
                    detail={
                        "detail": (
                            f"recon_audit added {len(added_targets)} target(s), "
                            f"{clean_extra.total_rules()} extra rule(s), "
                            f"{len(dep_report.materialized)} dep jar(s)"
                        ),
                        "added_targets": added_targets,
                        "rejected_targets": rejected_targets,
                        "materialized_jars": [
                            f"{m.group_id}:{m.artifact_id}:{m.version}" for m in dep_report.materialized
                        ],
                    },
                )
            self._finish_attempt(
                self.store, task.id, db_no, role, model, "succeeded",
                idem_key=idem_key,
                receipt=existing or f"recon_audit:{len(added_targets)}:{len(dep_report.materialized)}",
                tokens_in=resp.tokens_in,
                tokens_out=resp.tokens_out,
                cost=resp.cost,
            )
            self.store.update_task_status(task.id, TaskStatus.succeeded)
        except Exception as exc:
            self._finish_attempt(self.store, task.id, db_no, role, model, "failed", receipt=str(exc))
            self.store.update_task_status(task.id, TaskStatus.failed)
            raise
        finally:
            stop_hb.set()
            hb_thread.join(timeout=1.0)
            self.broker.revoke_attempt_token(token)
        return merged_rules, rules_path, reindexed, added_targets, rejected_targets, dep_report

    def _run_auth_recon_phase(
        self,
        goal: ResolvedGoal,
        goal_skill: SkillSpec,
        candidate_entries: list[dict[str, Any]],
        *,
        on_progress: Callable[[str], None] | None = None,
        on_stream: Callable[[str], None] | None = None,
    ) -> bool:
        """Phase 4b: run `auth_recon` on converged candidate entries, SHA-256 verify evidence, and persist SharedFacts."""
        def _emit(msg: str) -> None:
            if on_progress is not None:
                try:
                    on_progress(msg)
                except Exception:
                    pass

        task_id = f"T-auth-recon-{self.run_id}"
        dedup_key = f"auth_recon:{self.run_id}"
        inserted = self.store.enqueue_task(TaskRecord(
            id=task_id,
            type=TaskType.recon,
            dedup_key=dedup_key,
            status=TaskStatus.pending,
            attempts_left=2,
        ))
        if not inserted:
            existing_task = self.store.get_task(task_id)
            if existing_task.status != TaskStatus.pending:
                self.store.update_task_status(task_id, TaskStatus.pending, attempts_left=2)

        claimed = self._claim_next_task(self.store, (TaskType.recon,), role_override="auth_recon")
        if claimed is None:
            return False
        task, db_no, logical_no, _ = claimed
        role = "auth_recon"
        model = self._model_for(role)
        token = self.broker.issue_attempt_token(task.id, db_no, role, ttl_s=self.lease_ttl_s)
        stop_hb, hb_thread = self._start_lease_heartbeat(task.id, db_no, token)
        try:
            _emit(
                f"Phase 4/4 · 鉴权面与路由语义侦察 ({self._adapter_for(role).name} · "
                f"{len(candidate_entries)} 个候选入口)"
            )
            symbols_by_id = {s.id: s for s in self.store.list_symbols()}
            security_controls: list[dict[str, Any]] = []
            for ctrl in q_filters(self.store):
                if not ctrl.enabled:
                    continue
                sym = symbols_by_id.get(ctrl.symbol_id)
                security_controls.append({
                    "target_id": ctrl.id,
                    "symbol_id": ctrl.symbol_id,
                    "category": ctrl.protocol_or_category,
                    "pattern": ctrl.path_or_pattern,
                    "path": (sym.path or "") if sym else "",
                    "start_line": sym.start_line if sym else None,
                    "source": ctrl.source,
                })
            deps_payload = [
                {
                    "id": dep.id,
                    "coordinate": dep.signature,
                    "path": dep.path or "",
                    "start_line": dep.start_line,
                }
                for dep in q_deps(self.store)
            ]
            conventions = self.store.list_conventions()
            prompt = build_auth_recon_prompt(
                goal,
                candidate_entries,
                security_controls,
                deps_payload,
                conventions=conventions,
                yasa_enabled=self._yasa_enabled(),
            )
            req = AgentRequest(
                role=role,
                system=prompt.system,
                user=prompt.user,
                model=model,
                timeout_s=self._timeout_for(role),
                run_dir=self.run_dir,
                attempt_token=token,
                attempt_no=logical_no,
                context={
                    "run_id": self.run_id,
                    "task_id": task.id,
                    "goal_id": goal.id,
                    "skill_id": goal_skill.id,
                    "candidate_entry_count": len(candidate_entries),
                },
                on_status=on_stream,
            )
            resp = self._adapter_for(role).run(req)
            auth_parsed = AuthSurfaceOutput.model_validate(resp.parsed.model_dump(mode="json"))
            idem_key, existing = self.check_idempotent_commit(
                self.store, task.id, db_no, auth_parsed.model_dump(mode="json"),
            )
            if existing is None:
                attempt_ref = f"{task.id}#{db_no}"
                in_scope = self._in_scope_paths(self.store)
                verified_ev_map: dict[str, str] = {}
                rejected_ev_keys: list[str] = []
                for item in auth_parsed.evidence:
                    vr = verify_evidence(
                        self.src_root,
                        self.store,
                        self.run_id,
                        EvidenceInput(**item.model_dump(mode="json")),
                        in_scope_paths=in_scope,
                        run_dir=self.run_dir,
                    )
                    if isinstance(vr, VerifiedEvidence):
                        ev_id = f"ev:auth_recon:{_short_hash(task.id, str(db_no), item.key)}"
                        self.store.insert_evidence(vr.to_evidence_record(
                            ev_id,
                            producer="auth_recon",
                            attempt_ref=attempt_ref,
                        ))
                        verified_ev_map[item.key] = ev_id
                    else:
                        rejected_ev_keys.append(item.key)

                fact_ids = persist_auth_surface_facts(
                    self.store,
                    goal_skill.id,
                    routing_semantics=auth_parsed.routing_semantics,
                    bypass_primitives=auth_parsed.bypass_primitives,
                    entry_verdicts=auth_parsed.entry_verdicts,
                    verified_ev_map=verified_ev_map,
                    producer_attempt=attempt_ref,
                )
                self.events.record_attempt_verified(
                    stage="recon",
                    agent_role="auth_recon",
                    task_id=task.id,
                    attempt_no=logical_no,
                    skill_id=goal_skill.id,
                    detail={
                        "detail": (
                            f"auth_recon persisted {len(fact_ids)} shared fact(s) "
                            f"({len(auth_parsed.entry_verdicts)} entry verdict(s), "
                            f"{len(auth_parsed.bypass_primitives)} bypass primitive(s), "
                            f"{len(verified_ev_map)} verified / {len(rejected_ev_keys)} rejected evidence)"
                        ),
                        "verified_evidence": len(verified_ev_map),
                        "rejected_evidence_keys": rejected_ev_keys,
                    },
                )
            self._finish_attempt(
                self.store,
                task.id,
                db_no,
                role,
                model,
                "succeeded",
                idem_key=idem_key,
                receipt=existing or f"auth_recon:{len(auth_parsed.entry_verdicts)}:{len(auth_parsed.bypass_primitives)}",
                tokens_in=resp.tokens_in,
                tokens_out=resp.tokens_out,
                cost=resp.cost,
            )
            self.store.update_task_status(task.id, TaskStatus.succeeded)
            return True
        except Exception as exc:
            self._finish_attempt(self.store, task.id, db_no, role, model, "failed", receipt=str(exc))
            self.store.update_task_status(task.id, TaskStatus.failed)
            raise
        finally:
            stop_hb.set()
            hb_thread.join(timeout=1.0)
            self.broker.revoke_attempt_token(token)

    def run_recon(
        self,
        *,
        audit_coverage: bool = True,
        maven_mode: str | None = None,
        decompiler_adapter: DecompilerAdapter | None = None,
        on_progress: Callable[[str], None] | None = None,
        on_stream: Callable[[str], None] | None = None,
    ) -> ReconOutput:
        """Execute 3-stage Recon closed loop: Phase 1 rules/conventions -> Phase 2 re-index -> Phase 3 coverage audit."""
        def _emit(msg: str) -> None:
            if on_progress is not None:
                try:
                    on_progress(msg)
                except Exception:
                    pass

        targets_before = len(self.store.list_targets())
        units_before_list = self.store.list_units()
        units_before = len(units_before_list)
        retained_before = sum(
            1 for u in units_before_list if u.applicable and u.status != UnitStatus.not_applicable
        )
        goal_ctx = self._resolve_active_goal_context()

        # ---- Phase 1: Agent identifies tech stack, conventions, active_refs, discovery_rules
        task_id = f"T-recon-{self.run_id}"
        dedup_key = f"recon:{self.run_id}"
        self.store.enqueue_task(TaskRecord(
            id=task_id,
            type=TaskType.recon,
            dedup_key=dedup_key,
            status=TaskStatus.pending,
            attempts_left=2,
        ))
        claimed = self._claim_next_task(self.store, (TaskType.recon,))
        if claimed is None:
            raise RuntimeError("failed to claim recon task")
        task, db_no, logical_no, _ = claimed
        role = "recon"
        model = self._model_for(role)
        token = self.broker.issue_attempt_token(task.id, db_no, role, ttl_s=self.lease_ttl_s)
        stop_hb, hb_thread = self._start_lease_heartbeat(task.id, db_no, token)
        phase1_added_targets: list[str] = []
        phase1_rejected_targets: list[str] = []
        try:
            _emit(f"Phase 1/3 · Recon 侦察框架与发现规则 ({self._adapter_for(role).name})")
            overview, deps, tree = self._build_recon_context()
            prompt = build_recon_prompt(
                list(self.skills.values()),
                overview,
                deps,
                tree,
                yasa_enabled=self._yasa_enabled(),
            )
            req = AgentRequest(
                role=role,
                system=prompt.system,
                user=prompt.user,
                model=model,
                timeout_s=self._timeout_for(role),
                run_dir=self.run_dir,
                attempt_token=token,
                attempt_no=logical_no,
                context={"run_id": self.run_id, "task_id": task.id, "skill_ids": list(self.skills)},
                on_status=on_stream,
            )
            resp = self._adapter_for(role).run(req)
            parsed = ReconOutput.model_validate(resp.parsed.model_dump(mode="json"))
            idem_key, existing = self.check_idempotent_commit(
                self.store, task.id, db_no, parsed.model_dump(mode="json"),
            )
            if existing is None:
                in_scope = self._in_scope_paths(self.store)
                ev_map: dict[str, str] = {}
                for item in parsed.evidence:
                    vr = verify_evidence(
                        self.src_root, self.store, self.run_id,
                        EvidenceInput(**item.model_dump(mode="json")),
                        in_scope_paths=in_scope,
                        run_dir=self.run_dir,
                    )
                    if isinstance(vr, VerifiedEvidence):
                        ev_id = f"ev:recon:{item.key}"
                        self.store.insert_evidence(vr.to_evidence_record(
                            ev_id, producer="recon", attempt_ref=f"{task.id}#{db_no}",
                        ))
                        ev_map[item.key] = ev_id

                # Collect validated active references per skill (with cross-skill goal-* normalization)
                valid_refs_by_skill = self._normalize_active_references(parsed.active_references, goal_ctx)

                existing_convs = {c.key: c for c in self.store.list_conventions()}
                attached_skills: set[str] = set()
                for cand in parsed.conventions:
                    prev = existing_convs.get(cand.key)
                    if prev is not None and prev.status == "confirmed":
                        continue
                    # Attach active refs matching any skill that declares this convention key
                    refs: list[str] = []
                    for sid, spec in self.skills.items():
                        if cand.key in spec.requires_conventions or cand.key in spec.optional_conventions:
                            refs.extend(valid_refs_by_skill.get(sid, []))
                            if sid in valid_refs_by_skill:
                                attached_skills.add(sid)
                    self.store.upsert_convention(Convention(
                        key=cand.key,
                        value=cand.value,
                        source="recon",
                        status="proposed",
                        evidence_ids=[ev_map[k] for k in cand.evidence if k in ev_map],
                        active_refs=list(dict.fromkeys(refs)),
                    ))

                # Persist active_references for skills that didn't receive a convention entry
                for sid, refs in valid_refs_by_skill.items():
                    if sid not in attached_skills:
                        key = f"{sid}.active_refs"
                        if key not in existing_convs or existing_convs[key].status != "confirmed":
                            self.store.upsert_convention(Convention(
                                key=key,
                                value=", ".join(refs),
                                source="recon",
                                status="proposed",
                                active_refs=refs,
                            ))

                if parsed.extra_targets:
                    phase1_added_targets, phase1_rejected_targets = self._persist_extra_targets(
                        parsed.extra_targets, source="recon", goal_ctx=goal_ctx,
                    )

                self.events.record_attempt_verified(
                    stage="recon",
                    agent_role="recon",
                    task_id=task.id,
                    attempt_no=logical_no,
                    detail={
                        "detail": (
                            f"recon proposed {len(parsed.conventions)} convention(s), "
                            f"{parsed.discovery_rules.total_rules()} discovery rule(s)"
                        ),
                    },
                )
            self._finish_attempt(
                self.store, task.id, db_no, role, model, "succeeded",
                idem_key=idem_key,
                receipt=existing or f"recon:{len(parsed.conventions)}",
                tokens_in=resp.tokens_in,
                tokens_out=resp.tokens_out,
                cost=resp.cost,
            )
            self.store.update_task_status(task.id, TaskStatus.succeeded)
        except Exception as exc:
            self._finish_attempt(self.store, task.id, db_no, role, model, "failed", receipt=str(exc))
            self.store.update_task_status(task.id, TaskStatus.failed)
            raise
        finally:
            stop_hb.set()
            hb_thread.join(timeout=1.0)
            self.broker.revoke_attempt_token(token)

        # ---- Phase 2: Materialize missing business dependency JARs + validate rules + unified re-index
        p2_dep_report = MaterializeReport()
        reindexed = False
        existing_rules = load_discovery_rules(self.run_dir)
        if parsed.missing_dependency_jars:
            _emit(f"Phase 2/3 · 物化 {len(parsed.missing_dependency_jars)} 个缺失业务依赖 JAR...")
            p2_dep_report = materialize_dependency_jars(
                self.store,
                self.run_id,
                self.run_dir,
                self.src_root,
                self.config,
                parsed.missing_dependency_jars,
                mode_override=maven_mode,
                decompiler_adapter=decompiler_adapter,
                on_progress=on_progress,
            )
            if p2_dep_report.materialized and parsed.discovery_rules.has_index_rules() and self.src_root.is_dir():
                _emit(f"Phase 2/3 · 索引 {len(p2_dep_report.materialized)} 个新物化依赖 JAR...")
                build_index(
                    self.store, self.run_id, self.src_root,
                    extra_rules=existing_rules, run_dir=self.run_dir,
                )
                self._invalidate_closure_graph()
                reindexed = True

        _emit(f"Phase 2/3 · 校验 {parsed.discovery_rules.total_rules()} 条发现规则...")
        rule_skills = {**self.skills, **goal_ctx[2]} if goal_ctx is not None else self.skills
        norm_p1_rules = self._normalize_goal_discovery_rules(parsed.discovery_rules, goal_ctx)
        clean_rules, rejected_reasons = validate_discovery_rules(
            norm_p1_rules, self.store, rule_skills, src_root=self.src_root,
        )
        merged_rules = merge_discovery_rules(existing_rules, clean_rules)
        rules_path: Path | None = None
        if not clean_rules.is_empty():
            rules_path = save_discovery_rules(self.run_dir, merged_rules)

        needs_reindex = bool(
            clean_rules.entry_annotations
            or clean_rules.entry_base_classes
            or clean_rules.extra_sinks
            or clean_rules.extra_controls
            or (p2_dep_report.materialized and not reindexed)
        )
        if needs_reindex and self.src_root.is_dir():
            _emit(
                f"Phase 2/3 · 重索引全库（+{len(p2_dep_report.materialized)} 依赖 / +{clean_rules.total_rules()} 规则）..."
            )
            build_index(
                self.store, self.run_id, self.src_root,
                extra_rules=merged_rules, run_dir=self.run_dir,
            )
            self._invalidate_closure_graph()
            reindexed = True

        if p2_dep_report.materialized and reindexed:
            self._refresh_yasa_cache_if_enabled(on_progress=on_progress)

        if reindexed or clean_rules.fallback_keywords or phase1_added_targets:
            _emit("Phase 2/3 · 增量预筛生成审计单元...")
            self._refresh_units_after_discovery(merged_rules, goal_ctx)

        # ---- Phase 3: Coverage anomaly report & optional `recon_audit` agent pass
        audit_executed = False
        all_added_targets = list(phase1_added_targets)
        all_rejected_targets = list(phase1_rejected_targets)
        p3_dep_report = MaterializeReport()
        if audit_coverage:
            _emit("Phase 3/3 · 计算索引覆盖率异常报告...")
            anomalies = analyze_coverage_anomalies(
                self.store, self.skills, rejected_rules=rejected_reasons, run_dir=self.run_dir,
            )
            audit_adapter = self._adapter_for("recon_audit")
            skip_unscripted_mock = (
                isinstance(audit_adapter, MockAgentAdapter)
                and not audit_adapter.script["recon_audit"]
            )
            if anomalies.has_anomalies and not skip_unscripted_mock:
                audit_executed = True
                merged_rules, p3_rules_path, p3_reindexed, p3_added, p3_rejected, p3_dep_report = (
                    self._run_recon_audit_phase(
                        anomalies.report_text,
                        merged_rules,
                        rejected_reasons,
                        goal_ctx=goal_ctx,
                        maven_mode=maven_mode,
                        decompiler_adapter=decompiler_adapter,
                        skip_dep_coords=p2_dep_report.failed_coords,
                        on_progress=on_progress,
                        on_stream=on_stream,
                    )
                )
                if p3_rules_path is not None:
                    rules_path = p3_rules_path
                reindexed = reindexed or p3_reindexed
                all_added_targets.extend(p3_added)
                all_rejected_targets.extend(p3_rejected)

        # ---- Phase 4: Goal-driven auth surface recon & bidirectional chain composition
        goal_id: str | None = None
        auth_recon_executed = False
        goal_funnel_dict: dict[str, Any] = {}
        if goal_ctx is not None:
            goal, goal_skill, impact_specs = goal_ctx
            goal_id = goal.id
            _, candidate_entries = extract_goal_candidate_chains(
                self.store,
                self.run_id,
                goal,
                impact_specs,
                closure_depth=self.config.prefilter.closure_depth,
                src_root=self.src_root,
            )
            if candidate_entries and goal.entry_exposure != "any":
                auth_recon_executed = self._run_auth_recon_phase(
                    goal,
                    goal_skill,
                    candidate_entries,
                    on_progress=on_progress,
                    on_stream=on_stream,
                )
            _emit("Phase 4/4 · 合成目标链路审计单元与收敛漏斗...")
            _, funnel_stats = compose_goal_chain_units(
                self.store,
                self.run_id,
                goal,
                goal_skill,
                impact_specs,
                closure_depth=self.config.prefilter.closure_depth,
                src_root=self.src_root,
                run_dir=self.run_dir,
            )
            self._invalidate_closure_graph()
            goal_funnel_dict = funnel_stats.to_dict()

        all_mat_infos = [*p2_dep_report.materialized, *p3_dep_report.materialized]
        all_mat_coords = [f"{m.group_id}:{m.artifact_id}:{m.version}" for m in all_mat_infos]
        all_mat_details = [m.to_dict() for m in all_mat_infos]
        all_failed_deps = [*p2_dep_report.failed, *p3_dep_report.failed]
        all_rejected_deps = [*p2_dep_report.rejected, *p3_dep_report.rejected]
        all_dep_gaps = [*p2_dep_report.gaps_created, *p3_dep_report.gaps_created]

        units_after_list = self.store.list_units()
        retained_after = sum(
            1 for u in units_after_list if u.applicable and u.status != UnitStatus.not_applicable
        )
        self.last_recon_summary = ReconRunSummary(
            run_id=self.run_id,
            conventions_proposed=len(parsed.conventions),
            rules_applied={
                "entry_annotations": len(merged_rules.entry_annotations),
                "entry_base_classes": len(merged_rules.entry_base_classes),
                "extra_sinks": len(merged_rules.extra_sinks),
                "extra_controls": len(merged_rules.extra_controls),
                "fallback_keywords": sum(len(v) for v in merged_rules.fallback_keywords.values()),
            },
            rejected_rules=rejected_reasons,
            reindexed=reindexed,
            audit_executed=audit_executed,
            targets_before=targets_before,
            targets_after=len(self.store.list_targets()),
            units_before=units_before,
            units_after=len(units_after_list),
            retained_before=retained_before,
            retained_after=retained_after,
            added_extra_targets=all_added_targets,
            rejected_extra_targets=all_rejected_targets,
            materialized_jars=all_mat_coords,
            materialized_jar_details=all_mat_details,
            failed_dependency_jars=all_failed_deps,
            rejected_dependency_jars=all_rejected_deps,
            dependency_gaps=all_dep_gaps,
            rules_path=str(rules_path) if rules_path is not None else None,
            goal_id=goal_id,
            auth_recon_executed=auth_recon_executed,
            goal_funnel=goal_funnel_dict,
        )

        # Decide recon_pending vs ready based on required conventions & budget
        confirmed_keys = {c.key for c in self.store.list_conventions(status="confirmed")}
        missing = [
            k for s in self.skills.values() for k in s.requires_conventions if k not in confirmed_keys
        ]
        plan = build_plan(self.store, self.run_id, self.config, list(self.skills.values()))
        next_status = RunStatus.recon_pending if (missing or plan.budget_exceeded) else RunStatus.ready
        self.store.update_run_status(self.run_id, next_status)
        return parsed

    # ---------------------------------------------------------------- task execution

    def _unit_edge_symbols(self, unit: AuditUnit, target: TargetSymbol | None) -> tuple[str | None, str | None]:
        chain = unit.prefilter.get("chain")
        if isinstance(chain, list) and len(chain) >= 2:
            return str(chain[0]), str(chain[1])
        src = str(unit.prefilter.get("entry_symbol") or (target.symbol_id if target else "") or "")
        dst = str(unit.prefilter.get("sink_symbol") or "")
        return (src or None), (dst or None)

    def _verify_all_evidence(
        self,
        w_store: BlackboardStore,
        unit: AuditUnit,
        items: list[EvidenceItem],
    ) -> tuple[list[tuple[EvidenceItem, VerifiedEvidence]], list[tuple[EvidenceItem, Rejection]]]:
        in_scope = self._in_scope_paths(w_store)
        has_source_items = any(str(item.kind) != "tool" for item in items)
        rel_ctx = build_relevance_context(
            w_store, unit.id, closure_depth=self.config.prefilter.closure_depth,
        ) if has_source_items else None
        verified: list[tuple[EvidenceItem, VerifiedEvidence]] = []
        rejected: list[tuple[EvidenceItem, Rejection]] = []
        for item in items:
            res = verify_evidence(
                self.src_root,
                w_store,
                self.run_id,
                EvidenceInput(**item.model_dump(mode="json")),
                unit_id=unit.id,
                in_scope_paths=in_scope,
                relevance_ctx=rel_ctx,
                run_dir=self.run_dir,
            )
            if isinstance(res, Rejection):
                rejected.append((item, res))
            else:
                verified.append((item, res))
        return verified, rejected

    def _validate_step_references(
        self,
        w_store: BlackboardStore,
        unit: AuditUnit,
        steps: dict[str, StepAnswer],
    ) -> list[str]:
        """Reject unknown summary IDs or forged tool_call IDs before persisting step answers."""
        valid_summaries = sorted(s.id for s in w_store.list_summaries(skill_id=unit.skill_id, status="valid"))
        valid_summary_set = set(valid_summaries)
        valid_tool_calls = {
            tc.id for tc in w_store.list_tool_calls()
            if tc.policy_decision == "allow" and tc.result_sha256
        }
        errors: list[str] = []
        avail = ", ".join(valid_summaries) if valid_summaries else "none; leave summaries as []"
        for step_id, ans in steps.items():
            for sid in ans.summaries:
                if sid not in valid_summary_set:
                    errors.append(
                        f"[step:{step_id}] unknown_summary: '{sid}' is not a valid method summary ID "
                        f"(available: {avail})"
                    )
            for tc_id in ans.searched:
                if tc_id not in valid_tool_calls:
                    errors.append(
                        f"[step:{step_id}] unknown_tool_call: searched '{tc_id}' is not an allowed "
                        "tool_call_id recorded in this run"
                    )
        return errors

    def _persist_steps_and_gaps(
        self,
        w_store: BlackboardStore,
        unit: AuditUnit,
        task: TaskRecord,
        logical_no: int,
        attempt_ref: str,
        steps: dict[str, StepAnswer],
        gaps: list[Any],
        ev_map: dict[str, str],
        src_sym: str | None,
        dst_sym: str | None,
    ) -> tuple[list[GapRecord], list[str]]:
        valid_summary_ids = {s.id for s in w_store.list_summaries(skill_id=unit.skill_id, status="valid")}
        gap_key_to_id: dict[str, str] = {}
        inserted_gaps: list[GapRecord] = []
        for idx, g in enumerate(gaps):
            gid = f"G-{_short_hash(unit.id, task.id, str(g.key or g.step or idx), g.type, g.need)}"
            rec = GapRecord(id=gid, unit_id=unit.id, step_id=g.step, type=g.type, need=g.need)
            w_store.insert_gap(rec)
            inserted_gaps.append(rec)
            if g.key:
                gap_key_to_id[g.key] = gid
            self.events.record_gap_blocked(
                gap_id=gid,
                need=g.need,
                stage=str(task.type),
                agent_role=_role_for_task(task.type),
                task_id=task.id,
                attempt_no=logical_no,
                skill_id=unit.skill_id,
                src_symbol=src_sym,
                dst_symbol=f"gap:{gid}",
                store=w_store,
            )

        used_summaries: list[str] = []
        for step_id, ans in steps.items():
            ev_ids = [ev_map.get(k, k) for k in ans.evidence]
            for tc_id in ans.searched:
                if tc_id not in ev_ids:
                    ev_ids.append(tc_id)
            sf_ids = list(ans.shared_facts)
            for conv_key in ans.conventions:
                ref = conv_key if conv_key.startswith("convention:") else f"convention:{conv_key}"
                if ref not in sf_ids:
                    sf_ids.append(ref)
            gap_id = gap_key_to_id.get(ans.gap) if ans.gap else None
            valid_step_summaries = [sid for sid in ans.summaries if sid in valid_summary_ids]
            w_store.upsert_step_answer(StepAnswerRecord(
                unit_id=unit.id,
                step_id=step_id,
                answer=ans.answer,
                evidence_ids=ev_ids,
                summary_ids=valid_step_summaries,
                shared_fact_ids=sf_ids,
                gap_id=gap_id,
                attempt_ref=attempt_ref,
                revoked=False,
            ))
            for sid in valid_step_summaries:
                w_store.add_summary_use(SummaryUse(summary_id=sid, unit_id=unit.id, step_id=step_id))
                if sid not in used_summaries:
                    used_summaries.append(sid)
        return inserted_gaps, used_summaries

    def _handle_rejection_or_error(
        self,
        w_store: BlackboardStore,
        task: TaskRecord,
        db_no: int,
        logical_no: int,
        role: str,
        model: str,
        reason: str,
        *,
        skill_id: str | None,
        src_sym: str | None,
        dst_sym: str | None,
        resp: AgentResponse | None = None,
        out_of_scope_rejections: list[tuple[EvidenceItem, Rejection]] = (),
    ) -> None:
        self.events.record_attempt_rejected(
            stage=str(task.type),
            agent_role=role,
            reason=reason,
            task_id=task.id,
            attempt_no=logical_no,
            skill_id=skill_id,
            src_symbol=src_sym,
            dst_symbol=dst_sym,
            store=w_store,
        )
        self._finish_attempt(
            w_store, task.id, db_no, role, model, "rejected",
            receipt=reason[:500],
            tokens_in=resp.tokens_in if resp else 0,
            tokens_out=resp.tokens_out if resp else 0,
            cost=resp.cost if resp else 0.0,
        )
        if task.attempts_left > 0:
            with self._rejection_lock:
                self._prev_rejections[task.id] = reason
            w_store.update_task_status(task.id, TaskStatus.pending, attempts_left=task.attempts_left - 1)
        else:
            # Retries exhausted: record any out_of_scope gaps and mark terminal failure
            if task.unit_id:
                for item, rej in out_of_scope_rejections:
                    if rej.needs_gap:
                        gid = f"G-{_short_hash(task.unit_id, task.id, item.key, rej.code)}"
                        w_store.insert_gap(GapRecord(
                            id=gid,
                            unit_id=task.unit_id,
                            type=rej.gap_type or "out_of_scope",
                            need=rej.reason,
                        ))
                        self.events.record_gap_blocked(
                            gap_id=gid, need=rej.reason, stage=str(task.type), agent_role=role,
                            task_id=task.id, attempt_no=logical_no, skill_id=skill_id,
                            src_symbol=src_sym, dst_symbol=f"gap:{gid}", store=w_store,
                        )
            w_store.update_task_status(task.id, TaskStatus.failed, attempts_left=0)
            if task.unit_id and task.type == TaskType.analyze:
                w_store.update_unit_state(task.unit_id, UnitStatus.failed, reason=f"retries exhausted: {reason}")
            elif task.unit_id and task.type == TaskType.followup:
                self._maybe_finalize_unit(w_store, task.unit_id)

    def _maybe_finalize_unit(self, w_store: BlackboardStore, unit_id: str) -> None:
        """Derive unit status once no analyze/followup tasks remain active for `unit_id`."""
        unit = w_store.get_unit(unit_id)
        if unit.status in (UnitStatus.not_applicable, UnitStatus.inherited, UnitStatus.skipped_budget, UnitStatus.failed):
            return
        open_unit_tasks = [
            t for t in w_store.list_tasks()
            if t.unit_id == unit_id
            and t.type in (TaskType.analyze, TaskType.followup)
            and t.status in (TaskStatus.pending, TaskStatus.running)
        ]
        if open_unit_tasks:
            return
        skill = self.skills[unit.skill_id]
        result = derive_unit_status(w_store, self.run_id, unit_id, skill, persist=True)
        if result.conclusion == UnitConclusion.verified_safe:
            targets = {t.id: t for t in w_store.list_targets()}
            src_sym, dst_sym = self._unit_edge_symbols(unit, targets.get(unit.target_id))
            self.events.record_pruned(
                stage="analyze",
                agent_role="analyze",
                reason="verified_safe",
                skill_id=unit.skill_id,
                src_symbol=src_sym,
                dst_symbol=dst_sym,
                badge="✓ 已证实安全",
                detail={"unit_id": unit.id, "conclusion": "verified_safe"},
                store=w_store,
            )

    def _execute_analyze(
        self,
        w_store: BlackboardStore,
        w_broker: ToolBroker,
        task: TaskRecord,
        db_no: int,
        logical_no: int,
        token: str,
    ) -> None:
        assert task.unit_id is not None
        unit = w_store.get_unit(task.unit_id)
        skill = self.skills[unit.skill_id]
        targets = {t.id: t for t in w_store.list_targets()}
        target = targets.get(unit.target_id)
        src_sym, dst_sym = self._unit_edge_symbols(unit, target)
        role = "analyze"
        model = self._model_for(role)

        self.events.record_attempt_start(
            stage="analyze",
            agent_role=role,
            task_id=task.id,
            attempt_no=logical_no,
            skill_id=skill.id,
            src_symbol=src_sym,
            dst_symbol=dst_sym,
            store=w_store,
        )

        with self._rejection_lock:
            prev_rej = self._prev_rejections.get(task.id)

        conventions = w_store.list_conventions()
        unit_closure = self._unit_closure_symbols(w_store, unit, target)
        path_summaries = [
            s for s in w_store.list_summaries(skill_id=skill.id, status="valid")
            if s.symbol_id in unit_closure
        ]
        all_shared_facts = [f for f in w_store.list_shared_facts(skill_id=skill.id) if f.status == "valid"]
        shared_facts = self._filter_shared_facts_for_unit(w_store, all_shared_facts, unit, target, unit_closure)
        active_refs = self._active_refs_for_skill(w_store, skill)
        prompt = build_analyze_prompt(
            skill, active_refs, unit, conventions, path_summaries, shared_facts,
            prev_rejection=prev_rej, target=target, yasa_enabled=self._yasa_enabled(),
        )
        req = AgentRequest(
            role=role,
            system=prompt.system,
            user=prompt.user,
            model=model,
            timeout_s=self._timeout_for(role),
            run_dir=self.run_dir,
            attempt_token=token,
            attempt_no=logical_no,
            context={
                "run_id": self.run_id,
                "task_id": task.id,
                "unit_id": unit.id,
                "skill_id": skill.id,
                "target_symbol": target.symbol_id if target else unit.target_id,
                "step_ids": [s.id for s in skill.required_steps],
                "prev_rejection": prev_rej,
            },
        )

        try:
            resp = self._adapter_for(role).run(req)
            out = AnalyzeOutput.model_validate(resp.parsed.model_dump(mode="json"))
        except Exception as exc:
            self._handle_rejection_or_error(
                w_store, task, db_no, logical_no, role, model, f"agent/schema error: {exc}",
                skill_id=skill.id, src_sym=src_sym, dst_sym=dst_sym,
            )
            return

        verified_items, rejected_items = self._verify_all_evidence(w_store, unit, out.evidence)
        ref_errors = self._validate_step_references(w_store, unit, out.steps)
        if rejected_items or ref_errors:
            parts = [f"[{item.key}] {rej.code}: {rej.reason}" for item, rej in rejected_items]
            parts.extend(ref_errors)
            reason = "; ".join(parts)
            self._handle_rejection_or_error(
                w_store, task, db_no, logical_no, role, model, reason,
                skill_id=skill.id, src_sym=src_sym, dst_sym=dst_sym, resp=resp,
                out_of_scope_rejections=rejected_items,
            )
            return

        try:
            idem_key, existing_receipt = self.check_idempotent_commit(
                w_store, task.id, db_no, out.model_dump(mode="json"),
            )
        except StaleAttemptError as exc:
            logger.warning("skipping commit for stale attempt %s#%d: %s", task.id, db_no, exc)
            latest_task = w_store.get_task(task.id)
            attempts = w_store.list_attempts(task.id)
            latest_att = attempts[-1] if attempts else None
            if (
                latest_task.status == TaskStatus.running
                and latest_att is not None
                and latest_att.no == db_no
                and latest_att.status == "running"
            ):
                self._handle_rejection_or_error(
                    w_store, task, db_no, logical_no, role, model, f"stale attempt lease: {exc}",
                    skill_id=skill.id, src_sym=src_sym, dst_sym=dst_sym, resp=resp,
                )
            return
        attempt_ref = f"{task.id}#{db_no}"

        if existing_receipt is None:
            ev_map: dict[str, str] = {}
            ev_records: dict[str, EvidenceRecord] = {}
            any_relocated = False
            for item, vr in verified_items:
                ev_id = f"ev:{unit.id}:{_short_hash(task.id, str(db_no), item.key)}"
                rec = vr.to_evidence_record(ev_id, producer=role, attempt_ref=attempt_ref)
                w_store.insert_evidence(rec)
                ev_map[item.key] = ev_id
                ev_records[ev_id] = rec
                any_relocated = any_relocated or vr.relocated

            # Persist shared facts discovered during analysis
            for idx, sf in enumerate(out.shared_facts):
                sf_id = f"SF-{_short_hash(unit.id, task.id, str(idx), sf.scope, sf.kind)}"
                w_store.insert_shared_fact(SharedFact(
                    id=sf_id,
                    scope_symbol_or_path=sf.scope,
                    skill_id=skill.id,
                    kind=sf.kind,
                    fact=sf.fact,
                    evidence_ids=[ev_map[k] for k in sf.evidence if k in ev_map],
                    producer_attempt=attempt_ref,
                    status="valid",
                ))

            inserted_gaps, used_summaries = self._persist_steps_and_gaps(
                w_store, unit, task, logical_no, attempt_ref,
                out.steps, out.gaps, ev_map, src_sym, dst_sym,
            )

            for sid in used_summaries:
                self.events.record_attempt_verified(
                    stage="analyze",
                    agent_role=role,
                    task_id=task.id,
                    attempt_no=logical_no,
                    skill_id=skill.id,
                    src_symbol=src_sym,
                    dst_symbol=dst_sym,
                    summary_id=sid,
                    store=w_store,
                )

            # Dispatch summary disputes to optional T11 handler
            if self.dispute_handler and out.summary_disputes:
                for dispute in out.summary_disputes:
                    self.dispute_handler(w_store, self.run_id, unit, dispute, ev_map)

            # Enqueue deduplicated followups bounded by skill.max_followup_depth
            self._enqueue_followups(w_store, unit, skill, task, out.followups)

            # Persist hypotheses with deterministic path_key, root_key, and score
            self._persist_hypotheses_and_rescore(
                w_store, unit, skill, target, task, logical_no, role,
                out.hypotheses, ev_map, ev_records, src_sym, dst_sym,
            )

            self.events.record_attempt_verified(
                stage="analyze",
                agent_role=role,
                task_id=task.id,
                attempt_no=logical_no,
                skill_id=skill.id,
                src_symbol=src_sym,
                dst_symbol=dst_sym,
                retried=logical_no > 1,
                relocated=any_relocated,
                store=w_store,
            )

        with self._rejection_lock:
            self._prev_rejections.pop(task.id, None)

        self._finish_attempt(
            w_store, task.id, db_no, role, model, "succeeded",
            idem_key=idem_key,
            receipt=existing_receipt or f"analyze:{unit.id}:{out.conclusion}",
            tokens_in=resp.tokens_in,
            tokens_out=resp.tokens_out,
            cost=resp.cost,
        )
        w_store.update_task_status(task.id, TaskStatus.succeeded)
        self._maybe_finalize_unit(w_store, unit.id)

    def _execute_followup(
        self,
        w_store: BlackboardStore,
        w_broker: ToolBroker,
        task: TaskRecord,
        db_no: int,
        logical_no: int,
        token: str,
    ) -> None:
        assert task.unit_id is not None
        unit = w_store.get_unit(task.unit_id)
        skill = self.skills[unit.skill_id]
        targets = {t.id: t for t in w_store.list_targets()}
        target = targets.get(unit.target_id)
        src_sym = str(unit.prefilter.get("entry_symbol") or (target.symbol_id if target else "") or "") or None
        dst_sym = task.symbol_id or None
        role = "followup"
        model = self._model_for(role)

        self.events.record_attempt_start(
            stage="followup",
            agent_role=role,
            task_id=task.id,
            attempt_no=logical_no,
            skill_id=skill.id,
            src_symbol=src_sym,
            dst_symbol=dst_sym,
            store=w_store,
        )

        with self._rejection_lock:
            prev_rej = self._prev_rejections.get(task.id)

        body = "\n".join(filter(None, [
            f"unit_id: {unit.id}",
            f"target_symbol: {task.symbol_id or ''}",
            f"depth: {task.depth}/{skill.max_followup_depth}",
            f"question: {task.question}",
            f"previous_rejection: {prev_rej}" if prev_rej else "",
        ]))
        prompt = build_simple_prompt("followup", skill, body, yasa_enabled=self._yasa_enabled())
        req = AgentRequest(
            role=role,
            system=prompt.system,
            user=prompt.user,
            model=model,
            timeout_s=self._timeout_for(role),
            run_dir=self.run_dir,
            attempt_token=token,
            attempt_no=logical_no,
            context={
                "run_id": self.run_id,
                "task_id": task.id,
                "unit_id": unit.id,
                "skill_id": skill.id,
                "symbol_id": task.symbol_id,
                "depth": task.depth,
                "question": task.question,
                "step_ids": [s.id for s in skill.required_steps],
                "prev_rejection": prev_rej,
            },
        )

        try:
            resp = self._adapter_for(role).run(req)
            out = FollowupOutput.model_validate(resp.parsed.model_dump(mode="json"))
        except Exception as exc:
            self._handle_rejection_or_error(
                w_store, task, db_no, logical_no, role, model, f"agent/schema error: {exc}",
                skill_id=skill.id, src_sym=src_sym, dst_sym=dst_sym,
            )
            return

        verified_items, rejected_items = self._verify_all_evidence(w_store, unit, out.evidence)
        ref_errors = self._validate_step_references(w_store, unit, out.steps)
        if rejected_items or ref_errors:
            parts = [f"[{item.key}] {rej.code}: {rej.reason}" for item, rej in rejected_items]
            parts.extend(ref_errors)
            reason = "; ".join(parts)
            self._handle_rejection_or_error(
                w_store, task, db_no, logical_no, role, model, reason,
                skill_id=skill.id, src_sym=src_sym, dst_sym=dst_sym, resp=resp,
                out_of_scope_rejections=rejected_items,
            )
            return

        try:
            idem_key, existing_receipt = self.check_idempotent_commit(
                w_store, task.id, db_no, out.model_dump(mode="json"),
            )
        except StaleAttemptError as exc:
            logger.warning("skipping commit for stale attempt %s#%d: %s", task.id, db_no, exc)
            latest_task = w_store.get_task(task.id)
            attempts = w_store.list_attempts(task.id)
            latest_att = attempts[-1] if attempts else None
            if (
                latest_task.status == TaskStatus.running
                and latest_att is not None
                and latest_att.no == db_no
                and latest_att.status == "running"
            ):
                self._handle_rejection_or_error(
                    w_store, task, db_no, logical_no, role, model, f"stale attempt lease: {exc}",
                    skill_id=skill.id, src_sym=src_sym, dst_sym=dst_sym, resp=resp,
                )
            return
        attempt_ref = f"{task.id}#{db_no}"

        if existing_receipt is None:
            ev_map: dict[str, str] = {}
            ev_records: dict[str, EvidenceRecord] = {}
            any_relocated = False
            for item, vr in verified_items:
                ev_id = f"ev:{unit.id}:{_short_hash(task.id, str(db_no), item.key)}"
                rec = vr.to_evidence_record(ev_id, producer=role, attempt_ref=attempt_ref)
                w_store.insert_evidence(rec)
                ev_map[item.key] = ev_id
                ev_records[ev_id] = rec
                any_relocated = any_relocated or vr.relocated

            self._persist_steps_and_gaps(
                w_store, unit, task, logical_no, attempt_ref,
                out.steps, out.gaps, ev_map, src_sym, dst_sym,
            )
            self._resolve_answered_step_gaps(
                w_store, unit, skill, list(out.steps.keys()), attempt_ref,
            )
            self._enqueue_followups(w_store, unit, skill, task, out.followups)
            self._persist_hypotheses_and_rescore(
                w_store, unit, skill, target, task, logical_no, role,
                out.hypotheses, ev_map, ev_records, src_sym, dst_sym,
                rescore_existing=True,
            )
            self.events.record_attempt_verified(
                stage="followup",
                agent_role=role,
                task_id=task.id,
                attempt_no=logical_no,
                skill_id=skill.id,
                src_symbol=src_sym,
                dst_symbol=dst_sym,
                retried=logical_no > 1,
                relocated=any_relocated,
                store=w_store,
            )

        with self._rejection_lock:
            self._prev_rejections.pop(task.id, None)

        self._finish_attempt(
            w_store, task.id, db_no, role, model, "succeeded",
            idem_key=idem_key,
            receipt=existing_receipt or f"followup:{unit.id}:{len(out.steps)}",
            tokens_in=resp.tokens_in,
            tokens_out=resp.tokens_out,
            cost=resp.cost,
        )
        w_store.update_task_status(task.id, TaskStatus.succeeded)
        self._maybe_finalize_unit(w_store, unit.id)

    def _execute_hook_task(
        self,
        w_store: BlackboardStore,
        w_broker: ToolBroker,
        task: TaskRecord,
        db_no: int,
        logical_no: int,
        token: str,
        handler: Callable[..., Any] | None,
    ) -> None:
        role = _role_for_task(task.type)
        model = self._model_for(role)
        if handler is None:
            self._finish_attempt(w_store, task.id, db_no, role, model, "succeeded", receipt="no-op (hook unset)")
            w_store.update_task_status(task.id, TaskStatus.succeeded)
            return
        try:
            res = handler(
                store=w_store,
                run_id=self.run_id,
                task=task,
                attempt_no=db_no,
                logical_attempt_no=logical_no,
                attempt_token=token,
                broker=w_broker,
                adapter=self._adapter_for(role),
                skills=self.skills,
                events=self.events,
            )
            tokens_in = int(getattr(res, "tokens_in", 0) or (res.get("tokens_in", 0) if isinstance(res, dict) else 0))
            tokens_out = int(getattr(res, "tokens_out", 0) or (res.get("tokens_out", 0) if isinstance(res, dict) else 0))
            cost = float(getattr(res, "cost", 0.0) or (res.get("cost", 0.0) if isinstance(res, dict) else 0.0))
            self._finish_attempt(
                w_store, task.id, db_no, role, model, "succeeded",
                receipt=f"{task.type}:ok", tokens_in=tokens_in, tokens_out=tokens_out, cost=cost,
            )
            w_store.update_task_status(task.id, TaskStatus.succeeded)
        except Exception as exc:
            self._handle_rejection_or_error(
                w_store, task, db_no, logical_no, role, model, f"{task.type} error: {exc}",
                skill_id=None, src_sym=task.symbol_id, dst_sym=None,
            )

    def _run_claimed_task(self, task: TaskRecord, db_no: int, logical_no: int) -> None:
        role = _role_for_task(task.type)
        with BlackboardStore(self.db_path) as w_store:
            w_broker = self._make_worker_broker(w_store)
            token = w_broker.issue_attempt_token(task.id, db_no, role, ttl_s=self.lease_ttl_s)
            stop_hb, hb_thread = self._start_lease_heartbeat(task.id, db_no, token)
            try:
                if task.type == TaskType.analyze:
                    self._execute_analyze(w_store, w_broker, task, db_no, logical_no, token)
                elif task.type == TaskType.followup:
                    self._execute_followup(w_store, w_broker, task, db_no, logical_no, token)
                elif task.type == TaskType.summarize:
                    self._execute_hook_task(w_store, w_broker, task, db_no, logical_no, token, self.summary_handler)
                elif task.type == TaskType.challenge:
                    self._execute_hook_task(w_store, w_broker, task, db_no, logical_no, token, self.challenge_handler)
                elif task.type == TaskType.rank:
                    self._execute_hook_task(w_store, w_broker, task, db_no, logical_no, token, self.ranker_handler)
                else:
                    self._finish_attempt(w_store, task.id, db_no, role, self._model_for(role), "succeeded", receipt="skipped")
                    w_store.update_task_status(task.id, TaskStatus.succeeded)
            finally:
                stop_hb.set()
                hb_thread.join(timeout=1.0)
                w_broker.revoke_attempt_token(token)

    # ---------------------------------------------------------------- main run loop

    def _enqueue_followups(
        self,
        w_store: BlackboardStore,
        unit: AuditUnit,
        skill: SkillSpec,
        parent_task: TaskRecord,
        followups: list[Any],
    ) -> list[str]:
        next_depth = parent_task.depth + 1
        if next_depth > skill.max_followup_depth or not followups:
            return []
        enqueued: list[str] = []
        for fq in followups:
            dedup_key = f"followup:{unit.id}:{fq.type}:{fq.target_symbol}"
            fid = f"T-fu-{_short_hash(dedup_key)}"
            if w_store.enqueue_task(TaskRecord(
                id=fid,
                type=TaskType.followup,
                unit_id=unit.id,
                symbol_id=fq.target_symbol,
                parent_id=parent_task.id,
                depth=next_depth,
                question=fq.question,
                dedup_key=dedup_key,
                status=TaskStatus.pending,
                attempts_left=2,
            )):
                enqueued.append(fid)
        return enqueued

    def _resolve_answered_step_gaps(
        self,
        w_store: BlackboardStore,
        unit: AuditUnit,
        skill: SkillSpec,
        answered_step_ids: list[str],
        attempt_ref: str,
    ) -> list[str]:
        """Auto-resolve open step-scoped Gaps when a followup supplies a validated answer without a gap."""
        if not answered_step_ids:
            return []
        open_gaps = w_store.list_gaps(unit_id=unit.id)
        if not open_gaps:
            return []
        answers = {a.step_id: a for a in w_store.list_step_answers(unit.id, include_revoked=False)}
        steps_by_id = {s.id: s for s in skill.required_steps}
        resolved_ids: list[str] = []
        now_iso = _iso(_utc_now())
        for step_id in answered_step_ids:
            step_spec = steps_by_id.get(step_id)
            ans = answers.get(step_id)
            if step_spec is None or ans is None or ans.gap_id:
                continue
            check = validate_step_answer(w_store, self.run_id, step_spec, ans, skill.id)
            if not check.satisfied:
                continue
            for gap in open_gaps:
                if gap.step_id == step_id:
                    w_store.resolve_gap(
                        gap.id,
                        resolved_by=f"followup:{attempt_ref}",
                        reason=f"step '{step_id}' satisfied by followup {attempt_ref}",
                        resolved_at=now_iso,
                    )
                    resolved_ids.append(gap.id)
        return resolved_ids

    def _persist_hypotheses_and_rescore(
        self,
        w_store: BlackboardStore,
        unit: AuditUnit,
        skill: SkillSpec,
        target: TargetSymbol | None,
        task: TaskRecord,
        logical_no: int,
        role: str,
        hypotheses_out: list[Any],
        ev_map: dict[str, str],
        ev_records: dict[str, EvidenceRecord],
        src_sym: str | None,
        dst_sym: str | None,
        *,
        rescore_existing: bool = False,
    ) -> None:
        target_symbol = target.symbol_id if target else unit.target_id
        has_unit_gap = bool(w_store.list_gaps(unit_id=unit.id))
        summaries_by_id = {s.id: s for s in w_store.list_summaries()}
        created_or_updated_ids: set[str] = set()

        for hyp_out in hypotheses_out:
            path_key = compute_path_key(skill.id, target_symbol, hyp_out.chain, hyp_out.sink)
            root_key = compute_root_key(skill.id, hyp_out.sink, hyp_out.missing_control)
            hyp_id = f"H-{_short_hash(unit.id, path_key, root_key)}"
            created_or_updated_ids.add(hyp_id)

            linked_ids: list[tuple[str, Stance]] = []
            linked_evs: list[EvidenceRecord] = []
            for ref_key, stance in hyp_out.stances.items():
                if ref_key in ev_map:
                    eid = ev_map[ref_key]
                    linked_ids.append((eid, Stance(stance)))
                    linked_evs.append(ev_records[eid])
                elif ref_key in summaries_by_id:
                    w_store.add_summary_use(SummaryUse(summary_id=ref_key, unit_id=unit.id, hyp_id=hyp_id))
                    for eid in summaries_by_id[ref_key].evidence_ids:
                        found = w_store.list_evidence([eid])
                        if found:
                            linked_ids.append((eid, Stance(stance)))
                            linked_evs.append(found[0])
            if not linked_evs:
                linked_evs = list(ev_records.values())

            initial_status = HypStatus.pending_challenge if self.challenge_handler else HypStatus.pending_review
            hyp_rec = HypothesisRecord(
                id=hyp_id,
                unit_id=unit.id,
                path_key=path_key,
                root_key=root_key,
                claim=hyp_out.claim,
                missing_control=hyp_out.missing_control,
                agent_confidence=_CONFIDENCE_MAP.get(hyp_out.confidence, 0.6),
                score=0.0,
                status=initial_status,
            )
            hyp_rec.score = compute_hypothesis_score(hyp_rec, linked_evs, has_gap=has_unit_gap)
            w_store.upsert_hypothesis(hyp_rec)
            seen_links: set[str] = set()
            for eid, stance in linked_ids:
                if eid not in seen_links:
                    seen_links.add(eid)
                    w_store.link_hyp_evidence(HypEvidenceLink(hyp_id=hyp_id, evidence_id=eid, stance=stance))

            if self.challenge_handler:
                ch_dedup = f"challenge:hypothesis:{hyp_id}"
                w_store.enqueue_task(TaskRecord(
                    id=f"T-ch-{_short_hash(ch_dedup)}",
                    type=TaskType.challenge,
                    unit_id=unit.id,
                    symbol_id=hyp_id,
                    parent_id=task.id,
                    depth=0,
                    question=hyp_out.claim,
                    dedup_key=ch_dedup,
                    status=TaskStatus.pending,
                    attempts_left=1,
                ))

            self.events.record_vuln_locked(
                hyp_id=hyp_id,
                stage=str(task.type),
                agent_role=role,
                task_id=task.id,
                attempt_no=logical_no,
                skill_id=skill.id,
                src_symbol=src_sym,
                dst_symbol=hyp_out.sink or dst_sym,
                store=w_store,
            )

        if rescore_existing:
            existing_hyps = [
                h for h in w_store.list_hypotheses(unit_id=unit.id)
                if h.status != HypStatus.stale and h.id not in created_or_updated_ids
            ]
            for hyp in existing_hyps:
                existing_links = w_store.list_hyp_evidence(hyp.id)
                linked_ev_ids = {lnk.evidence_id for lnk in existing_links}
                for eid in ev_records:
                    if eid not in linked_ev_ids:
                        w_store.link_hyp_evidence(HypEvidenceLink(hyp_id=hyp.id, evidence_id=eid, stance=Stance.context))
                        linked_ev_ids.add(eid)
                all_linked_evs = w_store.list_evidence(list(linked_ev_ids)) if linked_ev_ids else []
                ch_list = w_store.list_challenges(target_id=hyp.id)
                latest_ch = ch_list[-1] if ch_list else None
                has_hyp_gap = bool(w_store.list_gaps(hyp_id=hyp.id))
                new_score = compute_hypothesis_score(
                    hyp,
                    all_linked_evs,
                    challenge=latest_ch,
                    has_gap=(has_unit_gap or has_hyp_gap),
                )
                w_store.update_hypothesis(hyp.id, score=new_score)

    def _enqueue_unit_analyze_tasks(self) -> None:
        for unit in self.store.list_units():
            if not unit.applicable or unit.status != UnitStatus.pending:
                continue
            if unit.skill_id not in self.skills:
                continue
            dedup_key = f"analyze:{unit.id}"
            tid = f"T-an-{_short_hash(dedup_key)}"
            inserted = self.store.enqueue_task(TaskRecord(
                id=tid,
                type=TaskType.analyze,
                unit_id=unit.id,
                dedup_key=dedup_key,
                status=TaskStatus.pending,
                attempts_left=2,
            ))
            if inserted:
                prio = int(unit.prefilter.get("priority", 1))
                self._set_task_priority(self.store, tid, prio)

    def _sync_task_dependencies(self) -> None:
        """Bind pending analyze tasks to active hot-method summarize / summary-challenge tasks in their closure."""
        if self.summary_handler is None:
            return
        active_tasks = [
            t for t in self.store.list_tasks()
            if t.status in (TaskStatus.pending, TaskStatus.running)
        ]
        sum_task_by_key: dict[tuple[str, str], str] = {}
        ch_sum_task_by_key: dict[tuple[str, str], str] = {}
        summaries_by_id: dict[str, Any] | None = None

        for t in active_tasks:
            if t.type == TaskType.summarize and t.symbol_id:
                skill_id = t.question if (t.question and t.question in self.skills) else ""
                if not skill_id and t.dedup_key.startswith("summarize:"):
                    parts = t.dedup_key.split(":", 2)
                    if len(parts) == 3:
                        skill_id = parts[1]
                if skill_id:
                    sum_task_by_key[(skill_id, t.symbol_id)] = t.id
            elif t.type == TaskType.challenge and t.dedup_key.startswith("challenge:summary:") and t.symbol_id:
                if summaries_by_id is None:
                    summaries_by_id = {s.id: s for s in self.store.list_summaries()}
                summary = summaries_by_id.get(t.symbol_id)
                if summary is not None:
                    ch_sum_task_by_key[(summary.skill_id, summary.symbol_id)] = t.id

        if not sum_task_by_key and not ch_sum_task_by_key:
            return

        pending_analyzes = [
            t for t in active_tasks
            if t.type == TaskType.analyze and t.status == TaskStatus.pending and t.unit_id
        ]
        if not pending_analyzes:
            return

        units_by_id = {u.id: u for u in self.store.list_units()}
        targets_by_id = {t.id: t for t in self.store.list_targets()}
        dep_edges: list[tuple[str, str]] = []
        for task in pending_analyzes:
            unit = units_by_id.get(task.unit_id or "")
            if unit is None or unit.skill_id not in self.skills:
                continue
            closure = self._unit_closure_symbols(self.store, unit, targets_by_id.get(unit.target_id))
            for sym in closure:
                key = (unit.skill_id, sym)
                sum_tid = sum_task_by_key.get(key)
                if sum_tid:
                    dep_edges.append((task.id, sum_tid))
                ch_tid = ch_sum_task_by_key.get(key)
                if ch_tid:
                    dep_edges.append((task.id, ch_tid))

        add_task_dependencies(self.store, dep_edges)

    def _cancel_remaining_for_budget(self, reason: str) -> None:
        for task in self.store.list_tasks(status=TaskStatus.pending):
            sk = self._task_skill_id(self.store, task)
            if sk is not None and sk not in self.skills:
                continue
            self.store.update_task_status(task.id, TaskStatus.cancelled)
        for unit in self.store.list_units():
            if unit.applicable and unit.status == UnitStatus.pending and unit.skill_id in self.skills:
                self.store.update_unit_state(unit.id, UnitStatus.skipped_budget, reason=reason)

    def run(self, *, accept_plan: bool = False) -> ScheduleSummary:
        """Run the full multi-agent scheduling loop until all tasks reach terminal state."""
        recovered = self.recover_stale_attempts()
        self.check_gate(accept_plan=accept_plan)
        self.store.update_run_status(self.run_id, RunStatus.running)

        self._invalidate_closure_graph()
        self._get_closure_graph(self.store)

        # Optional pre-run ranker hook (T11): sets priority scores without excluding any unit
        if self.ranker_handler is not None:
            applicable_pending = [
                u for u in self.store.list_units()
                if u.applicable and u.status == UnitStatus.pending and u.skill_id in self.skills
            ]
            scores = self.ranker_handler(
                store=self.store, run_id=self.run_id, units=applicable_pending,
                adapter=self._adapter_for("ranker"),
            ) or {}
            self._enqueue_unit_analyze_tasks()
            for task in self.store.list_tasks(status=TaskStatus.pending, type=TaskType.analyze):
                if task.unit_id in scores:
                    self._set_task_priority(self.store, task.id, int(scores[task.unit_id]))
        else:
            self._enqueue_unit_analyze_tasks()
        self._sync_task_dependencies()

        max_workers = max(1, int(self.config.concurrency.get("agents", 2)))
        max_tokens = self._budget_max_tokens(self.store)
        max_hours = self._budget_max_hours(self.store)
        started_monotonic = time.monotonic()
        budget_wind_down = False
        budget_exhausted = False

        in_flight: set[Future[None]] = set()
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            while True:
                # Reap any completed futures first
                done = {f for f in in_flight if f.done()}
                for f in done:
                    in_flight.remove(f)
                    f.result()

                used = self._used_tokens(self.store)
                elapsed_hours = (time.monotonic() - started_monotonic) / 3600.0
                token_ratio = (used / max_tokens) if max_tokens > 0 else 0.0
                hour_ratio = (elapsed_hours / max_hours) if max_hours > 0 else 0.0
                ratio = max(token_ratio, hour_ratio)
                if ratio >= 1.0:
                    budget_exhausted = True
                    if hour_ratio >= 1.0 and hour_ratio >= token_ratio:
                        reason = f"time budget 100% exhausted ({elapsed_hours:.3f}/{max_hours:.3f} hours)"
                    else:
                        reason = f"budget 100% exhausted ({used:,}/{max_tokens:,} tokens)"
                    self._cancel_remaining_for_budget(reason)
                    if not in_flight:
                        break
                    wait(in_flight, return_when=FIRST_COMPLETED)
                    continue

                if ratio >= 0.8:
                    budget_wind_down = True
                    allowed = _CLOSING_TASK_TYPES
                else:
                    allowed = _ALL_TASK_TYPES

                dispatched = False
                while len(in_flight) < max_workers:
                    claimed = self._claim_next_task(self.store, allowed)
                    if claimed is None:
                        break
                    task, db_no, logical_no, _ = claimed
                    in_flight.add(pool.submit(self._run_claimed_task, task, db_no, logical_no))
                    dispatched = True

                if in_flight:
                    wait_timeout = None
                    if max_hours > 0:
                        rem_s = max(0.05, max_hours * 3600.0 - (time.monotonic() - started_monotonic))
                        wait_timeout = min(rem_s, 1.0)
                    wait(in_flight, return_when=FIRST_COMPLETED, timeout=wait_timeout)
                    continue

                if not dispatched:
                    if budget_wind_down:
                        if hour_ratio >= 0.8 and hour_ratio >= token_ratio:
                            wd_reason = (
                                f"time budget >= 80% wind-down ({elapsed_hours:.3f}/{max_hours:.3f} hours); "
                                "skipped new analysis units"
                            )
                        else:
                            wd_reason = (
                                f"budget >= 80% wind-down ({used:,}/{max_tokens:,} tokens); "
                                "skipped new analysis units"
                            )
                        self._cancel_remaining_for_budget(wd_reason)
                    break

        # Finalize any unit whose tasks finished
        for unit in self.store.list_units():
            if unit.applicable and unit.status == UnitStatus.in_progress and unit.skill_id in self.skills:
                self._maybe_finalize_unit(self.store, unit.id)

        self.store.update_run_status(self.run_id, RunStatus.review_pending)

        tasks = self.store.list_tasks()
        units = self.store.list_units()
        return ScheduleSummary(
            run_id=self.run_id,
            status=str(RunStatus.review_pending),
            tasks_succeeded=sum(1 for t in tasks if t.status == TaskStatus.succeeded),
            tasks_failed=sum(1 for t in tasks if t.status == TaskStatus.failed),
            tasks_cancelled=sum(1 for t in tasks if t.status == TaskStatus.cancelled),
            units_complete=sum(1 for u in units if u.status == UnitStatus.complete),
            units_partial=sum(1 for u in units if u.status == UnitStatus.partial),
            units_skipped_budget=sum(1 for u in units if u.status == UnitStatus.skipped_budget),
            units_failed=sum(1 for u in units if u.status == UnitStatus.failed),
            tokens_used=self._used_tokens(self.store),
            budget_wind_down=budget_wind_down,
            budget_exhausted=budget_exhausted,
            recovered_tasks=recovered,
        )

    def run_challenges(
        self,
        hyp_ids: list[str] | None = None,
        *,
        rerun: bool = False,
        concurrency: int | None = None,
    ) -> ChallengeBatchSummary:
        """Run blind Challenge tasks on existing hypotheses without touching Analyze units or budgets."""
        if self.challenge_handler is None:
            raise RuntimeError("challenge_handler is required to run blind challenges")

        recovered = self.recover_stale_attempts()
        all_hyps = {h.id: h for h in self.store.list_hypotheses()}
        if hyp_ids:
            missing = [hid for hid in hyp_ids if hid not in all_hyps]
            if missing:
                raise KeyError(f"unknown hypothesis id(s): {', '.join(missing)}")
            selected = [all_hyps[hid] for hid in dict.fromkeys(hyp_ids)]
        else:
            selected = [
                h for h in all_hyps.values()
                if h.status in (HypStatus.pending_review, HypStatus.pending_challenge, HypStatus.draft)
            ]

        existing_challenged = {
            c.target_id for c in self.store.list_challenges()
            if c.target_type == "hypothesis"
        }
        to_run = selected if rerun else [h for h in selected if h.id not in existing_challenged]

        existing_dedups = {t.dedup_key for t in self.store.list_tasks(type=TaskType.challenge)}
        enqueued_ids: list[str] = []
        for hyp in to_run:
            base_key = f"challenge:hypothesis:{hyp.id}"
            dedup_key = base_key
            if dedup_key in existing_dedups:
                n = 2
                while f"{base_key}:r{n}" in existing_dedups:
                    n += 1
                dedup_key = f"{base_key}:r{n}"
            existing_dedups.add(dedup_key)
            tid = f"T-ch-{_short_hash(dedup_key)}"
            if self.store.enqueue_task(TaskRecord(
                id=tid,
                type=TaskType.challenge,
                unit_id=hyp.unit_id,
                symbol_id=hyp.id,
                depth=0,
                question=hyp.claim,
                dedup_key=dedup_key,
                status=TaskStatus.pending,
                attempts_left=1,
            )):
                enqueued_ids.append(tid)

        tokens_before = self._used_tokens(self.store)
        max_workers = max(1, int(concurrency or self.config.concurrency.get("agents", 2)))
        prev_status = self.store.get_run(self.run_id).status
        if enqueued_ids:
            self.store.update_run_status(self.run_id, RunStatus.running)
            in_flight: set[Future[None]] = set()
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                while True:
                    done = {f for f in in_flight if f.done()}
                    for f in done:
                        in_flight.remove(f)
                        f.result()
                    dispatched = False
                    while len(in_flight) < max_workers:
                        claimed = self._claim_next_task(self.store, (TaskType.challenge,))
                        if claimed is None:
                            break
                        task, db_no, logical_no, _ = claimed
                        in_flight.add(pool.submit(self._run_claimed_task, task, db_no, logical_no))
                        dispatched = True
                    if in_flight:
                        wait(in_flight, return_when=FIRST_COMPLETED)
                        continue
                    if not dispatched:
                        break
            target_run_status = prev_status if prev_status == RunStatus.closed else RunStatus.review_pending
            self.store.update_run_status(self.run_id, target_run_status)
            record_usage_stats(self.store, self.run_id)

        tasks_by_id = {t.id: t for t in self.store.list_tasks(type=TaskType.challenge)}
        succeeded = sum(1 for tid in enqueued_ids if tid in tasks_by_id and tasks_by_id[tid].status == TaskStatus.succeeded)
        failed = sum(1 for tid in enqueued_ids if tid in tasks_by_id and tasks_by_id[tid].status == TaskStatus.failed)

        latest_by_hyp: dict[str, str] = {}
        for ch in self.store.list_challenges():
            if ch.target_type == "hypothesis":
                latest_by_hyp[ch.target_id] = str(ch.verdict)

        target_ids = [h.id for h in selected]
        ran_ids = {h.id for h in to_run}
        refuted = sum(1 for hid in ran_ids if latest_by_hyp.get(hid) == "refuted")
        not_found = sum(1 for hid in ran_ids if latest_by_hyp.get(hid) == "not_found")
        undetermined = sum(1 for hid in ran_ids if latest_by_hyp.get(hid) == "undetermined")

        return ChallengeBatchSummary(
            run_id=self.run_id,
            enqueued=len(enqueued_ids),
            succeeded=succeeded,
            failed=failed,
            refuted=refuted,
            not_found=not_found,
            undetermined=undetermined,
            tokens_used=max(0, self._used_tokens(self.store) - tokens_before),
            target_hyp_ids=target_ids,
            recovered_tasks=recovered,
        )
