"""Multi-agent cost estimation (`corvus plan`) and usage_stats persistence (docs/analysis.md §3)."""

from __future__ import annotations

from collections import defaultdict
import math

from pydantic import BaseModel, Field

from .config import CorvusConfig
from .models import SkillSpec, TaskType, UnitMode, UnitStatus, UsageStat
from .prefilter import build_closure_graph, unit_closure_symbols
from .store import BlackboardStore

PLAN_ROLES: tuple[tuple[str, TaskType], ...] = (
    ("recon", TaskType.recon),
    ("ranker", TaskType.rank),
    ("summarize", TaskType.summarize),
    ("analyze", TaskType.analyze),
    ("followup", TaskType.followup),
    ("challenge", TaskType.challenge),
)

# Cold-start per-task token defaults (in thousands of tokens) when a skill omits a task type.
_FALLBACK_COST_K: dict[str, tuple[float, float]] = {
    "recon": (60.0, 120.0),
    "rank": (15.0, 30.0),
    "summarize": (70.0, 140.0),
    "analyze": (110.0, 220.0),
    "followup": (55.0, 110.0),
    "challenge": (85.0, 160.0),
}


# ---------------------------------------------------------------- models

class HotMethodCandidate(BaseModel):
    symbol_id: str
    skill_id: str
    unit_count: int
    unit_ids: list[str] = Field(default_factory=list)


class SkillPlanSummary(BaseModel):
    skill_id: str
    version: str
    unit_mode: str
    total_units: int
    applicable_units: int
    excluded_units: int
    open_closure_units: int
    inherited_units: int
    to_analyze_units: int
    hot_methods: list[HotMethodCandidate] = Field(default_factory=list)


class RoleCostEstimate(BaseModel):
    role: str
    task_type: str
    model: str
    tasks: int
    p50_k: float
    p90_k: float
    cost_p50: float
    cost_p90: float
    source: str = "skill_defaults"


class PlanEstimate(BaseModel):
    run_id: str
    skills: list[SkillPlanSummary] = Field(default_factory=list)
    hot_methods: list[HotMethodCandidate] = Field(default_factory=list)
    roles: list[RoleCostEstimate] = Field(default_factory=list)
    total_applicable_units: int
    total_excluded_units: int
    total_inherited_units: int
    total_p50_k: float
    total_p90_k: float
    total_p50_tokens: int
    total_p90_tokens: int
    total_cost_p50: float
    total_cost_p90: float
    budget_max_tokens: int
    budget_exceeded: bool
    budget_warning: str = ""


# ---------------------------------------------------------------- hot methods

def find_hot_methods(
    store: BlackboardStore,
    skills: list[SkillSpec],
    *,
    hot_threshold: int = 3,
    closure_depth: int = 12,
) -> list[HotMethodCandidate]:
    """Find project methods traversed by >= `hot_threshold` applicable units per skill."""
    if hot_threshold <= 0:
        return []
    symbols_by_id = {s.id: s for s in store.list_symbols()}
    targets_by_id = {t.id: t for t in store.list_targets()}
    edges = store.list_edges()
    has_outgoing = {
        e.src for e in edges
        if e.kind in ("call", "dispatch", "mapper", "reads_table", "writes_table", "include")
    }
    closure_graph = build_closure_graph(store, edges=edges, targets_by_id=targets_by_id)
    candidates: list[HotMethodCandidate] = []

    for skill in skills:
        units = [
            u for u in store.list_units(skill_id=skill.id)
            if u.applicable and u.status != UnitStatus.not_applicable
        ]
        by_method: dict[str, list[str]] = defaultdict(list)
        for unit in units:
            closure = unit_closure_symbols(store, unit, closure_depth=closure_depth, graph=closure_graph)
            # Exclude the unit's own top-level entry from its callee count so only shared callees/wrappers count.
            own_entry = unit.prefilter.get("entry_symbol")
            if not own_entry and unit.unit_mode == UnitMode.entry:
                target = targets_by_id.get(unit.target_id)
                own_entry = target.symbol_id if target else None
            for sid in closure:
                if sid == own_entry or sid not in has_outgoing:
                    continue
                sym = symbols_by_id.get(sid)
                if sym is not None and sym.kind == "method" and sym.path:
                    by_method[sid].append(unit.id)

        for sid, uids in by_method.items():
            uniq = sorted(set(uids))
            if len(uniq) >= hot_threshold:
                candidates.append(HotMethodCandidate(
                    symbol_id=sid, skill_id=skill.id, unit_count=len(uniq), unit_ids=uniq,
                ))

    candidates.sort(key=lambda c: (-c.unit_count, c.skill_id, c.symbol_id))
    return candidates


# ---------------------------------------------------------------- pricing & usage_stats

def _price_per_1m(config: CorvusConfig, model: str) -> float:
    entry = config.pricing.get(model)
    if not entry:
        return 0.0
    if "per_1m_tokens" in entry:
        return float(entry["per_1m_tokens"])
    if "per_1k_tokens" in entry:
        return float(entry["per_1k_tokens"]) * 1000.0
    inp = entry.get("input_per_1m", entry.get("input"))
    out = entry.get("output_per_1m", entry.get("output"))
    if inp is not None or out is not None:
        return 0.8 * float(inp or 0.0) + 0.2 * float(out or 0.0)
    return 0.0


def _lookup_task_cost_k(
    usage_by_key: dict[tuple[str, str, str], UsageStat],
    skill: SkillSpec,
    task_type: str,
    model: str,
) -> tuple[float, float, str]:
    stat = usage_by_key.get((skill.id, task_type, model))
    if stat is not None and stat.samples > 0:
        return stat.tokens_p50 / 1000.0, stat.tokens_p90 / 1000.0, "usage_stats"
    defaults = skill.cost_defaults.get(task_type)
    if defaults and "p50" in defaults and "p90" in defaults:
        return float(defaults["p50"]), float(defaults["p90"]), "skill_defaults"
    p50, p90 = _FALLBACK_COST_K[task_type]
    return p50, p90, "fallback"


def _percentile(values: list[int], q: float) -> int:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(q * len(ordered)) - 1))
    return ordered[idx]


def record_usage_stats(store: BlackboardStore, run_id: str) -> list[UsageStat]:
    """Aggregate completed attempts in this run and upsert p50/p90 metrics into `usage_stats`."""
    store.get_run(run_id)
    tasks_by_id = {t.id: t for t in store.list_tasks()}
    units_by_id = {u.id: u for u in store.list_units()}
    existing = {(s.skill_id, s.task_type, s.model): s for s in store.list_usage_stats()}

    buckets: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for attempt in store.list_attempts():
        total_tokens = attempt.tokens_in + attempt.tokens_out
        if total_tokens <= 0:
            continue
        task = tasks_by_id.get(attempt.task_id)
        if task is None:
            continue
        unit = units_by_id.get(task.unit_id or "")
        skill_id = unit.skill_id if unit is not None else "*"
        model = attempt.model or "unknown"
        buckets[(skill_id, str(task.type), model)].append(total_tokens)

    updated: list[UsageStat] = []
    for (skill_id, task_type, model), samples in sorted(buckets.items()):
        cur_p50 = _percentile(samples, 0.50)
        cur_p90 = _percentile(samples, 0.90)
        prev = existing.get((skill_id, task_type, model))
        if prev is not None and prev.samples > 0:
            total_n = prev.samples + len(samples)
            p50 = round((prev.tokens_p50 * prev.samples + cur_p50 * len(samples)) / total_n)
            p90 = round((prev.tokens_p90 * prev.samples + cur_p90 * len(samples)) / total_n)
        else:
            total_n = len(samples)
            p50, p90 = cur_p50, cur_p90
        stat = UsageStat(
            skill_id=skill_id,
            task_type=TaskType(task_type),
            model=model,
            tokens_p50=p50,
            tokens_p90=p90,
            samples=total_n,
        )
        store.upsert_usage_stat(stat)
        updated.append(stat)
    return updated


# ---------------------------------------------------------------- plan builder

def build_plan(
    store: BlackboardStore,
    run_id: str,
    config: CorvusConfig,
    skills: list[SkillSpec],
    *,
    hot_threshold: int | None = None,
) -> PlanEstimate:
    """Estimate multi-agent task counts, token p50/p90, monetary cost, and budget status."""
    run = store.get_run(run_id)
    threshold = config.summaries.hot_threshold if hot_threshold is None else hot_threshold
    closure_depth = config.prefilter.closure_depth

    all_hot = find_hot_methods(store, skills, hot_threshold=threshold, closure_depth=closure_depth)
    hot_by_skill: dict[str, list[HotMethodCandidate]] = defaultdict(list)
    for item in all_hot:
        hot_by_skill[item.skill_id].append(item)

    usage_by_key = {(s.skill_id, str(s.task_type), s.model): s for s in store.list_usage_stats()}
    skill_summaries: list[SkillPlanSummary] = []

    role_tasks: dict[str, int] = {role: 0 for role, _ in PLAN_ROLES}
    role_p50_k: dict[str, float] = {role: 0.0 for role, _ in PLAN_ROLES}
    role_p90_k: dict[str, float] = {role: 0.0 for role, _ in PLAN_ROLES}
    role_sources: dict[str, set[str]] = {role: set() for role, _ in PLAN_ROLES}

    def model_for(role: str) -> str:
        agent_cfg = config.agents.get(role)
        if role == "ranker" and config.prefilter.ranker.get("model"):
            if agent_cfg is None or agent_cfg.model == "mock":
                return str(config.prefilter.ranker["model"])
        return agent_cfg.model if agent_cfg else "mock"

    ranker_enabled = bool(config.prefilter.ranker.get("enabled", False))
    summaries_enabled = bool(config.summaries.enabled)
    challenge_threshold = config.summaries.challenge_threshold

    if skills:
        role_tasks["recon"] = 1

    for skill in skills:
        units = store.list_units(skill_id=skill.id)
        applicable = [u for u in units if u.applicable and u.status != UnitStatus.not_applicable]
        excluded = [u for u in units if not u.applicable or u.status == UnitStatus.not_applicable]
        inherited = [u for u in applicable if u.status == UnitStatus.inherited]
        to_analyze = [u for u in applicable if u.status != UnitStatus.inherited]
        open_units = [u for u in to_analyze if u.prefilter.get("verdict") == "no_reach_open"]
        skill_hot = hot_by_skill.get(skill.id, [])

        skill_summaries.append(SkillPlanSummary(
            skill_id=skill.id,
            version=skill.version,
            unit_mode=str(skill.unit_mode),
            total_units=len(units),
            applicable_units=len(applicable),
            excluded_units=len(excluded),
            open_closure_units=len(open_units),
            inherited_units=len(inherited),
            to_analyze_units=len(to_analyze),
            hot_methods=skill_hot,
        ))

        n_analyze = len(to_analyze)
        n_open = len(open_units)
        n_rank = n_analyze if ranker_enabled else 0
        n_summarize = len(skill_hot) if summaries_enabled else 0
        n_followup = n_open + (round(0.35 * (n_analyze - n_open)) if n_analyze > n_open else 0)
        high_cit_summaries = sum(1 for h in skill_hot if h.unit_count >= challenge_threshold) if summaries_enabled else 0
        n_challenge = (max(1, round(0.30 * n_analyze)) if n_analyze > 0 else 0) + high_cit_summaries

        # Recon is 1 shared run-level task; accumulate each skill's recon token contribution
        p50, p90, src = _lookup_task_cost_k(usage_by_key, skill, "recon", model_for("recon"))
        role_p50_k["recon"] += p50
        role_p90_k["recon"] += p90
        role_sources["recon"].add(src)

        per_skill_counts = (
            ("ranker", "rank", n_rank),
            ("summarize", "summarize", n_summarize),
            ("analyze", "analyze", n_analyze),
            ("followup", "followup", n_followup),
            ("challenge", "challenge", n_challenge),
        )
        for role, ttype, count in per_skill_counts:
            if count <= 0:
                continue
            p50, p90, src = _lookup_task_cost_k(usage_by_key, skill, ttype, model_for(role))
            role_tasks[role] += count
            role_p50_k[role] += count * p50
            role_p90_k[role] += count * p90
            role_sources[role].add(src)

    role_estimates: list[RoleCostEstimate] = []
    for role, ttype in PLAN_ROLES:
        model = model_for(role)
        p50_k = round(role_p50_k[role], 2)
        p90_k = round(role_p90_k[role], 2)
        price = _price_per_1m(config, model)
        sources = role_sources[role]
        source = next(iter(sources)) if len(sources) == 1 else ("mixed" if sources else "skill_defaults")
        role_estimates.append(RoleCostEstimate(
            role=role,
            task_type=str(ttype),
            model=model,
            tasks=role_tasks[role],
            p50_k=p50_k,
            p90_k=p90_k,
            cost_p50=round((p50_k / 1000.0) * price, 4),
            cost_p90=round((p90_k / 1000.0) * price, 4),
            source=source,
        ))

    total_p50_k = round(sum(r.p50_k for r in role_estimates), 2)
    total_p90_k = round(sum(r.p90_k for r in role_estimates), 2)
    total_p50_tokens = round(total_p50_k * 1000)
    total_p90_tokens = round(total_p90_k * 1000)
    total_cost_p50 = round(sum(r.cost_p50 for r in role_estimates), 4)
    total_cost_p90 = round(sum(r.cost_p90 for r in role_estimates), 4)

    budget_max = int(config.budget.get("max_tokens", run.budget.get("max_tokens", 20_000_000)))
    budget_exceeded = budget_max > 0 and total_p90_tokens > budget_max
    budget_warning = (
        f"estimated p90 tokens ({total_p90_tokens:,}) exceeds configured budget max_tokens ({budget_max:,})"
        if budget_exceeded else ""
    )

    return PlanEstimate(
        run_id=run_id,
        skills=skill_summaries,
        hot_methods=all_hot,
        roles=role_estimates,
        total_applicable_units=sum(s.applicable_units for s in skill_summaries),
        total_excluded_units=sum(s.excluded_units for s in skill_summaries),
        total_inherited_units=sum(s.inherited_units for s in skill_summaries),
        total_p50_k=total_p50_k,
        total_p90_k=total_p90_k,
        total_p50_tokens=total_p50_tokens,
        total_p90_tokens=total_p90_tokens,
        total_cost_p50=total_cost_p50,
        total_cost_p90=total_cost_p90,
        budget_max_tokens=budget_max,
        budget_exceeded=budget_exceeded,
        budget_warning=budget_warning,
    )


def format_plan_table(plan: PlanEstimate) -> str:
    """Render a concise CLI summary table matching docs/analysis.md §3."""
    lines = [
        f"Run {plan.run_id}  skills: [{', '.join(f'{s.skill_id}@{s.version}' for s in plan.skills)}]",
    ]
    for s in plan.skills:
        lines.append(
            f"  {s.skill_id} ({s.unit_mode}): applicable={s.applicable_units}, "
            f"excluded={s.excluded_units}, open={s.open_closure_units}, "
            f"inherited={s.inherited_units}, hot_methods={len(s.hot_methods)}"
        )
    lines.append("")
    lines.append(f"{'role':<12}{'tasks':>7}{'p50(k)':>10}{'p90(k)':>10}  {'model':<20}{'cost(p50-p90)'}")
    for r in plan.roles:
        cost_str = f"{r.cost_p50:.2f}-{r.cost_p90:.2f}" if (r.cost_p50 or r.cost_p90) else "-"
        lines.append(f"{r.role:<12}{r.tasks:>7}{r.p50_k:>10.1f}{r.p90_k:>10.1f}  {r.model:<20}{cost_str}")
    lines.append(
        f"{'TOTAL':<12}{'':>7}{plan.total_p50_k:>10.1f}{plan.total_p90_k:>10.1f}  "
        f"{'':<20}{plan.total_cost_p50:.2f}-{plan.total_cost_p90:.2f}"
    )
    if plan.budget_exceeded:
        lines.append(f"WARNING: {plan.budget_warning}")
    return "\n".join(lines)
