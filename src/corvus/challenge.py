"""Cross-model context-isolated Challenge Agent and lightweight Ranker Agent (v1).

Implements docs/analysis.md §2.2, §4.3, §5.2 and docs/architecture.md §2.1 #4:
- Challenge prompts contain ONLY the target claim/summary + verified evidence quotes + challenge guide,
  strictly stripping all Analyze reasoning history, observations, scores, and agent confidence.
- Refutations without verified counter-evidence are downgraded to `undetermined`.
- Ranker scores retained units 0..3 to guide scheduling priority and NEVER excludes any unit.
"""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path

from pydantic import BaseModel, Field

from .agents.base import AgentAdapter, AgentRequest
from .agents.prompts import (
    INJECTION_RULE,
    JSON_RULE,
    ROLE_INTRO,
    YASA_TOOL_RULE,
    Prompt,
    build_challenge_prompt,
    build_simple_prompt,
    output_contract,
    wrap_untrusted_code,
)
from .agents.schemas import ChallengeOutput, RankOutput
from .config import CorvusConfig, load_config, resolve_yasa
from .explore_events import ExploreEventRecorder
from .goals import is_goal_skill_id
from .mcp_broker import ToolBroker
from .models import (
    AuditUnit,
    ChallengeRecord,
    ChallengeVerdict,
    EvidenceRecord,
    HypEvidenceLink,
    HypStatus,
    MethodSummary,
    SkillSpec,
    Stance,
    TaskRecord,
    TaskStatus,
    TaskType,
    UnitStatus,
)
from .scoring import compute_hypothesis_score
from .store import BlackboardStore
from .summaries import InvalidationReport, invalidate_summary
from .tools.yasa_mcp import yasa_cache_ready
from .validator import EvidenceInput, Rejection, VerifiedEvidence, build_relevance_context, verify_evidence


class ChallengeResult(BaseModel):
    challenge: ChallengeRecord
    previous_score: float
    new_score: float
    downgraded_from_refuted: bool = False
    pruned: bool = False
    tokens_in: int = 0
    tokens_out: int = 0
    cost: float = 0.0


class SummaryChallengeResult(BaseModel):
    challenge: ChallengeRecord
    downgraded_from_refuted: bool = False
    invalidation: InvalidationReport | None = None
    tokens_in: int = 0
    tokens_out: int = 0
    cost: float = 0.0


def _short_hash(*parts: str) -> str:
    return sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]


def _next_challenge_id(store: BlackboardStore) -> str:
    existing = store.list_challenges()
    max_num = 0
    for c in existing:
        if c.id.startswith("C-") and c.id[2:].isdigit():
            max_num = max(max_num, int(c.id[2:]))
    return f"C-{max_num + 1:03d}"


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


def build_summary_challenge_prompt(
    skill: SkillSpec,
    active_refs: list[str],
    summary: MethodSummary,
    verified_evidences: list[EvidenceRecord],
    *,
    yasa_enabled: bool = False,
) -> Prompt:
    """Blind challenge prompt for a high-citation MethodSummary (isolated from summarize/analyze history)."""
    ev_blocks = []
    for ev in verified_evidences:
        if ev.status != "verified":
            continue
        where = f"{ev.path}:{ev.start_line}-{ev.end_line}" if ev.path else f"tool_call {ev.tool_call_id}"
        ev_blocks.append(wrap_untrusted_code(f"证据 {ev.id} · {ev.kind} · {where}", ev.quote))
    ref_blocks = [
        f"### {rel}\n{skill.references[rel].content.strip()}"
        for rel in active_refs
        if rel in skill.references
    ]
    summary_body = json.dumps(
        {
            "id": summary.id,
            "symbol_id": summary.symbol_id,
            "facts": summary.facts,
            "taint_flows": summary.taint_flows,
        },
        ensure_ascii=False,
        indent=2,
    )
    parts = [
        f"# 审计技能 {skill.id}@{skill.version} · {skill.title}（高引用方法摘要盲审）",
        f"## 对抗反驳指南\n{skill.sections.get('challenge', '')}",
        f"## 裁决标准\n- 确认条件：{skill.confirm_when}\n- 排除条件：{skill.dismiss_when}",
        ("## 已挂载的细分知识（references）\n" + "\n\n".join(ref_blocks)) if ref_blocks else "",
        wrap_untrusted_code(f"待挑战方法摘要 {summary.id}", summary_body),
        "## 摘要依据的已校验证据\n" + ("\n\n".join(ev_blocks) or "（无）"),
        "请独立核查是否存在遗漏分支、全局控制或类型约束能推翻上述方法摘要结论。",
        output_contract("challenge"),
    ]
    yasa_rule = f"{YASA_TOOL_RULE}\n" if yasa_enabled else ""
    system = f"{ROLE_INTRO['challenge']}\n\n{yasa_rule}{INJECTION_RULE}\n{JSON_RULE}"
    return Prompt(system, "\n\n".join(p for p in parts if p))


GOAL_DUAL_RING_CHALLENGE_GUIDE = (
    "## 复合目标链路双环独立反证核查要求\n"
    "本假设属于端到端复合目标链路（前置暴露/鉴权绕过 + 终端高危汇聚点），成立前提是**双环同时闭合**。"
    "请仅基于快照源码与配置文件独立使用 `corvus-mcp` 检索以下任一环的真实反证；"
    "**只要在任一环找到经 SHA-256 核验的源码/配置反证，即可直接裁定 `refuted`**：\n"
    "- **环 A（入口鉴权覆盖与路由可达性反证）**：\n"
    "  1. 目标入口实际上已被全局安全配置（`SecurityFilterChain` / `WebSecurityConfigurerAdapter` / Shiro / Sa-Token）、"
    "上游 `Filter` / `HandlerInterceptor` / AOP 切面、或控制器类级/父类/方法级权限注解强制拦截，并非匿名可达；\n"
    "  2. 假设所依赖的路径绕过变形在当前容器与框架路由语义下根本无法抵达目标控制器方法"
    "（例如 Spring Security `StrictHttpFirewall` 默认拦截分号 `;`、Spring Boot `PathPatternParser` 或 "
    "`useSuffixPatternMatch=false` 禁用静态后缀匹配、尾部斜杠匹配已关闭、或绕过放行的 HTTP Method 与控制器 "
    "`@PostMapping`/`@GetMapping` 互斥导致 400/403/404/405）。\n"
    "- **环 B（跨层参数净化与汇聚点阻断反证）**：\n"
    "  传入终端高危汇聚点的关键参数并非外部可控输入（如编译期常量、硬编码枚举、只读服务端配置），"
    "或在跨层传递中已被严格白名单、强类型转换（`Long` / `UUID` / `Enum`）、参数化绑定、"
    "受限安全上下文（如 `SimpleEvaluationContext`）或严格反序列化类白名单有效净化。"
)


def build_effective_challenge_prompt(
    skill: SkillSpec,
    active_refs: list[str],
    hyp: Any,
    verified_evidences: list[EvidenceRecord],
    *,
    unit_skill_id: str | None = None,
    yasa_enabled: bool = False,
) -> Prompt:
    """Build context-isolated challenge prompt, adding dual-ring counter-proof guidance for `goal-*` skills."""
    base = build_challenge_prompt(
        skill,
        list(active_refs),
        hyp,
        verified_evidences,
        yasa_enabled=yasa_enabled,
    )
    if not (is_goal_skill_id(skill.id) or (unit_skill_id and is_goal_skill_id(unit_skill_id))):
        return base
    marker = "## 输出契约（JSON Schema）"
    if marker in base.user:
        head, tail = base.user.split(marker, 1)
        user = f"{head.rstrip()}\n\n{GOAL_DUAL_RING_CHALLENGE_GUIDE}\n\n{marker}{tail}"
    else:
        user = f"{base.user}\n\n{GOAL_DUAL_RING_CHALLENGE_GUIDE}"
    return Prompt(base.system, user)


def _verify_counter_evidences(
    store: BlackboardStore,
    run_id: str,
    out: ChallengeOutput,
    *,
    src_root: Path | None,
    unit_id: str | None,
    run_dir: Path | None = None,
) -> list[tuple[str, VerifiedEvidence]]:
    """Verify counter-evidences against disk/index before acquiring a SQLite write transaction."""
    in_scope = {f.path for f in store.list_files() if f.in_scope} or None
    has_source_items = unit_id is not None and any(str(item.kind) != "tool" for item in out.evidence)
    extra_syms: list[str] = []
    if has_source_items and unit_id is not None:
        unit_obj = store.get_unit(unit_id)
        if is_goal_skill_id(unit_obj.skill_id):
            dep_paths = {p.replace("\\", "/").lstrip("./") for p in unit_obj.dep_files if p}
            sf_ev_ids = [
                eid
                for sf in store.list_shared_facts(skill_id=unit_obj.skill_id)
                if sf.status == "valid"
                for eid in sf.evidence_ids
            ]
            if sf_ev_ids:
                for aev in store.list_evidence(sf_ev_ids):
                    if aev.status != "rejected" and aev.path:
                        dep_paths.add(aev.path.replace("\\", "/").lstrip("./"))
            if dep_paths:
                for sym in store.list_symbols("class"):
                    if sym.path and sym.path.replace("\\", "/").lstrip("./") in dep_paths:
                        extra_syms.append(sym.id)
    rel_ctx = build_relevance_context(store, unit_id, extra_symbols=extra_syms) if has_source_items else None
    verified: list[tuple[str, VerifiedEvidence]] = []
    for item in out.evidence:
        if item.kind in ("code", "config") and src_root is None:
            continue
        res = verify_evidence(
            src_root or Path("."),
            store,
            run_id,
            EvidenceInput(**item.model_dump(mode="json")),
            unit_id=unit_id,
            in_scope_paths=in_scope,
            relevance_ctx=rel_ctx,
            run_dir=run_dir,
        )
        if isinstance(res, Rejection):
            continue
        if isinstance(res, VerifiedEvidence):
            if unit_id is not None and res.kind in ("code", "config") and not res.relevant:
                continue
            verified.append((item.key, res))
    return verified


def _persist_counter_evidences(
    store: BlackboardStore,
    verified: list[tuple[str, VerifiedEvidence]],
    *,
    prefix: str,
    attempt_ref: str | None,
) -> list[EvidenceRecord]:
    records: list[EvidenceRecord] = []
    for key, res in verified:
        ev_id = f"ev:ch:{prefix}:{_short_hash(key, res.sha256)}"
        rec = res.to_evidence_record(ev_id, producer="challenge", attempt_ref=attempt_ref)
        store.insert_evidence(rec)
        records.append(rec)
    return records


def _unit_symbols(store: BlackboardStore, unit: AuditUnit) -> tuple[str | None, str | None]:
    chain = unit.prefilter.get("chain")
    if isinstance(chain, list) and len(chain) >= 2:
        return str(chain[0]), str(chain[-1])
    targets = {t.id: t for t in store.list_targets()}
    target = targets.get(unit.target_id)
    src = str(unit.prefilter.get("entry_symbol") or (target.symbol_id if target else "") or "")
    dst = str(unit.prefilter.get("sink_symbol") or "")
    return (src or None), (dst or None)


# ---------------------------------------------------------------- hypothesis challenge

def run_challenge_for_hypothesis(
    store: BlackboardStore,
    run_id: str,
    hyp_id: str,
    skill: SkillSpec,
    active_refs: list[str],
    adapter: AgentAdapter,
    broker: ToolBroker | None = None,
    *,
    src_root: Path | None = None,
    attempt_ref: str | None = None,
    attempt_token: str = "",
    model: str = "",
    timeout_s: int = 600,
    events: ExploreEventRecorder | None = None,
    prune_score_threshold: float = 0.20,
    config: CorvusConfig | None = None,
) -> ChallengeResult:
    """Run a strictly context-isolated blind Challenge against a Hypothesis and update its score."""
    store.get_run(run_id)
    hyp = store.get_hypothesis(hyp_id)
    unit = store.get_unit(hyp.unit_id)
    eff_src_root = src_root or (broker.run.src_root if broker else None)

    # Load ONLY verified evidence linked to this hypothesis (zero Analyze history/step answers!)
    links = store.list_hyp_evidence(hyp.id)
    linked_ids = [lnk.evidence_id for lnk in links]
    verified_evs = [ev for ev in store.list_evidence(linked_ids) if ev.status == "verified"]

    eff_run_dir = _resolve_run_dir(store, broker)
    prompt = build_effective_challenge_prompt(
        skill,
        list(active_refs),
        hyp,
        verified_evs,
        unit_skill_id=unit.skill_id,
        yasa_enabled=_yasa_enabled_for_run(eff_run_dir, config),
    )
    eff_model = model or getattr(adapter, "name", "")
    req = AgentRequest(
        role="challenge",
        system=prompt.system,
        user=prompt.user,
        model=eff_model,
        timeout_s=timeout_s,
        run_dir=broker.run.run_dir if broker else None,
        attempt_token=attempt_token,
        context={"target_type": "hypothesis", "target_id": hyp.id, "skill_id": skill.id},
    )
    resp = adapter.run(req)
    out = ChallengeOutput.model_validate(resp.parsed.model_dump(mode="json"))

    verified_counters = _verify_counter_evidences(
        store,
        run_id,
        out,
        src_root=eff_src_root,
        unit_id=hyp.unit_id,
        run_dir=broker.run.run_dir if broker else None,
    )

    # Hard rule: `refuted` without any valid verified counter-evidence downgrades to `undetermined`
    verdict = ChallengeVerdict(out.verdict)
    counter_claim = out.counter_claim
    downgraded = False
    if verdict == ChallengeVerdict.refuted and not verified_counters:
        verdict = ChallengeVerdict.undetermined
        downgraded = True
        counter_claim = f"[downgraded: no verified counter-evidence] {counter_claim}"

    # Allocate C-NNN and commit counter-evidence, challenge record, and hypothesis score atomically.
    with store.transaction(immediate=True):
        ch_id = _next_challenge_id(store)
        counter_records = _persist_counter_evidences(
            store,
            verified_counters,
            prefix=f"{hyp.id}:{ch_id}",
            attempt_ref=attempt_ref,
        )
        for rec in counter_records:
            store.link_hyp_evidence(HypEvidenceLink(hyp_id=hyp.id, evidence_id=rec.id, stance=Stance.refute))

        challenge_rec = ChallengeRecord(
            id=ch_id,
            target_type="hypothesis",
            target_id=hyp.id,
            attempt_ref=attempt_ref,
            model=eff_model,
            verdict=verdict,
            counter_claim=counter_claim,
            evidence_ids=[r.id for r in counter_records],
            searched_tool_calls=list(out.searched),
        )
        store.insert_challenge(challenge_rec)

        # Recompute hypothesis score using T04 scoring engine
        uses = store.list_summary_uses(unit_id=hyp.unit_id)
        used_sum_ids = {u.summary_id for u in uses if u.hyp_id in (None, hyp.id)}
        summaries_by_id = {s.id: s for s in store.list_summaries()}
        summary_disputed = any(
            summaries_by_id[sid].status in ("disputed", "superseded")
            for sid in used_sum_ids
            if sid in summaries_by_id
        )
        has_gap = bool(store.list_gaps(unit_id=hyp.unit_id) or store.list_gaps(hyp_id=hyp.id))

        prev_score = hyp.score
        new_score = compute_hypothesis_score(
            hyp,
            verified_evs,
            challenge=challenge_rec,
            summary_disputed=summary_disputed,
            has_gap=has_gap,
        )
        next_status = HypStatus.pending_review if hyp.status in (HypStatus.draft, HypStatus.pending_challenge) else None
        store.update_hypothesis(hyp.id, status=next_status, score=new_score)

    # Emit explore_events for the live graph
    recorder = events or ExploreEventRecorder(store, run_id)
    src_sym, dst_sym = _unit_symbols(store, unit)
    recorder.record_challenge_scan(
        verdict=str(verdict),
        counter_claim=counter_claim,
        skill_id=skill.id,
        src_symbol=dst_sym or src_sym,
        dst_symbol=src_sym,
        hyp_id=hyp.id,
        tool_call_id=out.searched[0] if out.searched else None,
        store=store,
    )
    pruned = verdict == ChallengeVerdict.refuted and new_score <= prune_score_threshold
    if pruned:
        recorder.record_pruned(
            stage="challenge",
            agent_role="challenge",
            reason=f"challenge refuted (score={new_score}): {counter_claim}",
            skill_id=skill.id,
            src_symbol=src_sym,
            dst_symbol=dst_sym,
            badge="✕ 盲审剪枝",
            detail={"hyp_id": hyp.id, "challenge_id": ch_id, "score": new_score},
            store=store,
        )

    return ChallengeResult(
        challenge=challenge_rec,
        previous_score=prev_score,
        new_score=new_score,
        downgraded_from_refuted=downgraded,
        pruned=pruned,
        tokens_in=resp.tokens_in,
        tokens_out=resp.tokens_out,
        cost=resp.cost,
    )


# ---------------------------------------------------------------- summary challenge

def run_challenge_for_summary(
    store: BlackboardStore,
    run_id: str,
    summary_id: str,
    skill: SkillSpec,
    active_refs: list[str],
    adapter: AgentAdapter,
    broker: ToolBroker | None = None,
    *,
    src_root: Path | None = None,
    attempt_ref: str | None = None,
    attempt_token: str = "",
    model: str = "",
    force_invalidate: bool = False,
    confirm_over: int = 20,
    events: ExploreEventRecorder | None = None,
    config: CorvusConfig | None = None,
) -> SummaryChallengeResult:
    """Blind-challenge a high-citation MethodSummary; if refuted with valid evidence, cascade-invalidate."""
    store.get_run(run_id)
    summaries_by_id = {s.id: s for s in store.list_summaries()}
    if summary_id not in summaries_by_id:
        raise KeyError(f"summary not found: {summary_id}")
    summary = summaries_by_id[summary_id]
    eff_src_root = src_root or (broker.run.src_root if broker else None)

    verified_evs = [ev for ev in store.list_evidence(summary.evidence_ids) if ev.status == "verified"]
    eff_run_dir = _resolve_run_dir(store, broker)
    prompt = build_summary_challenge_prompt(
        skill,
        list(active_refs),
        summary,
        verified_evs,
        yasa_enabled=_yasa_enabled_for_run(eff_run_dir, config),
    )
    eff_model = model or getattr(adapter, "name", "")
    req = AgentRequest(
        role="challenge",
        system=prompt.system,
        user=prompt.user,
        model=eff_model,
        run_dir=broker.run.run_dir if broker else None,
        attempt_token=attempt_token,
        context={"target_type": "summary", "target_id": summary.id, "skill_id": skill.id},
    )
    resp = adapter.run(req)
    out = ChallengeOutput.model_validate(resp.parsed.model_dump(mode="json"))

    verified_counters = _verify_counter_evidences(
        store,
        run_id,
        out,
        src_root=eff_src_root,
        unit_id=None,
        run_dir=broker.run.run_dir if broker else None,
    )

    verdict = ChallengeVerdict(out.verdict)
    counter_claim = out.counter_claim
    downgraded = False
    if verdict == ChallengeVerdict.refuted and not verified_counters:
        verdict = ChallengeVerdict.undetermined
        downgraded = True
        counter_claim = f"[downgraded: no verified counter-evidence] {counter_claim}"

    with store.transaction(immediate=True):
        ch_id = _next_challenge_id(store)
        counter_records = _persist_counter_evidences(
            store,
            verified_counters,
            prefix=f"{summary.id}:{ch_id}",
            attempt_ref=attempt_ref,
        )
        challenge_rec = ChallengeRecord(
            id=ch_id,
            target_type="summary",
            target_id=summary.id,
            attempt_ref=attempt_ref,
            model=eff_model,
            verdict=verdict,
            counter_claim=counter_claim,
            evidence_ids=[r.id for r in counter_records],
            searched_tool_calls=list(out.searched),
        )
        store.insert_challenge(challenge_rec)

    recorder = events or ExploreEventRecorder(store, run_id)
    recorder.record_challenge_scan(
        verdict=str(verdict),
        counter_claim=counter_claim,
        skill_id=skill.id,
        src_symbol=summary.symbol_id,
        dst_symbol=summary.symbol_id,
        tool_call_id=out.searched[0] if out.searched else None,
        detail={"summary_id": summary.id},
        store=store,
    )

    invalidation: InvalidationReport | None = None
    if verdict == ChallengeVerdict.refuted:
        invalidation = invalidate_summary(
            store,
            run_id,
            summary.id,
            reason=f"challenge {ch_id} refuted summary: {counter_claim}",
            actor="challenge",
            force=force_invalidate,
            confirm_over=confirm_over,
            events=recorder,
        )

    return SummaryChallengeResult(
        challenge=challenge_rec,
        downgraded_from_refuted=downgraded,
        invalidation=invalidation,
        tokens_in=resp.tokens_in,
        tokens_out=resp.tokens_out,
        cost=resp.cost,
    )


# ---------------------------------------------------------------- ranker (0..3 priority, never excludes)

def run_ranker(
    store: BlackboardStore,
    run_id: str,
    units: list[AuditUnit],
    adapter: AgentAdapter,
    *,
    skills: dict[str, SkillSpec] | None = None,
    src_root: Path | None = None,
    model: str = "",
) -> dict[str, int]:
    """Score retained units 0..3 using a small model to prioritize scheduling; NEVER excludes any unit."""
    store.get_run(run_id)
    with store.transaction() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS scheduler_priorities ("
            "task_id TEXT PRIMARY KEY, priority INTEGER NOT NULL DEFAULT 0)"
        )

    targets = {t.id: t for t in store.list_targets()}
    symbols = {s.id: s for s in store.list_symbols()}
    summaries_by_skill: dict[str, list[MethodSummary]] = {}
    for s in store.list_summaries(status="valid"):
        summaries_by_skill.setdefault(s.skill_id, []).append(s)

    pending_analyze = {
        t.unit_id: t.id
        for t in store.list_tasks(status=TaskStatus.pending, type=TaskType.analyze)
        if t.unit_id
    }

    scores: dict[str, int] = {}
    for unit in units:
        if not unit.applicable or unit.status == UnitStatus.not_applicable:
            continue
        target = targets.get(unit.target_id)
        start_sym = (
            str(unit.prefilter.get("entry_symbol") or "")
            or (target.symbol_id if target and target.symbol_id else "")
            or unit.target_id
        )
        sym_rec = symbols.get(start_sym)

        snippet = ""
        if src_root is not None and sym_rec and sym_rec.path:
            fpath = Path(src_root) / sym_rec.path
            if fpath.is_file():
                lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
                s_ln = max(1, sym_rec.start_line or 1)
                e_ln = min(len(lines), sym_rec.end_line or len(lines))
                snippet = "\n".join(f"{i}: {lines[i - 1]}" for i in range(s_ln, e_ln + 1))

        nearby = [
            {"id": s.id, "symbol_id": s.symbol_id, "facts": s.facts}
            for s in summaries_by_skill.get(unit.skill_id, [])
        ]
        body = json.dumps(
            {
                "unit_id": unit.id,
                "skill_id": unit.skill_id,
                "unit_mode": unit.unit_mode,
                "start_symbol": start_sym,
                "prefilter": unit.prefilter,
                "source": snippet,
                "nearby_summaries": nearby,
            },
            ensure_ascii=False,
            indent=2,
        )
        skill = skills.get(unit.skill_id) if skills else None
        if skill is not None:
            prompt = build_simple_prompt("rank", skill, body)
        else:
            prompt = Prompt(
                f"你是 corvus 的 Ranker Agent：只给出 0–3 的可疑度评分与一句理由，绝不排除单元。\n\n{INJECTION_RULE}\n{JSON_RULE}",
                f"{wrap_untrusted_code('单元材料', body)}\n\n{output_contract('rank')}",
            )

        req = AgentRequest(
            role="rank",
            system=prompt.system,
            user=prompt.user,
            model=model or getattr(adapter, "name", ""),
            context={"run_id": run_id, "unit_id": unit.id, "skill_id": unit.skill_id, "start_symbol": start_sym},
        )
        resp = adapter.run(req)
        out = RankOutput.model_validate(resp.parsed.model_dump(mode="json"))

        scores[unit.id] = out.score
        # Record rank score in unit.prefilter WITHOUT changing unit.applicable or unit.status
        updated_pf = {**unit.prefilter, "rank_score": out.score, "rank_reason": out.reason}
        store.upsert_unit(unit.model_copy(update={"prefilter": updated_pf}))

        task_id = pending_analyze.get(unit.id)
        if task_id:
            with store.transaction():
                store.conn.execute(
                    "INSERT INTO scheduler_priorities (task_id, priority) VALUES (?, ?) "
                    "ON CONFLICT (task_id) DO UPDATE SET priority = excluded.priority",
                    (task_id, out.score),
                )

    return scores


# ---------------------------------------------------------------- scheduler integration helpers

def make_challenge_handler(
    src_root: Path,
    *,
    force_invalidate: bool = False,
    confirm_over: int = 20,
    model: str = "",
    timeout_s: int = 600,
    config: CorvusConfig | None = None,
):
    """Build a T10 `BlackboardScheduler(challenge_handler=...)` callback for both hypotheses and summaries."""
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
        attempt_ref = f"{task.id}#{attempt_no}"
        is_summary = task.dedup_key.startswith("challenge:summary:") or task.symbol_id.startswith("S-")
        if is_summary:
            summary = next(s for s in store.list_summaries() if s.id == task.symbol_id)
            skill = skills[summary.skill_id]
            active_refs = list(dict.fromkeys(
                rel
                for c in store.list_conventions()
                if c.status != "rejected"
                for rel in c.active_refs
                if rel in skill.references
            ))
            return run_challenge_for_summary(
                store, run_id, summary.id, skill, active_refs, adapter, broker,
                src_root=src_root, attempt_ref=attempt_ref, attempt_token=attempt_token,
                model=model, force_invalidate=force_invalidate, confirm_over=confirm_over, events=events,
                config=config,
            )
        hyp = store.get_hypothesis(task.symbol_id)
        unit = store.get_unit(hyp.unit_id)
        skill = skills[unit.skill_id]
        active_refs = list(dict.fromkeys(
            rel
            for c in store.list_conventions()
            if c.status != "rejected"
            for rel in c.active_refs
            if rel in skill.references
        ))
        return run_challenge_for_hypothesis(
            store, run_id, hyp.id, skill, active_refs, adapter, broker,
            src_root=src_root, attempt_ref=attempt_ref, attempt_token=attempt_token,
            model=model, timeout_s=timeout_s, events=events, config=config,
        )

    return handler


def make_ranker_handler(
    skills: dict[str, SkillSpec],
    src_root: Path | None = None,
    *,
    model: str = "",
):
    """Build a T10 `BlackboardScheduler(ranker_handler=...)` callback."""
    def handler(
        *,
        store: BlackboardStore,
        run_id: str,
        units: list[AuditUnit],
        adapter: AgentAdapter,
    ) -> dict[str, int]:
        return run_ranker(store, run_id, units, adapter, skills=skills, src_root=src_root, model=model)

    return handler
