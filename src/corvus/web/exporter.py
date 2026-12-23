"""Assemble the 4-view workbench ViewModel from run.db and export a single offline HTML file.

The JSON stays compatible with the prototype `__GRAPH_DATA__` contract (dev-plan/PLAN.md §3.4).
Symbols of the "03 路径图" view are namespaced per skill (`<skill>|<symbol_id>`) because the
four-column layout assigns each symbol one column per skill.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from ..goals import is_goal_skill_id
from ..models import EvidenceRecord, SkillSpec
from ..skills import parse_skill_file
from ..store import BlackboardStore
from .live_graph import TASK_STAGE, build_explore_graph, stage_step, symbol_label, timeline_stages

ASSETS = Path(__file__).parent / "assets"

MODE_LABEL = {
    "entry": "正向入口驱动 (Top-Down: Entry → Sink)",
    "sink": "逆向汇聚点驱动 (Bottom-Up: Sink ← Source)",
    "config": "全局切面与配置核查 (Global / Config)",
}
GOAL_MODE_LABEL = "目标驱动双向会师 (Goal Chain: Auth/Bypass → Entry → Taint → Sink)"
GOAL_CHAIN_LABEL = {
    "direct_unauth": "直达未授权",
    "bypass_join": "鉴权绕过拼接",
    "unknown_exposure": "待核验暴露面",
    "unverified_exposure": "待核验暴露面",
    "any_exposure": "任意暴露面",
    "excluded_authenticated_entry": "强鉴权排除",
}
ROLE_TITLE = {
    "recon": "侦察与技术栈挂载", "recon_audit": "索引覆盖率对账与盲区补漏",
    "auth_recon": "目标入口鉴权面与路由语义侦察", "ranker": "小模型可疑度预排序",
    "summarize": "热点方法自底向上摘要", "analyze": "单元必答步骤取证",
    "followup": "跨文件 / 外部实现定向补证", "challenge": "跨模型无上下文盲审对抗",
    "verify": "授权环境动态验证",
}
ROLE_TASK = {"ranker": "rank", "recon_audit": "recon", "auth_recon": "recon"}            # agent role -> task type where they differ
STAGE_TITLE = {
    "prefilter": "冻结只读快照、解析 SKILL.md 与确定性预筛", "recon": "Recon Agent 侦察约定与挂载 references",
    "rank": "Ranker Agent 预排序", "summarize": "Summarize Agent 生成共享方法摘要",
    "analyze": "Analyze Agent 取证并校验原文 SHA-256", "followup": "Followup Agent 定向补证",
    "challenge": "Challenge Agent 异构盲审", "verify": "Verify Agent 动态验证", "invalidation": "摘要失效级联重算",
}
STAGE_SHORT = {
    "prefilter": "冻结快照", "recon": "Recon 侦察", "rank": "Ranker 排序", "summarize": "Summarize 摘要",
    "analyze": "Analyze 取证", "followup": "Followup 补证", "challenge": "Challenge 盲审", "verify": "Verify 验证",
    "invalidation": "摘要失效重算",
}
CHALLENGE_LABEL = {"not_found": "未找到反证", "refuted": "找到有效反证", "undetermined": "无法判断"}
CONTROL_LABEL = {"missing": "控制缺失", "present": "控制有效", "unknown": "缺少材料"}
FINAL_TASK = {"succeeded", "failed", "blocked", "cancelled"}


def _skills(store: BlackboardStore, run_id: str, active_refs: set[str]) -> list[tuple[SkillSpec, dict]]:
    out = []
    for skill_id, lock in store.get_run(run_id).skills_lock.items():
        spec = parse_skill_file(Path(lock["skill_path"]))
        if spec.sha256 != lock["sha256"]:
            raise ValueError(f"skill snapshot {skill_id} does not match skills_lock sha256")
        refs = [r for rel, r in spec.references.items() if rel in active_refs]
        mode_label = GOAL_MODE_LABEL if is_goal_skill_id(spec.id) else MODE_LABEL[spec.unit_mode]
        out.append((spec, {
            "id": spec.id, "version": spec.version, "spec": f"{spec.id}@{spec.version}", "title": spec.title,
            "short": f"{spec.title} ({'goal' if is_goal_skill_id(spec.id) else spec.unit_mode})",
            "unit_mode": spec.unit_mode,
            "mode_label": mode_label, "skill_path": lock["skill_path"],
            "active_refs": [r.path for r in refs],
            "columns": [{"index": f"{i + 1:02d}", "title": c.title, "sub": c.sub}
                        for i, c in enumerate(spec.graph_columns)],
            "markdown": spec.raw_markdown, "sha256": spec.sha256,
            "loaded_refs": [{"path": r.path, "content": r.content, "sha256": r.sha256} for r in refs],
        }))
    return out


def _anchor(ev: EvidenceRecord, stance: str) -> dict:
    return {
        "key": ev.id, "kind": ev.kind, "path": ev.path or f"toolcall:{ev.tool_call_id}", "role": ev.role,
        "stance": stance, "quote": ev.quote or ev.observation or (ev.item or ""),
        "start": ev.start_line or 0, "end": ev.end_line or 0, "sha256": ev.sha256 or "",
        "relocated": ev.relocated, "status": ev.status,
    }


def _overlaps(ev: EvidenceRecord, sym) -> bool:
    if sym is None or not ev.path or ev.path != sym.path:
        return False
    if sym.start_line is None or ev.start_line is None:
        return True
    return ev.start_line <= (sym.end_line or sym.start_line) and sym.start_line <= (ev.end_line or ev.start_line)


def _summary_facts(facts: list[dict], flows: list[dict]) -> dict:
    merged: dict = {}
    for f in facts:
        for k, v in f.items():
            merged.setdefault(k, []).append(v if isinstance(v, str) else json.dumps(v, ensure_ascii=False))
    status = merged.get("control_status") or merged.get("status") or ["unknown"]
    flow_text = "; ".join(
        f"{fl.get('from', '?')} → {fl.get('to', '?')} ({fl.get('transform', '')}, sanitized={fl.get('sanitized')})"
        for fl in flows)
    return {
        "control_status": ", ".join(status),
        "sinks_reached": ", ".join(merged.get("sinks_reached", []) + merged.get("sink", [])),
        "taint_or_param": flow_text or ", ".join(merged.get("taint_or_param", []) + merged.get("control_param", [])),
        "conditions": ", ".join(merged.get("conditions", [])),
    }


def _resolve_control_symbol(control_ref: str, db_symbols: dict[str, Any]) -> str:
    raw = (control_ref or "").strip()
    if not raw:
        return ""
    if raw in db_symbols:
        return raw
    with_java = raw if raw.startswith("java:") else f"java:{raw}"
    if with_java in db_symbols:
        return with_java
    method_prefix = with_java.split("(", 1)[0]
    for sid in db_symbols:
        if sid.split("(", 1)[0] == method_prefix:
            return sid
    owner = with_java.partition("#")[0]
    if owner in db_symbols:
        return owner
    return raw


def _goal_unit_badge_and_control(unit, db_symbols: dict[str, Any]) -> tuple[str, str, str]:
    """Return `(chain_label, formatted_reason, bypass_control_symbol_id)` for a `goal-*` unit."""
    ck = str(unit.prefilter.get("chain_kind") or "")
    label = GOAL_CHAIN_LABEL.get(ck, "")
    matched = unit.prefilter.get("matched_bypasses") or []
    bypass_sym = ""
    badge_text = label
    if ck == "bypass_join" and isinstance(matched, list) and matched:
        bp0 = matched[0] if isinstance(matched[0], dict) else {}
        ctrl_raw = str(bp0.get("control_symbol_or_path") or "")
        bypass_sym = _resolve_control_symbol(ctrl_raw, db_symbols)
        bp_id = str(bp0.get("bypass_id") or "")
        mech = str(bp0.get("mechanism") or "")
        short_ctrl = symbol_label(bypass_sym or ctrl_raw)
        detail = ":".join(p for p in (bp_id, mech) if p)
        if short_ctrl:
            detail = f"{detail}@{short_ctrl}" if detail else short_ctrl
        if detail:
            badge_text = f"{label} · {detail}" if label else detail
    reason = unit.reason or ""
    if badge_text and not reason.startswith(f"[{label}"):
        reason = f"[{badge_text}] {reason}".strip()
    return label, reason, bypass_sym


def _unit_path(store: BlackboardStore, run_id: str, start: str, mode: str, task_ids: set[str],
               max_edges: int = 16) -> list[tuple[str, str]]:
    """The explored trail of this unit (explore events of its tasks); falls back to index edges."""
    trail = []
    for ev in store.list_explore_events(run_id):
        if ev.task_id in task_ids and ev.src_symbol and ev.dst_symbol and (ev.src_symbol, ev.dst_symbol) not in trail:
            trail.append((ev.src_symbol, ev.dst_symbol))
    if trail:
        return trail
    frontier, seen = [start], {start}
    while frontier and len(trail) < max_edges:
        cur = frontier.pop(0)
        nxt = store.list_edges(src=cur) if mode == "entry" else store.list_edges(dst=cur)
        for e in nxt:
            other = e.dst if mode == "entry" else e.src
            trail.append((e.src, e.dst))
            if other not in seen:
                seen.add(other)
                frontier.append(other)
    return trail[:max_edges]


def build_view_model(store: BlackboardStore, run_id: str, mode: str = "offline") -> dict:
    run = store.get_run(run_id)
    conventions = store.list_conventions()
    skills = _skills(store, run_id, {ref for c in conventions for ref in c.active_refs})
    skill_by_id = {spec.id: spec for spec, _ in skills}
    targets = {t.id: t for t in store.list_targets()}
    db_symbols = {s.id: s for s in store.list_symbols()}
    evidence = {e.id: e for e in store.list_evidence()}
    tasks = store.list_tasks()
    attempts = store.list_attempts()
    reviews = store.list_reviews()
    latest_verdict = {r.hyp_id: r.verdict for r in reviews}
    findings = {f.root_key: f for f in store.list_findings()}
    stages = timeline_stages(store, run_id)
    model_of_attempt = {f"{a.task_id}#{a.no}": a.model for a in attempts}
    role_of_attempt = {f"{a.task_id}#{a.no}": a.agent_role for a in attempts}

    symbols: dict[str, dict] = {}

    def sym(skill: str, symbol_id: str, kind: str, extra: dict | None = None) -> str:
        key = f"{skill}|{symbol_id}"
        if key not in symbols:
            rec = db_symbols.get(symbol_id)
            symbols[key] = {"skill": skill, "kind": kind, "label": symbol_label(symbol_id),
                            "file": rec.path if rec and rec.path else "", "symbol_id": symbol_id}
        symbols[key].update(extra or {})
        return key

    # ---- summaries (also used to mark symbols)
    summaries: dict[str, dict] = {}
    producer_of: dict[str, str | None] = {}
    uses = store.list_summary_uses()
    hyps = store.list_hypotheses()
    hyps_by_unit: dict[str, list] = defaultdict(list)
    for h in hyps:
        hyps_by_unit[h.unit_id].append(h)
    for s in store.list_summaries():
        used_by = []
        for u in (x for x in uses if x.summary_id == s.id):
            ids = [u.hyp_id] if u.hyp_id else [h.id for h in hyps_by_unit.get(u.unit_id or "", [])]
            used_by += [i for i in ids if i not in used_by]
        producer_of[s.id] = s.producer_attempt
        summaries[s.id] = {
            "id": s.id, "skill": s.skill_id, "symbol": sym(s.skill_id, s.symbol_id, "mapper", {"summary_id": s.id}),
            "producer": f"Summarize Agent ({model_of_attempt.get(s.producer_attempt or '', 'n/a')})",
            "kind": "污点传递摘要 (Taint Flow Summary)" if s.taint_flows else "控制事实摘要 (Control Fact)",
            "status": s.status, "facts": _summary_facts(s.facts, s.taint_flows),
            "evidence": s.evidence_ids, "used_by": used_by,
        }

    # ---- units (one entry per hypothesis; units without hypotheses keep one entry)
    gaps = store.list_gaps()
    tasks_by_unit: dict[str, set[str]] = defaultdict(set)
    for t in tasks:
        if t.unit_id:
            tasks_by_unit[t.unit_id].add(t.id)
    challenges = store.list_challenges()
    units_view, roots = [], {}
    for unit in store.list_units():
        spec = skill_by_id.get(unit.skill_id)
        target = targets[unit.target_id]
        is_goal = is_goal_skill_id(unit.skill_id)
        entry_kind = "table" if unit.unit_mode == "sink" else "entry"
        entry_key = sym(unit.skill_id, target.symbol_id, entry_kind)
        unit_reason = unit.reason
        entry_display = symbol_label(target.symbol_id)
        chain_label = ""
        bypass_ctrl_sym = ""
        if is_goal:
            chain_label, unit_reason, bypass_ctrl_sym = _goal_unit_badge_and_control(unit, db_symbols)
            cand_entry = str(unit.prefilter.get("entry_symbol") or "")
            if cand_entry and cand_entry != target.symbol_id:
                entry_display = f"{symbol_label(cand_entry)} → {symbol_label(target.symbol_id)}"
            if chain_label:
                entry_display = f"[{chain_label}] {entry_display}"
        base = {"id": unit.id, "skill": unit.skill_id, "unit_mode": unit.unit_mode,
                "entry": entry_display, "entry_symbol": entry_key, "reason": unit_reason,
                "state": "excluded" if unit.status == "not_applicable" else unit.status,
                "conclusion": unit.conclusion}
        if is_goal:
            base["chain_kind"] = str(unit.prefilter.get("chain_kind") or "")
            base["chain_badge"] = chain_label
        unit_hyps = hyps_by_unit.get(unit.id, [])
        if not unit_hyps:
            units_view.append(base)
            continue

        answers = {a.step_id: a for a in store.list_step_answers(unit.id)}
        # the unit's own tasks plus the tasks that produced the summaries it reuses
        used_summaries = {sid for a in answers.values() for sid in a.summary_ids} | {
            u.summary_id for u in uses if u.unit_id == unit.id}
        producer_tasks = {producer_of[sid].split("#")[0] for sid in used_summaries if producer_of.get(sid)}
        if is_goal:
            pf_chain = [str(s) for s in (unit.prefilter.get("chain") or []) if isinstance(s, str) and s]
            if not pf_chain or pf_chain[-1] != target.symbol_id:
                pf_chain = [*pf_chain, target.symbol_id]
            if bypass_ctrl_sym and bypass_ctrl_sym not in pf_chain:
                pf_chain = [bypass_ctrl_sym, *pf_chain]
            if len(pf_chain) >= 2:
                trail = [(pf_chain[i], pf_chain[i + 1]) for i in range(len(pf_chain) - 1)]
            else:
                trail = _unit_path(store, run_id, target.symbol_id, unit.unit_mode, tasks_by_unit[unit.id] | producer_tasks)
        else:
            trail = _unit_path(store, run_id, target.symbol_id, unit.unit_mode, tasks_by_unit[unit.id] | producer_tasks)
        for idx, hyp in enumerate(unit_hyps):
            stance = {l.evidence_id: l.stance for l in store.list_hyp_evidence(hyp.id)}
            ev_ids = list(stance)
            for a in answers.values():
                ev_ids += [e for e in a.evidence_ids if e not in ev_ids]
            anchors = [_anchor(evidence[e], stance.get(e, "context")) for e in ev_ids if e in evidence]
            unit_gaps = [g for g in gaps if g.unit_id == unit.id or g.hyp_id == hyp.id]

            # four-column kinds along the trail
            order = [target.symbol_id] if unit.unit_mode == "entry" else []
            for a, b in trail:
                order += [x for x in (a, b) if x not in order]
            if unit.unit_mode != "entry" and target.symbol_id not in order:
                order.append(target.symbol_id)
            keys = {}
            for pos, s_id in enumerate(order):
                if is_goal and bypass_ctrl_sym and s_id == bypass_ctrl_sym:
                    keys[s_id] = sym(unit.skill_id, s_id, "entry", {"note": chain_label or "鉴权绕过面"})
                elif s_id == target.symbol_id:
                    keys[s_id] = entry_key
                elif s_id.startswith(("table:", "dep:")) or (unit.unit_mode != "entry" and pos == len(order) - 1):
                    keys[s_id] = sym(unit.skill_id, s_id, "table")
                elif s_id.startswith("gap:"):
                    keys[s_id] = sym(unit.skill_id, s_id, "unknown", {"note": "不在本次快照中"})
                elif is_goal and bypass_ctrl_sym and pos == 1:
                    keys[s_id] = sym(unit.skill_id, s_id, "mapper")
                elif s_id.startswith("mybatis:") or pos >= 2:
                    keys[s_id] = sym(unit.skill_id, s_id, "statement")
                elif pos == 0:
                    keys[s_id] = sym(unit.skill_id, s_id, "entry")
                else:
                    keys[s_id] = sym(unit.skill_id, s_id, "mapper")
            path = []
            for a, b in trail:
                ev_keys = [e for e in ev_ids if e in evidence
                           and (_overlaps(evidence[e], db_symbols.get(a)) or _overlaps(evidence[e], db_symbols.get(b)))]
                path.append([keys[a], keys[b], ev_keys])
            for g in ([] if trail and trail[-1][1].startswith("gap:") else unit_gaps):
                gk = sym(unit.skill_id, f"gap:{g.id}", "unknown", {"label": f"缺口 {g.id}", "note": g.need})
                path.append([path[-1][1] if path else entry_key, gk, []])

            if unit_gaps:
                status, at = "unknown", path[-1][1]
            else:
                status = "present" if unit.conclusion == "verified_safe" or hyp.status == "dismissed" else "missing"
                middle = [k for k in dict.fromkeys(x for p in path for x in p[:2])
                          if symbols[k]["kind"] == "statement"]
                at = middle[-1] if middle else (path[-1][1] if path else entry_key)
            at_rec = db_symbols.get(symbols[at]["symbol_id"])
            control_ev = [a["key"] for a in anchors if _overlaps(evidence[a["key"]], at_rec)]

            ch = [c for c in challenges if c.target_id == hyp.id]
            step_rows = []
            for st in (spec.required_steps if spec else []):
                a = answers.get(st.id)
                step_rows.append({
                    "id": st.id, "status": "gap" if a and a.gap_id else ("answered" if a else "unanswered"),
                    "answer": a.answer if a else "", "evidence": a.evidence_ids if a else [],
                    "conventions": [], "summaries": a.summary_ids if a else [],
                })
            used = sorted({sid for a in answers.values() for sid in a.summary_ids}
                          | {u.summary_id for u in uses if u.unit_id == unit.id or u.hyp_id == hyp.id})
            hyp_title = f"[{chain_label}] {hyp.claim}" if (is_goal and chain_label) else hyp.claim
            units_view.append({
                **base, "id": unit.id if idx == 0 else f"{unit.id}#{idx + 1}",
                "case_id": hyp.id, "title": hyp_title, "score": hyp.score, "stale": hyp.status == "stale",
                "hyp_status": hyp.status, "summaries": used,
                "challenge": {
                    "agent": f"Challenge Agent ({ch[-1].model or 'n/a'} · 无上下文盲审)", "verdict": ch[-1].verdict,
                    "label": CHALLENGE_LABEL[ch[-1].verdict], "searched": ch[-1].searched_tool_calls,
                    "note": ch[-1].counter_claim,
                } if ch else None,
                "path": path,
                "control": {"at": at, "status": status, "label": hyp.missing_control or CONTROL_LABEL[status],
                            "evidence": control_ev},
                "root": hyp.root_key, "anchors": anchors, "steps": step_rows,
                "gap": "；".join(g.need or g.type for g in unit_gaps),
            })
            f = findings.get(hyp.root_key)
            roots.setdefault(hyp.root_key, {
                "skill": unit.skill_id, "sink": at, "control": hyp.missing_control or CONTROL_LABEL[status],
                "title": f.title if f else hyp.claim, "impact": f.impact if f else "",
                "fix": f.remediation if f else "", **({"id": f.id, "severity": f.severity} if f else {}),
            })

    # ---- conventions
    conv_view = []
    for c in conventions:
        ev = next((evidence[e] for e in c.evidence_ids if e in evidence), None)
        conv_view.append({
            "id": c.key, "label": c.key, "value": c.value, "path": ev.path if ev and ev.path else "conventions",
            "quote": ev.quote if ev else f"{c.key} = {c.value}", "start": ev.start_line if ev else 0,
            "end": ev.end_line if ev else 0, "sha256": ev.sha256 if ev else "", "confirmed": c.status == "confirmed",
            "source": c.source, "active_refs": c.active_refs,
        })

    # ---- agents, plan, timeline, tool calls
    agents_cfg = run.agents
    tokens_by_role: dict[str, int] = defaultdict(int)
    for a in attempts:
        tokens_by_role[a.agent_role] += a.tokens_in + a.tokens_out
    tasks_by_type: dict[str, list] = defaultdict(list)
    for t in tasks:
        tasks_by_type[t.type].append(t)
    roles = list(dict.fromkeys([*agents_cfg, *(a.agent_role for a in attempts)]))
    unit_skill = {u.id: u.skill_id for u in store.list_units()}

    agents, plan_rows = [], []
    for role in roles:
        ttype = ROLE_TASK.get(role, role)
        model = (agents_cfg.get(role) or {}).get("model") or (
            (agents_cfg.get("recon") or {}).get("model") if role in ("recon_audit", "auth_recon") else ""
        ) or next((a.model for a in attempts if a.agent_role == role and a.model), "")
        role_tasks = tasks_by_type.get(ttype, [])
        agents.append({"role": role, "name": role.capitalize() + " Agent", "title": ROLE_TITLE.get(role, role),
                       "model": model, "isolation": "", "tokens_actual": tokens_by_role[role],
                       "tasks_total": len(role_tasks)})
        costs = [skill_by_id[unit_skill[t.unit_id]].cost_defaults.get(ttype, {})
                 for t in role_tasks if t.unit_id in unit_skill and unit_skill[t.unit_id] in skill_by_id]
        plan_rows.append({"role": role, "label": f"{role.capitalize()} · {ROLE_TITLE.get(role, role)}",
                          "model": model, "tasks": len(role_tasks),
                          "p50_k": sum(c.get("p50", 0) for c in costs), "p90_k": sum(c.get("p90", 0) for c in costs),
                          "actual_k": round(tokens_by_role[role] / 1000), "unit_price_per_m": 0})

    stage_of_role = {"ranker": "rank", "recon_audit": "recon", "auth_recon": "recon"}
    task_stage = {t.id: TASK_STAGE[t.type] for t in tasks}
    timeline = []
    for step, stage in enumerate(stages):
        done_stages = set(stages[:step + 1])
        tok = sum(a.tokens_in + a.tokens_out for a in attempts if task_stage.get(a.task_id) in done_stages)
        agent_states = {}
        for role in roles:
            r_stage = stage_of_role.get(role, role)
            r_tasks = [t for t in tasks if task_stage[t.id] == r_stage]
            fin = sum(t.status in FINAL_TASK for t in r_tasks)
            if r_stage not in stages:
                st = "idle"
            elif stages.index(r_stage) < step or (stages.index(r_stage) == step and r_tasks and fin == len(r_tasks)):
                st = "done"
            elif stages.index(r_stage) == step:
                st = "running"
            else:
                st = "pending"
            agent_states[role] = {"state": st, "task": f"{fin}/{len(r_tasks)} 任务终态" if r_tasks else "待命",
                                  "progress": round(100 * fin / len(r_tasks)) if r_tasks and st != "pending" else 0,
                                  "lease": "—"}
        reached = lambda s: s in done_stages  # noqa: E731
        timeline.append({
            "step": step, "phase": "initialized" if step == 0 else ("review_pending" if step == len(stages) - 1
                                                                     else "running"),
            "title": f"阶段 {step} · {STAGE_TITLE.get(stage, stage)}", "short": STAGE_SHORT.get(stage, stage), "stage": stage,
            "desc": f"{stage}：{sum(1 for t in tasks if task_stage[t.id] == stage)} 个任务",
            "tokens_k": round(tok / 1000),
            "counts": {
                "conventions": len(conventions) if reached("recon") or step == len(stages) - 1 else 0,
                "summaries": len(summaries) if reached("summarize") else 0,
                "evidence": len(evidence) if reached("analyze") or step == len(stages) - 1 else 0,
                "hypotheses": len(hyps) if reached("analyze") or step == len(stages) - 1 else 0,
                "challenged": len({c.target_id for c in challenges}) if reached("challenge") else 0,
            },
            "agents": agent_states,
        })

    tool_calls = []
    for tc in store.list_tool_calls():
        role = role_of_attempt.get(tc.attempt_ref or "", "human")
        tool_calls.append({
            "id": tc.id, "step": stage_step(stages, stage_of_role.get(role, role)) if role != "human" else len(stages) - 1,
            "role": role, "tool": tc.tool, "op": tc.op, "duration_ms": tc.duration_ms, "cache_hit": tc.cache_hit,
            "policy": tc.policy_decision, "summary": tc.policy_reason or tc.args_norm,
        })

    cases_by_root: dict[str, list[str]] = defaultdict(list)
    for h in hyps:
        if latest_verdict.get(h.id) == "confirmed":
            cases_by_root[h.root_key].append(h.id)
    project = store.conn.execute("SELECT repo_identity FROM projects WHERE id=?", (run.project_id,)).fetchone()
    return {
        "title": f"{project['repo_identity'] if project else run.project_id} · {run.id}",
        "run_id": run.id, "status": run.status, "commit": run.commit_oid,
        "check": " + ".join(s["spec"] for _, s in skills),
        "snapshot": run.manifest_sha256, "analyzed": bool(attempts) or any(u.get("case_id") for u in units_view),
        "revision": store.current_revision(run_id), "mode": mode,
        "skills": [s for _, s in skills], "summaries": summaries, "symbols": symbols, "conventions": conv_view,
        "roots": roots, "step_labels": {st.id: st.title for spec, _ in skills for st in spec.required_steps},
        "units": units_view,
        "reviews": [{"id": r.id, "case_id": r.hyp_id, "verdict": r.verdict, "reason": r.reason, "actor": r.reviewer,
                     "prev_review_id": r.prev_review_id} for r in reviews],
        "findings": [{"id": f.id, "root": f.root_key, "skill": f.skill_id, "severity": f.severity, "title": f.title,
                      "impact": f.impact, "fix": f.remediation, "first_seen_run": f.first_seen_run,
                      "cases": cases_by_root.get(f.root_key, [])} for f in findings.values()],
        "agents": agents,
        "plan_estimates": {"budget_tokens_default": int(run.budget.get("max_tokens", 3_000_000)), "warn_ratio": 0.8,
                           "rows": plan_rows},
        "timeline": timeline, "tool_calls": tool_calls,
        "explore_graph": build_explore_graph(store, run_id),
    }


def render_html(view: dict) -> str:
    data = (json.dumps(view, ensure_ascii=False)
            .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))
    template = (ASSETS / "page.html").read_text(encoding="utf-8")
    # data goes in last: placeholder-like text inside audited code quotes must never be substituted
    return (template.replace("__GRAPH_STYLE__", (ASSETS / "style.css").read_text(encoding="utf-8"))
            .replace("__GRAPH_SCRIPT__", (ASSETS / "graph.js").read_text(encoding="utf-8"))
            .replace("__GRAPH_DATA__", data))


def export_graph_html(store: BlackboardStore, run_id: str, out_path: Path) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_html(build_view_model(store, run_id, "offline")), encoding="utf-8")
    return out_path
