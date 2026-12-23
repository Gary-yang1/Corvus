"""Markdown / JSON audit report in the 8 sections of docs/review-and-report.md §3.

`build_report` makes one pass over the blackboard and produces a plain-JSON document;
`render_markdown_report` and `render_json_report` are two renderings of that document, so
the formats cannot drift apart. The report never writes to the blackboard.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from .goal_composer import load_goal_funnel
from .goals import is_goal_skill_id
from .models import AuditRun, AuditUnit, EvidenceRecord, FindingRecord, GapRecord, HypothesisRecord, ReviewRecord
from .review import (
    ReviewItem,
    build_review_item,
    confirmed_by_root,
    get_review_queue,
    latest_reviews,
    load_skills,
    symbol_label,
)
from .store import BlackboardStore
from .validator import resolve_evidence_file

SECTION_TITLES = (
    "批次与技能信息",
    "成本与多 Agent 用量",
    "摘要与覆盖率",
    "Finding（按根因归并）",
    "证据不足的假设与缺口清单",
    "单元覆盖明细",
    "方法摘要复用与失效记录",
    "改判记录",
)
DISCLAIMER = (
    "「完整」表示 SKILL.md 规定的必答步骤都已执行并留有经程序核对的证据，不表示没有漏洞。"
    "动态验证只说明所列环境和输入下的行为。"
)
VERDICT_LABEL = {"confirmed": "已确认", "dismissed": "已排除", "inconclusive": "证据不足"}
STANCE_LABEL = {"support": "支持", "refute": "反驳", "context": "背景"}
CHALLENGE_LABEL = {"not_found": "未找到反证", "refuted": "找到有效反证", "undetermined": "无法判断"}
GOAL_CHAIN_LABEL = {
    "direct_unauth": "直达未授权",
    "bypass_join": "鉴权绕过拼接",
    "unknown_exposure": "待核验暴露面",
    "unverified_exposure": "待核验暴露面",
    "any_exposure": "任意暴露面",
    "excluded_authenticated_entry": "强鉴权排除",
}
COST_ROLES = ("recon", "ranker", "summarize", "analyze", "followup", "challenge", "verify")
FENCE_LANG = {".java": "java", ".xml": "xml", ".sql": "sql", ".yml": "yaml", ".yaml": "yaml",
              ".properties": "properties", ".gradle": "groovy"}


# ---------------------------------------------------------------- document

def build_report(
    store: BlackboardStore,
    run_id: str,
    src_root: Path | None = None,
    *,
    run_dir: Path | None = None,
) -> dict:
    """Collect the whole report as plain JSON.

    With `src_root` every code/config snippet is re-read from the snapshot (or `<run_dir>/decompiled`
    for registered decompiled artifacts) and its SHA-256 recomputed (`hash_matches_snapshot`);
    without it the stored quote and hash are shown.
    """
    run = store.get_run(run_id)
    eff_run_dir = run_dir or (store.db_path.parent if getattr(store, "db_path", None) else None)
    skills = load_skills(store, run_id)
    units = store.list_units()
    unit_of = {u.id: u for u in units}
    hyps = store.list_hypotheses()
    latest = latest_reviews(store)
    confirmed = confirmed_by_root(store)
    findings = sorted(store.list_findings(), key=lambda f: int(f.id[2:]))
    targets = {t.id: t.symbol_id for t in store.list_targets()}
    uses = store.list_summary_uses()
    gaps = store.list_gaps()
    items = {h.id: build_review_item(store, run, h, targets=targets, uses=uses) for h in hyps}
    pending = get_review_queue(store, run_id)
    stage = "已复核" if not pending else "待复核"
    heading = "已复核报告" if stage == "已复核" else "阶段报告"
    repo = store.conn.execute("SELECT repo_identity FROM projects WHERE id=?", (run.project_id,)).fetchone()

    return {
        "title": f"{repo['repo_identity'] if repo else run.project_id} · {run_id} · {heading}",
        "stage": stage,
        "revision": store.current_revision(run_id),
        "batch": _batch(store, run, skills, repo, run_dir=eff_run_dir),
        "cost": _cost(store, run, skills, unit_of),
        "summary": _summary(run_id, skills, units, hyps, gaps, findings, confirmed, pending),
        "findings": _findings(findings, confirmed, latest, items, src_root, run_dir=eff_run_dir),
        "open_items": _open_items(hyps, latest, items, gaps),
        "units": _units(units, hyps, gaps, targets),
        "summaries": _summaries(store, run_id, units),
        "review_history": _review_history(store.list_reviews(), hyps, unit_of),
    }


def _batch(store: BlackboardStore, run: AuditRun, skills: dict, repo, *, run_dir: Path | None = None) -> dict:
    active_refs = {ref for c in store.list_conventions() for ref in c.active_refs}
    out = {
        "run_id": run.id,
        "project_id": run.project_id,
        "repo_identity": repo["repo_identity"] if repo else run.project_id,
        "status": run.status,
        "commit": run.commit_oid,
        "base_run_id": run.base_run_id,
        "manifest_sha256": run.manifest_sha256,
        "tools_lock_sha256": run.tools_lock_sha256,
        "skills": [{
            "id": s.id, "version": s.version, "unit_mode": s.unit_mode, "title": s.title, "sha256": s.sha256,
            "active_references": [
                {"path": rel, "sha256": digest}
                for rel, digest in run.skills_lock[s.id]["references"].items() if rel in active_refs],
        } for s in skills.values()],
        "agents": run.agents,
        "budget": run.budget,
        "artifacts": [a.model_dump(mode="json") for a in store.list_artifacts()],
    }
    funnel = load_goal_funnel(run_dir)
    if funnel is not None:
        out["goal_funnel"] = funnel
    return out


def _cost(store: BlackboardStore, run: AuditRun, skills: dict, unit_of: dict[str, AuditUnit]) -> dict:
    usage = {(s.skill_id, str(s.task_type), s.model): s for s in store.list_usage_stats()}
    planned: Counter = Counter()
    p50: dict[str, int] = defaultdict(int)
    p90: dict[str, int] = defaultdict(int)
    for task in store.list_tasks():
        role = "ranker" if task.type == "rank" else task.type
        planned[role] += 1
        # a unit task is costed with its skill's numbers, a run-level task (recon, summarize) with every skill's
        owners = [skills[unit_of[task.unit_id].skill_id]] if task.unit_id in unit_of else list(skills.values())
        model = run.agents.get(role, {}).get("model", "")
        for skill in owners:
            stat = usage.get((skill.id, task.type, model))
            if stat is not None and stat.samples > 0:
                lo, hi = stat.tokens_p50, stat.tokens_p90
            else:
                defaults = skill.cost_defaults.get(task.type, {})
                lo, hi = defaults.get("p50", 0) * 1000, defaults.get("p90", 0) * 1000
            p50[role] += lo
            p90[role] += hi
    attempts, tokens, cost = Counter(), Counter(), Counter()
    attempt_models: dict[str, str] = {}
    for a in store.list_attempts():
        attempts[a.agent_role] += 1
        tokens[a.agent_role] += a.tokens_in + a.tokens_out
        cost[a.agent_role] += a.cost
        if a.model and a.agent_role not in attempt_models:
            attempt_models[a.agent_role] = a.model

    def _model_of(role: str) -> str:
        explicit = run.agents.get(role, {}).get("model", "")
        if explicit:
            return explicit
        if role in ("auth_recon", "recon_audit"):
            return run.agents.get("recon", {}).get("model", "") or attempt_models.get(role, "")
        return attempt_models.get(role, "")

    keys = ("planned_tasks", "attempts", "p50_k", "p90_k", "actual_k", "cost")
    rows = [{
        "role": role, "model": _model_of(role),
        "planned_tasks": planned[role], "attempts": attempts[role],
        "p50_k": round(p50[role] / 1000, 1), "p90_k": round(p90[role] / 1000, 1),
        "actual_k": round(tokens[role] / 1000, 1), "cost": round(cost[role], 4),
    } for role in dict.fromkeys([*COST_ROLES, *run.agents, *attempts])
        if planned[role] or attempts[role] or role in run.agents]
    return {
        "rows": rows,
        "totals": {key: round(sum(r[key] for r in rows), 4) for key in keys},
        "budget_max_tokens": run.budget.get("max_tokens"),
    }


def _coverage(units: list[AuditUnit]) -> dict:
    status = Counter(u.status for u in units)
    applicable = len(units) - status["not_applicable"]
    return {
        "units": len(units), "applicable": applicable, "excluded": status["not_applicable"],
        "complete": status["complete"],
        "verified_safe": sum(u.status == "complete" and u.conclusion == "verified_safe" for u in units),
        "has_hypothesis": sum(u.status == "complete" and u.conclusion == "has_hypothesis" for u in units),
        "inherited": status["inherited"], "partial": status["partial"], "failed": status["failed"],
        "skipped_budget": status["skipped_budget"], "pending": status["pending"] + status["in_progress"],
        "coverage": f"{status['complete']}/{applicable}" if applicable else "无适用单元",
    }


def _summary(run_id: str, skills: dict, units: list[AuditUnit], hyps: list[HypothesisRecord],
             gaps: list[GapRecord], findings: list[FindingRecord], confirmed: dict, pending: list[ReviewItem]) -> dict:
    unit_of = {u.id: u for u in units}
    hyp_of = {h.id: h for h in hyps}

    def skill_of_gap(g: GapRecord) -> str | None:
        if g.unit_id in unit_of:
            return unit_of[g.unit_id].skill_id
        return unit_of[hyp_of[g.hyp_id].unit_id].skill_id if g.hyp_id in hyp_of else None

    def block(skill_id: str | None) -> dict:
        mine = [u for u in units if skill_id is None or u.skill_id == skill_id]
        live = [f for f in findings if (skill_id is None or f.skill_id == skill_id) and f.root_key in confirmed]
        data = _coverage(mine)
        data.update(
            skill_id=skill_id or "全部检查项",
            version="" if skill_id is None else skills[skill_id].version,
            unit_mode="" if skill_id is None else skills[skill_id].unit_mode,
            hypotheses=sum(skill_id is None or unit_of[h.unit_id].skill_id == skill_id for h in hyps),
            pending_review=sum(skill_id is None or i.unit.skill_id == skill_id for i in pending),
            gaps=sum(skill_id is None or skill_of_gap(g) == skill_id for g in gaps),
            findings=len(live),
            findings_new=sum(f.first_seen_run == run_id for f in live),
            findings_persisting=sum(f.first_seen_run != run_id for f in live),
            findings_retired=sum(1 for f in findings
                                 if (skill_id is None or f.skill_id == skill_id) and f.root_key not in confirmed),
        )
        return data

    return {"total": block(None), "by_skill": [block(skill_id) for skill_id in skills], "disclaimer": DISCLAIMER}


def _evidence_view(
    ev: EvidenceRecord,
    stance: str | None,
    src_root: Path | None,
    *,
    run_dir: Path | None = None,
) -> dict:
    view = {
        "id": ev.id, "kind": ev.kind, "stance": stance, "status": ev.status, "relocated": ev.relocated,
        "relevant": ev.relevant, "path": ev.path, "start_line": ev.start_line, "end_line": ev.end_line,
        "sha256": ev.sha256, "role": ev.role, "observation": ev.observation,
        "tool_call_id": ev.tool_call_id, "item": ev.item,
        "snippet": ev.quote or ev.observation or ev.item or "",
        "hash_matches_snapshot": None,
    }
    if src_root is not None and ev.path and ev.start_line and ev.end_line:
        try:
            _, file_path = resolve_evidence_file(
                Path(src_root),
                ev.path,
                run_dir=run_dir,
                require_registered_decompiled=False,
            )
            if file_path.is_file():
                raw = b"".join(file_path.read_bytes().splitlines(keepends=True)[ev.start_line - 1:ev.end_line])
                view["snippet"] = raw.decode("utf-8", errors="replace")
                view["hash_matches_snapshot"] = hashlib.sha256(raw).hexdigest() == ev.sha256
        except (PermissionError, ValueError, OSError):
            view["hash_matches_snapshot"] = False
    return view


def _finding_entry(
    hyp: HypothesisRecord,
    item: ReviewItem,
    src_root: Path | None,
    *,
    run_dir: Path | None = None,
) -> dict:
    review = item.reviews[-1] if item.reviews else None
    challenge = item.challenge
    return {
        "hyp_id": hyp.id, "unit_id": hyp.unit_id, "target_symbol": item.target_symbol,
        "label": symbol_label(item.target_symbol), "path": item.path, "score": hyp.score,
        "stale": hyp.status == "stale", "claim": hyp.claim, "missing_control": hyp.missing_control,
        # only program-verified evidence may back a Finding
        "evidences": [_evidence_view(ev, item.stances.get(ev.id), src_root, run_dir=run_dir)
                      for ev in item.evidences if ev.status == "verified"],
        "summaries": item.summaries,
        "challenge": None if challenge is None else {
            "id": challenge.id, "model": challenge.model, "verdict": challenge.verdict,
            "counter_claim": challenge.counter_claim, "searched_tool_calls": challenge.searched_tool_calls},
        "review": None if review is None else {
            "id": review.id, "reviewer": review.reviewer, "reason": review.reason,
            "inherited_from": review.inherited_from},
    }


def _findings(
    findings: list[FindingRecord],
    confirmed: dict,
    latest: dict,
    items: dict,
    src_root: Path | None,
    *,
    run_dir: Path | None = None,
) -> dict:
    hyps_of_root: dict[str, list[HypothesisRecord]] = defaultdict(list)
    for item in items.values():
        hyps_of_root[item.hyp.root_key].append(item.hyp)
    active, retired = [], []
    for f in findings:
        live = confirmed.get(f.root_key, [])
        if not live:
            verdicts = "；".join(f"{h.id}: {latest[h.id].verdict}" for h in hyps_of_root[f.root_key] if h.id in latest)
            retired.append({
                "id": f.id, "root_key": f.root_key, "skill_id": f.skill_id, "severity": f.severity,
                "title": f.title, "first_seen_run": f.first_seen_run,
                "reason": f"当前无已确认假设（{verdicts}）" if verdicts else "本批次没有该根因下的假设",
            })
            continue
        entries = [_finding_entry(h, items[h.id], src_root, run_dir=run_dir) for h in live]
        active.append({
            "id": f.id, "root_key": f.root_key, "skill_id": f.skill_id, "severity": f.severity,
            "title": f.title, "impact": f.impact, "remediation": f.remediation,
            "first_seen_run": f.first_seen_run, "entries": entries,
            "summaries": list(dict.fromkeys(s for e in entries for s in e["summaries"])),
        })
    return {"active": active, "retired": retired}


def _open_items(hyps: list[HypothesisRecord], latest: dict, items: dict, gaps: list[GapRecord]) -> dict:
    by_material: dict[str, dict] = {}
    for g in gaps:
        material = by_material.setdefault(g.need or g.type, {"need": g.need or g.type, "gaps": [], "hypotheses": []})
        material["gaps"].append(g.model_dump(mode="json"))
    for h in hyps:
        review = latest.get(h.id)
        if review is not None and review.verdict == "inconclusive":
            item = items[h.id]
            # the reason of an `inconclusive` verdict names the material that is missing
            material = by_material.setdefault(review.reason, {"need": review.reason, "gaps": [], "hypotheses": []})
            material["hypotheses"].append({
                "hyp_id": h.id, "unit_id": h.unit_id, "skill_id": item.unit.skill_id,
                "target_symbol": item.target_symbol, "label": symbol_label(item.target_symbol),
                "score": h.score, "review_id": review.id, "reviewer": review.reviewer,
            })
    stale = [{
        "hyp_id": h.id, "unit_id": h.unit_id, "skill_id": items[h.id].unit.skill_id,
        "target_symbol": items[h.id].target_symbol, "label": symbol_label(items[h.id].target_symbol),
        "claim": h.claim, "latest_verdict": latest[h.id].verdict if h.id in latest else None,
    } for h in hyps if h.status == "stale"]
    return {"by_material": list(by_material.values()), "stale_hypotheses": stale}


def _units(units: list[AuditUnit], hyps: list[HypothesisRecord], gaps: list[GapRecord], targets: dict) -> list[dict]:
    hyps_of_unit: dict[str, list[str]] = defaultdict(list)
    unit_of_hyp = {h.id: h.unit_id for h in hyps}
    for h in hyps:
        hyps_of_unit[h.unit_id].append(h.id)
    gaps_of_unit: Counter = Counter()
    for g in gaps:
        owner = g.unit_id or unit_of_hyp.get(g.hyp_id)
        if owner:
            gaps_of_unit[owner] += 1
    def _unit_row(u: AuditUnit) -> dict:
        row = {
            "id": u.id, "skill_id": u.skill_id, "unit_mode": u.unit_mode, "applicable": u.applicable,
            "target_symbol": targets[u.target_id], "label": symbol_label(targets[u.target_id]),
            "status": u.status, "conclusion": u.conclusion, "reason": u.reason,
            "prefilter_verdict": u.prefilter.get("verdict", ""),
            "hypotheses": hyps_of_unit[u.id], "gaps": gaps_of_unit[u.id],
        }
        if is_goal_skill_id(u.skill_id):
            ck = str(u.prefilter.get("chain_kind") or "")
            row["chain_kind"] = ck
            row["chain_label"] = GOAL_CHAIN_LABEL.get(ck, "")
        return row

    return [_unit_row(u) for u in units]


def _summaries(store: BlackboardStore, run_id: str, units: list[AuditUnit]) -> dict:
    uses = store.list_summary_uses()
    use_count = Counter(u.summary_id for u in uses)
    items = [{
        "id": s.id, "skill_id": s.skill_id, "symbol_id": s.symbol_id, "label": symbol_label(s.symbol_id),
        "status": s.status, "producer_attempt": s.producer_attempt, "evidence_ids": s.evidence_ids,
        "uses": use_count[s.id],
        "used_by_units": sorted({u.unit_id for u in uses if u.summary_id == s.id and u.unit_id}),
    } for s in store.list_summaries()]
    events = [e for e in store.list_explore_events(run_id)
              if e.stage == "invalidation" or e.event_type == "summary_superseded"]
    revoked = [{"unit_id": a.unit_id, "step_id": a.step_id, "gap_id": a.gap_id, "attempt_ref": a.attempt_ref}
               for u in units for a in store.list_step_answers(u.id, include_revoked=True) if a.revoked]
    return {
        "items": items,
        "invalid": [i for i in items if i["status"] != "valid"],
        "invalidations": [{
            "id": e.id, "seq": e.seq, "stage": e.stage, "event_type": e.event_type, "agent_role": e.agent_role,
            "task_id": e.task_id, "summary_id": e.detail.get("summary_id"), "detail": e.detail.get("detail", ""),
        } for e in events],
        "revoked_step_answers": revoked,
    }


def _review_history(reviews: list[ReviewRecord], hyps: list[HypothesisRecord], unit_of: dict) -> list[dict]:
    unit_of_hyp = {h.id: unit_of[h.unit_id] for h in hyps if h.unit_id in unit_of}
    last_id = {r.hyp_id: r.id for r in reviews}
    rows, before = [], {}
    for r in reviews:                                     # id order
        previous = before.get(r.hyp_id)
        unit = unit_of_hyp.get(r.hyp_id)
        rows.append({
            "id": r.id, "hyp_id": r.hyp_id,
            "unit_id": unit.id if unit else None,
            "skill_id": unit.skill_id if unit else None,
            "verdict": r.verdict, "re_verdict": previous if previous != r.verdict else None,
            "reviewer": r.reviewer, "reason": r.reason, "prev_review_id": r.prev_review_id,
            "inherited_from": r.inherited_from, "latest": r.id == last_id[r.hyp_id],
        })
        before[r.hyp_id] = r.verdict
    return rows


# ---------------------------------------------------------------- Markdown

def _md(value) -> str:
    text = html.escape(str(value), quote=False)
    return re.sub(r"([\\`*_\[\]|])", r"\\\1", text).replace("\n", " ")


def _code_block(source: str, lang: str = "") -> str:
    fence = "`" * max(3, max((len(run) for run in re.findall(r"`+", source)), default=0) + 1)
    body = source.rstrip("\n")
    return f"{fence}{lang}\n{body}\n{fence}"


def _table(headers: list[str], rows: list[list[str]], numeric: set[int] = frozenset()) -> list[str]:
    sep = "|" + "|".join("---:" if i in numeric else "---" for i in range(len(headers))) + "|"
    return ["| " + " | ".join(headers) + " |", sep] + ["| " + " | ".join(row) + " |" for row in rows]


def _location(ev: dict) -> str:
    if not ev["path"]:
        return f"tool_call {ev['tool_call_id']}" + (f" · {ev['item']}" if ev["item"] else "")
    span = str(ev["start_line"]) if ev["start_line"] == ev["end_line"] else f"{ev['start_line']}-{ev['end_line']}"
    return f"{ev['path']}:{span}"


def _challenge_text(challenge: dict | None) -> str:
    if challenge is None:
        return "未挑战"
    return f"{challenge['model'] or '未知模型'} → {CHALLENGE_LABEL[challenge['verdict']]}：{challenge['counter_claim'] or '—'}"


def _gap_owner(gap: dict) -> str:
    if gap["unit_id"]:
        return f"单元 {gap['unit_id']}"
    return f"假设 {gap['hyp_id']}" if gap["hyp_id"] else "全局"


def _markdown(report: dict) -> list[str]:
    batch, cost, summary = report["batch"], report["cost"], report["summary"]
    history = report["review_history"]

    lines = [
        f"# {_md(report['title'])}", "",
        f"裁决版本 r{report['revision']:04d} · 批次状态 {_md(batch['status'])} · 多 Agent 黑板协同审计。", "",
        f"## 1. {SECTION_TITLES[0]}", "",
        f"- 批次　{_md(batch['run_id'])}（项目 {_md(batch['repo_identity'])}）· 基线批次　{_md(batch['base_run_id'] or '无')}",
        f"- commit　`{_md(batch['commit'] or '未记录')}`",
        f"- 只读快照清单 SHA-256　`{_md(batch['manifest_sha256'] or '未记录')}`",
        f"- 工具版本锁 SHA-256　`{_md(batch['tools_lock_sha256'] or '未记录')}`",
        f"- 预算　max_tokens {_md(batch['budget'].get('max_tokens', '未设置'))}", "",
    ]
    lines += _table(
        ["启用技能 (SKILL.md)", "模式", "版本", "SHA-256", "激活的 references/*.md"],
        [[_md(s["title"]) + f" (`{_md(s['id'])}`)", s["unit_mode"], _md(s["version"]), f"`{_md(s['sha256'])}`",
          _md("、".join(r["path"] for r in s["active_references"]) or "—")] for s in batch["skills"]])
    lines += ["", "多 Agent 模型配置：", ""]
    lines += [f"- {_md(role)}　{_md(cfg.get('model') or '未指定')}（adapter {_md(cfg.get('adapter') or '未指定')}）"
              for role, cfg in batch["agents"].items()] or ["- 未记录 Agent 配置"]
    if batch["artifacts"]:
        lines += ["", "制品与哈希：", ""]
        lines += [f"- {_md(a['filename'])}　`{_md(a['sha256'])}`　{_md(a['role'])}"
                  + ("" if a["in_scope"] else "（范围外）") for a in batch["artifacts"]]

    def cost_row(label: str, r: dict) -> list[str]:
        return [label, _md(r.get("model", "")), str(r["planned_tasks"]), str(r["attempts"]), f"{r['p50_k']:.1f}",
                f"{r['p90_k']:.1f}", f"{r['actual_k']:.1f}", f"{r['cost']:.2f}"]

    lines += ["", f"## 2. {SECTION_TITLES[1]}", "",
              "估算 = 已入队任务数 × 单任务 token（优先 `usage_stats` 历史实测，其次 `SKILL.md` 的 `cost_defaults`）；"
              "实测 = `attempts` 的 tokens_in + tokens_out。单位：千 token。", ""]
    lines += _table(["角色", "模型", "计划任务", "尝试", "估算 p50", "估算 p90", "实测", "实测费用"],
                    [cost_row(r["role"], r) for r in cost["rows"]] + [cost_row("合计", cost["totals"])],
                    numeric=set(range(2, 8)))

    def summary_row(s: dict) -> list[str]:
        return [_md(s["skill_id"]), str(s["applicable"]), s["coverage"], str(s["verified_safe"]),
                str(s["has_hypothesis"]), str(s["partial"]), str(s["failed"]), str(s["skipped_budget"]),
                str(s["pending"]), str(s["inherited"]), str(s["excluded"]),
                " / ".join(str(s[k]) for k in ("findings", "findings_new", "findings_persisting", "findings_retired")),
                str(s["pending_review"]), str(s["gaps"])]

    lines += ["", f"## 3. {SECTION_TITLES[2]}", ""]
    lines += _table(
        ["检查项", "适用单元", "完整覆盖", "已证实安全", "有假设", "部分完成", "失败", "预算跳过", "待完成",
         "继承", "预筛排除", "Finding 生效/新增/持续/退出", "待复核", "缺口"],
        [summary_row(summary["total"])] + [summary_row(s) for s in summary["by_skill"]], numeric=set(range(1, 14)))
    if batch.get("goal_funnel"):
        gf = batch["goal_funnel"]
        impacts_str = "、".join(gf.get("impact_skills") or []) or "—"
        lines += [
            "",
            f"目标链路收敛漏斗（目标 `{_md(gf.get('goal_id', ''))}` · 暴露条件 `{_md(gf.get('entry_exposure', ''))}` · 汇聚点技能 {_md(impacts_str)}）：",
            "",
        ]
        lines += _table(
            ["高危 Sink 候选", "可达候选链", "去重候选入口", "直达未授权", "鉴权绕过拼接", "待核验保留", "强鉴权排除", "路由冲突拦截"],
            [[
                str(gf.get("total_sink_targets", 0)),
                str(gf.get("reachable_sink_candidates", 0)),
                str(gf.get("distinct_candidate_entries", 0)),
                str(gf.get("retained_direct_units", 0)),
                str(gf.get("retained_bypass_units", 0)),
                str(gf.get("retained_unknown_units", 0)),
                str(gf.get("pruned_authenticated_units", 0)),
                str(gf.get("pruned_route_incompatible_joins", 0)),
            ]],
            numeric=set(range(8)),
        )
    lines += ["", DISCLAIMER]

    findings = report["findings"]
    lines += ["", f"## 4. {SECTION_TITLES[3]}", ""]
    lines += ["尚无生效的 Finding。", ""] if not findings["active"] else []
    for f in findings["active"]:
        lines += [
            f"### {_md(f['id'])} · [{_md(f['skill_id'])}] {_md(f['title'])}", "",
            f"- 严重度　{_md(f['severity'])} · 首次发现批次　{_md(f['first_seen_run'])} · 根因键　`{_md(f['root_key'])}`",
            f"- 受影响入口　{_md(f['impact'])}",
            f"- 修复建议　{_md(f['remediation'] or '—')}",
            f"- 关联方法摘要　{_md('、'.join(f['summaries']) or '无')}", "",
        ]
        lines += _table(
            ["假设", "单元", "入口符号", "得分", "路径", "Challenge 盲审", "裁决人", "理由"],
            [[_md(e["hyp_id"]) + ("（待重新核实）" if e["stale"] else ""), _md(e["unit_id"]), _md(e["label"]),
              f"{e['score']:.2f}", _md(" → ".join(symbol_label(s) for s in e["path"])), _md(_challenge_text(e["challenge"])),
              _md(e["review"]["reviewer"]) if e["review"] else "—",
              _md(e["review"]["reason"]) if e["review"] else "—"] for e in f["entries"]])
        # merged view: an evidence shared by several entries of the root is shown once, attributed to all of them
        cited: dict[tuple[str, str], dict] = {}
        for e in f["entries"]:
            for ev in e["evidences"]:
                cited.setdefault((ev["id"], ev["stance"]), {"hyp_ids": [], "evidence": ev})["hyp_ids"].append(e["hyp_id"])
        lines += ["", "代码与配置证据片段（已通过程序核对）：", ""]
        for (eid, stance), slot in cited.items():
            ev = slot["evidence"]
            flag = "" if ev["hash_matches_snapshot"] is not False else "　⚠ SHA-256 与当前快照不一致"
            lines += [
                f"- **{_md('、'.join(slot['hyp_ids']))}** [{_md(STANCE_LABEL.get(stance, stance or ''))}] "
                f"{_md(eid)} · {_md(ev['kind'])} · {_md(ev['role'])} · {_md(_location(ev))} · "
                f"sha256 `{_md(ev['sha256'])}`{flag}", "",
                _code_block(ev["snippet"], FENCE_LANG.get(Path(ev["path"] or "").suffix, "")), "",
            ]
    if findings["retired"]:
        lines += ["已退出生效列表的 Finding（编号保留，重新确认后恢复生效）：", ""]
        lines += _table(["编号", "检查项", "标题", "首次发现批次", "退出原因"],
                        [[_md(f["id"]), _md(f["skill_id"]), _md(f["title"]), _md(f["first_seen_run"]), _md(f["reason"])]
                         for f in findings["retired"]])

    open_items = report["open_items"]
    lines += ["", f"## 5. {SECTION_TITLES[4]}", ""]
    for material in open_items["by_material"]:
        lines += [f"### 需要：{_md(material['need'])}", ""]
        lines += [f"- 缺口 {_md(g['id'])}（{_md(g['type'])}）· {_md(_gap_owner(g))}"
                  + (f" · 步骤 {_md(g['step_id'])}" if g["step_id"] else "") for g in material["gaps"]]
        lines += [f"- 假设 {_md(h['hyp_id'])}（{_md(h['skill_id'])} · {_md(h['label'])}，得分 {h['score']:.2f}）"
                  f"· 裁决 #{h['review_id']}（{_md(h['reviewer'])}）判为证据不足" for h in material["hypotheses"]]
        lines.append("")
    if not open_items["by_material"]:
        lines += ["暂无未解决的缺口，也没有判为证据不足的假设。"]
    if open_items["stale_hypotheses"]:
        lines += ["", "待重新核实（依赖的方法摘要或共享事实已失效，历史裁决保留）：", ""]
        lines += [f"- {_md(h['hyp_id'])} · 单元 {_md(h['unit_id'])} · {_md(h['label'])} · 最近裁决 "
                  f"{_md(VERDICT_LABEL.get(h['latest_verdict'], '待复核'))}" for h in open_items["stale_hypotheses"]]

    lines += ["", f"## 6. {SECTION_TITLES[5]}", ""]
    lines += _table(
        ["单元", "检查项", "模式", "起点符号", "状态 / 结论", "假设", "缺口", "依据"],
        [[_md(u["id"]), _md(u["skill_id"]), u["unit_mode"], _md(u["label"]),
          _md(u["status"]) + (f" / {u['conclusion']}" if u["conclusion"] else ""),
          _md("、".join(u["hypotheses"]) or "—"), str(u["gaps"]),
          _md(
              (f"[{u['chain_label']}] " if u.get("chain_label") else "")
              + (f"预筛 {u['prefilter_verdict']} · " if u["prefilter_verdict"] else "")
              + (u["reason"] or "—")
          )]
         for u in report["units"]])

    summaries = report["summaries"]
    lines += ["", f"## 7. {SECTION_TITLES[6]}", ""]
    lines += _table(["摘要", "检查项", "热点符号", "状态", "生产尝试", "复用次数", "引用单元"],
                    [[_md(s["id"]), _md(s["skill_id"]), _md(s["label"]), s["status"], _md(s["producer_attempt"] or "—"),
                      str(s["uses"]), _md("、".join(s["used_by_units"]) or "—")] for s in summaries["items"]],
                    numeric={5})
    lines += ["", "被异议或推翻的摘要：", ""]
    lines += [f"- {_md(s['id'])} · {_md(s['label'])} · {s['status']}" for s in summaries["invalid"]] or ["- 无"]
    lines += ["", "级联失效与重算记录：", ""]
    lines += [f"- #{e['seq']} · {_md(e['stage'])} / {_md(e['event_type'])} · {_md(e['agent_role'])} · 摘要 "
              f"{_md(e['summary_id'] or '—')} · {_md(e['detail'] or '—')}" for e in summaries["invalidations"]] \
        or ["- 无"]
    lines += [f"- 已撤销步骤回答　{_md(a['unit_id'])} / {_md(a['step_id'])}"
              + (f"（缺口 {_md(a['gap_id'])}）" if a["gap_id"] else "")
              for a in summaries["revoked_step_answers"]]

    lines += ["", f"## 8. {SECTION_TITLES[7]}", "",
              "`reviews` 只追加：改判会新增一条记录，旧记录原样保留；「改判」列出相对上一版裁决的变化。", ""]
    if history:
        lines += _table(
            ["#", "假设", "单元", "检查项", "裁决", "改判", "复核人", "理由", "继承自"],
            [[str(r["id"]), _md(r["hyp_id"]), _md(r["unit_id"] or "—"), _md(r["skill_id"] or "—"),
              _md(VERDICT_LABEL[r["verdict"]]) + ("" if r["latest"] else "（历史）"),
              _md(f"{VERDICT_LABEL[r['re_verdict']]} → {VERDICT_LABEL[r['verdict']]}") if r["re_verdict"] else "—",
              _md(r["reviewer"]), _md(r["reason"]), _md(r["inherited_from"] or "—")] for r in history])
    else:
        lines += ["尚无人工裁决。"]
    return lines


def _join(lines: list[str]) -> str:
    """Join block lines with at most one blank line between blocks.

    A fenced code block is one element, so blank lines inside source snippets are untouched.
    """
    out: list[str] = []
    for line in lines:
        if line == "" and (not out or out[-1] == ""):
            continue
        out.append(line)
    return "\n".join(out).rstrip("\n") + "\n"


def render_markdown_report(
    store: BlackboardStore,
    run_id: str,
    src_root: Path | None = None,
    *,
    run_dir: Path | None = None,
) -> str:
    return _join(_markdown(build_report(store, run_id, src_root, run_dir=run_dir)))


def render_json_report(
    store: BlackboardStore,
    run_id: str,
    src_root: Path | None = None,
    *,
    run_dir: Path | None = None,
) -> dict:
    return build_report(store, run_id, src_root, run_dir=run_dir)


def export_report(
    store: BlackboardStore,
    run_id: str,
    out_dir: Path | str,
    fmt: str = "md",
    *,
    src_root: Path | None = None,
    run_dir: Path | None = None,
) -> Path:
    """Write `report-rNNNN.md` / `.json` for the current review revision under `out_dir`.

    Aligned with the prototype `save_export`: an existing file of the same revision is kept.
    It is returned as is when its content is identical and otherwise `FileExistsError` is
    raised, so a revision is never silently overwritten.
    """
    revision = store.current_revision(run_id)
    if fmt == "md":
        target, content = f"report-r{revision:04d}.md", render_markdown_report(
            store, run_id, src_root=src_root, run_dir=run_dir,
        )
    elif fmt == "json":
        content = json.dumps(
            render_json_report(store, run_id, src_root=src_root, run_dir=run_dir),
            ensure_ascii=False,
            indent=2,
        ) + "\n"
        target = f"report-r{revision:04d}.json"
    else:
        raise ValueError(f"unsupported report format: {fmt!r} (expected 'md' or 'json')")
    target = Path(out_dir) / target
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        if target.read_text(encoding="utf-8") != content:
            raise FileExistsError(f"该版本的导出文件已有其他内容，已保留原文件：{target}")
        return target
    target.write_text(content, encoding="utf-8")
    return target
