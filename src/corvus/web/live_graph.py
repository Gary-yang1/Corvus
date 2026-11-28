"""Project run.db into the Neo4j-style "02 Agent 运行态" exploration graph.

Output follows the prototype `explore_graph` contract:
`{width, height, clusters, nodes, edges, cursors, collapse_pruned}`.
Timeline steps: step 0 = initialization/prefilter, then one step per stage that
actually happened, in canonical stage order (see `timeline_stages`).
"""

from __future__ import annotations

from collections import defaultdict

from ..store import BlackboardStore

STAGES = ("prefilter", "recon", "rank", "summarize", "analyze", "followup", "challenge", "verify", "invalidation")
TASK_STAGE = {"tool_prepare": "prefilter", "env_attach": "prefilter", "recon": "recon", "rank": "rank",
              "summarize": "summarize", "analyze": "analyze", "followup": "followup",
              "challenge": "challenge", "verify": "verify"}
ROLE_TAG = {"prefilter": "PRE", "recon": "RC", "rank": "RK", "ranker": "RK", "summarize": "SM", "analyze": "AN",
            "followup": "FU", "challenge": "CH", "verify": "VF", "human": "HU"}
EVENT_STATE = {"attempt_rejected": "retry_relocated", "attempt_verified": "exploring", "summary_hit": "summary_hit",
               "challenge_scan": "challenge_scan", "pruned": "pruned", "gap_blocked": "blocked_gap",
               "summary_superseded": "blocked_gap"}
EVENT_STATUS = {"attempt_rejected": "rejected", "attempt_verified": "verified", "summary_hit": "verified",
                "challenge_scan": "verified", "pruned": "pruned", "gap_blocked": "blocked",
                "summary_superseded": "blocked", "edge_state": "verified"}
STATE_TONE = {"blocked_gap": "amber", "challenge_scan": "violet", "vuln_locked": "red", "pruned": "green"}

PRUNE_COLLAPSE_OVER = 80
COL_W, ROW_H, PAD_X, PAD_Y, CANVAS_W = 150, 72, 60, 50, 1180


def timeline_stages(store: BlackboardStore, run_id: str) -> list[str]:
    """Stages that occurred, in canonical order; index = timeline step. Always starts with prefilter."""
    seen = {e.stage for e in store.list_explore_events(run_id)}
    seen |= {TASK_STAGE[t.type] for t in store.list_tasks()}
    return ["prefilter"] + [s for s in STAGES[1:] if s in seen]


def stage_step(stages: list[str], stage: str) -> int:
    """Step index for a stage; unknown/absent stages fold into the nearest earlier present stage."""
    if stage in stages:
        return stages.index(stage)
    order = STAGES.index(stage) if stage in STAGES else len(STAGES)
    return max(i for i, s in enumerate(stages) if STAGES.index(s) <= order)


def symbol_label(symbol_id: str) -> str:
    kind, _, rest = symbol_id.partition(":")
    if kind == "java":
        cls, _, method = rest.partition("#")
        simple = cls.rsplit(".", 1)[-1]
        return f"{simple}#{method.split('(')[0]}()" if method else simple
    if kind == "mybatis":
        return "SQL " + rest.rsplit(".", 1)[-1]
    if kind == "dep":
        parts = rest.split(":")
        return ":".join(parts[1:]) if len(parts) == 3 else rest
    if kind == "gap":
        return rest.rsplit(".", 1)[-1] + " (缺口)"
    if kind == "config":
        return rest.rsplit("/", 1)[-1]
    return rest or symbol_id


def _layout(nodes: dict[str, dict], edges: list[dict]) -> tuple[list[dict], int, int]:
    """Per-skill cluster: columns by longest-path depth, rows in order; clusters flow-wrapped."""
    by_skill: dict[str, list[str]] = defaultdict(list)
    for nid, n in nodes.items():
        by_skill[n["skill"]].append(nid)
    preds: dict[str, list[str]] = defaultdict(list)
    for e in edges:
        preds[e["to"]].append(e["from"])

    depth = dict.fromkeys(nodes, 0)
    for _ in range(len(nodes)):                       # bounded relaxation, safe on cycles
        changed = False
        for nid in nodes:
            d = max((depth[p] + 1 for p in preds[nid]), default=0)
            if d > depth[nid] and d < len(nodes):
                depth[nid], changed = d, True
        if not changed:
            break

    clusters, cx, cy, row_h = [], 20, 18, 0
    for skill in sorted(by_skill, key=lambda s: (s == "global", s)):
        cols: dict[int, list[str]] = defaultdict(list)
        for nid in by_skill[skill]:
            cols[depth[nid]].append(nid)
        ncols = max(cols) + 1
        nrows = max(len(v) for v in cols.values())
        w, h = PAD_X + (ncols - 1) * COL_W + PAD_X, PAD_Y + (nrows - 1) * ROW_H + PAD_Y
        w = max(w, 260)
        if cx > 20 and cx + w > CANVAS_W:
            cx, cy, row_h = 20, cy + row_h + 16, 0
        for c, ids in cols.items():
            for r, nid in enumerate(ids):
                nodes[nid]["x"] = cx + PAD_X + c * COL_W
                nodes[nid]["y"] = cy + PAD_Y + r * ROW_H
        mode = next((nodes[n].get("mode") for n in by_skill[skill] if nodes[n].get("mode")), "")
        label = f"{skill} · 探索簇" + (f" ({mode})" if mode else "")
        clusters.append({"id": skill, "label": label, "x": cx, "y": cy, "w": w, "h": h})
        cx += w + 24
        row_h = max(row_h, h)
    width = max(CANVAS_W, max((c["x"] + c["w"] for c in clusters), default=0) + 20)
    height = max((c["y"] + c["h"] for c in clusters), default=0) + 20
    return clusters, width, height


def build_explore_graph(store: BlackboardStore, run_id: str) -> dict:
    stages = timeline_stages(store, run_id)
    units = {u.id: u for u in store.list_units()}
    targets = {t.id: t for t in store.list_targets()}
    tasks = {t.id: t for t in store.list_tasks()}
    attempts = {(a.task_id, a.no): a for a in store.list_attempts()}
    symbols = {s.id: s for s in store.list_symbols()}
    hyps_by_unit: dict[str, list] = defaultdict(list)
    for h in store.list_hypotheses():
        hyps_by_unit[h.unit_id].append(h)
    summary_by_symbol = {(s.skill_id, s.symbol_id): s.id for s in store.list_summaries() if s.status != "superseded"}
    findings_by_root = {f.root_key: f.id for f in store.list_findings()}
    latest_verdict = {r.hyp_id: r.verdict for r in store.list_reviews()}

    nodes: dict[str, dict] = {}

    def node(skill: str, symbol_id: str, born: int) -> dict:
        nid = f"g:{skill}|{symbol_id}"
        if nid not in nodes:
            sym = symbols.get(symbol_id)
            nodes[nid] = {
                "id": nid, "symbol": symbol_id, "label": symbol_label(symbol_id), "neo_label": ":Method",
                "skill": skill, "x": 0, "y": 0, "born": born,
                "file": sym.path if sym and sym.path else ("快照外材料" if symbol_id.startswith("gap:") else symbol_id),
            }
            if (skill, symbol_id) in summary_by_symbol:
                nodes[nid]["summary_id"] = summary_by_symbol[(skill, symbol_id)]
        nodes[nid]["born"] = min(nodes[nid]["born"], born)
        return nodes[nid]

    def case_of(unit_id: str | None) -> str | None:
        hyps = hyps_by_unit.get(unit_id or "", [])
        return hyps[0].id if hyps else None

    # 1. audit-unit start symbols are born at step 0
    for u in units.values():
        n = node(u.skill_id, targets[u.target_id].symbol_id, 0)
        n["mode"] = u.unit_mode
        n.setdefault("unit_id", u.id)
        if u.status == "not_applicable":
            n["pruned"] = True
        elif case_of(u.id):
            n.setdefault("case_id", case_of(u.id))

    # 2. fold explore events into edges
    edge_map: dict[tuple[str, str], dict] = {}
    gap_units: set[str] = set()
    cursors: dict[str, list[dict]] = defaultdict(list)
    for ev in store.list_explore_events(run_id):
        step = stage_step(stages, ev.stage)
        task = tasks.get(ev.task_id or "")
        unit = units.get(task.unit_id) if task and task.unit_id else None
        skill = ev.skill_id or (unit.skill_id if unit else "global")
        state = ev.state or EVENT_STATE.get(ev.event_type)
        if ev.dst_symbol:
            dst = node(skill, ev.dst_symbol, step)
            if ev.dst_symbol.startswith("gap:"):
                dst["neo_label"] = ":Gap"
                if unit:
                    gap_units.add(unit.id)
            elif ev.event_type == "challenge_scan" and state != "vuln_locked":
                dst["neo_label"] = ":Guard"
            cur = {"node": dst["id"], "tag": ROLE_TAG.get(ev.agent_role, ev.agent_role[:2].upper()),
                   "tone": STATE_TONE.get(state or "", "grey" if ev.stage == "prefilter" else "accent")}
            step_cursors = cursors[str(step)]
            step_cursors[:] = [c for c in step_cursors if c["tag"] != cur["tag"]] + [cur]
        if not (ev.src_symbol and ev.dst_symbol):
            continue
        src = node(skill, ev.src_symbol, step)
        key = (src["id"], dst["id"])
        if key not in edge_map:
            edge_map[key] = {"id": f"e:{len(edge_map) + 1}", "from": src["id"], "to": dst["id"], "skill": skill,
                             "born": step, "states": {}, "badge": "", "agent": "", "tc": "", "attempts": []}
        e = edge_map[key]
        if state:
            e["states"][str(step)] = state
        if ev.badge:
            e["badge"] = ev.badge
        att = attempts.get((ev.task_id, ev.attempt_no)) if ev.task_id and ev.attempt_no else None
        role = ev.agent_role.capitalize() + " Agent"
        e["agent"] = f"{role} ({att.model})" if att and att.model else role
        e["tc"] = ev.detail.get("tool_call_id") or ev.task_id or ev.stage
        case_id = (unit and case_of(unit.id)) or ev.detail.get("hyp_id")
        if case_id:
            e["case_id"] = case_id
        summary_id = ev.detail.get("summary_id") or (summary_by_symbol.get((skill, ev.dst_symbol))
                                                      if ev.event_type == "summary_hit" else None)
        if summary_id:
            e["summary_dep"] = summary_id
        if ev.event_type != "node_born":
            e["attempts"].append({
                "no": ev.attempt_no or len(e["attempts"]) + 1,
                "status": "verified" if state == "vuln_locked" else EVENT_STATUS.get(ev.event_type, "verified"),
                "detail": ev.detail.get("detail") or ev.detail.get("note") or f"{ev.event_type} · {ev.stage}",
            })
        if state == "pruned":
            e["pruned_edge"] = True
        if state == "vuln_locked" and case_id:
            hyp = next(h for hs in hyps_by_unit.values() for h in hs if h.id == case_id)
            if hyp.root_key in findings_by_root and latest_verdict.get(case_id) == "confirmed":
                dst["finding_id"] = findings_by_root[hyp.root_key]
                dst["neo_label"] = ":Sink"
    edges = list(edge_map.values())

    # 3. gaps not already drawn as gap: nodes hang off their unit's start symbol
    gap_step = stage_step(stages, "followup")
    for gap in store.list_gaps():
        unit = units.get(gap.unit_id or "") or next(
            (units[h.unit_id] for hs in hyps_by_unit.values() for h in hs if h.id == gap.hyp_id), None)
        if unit is None or unit.id in gap_units:
            continue
        start = node(unit.skill_id, targets[unit.target_id].symbol_id, 0)
        g = node(unit.skill_id, f"gap:{gap.id}", gap_step)
        g.update(neo_label=":Gap", label=f"缺口 {gap.id}", file=gap.need or gap.type)
        case_id = gap.hyp_id or case_of(unit.id)
        if case_id:
            g["case_id"] = case_id
        edges.append({"id": f"e:{len(edges) + 1}", "from": start["id"], "to": g["id"], "skill": unit.skill_id,
                      "born": gap_step, "states": {str(gap_step): "blocked_gap"}, "badge": "! 缺口截断",
                      "agent": "Followup Agent", "tc": gap.id, **({"case_id": case_id} if case_id else {}),
                      "attempts": [{"no": 1, "status": "blocked", "detail": f"{gap.type}: {gap.need}"}]})

    # 4. node kinds: sources have no incoming edge, sink-mode starts and data stores are sinks
    incoming = {e["to"] for e in edges}
    for n in nodes.values():
        sym = n["symbol"]
        if n["neo_label"] in (":Gap", ":Guard") or n.get("finding_id"):
            continue
        if sym.startswith("dep:"):
            n["neo_label"] = ":Dep"
        elif sym.startswith(("table:", "mybatis:")) or (n.get("mode") == "sink" and "unit_id" in n):
            n["neo_label"] = ":Sink"
        elif n["id"] not in incoming:
            n["neo_label"] = ":Source"

    # 5. large graphs: anything only reachable through pruned edges is collapsed by default
    collapse = len(nodes) > PRUNE_COLLAPSE_OVER
    if collapse:
        live_in = defaultdict(bool)
        for e in edges:
            final = e["states"][max(e["states"], key=int)] if e["states"] else "exploring"
            live_in[e["to"]] |= final != "pruned"
        for e in edges:
            if not live_in[e["to"]]:
                nodes[e["to"]]["pruned"] = True

    clusters, width, height = _layout(nodes, edges)
    for n in nodes.values():
        n.pop("mode", None)
    return {"width": width, "height": height, "clusters": clusters, "nodes": list(nodes.values()),
            "edges": edges, "cursors": dict(cursors), "collapse_pruned": collapse}
