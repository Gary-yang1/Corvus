import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from corvus import models as m
from corvus.skills import discover_skills
from corvus.snapshot import freeze_skills_snapshot
from corvus.store import BlackboardStore
from corvus.web import build_explore_graph, build_view_model, export_graph_html

ROOT = Path(__file__).resolve().parents[1]
GRAPH_JS = ROOT / "src" / "corvus" / "web" / "assets" / "graph.js"
RUN = "run_001"

Q = "src/main/java/demo/cards/CardQueries.java"
MAPPER = "src/main/java/demo/cards/CardMapper.java"
XML = "src/main/resources/demo/cards/CardMapper.xml"
OPS = "src/main/java/demo/ops/NodeDiagnostics.java"
SHELL = "src/main/java/demo/ops/ShellRunner.java"

PREVIEW = m.java_symbol_id("demo.cards.CardQueries", "previewTitle", ["demo.cards.MemberContext", "java.lang.String"])
EDITION = m.java_symbol_id("demo.cards.CardQueries", "editionLabel")
MAP_PREVIEW = m.java_symbol_id("demo.cards.CardMapper", "previewTitle", ["java.lang.String"])
SQL_PREVIEW = m.mybatis_symbol_id("demo.cards.CardMapper", "previewTitle")
TABLE = m.table_symbol_id("training_card")
PING = m.java_symbol_id("demo.ops.NodeDiagnostics", "pingNode", ["java.lang.String"])
RUN_SHELL = m.java_symbol_id("demo.ops.ShellRunner", "runShell", ["java.lang.String"])


def ev(event_type, stage, role, src, dst, state=None, task=None, no=None, skill=None, badge=None, **detail):
    return m.ExploreEvent(run_id=RUN, seq=0, stage=stage, event_type=event_type, agent_role=role, task_id=task,
                          attempt_no=no, skill_id=skill, src_symbol=src, dst_symbol=dst, state=state, badge=badge,
                          detail=detail, created_at="2026-11-27T10:00:00Z")


@pytest.fixture
def run_db(tmp_path):
    """A real run.db: 2 skills, 1 summary, rejected→verified attempts, 1 gap, 1 human review."""
    run_dir = tmp_path / "run"
    skills = discover_skills(ROOT / "skills", enabled=["tenant-idor", "cmd-injection"])
    lock = freeze_skills_snapshot(list(skills.values()), run_dir / "skills")
    s = BlackboardStore(run_dir / "run.db")
    s.init_schema()
    s.create_project(m.Project(id="p1", repo_identity="demo/training-cards", created_at="2026-11-27T09:00:00Z"))
    s.create_run(m.AuditRun(id=RUN, project_id="p1", commit_oid="abc123", manifest_sha256="f" * 64,
                            skills_lock=lock, budget={"max_tokens": 2_000_000},
                            agents={"analyze": {"adapter": "mock", "model": "mock-opus"},
                                    "summarize": {"adapter": "mock", "model": "mock-opus"},
                                    "challenge": {"adapter": "mock", "model": "mock-codex"}},
                            status="review_pending"))
    s.insert_symbols([
        m.SymbolRecord(id=PREVIEW, kind="method", path=Q, start_line=10, end_line=12),
        m.SymbolRecord(id=EDITION, kind="method", path=Q, start_line=30, end_line=32),
        m.SymbolRecord(id=MAP_PREVIEW, kind="method", path=MAPPER, start_line=8, end_line=8),
        m.SymbolRecord(id=SQL_PREVIEW, kind="sql", path=XML, start_line=4, end_line=7),
        m.SymbolRecord(id=TABLE, kind="table"),
        m.SymbolRecord(id=PING, kind="method", path=OPS, start_line=14, end_line=17),
        m.SymbolRecord(id=RUN_SHELL, kind="method", path=SHELL, start_line=5, end_line=9),
    ])
    s.insert_edges([m.EdgeRecord(src=PREVIEW, dst=MAP_PREVIEW, kind="call"),
                    m.EdgeRecord(src=MAP_PREVIEW, dst=SQL_PREVIEW, kind="mapper"),
                    m.EdgeRecord(src=SQL_PREVIEW, dst=TABLE, kind="reads_table"),
                    m.EdgeRecord(src=PING, dst=RUN_SHELL, kind="call")])
    s.upsert_targets([
        m.TargetSymbol(id="t1", symbol_id=PREVIEW, target_kind="entry", protocol_or_category="http"),
        m.TargetSymbol(id="t2", symbol_id=EDITION, target_kind="entry", protocol_or_category="http"),
        m.TargetSymbol(id="t3", symbol_id=RUN_SHELL, target_kind="sink", protocol_or_category="EXEC"),
    ])
    s.upsert_unit(m.AuditUnit(id="U-001", unit_mode="entry", target_id="t1", skill_id="tenant-idor",
                              status="complete", conclusion="has_hypothesis", reason="四个必答步骤均有证据"))
    s.upsert_unit(m.AuditUnit(id="U-002", unit_mode="entry", target_id="t2", skill_id="tenant-idor",
                              applicable=False, status="not_applicable", reason="闭包内无数据读取 sink"))
    s.upsert_unit(m.AuditUnit(id="U-101", unit_mode="sink", target_id="t3", skill_id="cmd-injection",
                              status="partial", conclusion="incomplete", reason="调用方暴露面缺材料"))
    s.upsert_convention(m.Convention(key="tenant.column", value="tenant_id", status="confirmed"))
    s.upsert_convention(m.Convention(key="tenant.identity_source", value="MemberContext.tenantId()"))

    for tid, ttype, unit in (("T-an-1", "analyze", "U-001"), ("T-sm-1", "summarize", None),
                             ("T-an-2", "analyze", "U-101"), ("T-ch-1", "challenge", "U-001")):
        s.enqueue_task(m.TaskRecord(id=tid, type=ttype, unit_id=unit, dedup_key=tid, status="succeeded"))
    s.insert_attempt(m.AttemptRecord(task_id="T-sm-1", no=1, agent_role="summarize", model="mock-opus",
                                     status="succeeded", tokens_in=30_000, tokens_out=5_000))
    s.insert_attempt(m.AttemptRecord(task_id="T-an-1", no=1, agent_role="analyze", model="mock-opus",
                                     status="rejected", tokens_in=40_000, tokens_out=4_000))
    s.insert_attempt(m.AttemptRecord(task_id="T-an-1", no=2, agent_role="analyze", model="mock-opus",
                                     status="succeeded", tokens_in=20_000, tokens_out=3_000))
    s.insert_attempt(m.AttemptRecord(task_id="T-an-2", no=1, agent_role="analyze", model="mock-opus",
                                     status="succeeded", tokens_in=25_000, tokens_out=2_000))
    s.insert_attempt(m.AttemptRecord(task_id="T-ch-1", no=1, agent_role="challenge", model="mock-codex",
                                     status="succeeded", tokens_in=15_000, tokens_out=1_000))
    s.insert_tool_call(m.ToolCallRecord(id="tc_1", attempt_ref="T-an-1#2", tool="index", op="q.mapper",
                                        args_norm='{"stmt":"previewTitle"}', duration_ms=7))
    s.insert_tool_call(m.ToolCallRecord(id="tc_2", attempt_ref="T-ch-1#1", tool="index", op="q.filters",
                                        args_norm="{}", cache_hit=True, duration_ms=2))

    s.insert_evidence(m.EvidenceRecord(id="q1", kind="code", path=Q, start_line=10, end_line=12, sha256="a" * 64,
                                       quote="String previewTitle(MemberContext member, String cardCode) {\n"
                                             "    return cards.previewTitle(cardCode);\n}",
                                       role="入口传参", status="verified", relocated=True, relevant=True))
    s.insert_evidence(m.EvidenceRecord(id="s1", kind="code", path=XML, start_line=4, end_line=7, sha256="b" * 64,
                                       quote="<select id=\"previewTitle\">\n  SELECT title FROM training_card\n"
                                             "  WHERE card_code = #{code}\n</select>",
                                       role="查询条件", status="verified", relevant=True))
    s.insert_evidence(m.EvidenceRecord(id="c3", kind="code", path=SHELL, start_line=5, end_line=9, sha256="c" * 64,
                                       quote='new ProcessBuilder("sh", "-c", cmdExpr).start();',
                                       role="sh -c 进程调用", status="verified", relevant=True))
    s.upsert_summary(m.MethodSummary(id="S-001", symbol_id=MAP_PREVIEW, skill_id="tenant-idor",
                                     facts=[{"control_status": "absent", "sink": SQL_PREVIEW}],
                                     evidence_ids=["s1"], producer_attempt="T-sm-1#1"))

    s.upsert_hypothesis(m.HypothesisRecord(id="H-001", unit_id="U-001", path_key="pk1", root_key="rk-preview",
                                           claim="previewTitle 只按卡号读取，未限制租户", missing_control="缺少租户条件",
                                           score=0.94, status="pending_review"))
    s.upsert_hypothesis(m.HypothesisRecord(id="H-101", unit_id="U-101", path_key="pk2", root_key="rk-shell",
                                           claim="runShell 使用 sh -c 拼接参数", score=0.5, status="pending_review"))
    s.link_hyp_evidence(m.HypEvidenceLink(hyp_id="H-001", evidence_id="q1", stance="support"))
    s.link_hyp_evidence(m.HypEvidenceLink(hyp_id="H-001", evidence_id="s1", stance="support"))
    s.link_hyp_evidence(m.HypEvidenceLink(hyp_id="H-101", evidence_id="c3", stance="support"))
    s.upsert_step_answer(m.StepAnswerRecord(unit_id="U-001", step_id="resolve_sink", answer="命中摘要 S-001",
                                            evidence_ids=["q1", "s1"], summary_ids=["S-001"]))
    s.upsert_step_answer(m.StepAnswerRecord(unit_id="U-001", step_id="tenant_in_query", answer="仅 card_code",
                                            evidence_ids=["s1"]))
    s.add_summary_use(m.SummaryUse(summary_id="S-001", unit_id="U-001", hyp_id="H-001", step_id="resolve_sink"))
    s.insert_gap(m.GapRecord(id="G-1", unit_id="U-101", step_id="caller_exposure", type="missing_artifact",
                             need="NodeDiagnostics 的网关路由配置未随附"))
    s.upsert_step_answer(m.StepAnswerRecord(unit_id="U-101", step_id="caller_exposure", answer="缺材料",
                                            gap_id="G-1"))
    s.insert_challenge(m.ChallengeRecord(id="CH-1", target_type="hypothesis", target_id="H-001", model="mock-codex",
                                         verdict="not_found", counter_claim="未发现隐式租户拦截器",
                                         searched_tool_calls=["tc_2"]))

    events = [
        ev("pruned", "prefilter", "prefilter", None, EDITION, state="pruned", skill="tenant-idor"),
        ev("summary_hit", "summarize", "summarize", MAP_PREVIEW, SQL_PREVIEW, state="exploring",
           task="T-sm-1", no=1, skill="tenant-idor", badge="SM 摘要", detail="生成摘要 S-001"),
        ev("attempt_rejected", "analyze", "analyze", PREVIEW, MAP_PREVIEW, task="T-an-1", no=1,
           detail="行号偏移 1 行，校验器拒收"),
        ev("attempt_verified", "analyze", "analyze", PREVIEW, MAP_PREVIEW, state="summary_hit", task="T-an-1", no=2,
           badge="↻ #2 / S-001", summary_id="S-001", tool_call_id="tc_1", detail="修正锚点后 SHA-256 校验通过"),
        ev("attempt_verified", "analyze", "analyze", SQL_PREVIEW, TABLE, task="T-an-1", no=2),
        ev("attempt_verified", "analyze", "analyze", PING, RUN_SHELL, task="T-an-2", no=1),
        ev("gap_blocked", "analyze", "analyze", RUN_SHELL, m.gap_symbol_id("gateway.routes"), task="T-an-2", no=1,
           detail="网关路由配置不在快照中"),
        ev("challenge_scan", "challenge", "challenge", PREVIEW, MAP_PREVIEW, state="vuln_locked", task="T-ch-1",
           no=1, badge="CH ✓", tool_call_id="tc_2"),
    ]
    for i, e in enumerate(events, 1):
        s.insert_explore_event(e.model_copy(update={"seq": i}))

    rid = s.insert_review(m.ReviewRecord(hyp_id="H-001", reviewer="alice", verdict="confirmed",
                                         reason="入口丢弃 member，SQL 只有卡号条件"))
    s.update_hypothesis("H-001", status="confirmed")
    s.upsert_finding(m.FindingRecord(id="F-001", root_key="rk-preview", skill_id="tenant-idor", severity="high",
                                     title="previewTitle 跨租户读取", impact="任意成员可读他租户标题",
                                     remediation="SQL 增加 tenant_id 条件", first_seen_run=RUN))
    yield s, run_dir, rid
    s.close()


def extract_view(html: str) -> dict:
    match = re.search(r'<script id="batch-data" type="application/json">(.*?)</script>', html, re.S)
    assert match, "batch-data script block missing"
    return json.loads(match.group(1))


def test_export_single_file_offline_html(run_db, tmp_path):
    store, run_dir, rid = run_db
    out = export_graph_html(store, RUN, run_dir / "reports" / "graph-r0001.html")
    html = out.read_text(encoding="utf-8")

    for placeholder in ("__GRAPH_STYLE__", "__GRAPH_SCRIPT__", "__GRAPH_DATA__"):
        assert placeholder not in html
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    # no external resources: no URL other than the SVG XML namespace, no linked scripts/styles
    urls = set(re.findall(r"(?:https?:)?//[A-Za-z0-9.-]+\.[a-z]{2,}[^\s\"')]*", html))
    assert urls <= {"http://www.w3.org/2000/svg"}, urls
    assert not re.search(r"<script[^>]+src=|<link[^>]+href=|@import|url\(\s*['\"]?https?:", html)
    assert len(re.findall(r'<script id="batch-data"', html)) == 1

    view = extract_view(html)
    assert view["mode"] == "offline" and view["snapshot"] == "f" * 64 and view["revision"] == rid
    skills = {s["id"]: s for s in view["skills"]}
    assert sorted(skills) == ["cmd-injection", "tenant-idor"]
    assert skills["tenant-idor"]["columns"][0]["title"] == "入口方法"
    assert skills["tenant-idor"]["markdown"].startswith("---") and skills["cmd-injection"]["unit_mode"] == "sink"
    graph = view["explore_graph"]
    assert graph["nodes"] and graph["edges"] and {c["id"] for c in graph["clusters"]} >= {"tenant-idor",
                                                                                           "cmd-injection"}
    # embedded JSON must not be able to break out of the <script> element
    assert "</script" not in re.search(r'type="application/json">(.*?)</script>', html, re.S).group(1)


def test_view_model_contract(run_db):
    store, _, rid = run_db
    view = build_view_model(store, RUN)
    for key in ("title", "snapshot", "analyzed", "revision", "mode", "skills", "summaries", "symbols",
                "conventions", "roots", "step_labels", "units", "reviews", "findings", "agents",
                "plan_estimates", "timeline", "tool_calls", "explore_graph"):
        assert key in view, key
    assert json.loads(json.dumps(view)) == view

    units = {u["id"]: u for u in view["units"]}
    assert units["U-002"]["state"] == "excluded" and "case_id" not in units["U-002"]
    h1, h101 = units["U-001"], units["U-101"]
    assert h1["case_id"] == "H-001" and h1["summaries"] == ["S-001"] and h1["gap"] == ""
    assert h1["challenge"]["verdict"] == "not_found" and h1["challenge"]["searched"] == ["tc_2"]
    assert {a["key"] for a in h1["anchors"]} == {"q1", "s1"}
    assert next(a for a in h1["anchors"] if a["key"] == "q1")["relocated"] is True
    assert [st["id"] for st in h1["steps"]] == ["resolve_sink", "tenant_in_query", "global_filter",
                                                "caller_restriction"]
    assert [st["status"] for st in h1["steps"]] == ["answered", "answered", "unanswered", "unanswered"]
    # the open gap blocks confirmation in the UI and marks the control as unknown
    assert "网关路由" in h101["gap"] and h101["control"]["status"] == "unknown"
    assert next(st for st in h101["steps"] if st["id"] == "caller_exposure")["status"] == "gap"

    # every symbol referenced by the 03 path graph must exist in symbols{}
    referenced = set()
    for u in view["units"]:
        referenced.add(u["entry_symbol"])
        for a, b, keys in u.get("path", []):
            referenced |= {a, b}
            assert set(keys) <= {x["key"] for x in u["anchors"]}
        if "control" in u:
            referenced.add(u["control"]["at"])
    referenced |= {s["symbol"] for s in view["summaries"].values()}
    referenced |= {r["sink"] for r in view["roots"].values()}
    assert referenced <= set(view["symbols"])
    assert view["symbols"]["tenant-idor|" + TABLE]["kind"] == "table"
    assert view["symbols"]["cmd-injection|" + RUN_SHELL]["kind"] == "table"           # sink-mode start symbol
    edge_keys = {(a, b): k for a, b, k in h1["path"]}
    assert edge_keys[("tenant-idor|" + PREVIEW, "tenant-idor|" + MAP_PREVIEW)] == ["q1"]
    assert h1["control"]["at"] == "tenant-idor|" + SQL_PREVIEW and h1["control"]["evidence"] == ["s1"]

    assert view["summaries"]["S-001"]["used_by"] == ["H-001"]
    assert view["summaries"]["S-001"]["facts"]["control_status"] == "absent"
    assert view["roots"]["rk-preview"]["id"] == "F-001"
    assert view["findings"][0]["cases"] == ["H-001"]
    assert view["reviews"] == [{"id": rid, "case_id": "H-001", "verdict": "confirmed",
                                "reason": "入口丢弃 member，SQL 只有卡号条件", "actor": "alice",
                                "prev_review_id": None}]
    assert {c["id"]: c["confirmed"] for c in view["conventions"]} == {"tenant.column": True,
                                                                      "tenant.identity_source": False}
    assert view["step_labels"]["caller_exposure"]

    agents = {a["role"]: a for a in view["agents"]}
    assert agents["analyze"]["tokens_actual"] == 94_000 and agents["analyze"]["tasks_total"] == 2
    plan = {r["role"]: r for r in view["plan_estimates"]["rows"]}
    assert plan["analyze"]["p50_k"] == 120 + 100            # tenant-idor + cmd-injection cost_defaults
    assert view["plan_estimates"]["budget_tokens_default"] == 2_000_000
    assert [t["title"].split(" · ")[1][:5] for t in view["timeline"]] == ["冻结只读快", "Summa", "Analy",
                                                                          "Chall"]
    assert view["timeline"][-1]["tokens_k"] == 145 and view["timeline"][-1]["counts"]["challenged"] == 1
    assert view["timeline"][-1]["agents"]["analyze"]["state"] == "done"
    assert {t["id"]: t["step"] for t in view["tool_calls"]} == {"tc_1": 2, "tc_2": 3}


def test_explore_graph_projection(run_db):
    store, _, _ = run_db
    g = build_explore_graph(store, RUN)
    nodes = {n["symbol"]: n for n in g["nodes"]}
    edges = {(e["from"], e["to"]): e for e in g["edges"]}
    nid = lambda skill, sym: f"g:{skill}|{sym}"  # noqa: E731

    # rejected -> verified attempts and the challenge scan are folded onto one edge
    e = edges[(nid("tenant-idor", PREVIEW), nid("tenant-idor", MAP_PREVIEW))]
    assert [a["status"] for a in e["attempts"]] == ["rejected", "verified", "verified"]
    assert [a["no"] for a in e["attempts"][:2]] == [1, 2]
    assert e["states"] == {"2": "summary_hit", "3": "vuln_locked"}
    assert e["born"] == 2 and e["case_id"] == "H-001" and e["summary_dep"] == "S-001"
    assert e["agent"] == "Challenge Agent (mock-codex)" and e["badge"] == "CH ✓"
    assert edges[(nid("tenant-idor", MAP_PREVIEW), nid("tenant-idor", SQL_PREVIEW))]["born"] == 1

    assert nodes[EDITION]["pruned"] is True and nodes[EDITION]["unit_id"] == "U-002"
    assert nodes[PREVIEW]["neo_label"] == ":Source" and nodes[PREVIEW]["case_id"] == "H-001"
    assert nodes[MAP_PREVIEW]["summary_id"] == "S-001" and nodes[MAP_PREVIEW]["finding_id"] == "F-001"
    assert nodes[TABLE]["neo_label"] == ":Sink" and nodes[RUN_SHELL]["neo_label"] == ":Sink"
    gap_nodes = [n for n in g["nodes"] if n["neo_label"] == ":Gap"]
    assert len(gap_nodes) == 1 and gap_nodes[0]["skill"] == "cmd-injection"     # G-1 not drawn twice
    assert g["cursors"]["3"] == [{"node": nid("tenant-idor", MAP_PREVIEW), "tag": "CH", "tone": "red"}]
    assert g["collapse_pruned"] is False

    # layout: every node sits inside its skill cluster, no two nodes share a position
    clusters = {c["id"]: c for c in g["clusters"]}
    for n in g["nodes"]:
        c = clusters[n["skill"]]
        assert c["x"] <= n["x"] <= c["x"] + c["w"] and c["y"] <= n["y"] <= c["y"] + c["h"]
        assert n["x"] <= g["width"] and n["y"] <= g["height"]
    assert len({(n["x"], n["y"]) for n in g["nodes"]}) == len(g["nodes"])
    for a, b in ((c1, c2) for c1 in g["clusters"] for c2 in g["clusters"] if c1["id"] < c2["id"]):
        assert a["x"] + a["w"] <= b["x"] or b["x"] + b["w"] <= a["x"] or a["y"] + a["h"] <= b["y"] \
            or b["y"] + b["h"] <= a["y"]


def test_large_graph_collapses_pruned_subtrees(run_db):
    store, _, _ = run_db
    for i in range(90):
        store.insert_explore_event(ev("pruned", "prefilter", "prefilter", EDITION, f"java:demo.gen.Dead{i}#f()",
                                      state="pruned", skill="tenant-idor"))
    g = build_explore_graph(store, RUN)
    assert len(g["nodes"]) > 80 and g["collapse_pruned"] is True
    dead = [n for n in g["nodes"] if "demo.gen.Dead" in n["symbol"]]
    assert len(dead) == 90 and all(n.get("pruned") for n in dead)
    live = {n["symbol"]: n for n in g["nodes"]}
    assert not live[MAP_PREVIEW].get("pruned") and not live[TABLE].get("pruned")


def test_graph_js_is_valid_and_has_live_hooks():
    node = shutil.which("node")
    if node is None:
        pytest.fail("node is required for the graph.js syntax check")
    subprocess.run([node, "--check", str(GRAPH_JS)], check=True, capture_output=True)
    js = GRAPH_JS.read_text(encoding="utf-8")
    assert 'batch.mode === "live"' in js and "window.__CORVUS_LIVE__" in js
    for api in ('"reviews"', '"conventions"', '"run"', '"/invalidate"'):
        assert api in js, api
    # no sample-specific constants left in executable code
    code = "\n".join(line for line in js.splitlines() if not line.strip().startswith("//"))
    assert not re.search(r'"(?:S-00\d|H-\d{3}|tenant-idor|codex-high|claude-opus-5-5)"', code)
    assert "step: 6" not in code
