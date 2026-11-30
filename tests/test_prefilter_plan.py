"""Integration tests for T06: 3-mode deterministic prefilter and multi-agent cost planner."""

from __future__ import annotations

from pathlib import Path
from textwrap import dedent

import pytest

from corvus import models as m
from corvus.config import default_config
from corvus.indexer.query import build_index
from corvus.planner import build_plan, find_hot_methods, format_plan_table, record_usage_stats
from corvus.prefilter import generate_and_prefilter_units, include_excluded_unit
from corvus.skills import discover_skills
from corvus.store import BlackboardStore

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DIR = ROOT / "examples" / "sample"
SKILLS_DIR = ROOT / "skills"


@pytest.fixture
def store(tmp_path: Path):
    with BlackboardStore(tmp_path / "run.db") as db:
        db.init_schema()
        db.create_project(m.Project(id="p1", repo_identity="demo/sample", created_at="2026-11-27T00:00:00Z"))
        db.create_run(m.AuditRun(id="run_001", project_id="p1", commit_oid="abc123"))
        yield db


def _write_repo(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(dedent(body).lstrip("\n"), encoding="utf-8")
    return root


def _config_skill(
    skill_id: str,
    *,
    dep_patterns: list[str] | None = None,
    config_patterns: list[str] | None = None,
    filter_categories: list[str] | None = None,
) -> m.SkillSpec:
    return m.SkillSpec(
        id=skill_id,
        version="1.0.0",
        title="Global Framework Config Audit",
        unit_mode=m.UnitMode.config,
        skill_path=f"skills/{skill_id}/SKILL.md",
        sha256="b" * 64,
        raw_markdown=f"# {skill_id}",
        prefilter=m.PrefilterRule(
            mode="global_config",
            config_patterns=config_patterns or [],
            dep_patterns=dep_patterns or [],
            filter_categories=filter_categories or [],
        ),
        required_steps=[m.RequiredStep(id="check_cfg", title="Check config", accepts=["config", "code"])],
        cost_defaults={"recon": {"p50": 30, "p90": 60}, "analyze": {"p50": 80, "p90": 160}},
    )


# ---------------------------------------------------------------- ①②③ examples/sample acceptance

def test_sample_three_skills_prefilter_and_plan(store: BlackboardStore):
    build_index(store, "run_001", SAMPLE_DIR)
    skills_map = discover_skills(SKILLS_DIR, enabled=["tenant-idor", "cmd-injection", "deserialization"])
    skills = list(skills_map.values())

    units = generate_and_prefilter_units(store, "run_001", skills, closure_depth=12)

    # Idempotency check: re-running does not create duplicate units
    units_again = generate_and_prefilter_units(store, "run_001", skills, closure_depth=12)
    assert len(store.list_units()) == len(units) == len(units_again)

    applicable = [u for u in store.list_units() if u.applicable and u.status != "not_applicable"]
    excluded = [u for u in store.list_units() if not u.applicable or u.status == "not_applicable"]

    # ② All 10 vulnerable + safe control units are 100% retained across the 3 skills
    assert len(applicable) == 10

    applicable_by_skill: dict[str, set[str]] = {}
    for u in applicable:
        applicable_by_skill.setdefault(u.skill_id, set()).add(u.prefilter["entry_symbol"])

    assert applicable_by_skill["tenant-idor"] == {
        "java:demo.cards.CardQueries#previewTitle(demo.cards.MemberContext,java.lang.String)",
        "java:demo.cards.CardQueries#memberTitle(demo.cards.MemberContext,java.lang.String)",
        "java:demo.cards.CardQueries#shareTitle(demo.cards.MemberContext,java.lang.String)",
        "java:demo.cards.CardQueries#archivedTitle(demo.cards.MemberContext,java.lang.String)",
    }
    assert applicable_by_skill["cmd-injection"] == {
        "java:demo.ops.NodeDiagnostics#pingNode(java.lang.String)",
        "java:demo.ops.NodeDiagnostics#traceNode(java.lang.String)",
        "java:demo.ops.NodeDiagnostics#safeArpLookup(java.lang.String)",
    }
    assert applicable_by_skill["deserialization"] == {
        "java:demo.serial.SessionDeserializers#rememberMeFilter(java.lang.String)",
        "java:demo.serial.SessionDeserializers#parseWebhookPayload(java.lang.String)",
        "java:demo.serial.SessionDeserializers#importSafeProfile(byte[])",
    }

    # archivedTitle has an unresolved interface edge -> retained as no_reach_open with lower priority
    archived = next(u for u in applicable if "archivedTitle" in u.prefilter["entry_symbol"])
    preview = next(u for u in applicable if "previewTitle" in u.prefilter["entry_symbol"])
    assert archived.prefilter["verdict"] == "no_reach_open"
    assert archived.prefilter["priority"] < preview.prefilter["priority"]

    # ① CardQueries#editionLabel and NodeDiagnostics#agentVersion are excluded as not_applicable
    edition = next(
        u for u in excluded
        if u.skill_id == "tenant-idor" and "CardQueries#editionLabel" in u.prefilter["entry_symbol"]
    )
    agent_ver = next(
        u for u in excluded
        if u.skill_id == "cmd-injection" and "NodeDiagnostics#agentVersion" in u.prefilter["entry_symbol"]
    )
    assert edition.status == "not_applicable" and edition.prefilter["verdict"] == "no_reach_closed"
    assert agent_ver.status == "not_applicable" and agent_ver.prefilter["all_args_constant"] is True

    # Deserialization units include pom.xml in dep_files
    deser_unit = next(u for u in applicable if u.skill_id == "deserialization")
    assert "pom.xml" in deser_unit.dep_files

    # Prefilter explore_events are persisted for both retained and pruned units
    events = store.list_explore_events("run_001")
    assert events and all(e.stage == "prefilter" for e in events)
    assert any(e.event_type == "pruned" for e in events)
    assert any(e.event_type == "node_born" for e in events)

    # ③ build_plan identifies hot methods CardMapper#previewTitle & ShellRunner#runShell and role p50/p90
    cfg = default_config(repo=str(SAMPLE_DIR), skills=list(skills_map))
    cfg.summaries.hot_threshold = 2
    cfg.agents["analyze"].model = "claude-opus-5-5"
    cfg.agents["summarize"].model = "claude-opus-5-5"
    cfg.agents["challenge"].model = "codex"
    cfg.pricing["claude-opus-5-5"] = {"input_per_1m": 15.0, "output_per_1m": 75.0}
    cfg.pricing["codex"] = {"per_1m_tokens": 10.0}

    plan = build_plan(store, "run_001", cfg, skills)
    assert plan.total_applicable_units == 10
    hot_symbols = {(h.skill_id, h.symbol_id): h.unit_count for h in plan.hot_methods}
    assert hot_symbols == {
        ("tenant-idor", "java:demo.cards.CardMapper#previewTitle(java.lang.String)"): 2,
        ("cmd-injection", "java:demo.ops.ShellRunner#runShell(java.lang.String)"): 2,
    }

    roles = {r.role: r for r in plan.roles}
    assert list(roles) == ["recon", "ranker", "summarize", "analyze", "followup", "challenge"]
    assert roles["recon"].tasks == 1
    assert roles["ranker"].tasks == 0
    assert roles["summarize"].tasks == 2
    assert roles["analyze"].tasks == 10
    assert roles["followup"].tasks >= 1
    assert roles["challenge"].tasks >= 3
    assert 0 < plan.total_p50_k < plan.total_p90_k
    assert 0 < plan.total_cost_p50 < plan.total_cost_p90
    assert plan.budget_exceeded is False

    rendered = format_plan_table(plan)
    assert "tenant-idor@1.2.0" in rendered and "TOTAL" in rendered


# ---------------------------------------------------------------- force-include excluded unit

def test_include_excluded_unit_re_admits_to_queue(store: BlackboardStore):
    build_index(store, "run_001", SAMPLE_DIR)
    skills = list(discover_skills(SKILLS_DIR, enabled=["tenant-idor", "cmd-injection"]).values())
    generate_and_prefilter_units(store, "run_001", skills)

    agent_ver = next(
        u for u in store.list_units(skill_id="cmd-injection")
        if "NodeDiagnostics#agentVersion" in u.prefilter["entry_symbol"]
    )
    assert agent_ver.applicable is False and agent_ver.status == "not_applicable"

    re_included = include_excluded_unit(store, "run_001", agent_ver.id, reason="manual audit override")
    assert re_included.applicable is True
    assert re_included.status == "pending"
    assert re_included.prefilter["force_included"] is True
    assert re_included.prefilter["verdict"] == "no_reach_closed"  # preserves original prefilter verdict

    stored = store.get_unit(agent_ver.id)
    assert stored.applicable is True and stored.status == "pending"
    assert store.list_explore_events("run_001")[-1].badge == "强制纳入"


# ---------------------------------------------------------------- entry mode: tenant.column & reflection

def test_entry_mode_tenant_column_scoping_and_reflection_open_closure(store: BlackboardStore, tmp_path: Path):
    repo = _write_repo(tmp_path / "entry_app", {
        "src/app/OrderController.java": """
            package app;
            import org.springframework.web.bind.annotation.*;
            @RestController
            public class OrderController {
                private OrderMapper mapper;
                @GetMapping("/orders/{id}")
                public String getOrder(String id) { return mapper.findOrderById(id); }
                @GetMapping("/orders/mine/{id}")
                public String getMyOrder(String tid, String id) { return mapper.findOrderByTenant(tid, id); }
                @GetMapping("/public/banners")
                public String listBanners() { return mapper.listPublicBanners(); }
                @GetMapping("/dynamic")
                public Object runDynamic(String cls) throws Exception { return Class.forName(cls); }
                @GetMapping("/health")
                public String health() { return "ok"; }
            }
        """,
        "src/app/OrderMapper.java": """
            package app;
            public interface OrderMapper {
                String findOrderById(String id);
                String findOrderByTenant(String tid, String id);
                String listPublicBanners();
            }
        """,
        "src/app/OrderMapper.xml": """
            <mapper namespace="app.OrderMapper">
                <select id="findOrderById">SELECT name FROM orders WHERE id = #{id}</select>
                <select id="findOrderByTenant">SELECT name FROM orders WHERE tenant_id = #{tid} AND id = #{id}</select>
                <select id="listPublicBanners">SELECT title FROM public_banner WHERE active = 1</select>
            </mapper>
        """,
    })
    build_index(store, "run_001", repo)
    skill = discover_skills(SKILLS_DIR, enabled=["tenant-idor"])["tenant-idor"]

    # With tenant.column=tenant_id confirmed, only `orders` is a multi-tenant table (`public_banner` excluded)
    store.upsert_convention(m.Convention(key="tenant.column", value="tenant_id", status="confirmed"))
    generate_and_prefilter_units(store, "run_001", [skill])

    by_name = {u.prefilter["entry_symbol"].split("#")[1].split("(")[0]: u for u in store.list_units()}
    assert by_name["getOrder"].applicable is True and by_name["getOrder"].prefilter["verdict"] == "reach"
    assert by_name["getMyOrder"].applicable is True and by_name["getMyOrder"].prefilter["verdict"] == "reach"
    assert by_name["listBanners"].applicable is False and by_name["listBanners"].status == "not_applicable"
    assert by_name["health"].applicable is False and by_name["health"].status == "not_applicable"
    # Reflection (Class.forName) keeps closure open -> must NOT be dropped
    assert by_name["runDynamic"].applicable is True and by_name["runDynamic"].prefilter["verdict"] == "no_reach_open"


# ---------------------------------------------------------------- sink mode: direct constants & standalone sinks

def test_sink_mode_direct_constant_and_standalone_non_constant_sink(store: BlackboardStore, tmp_path: Path):
    repo = _write_repo(tmp_path / "sink_app", {
        "src/app/OpsController.java": """
            package app;
            import org.springframework.web.bind.annotation.*;
            @RestController
            public class OpsController {
                @GetMapping("/ver")
                public void version() throws Exception {
                    new ProcessBuilder("uname", "-r").start();
                }
                @GetMapping("/run")
                public void runCmd(String arg) throws Exception {
                    new ProcessBuilder("echo", arg).start();
                }
            }
        """,
        "src/app/InternalExec.java": """
            package app;
            public class InternalExec {
                void orphanExec(String cmd) throws Exception {
                    Runtime.getRuntime().exec(cmd);
                }
                ProcessBuilder buildOnly(String cmd) {
                    return new ProcessBuilder(cmd);
                }
            }
        """,
    })
    build_index(store, "run_001", repo)
    skill = discover_skills(SKILLS_DIR, enabled=["cmd-injection"])["cmd-injection"]
    generate_and_prefilter_units(store, "run_001", [skill])

    units = store.list_units(skill_id="cmd-injection")
    ver = next(u for u in units if "OpsController#version" in u.prefilter["entry_symbol"])
    run_u = next(u for u in units if "OpsController#runCmd" in u.prefilter["entry_symbol"])
    orphan = next(u for u in units if "InternalExec#orphanExec" in u.prefilter["entry_symbol"])
    builder = next(u for u in units if "InternalExec#buildOnly" in u.prefilter["entry_symbol"])

    assert ver.applicable is False and ver.status == "not_applicable" and ver.prefilter["all_args_constant"] is True
    assert run_u.applicable is True and run_u.prefilter["verdict"] == "reach"
    # Non-constant sink with no indexed entry & ProcessBuilder#<init> without #start are both conservatively retained
    assert orphan.applicable is True and orphan.prefilter["verdict"] == "no_reach_open"
    assert builder.applicable is True and builder.prefilter["verdict"] == "no_reach_open"


def test_sink_mode_collapses_delegated_entries_and_preserves_independent_paths(store: BlackboardStore, tmp_path: Path):
    repo = _write_repo(tmp_path / "servlet_app", {
        "src/app/BenchmarkServlet.java": """
            package app;
            import javax.servlet.http.*;
            import javax.servlet.annotation.WebServlet;
            @WebServlet("/bench")
            public class BenchmarkServlet extends HttpServlet {
                @Override
                public void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
                    doPost(req, resp);
                }
                @Override
                public void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
                    String cmd = req.getParameter("cmd");
                    Runtime.getRuntime().exec(cmd);
                }
            }
        """,
        "src/app/ConstServlet.java": """
            package app;
            import javax.servlet.http.*;
            import javax.servlet.annotation.WebServlet;
            @WebServlet("/const")
            public class ConstServlet extends HttpServlet {
                @Override
                public void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
                    doPost(req, resp);
                }
                @Override
                public void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
                    new ProcessBuilder("uname", "-r").start();
                }
            }
        """,
        "src/app/DualPathController.java": """
            package app;
            import org.springframework.web.bind.annotation.*;
            @RestController
            public class DualPathController {
                private void run(String cmd) throws Exception {
                    Runtime.getRuntime().exec(cmd);
                }
                private void altHelper(String cmd) throws Exception {
                    run(cmd);
                }
                @GetMapping("/a")
                public void entryA(String cmd) throws Exception {
                    entryB(cmd);
                    altHelper(cmd);
                }
                @PostMapping("/b")
                public void entryB(String cmd) throws Exception {
                    run(cmd);
                }
            }
        """,
    })
    build_index(store, "run_001", repo)
    skill = discover_skills(SKILLS_DIR, enabled=["cmd-injection"])["cmd-injection"]
    generate_and_prefilter_units(store, "run_001", [skill])

    units = store.list_units(skill_id="cmd-injection")
    bench_units = [u for u in units if "BenchmarkServlet#" in u.prefilter["entry_symbol"]]
    assert len(bench_units) == 1
    assert "#doPost(" in bench_units[0].prefilter["entry_symbol"]
    assert any("#doGet(" in e for e in bench_units[0].prefilter["entries"])
    assert any("#doGet(" in e for e in bench_units[0].prefilter["delegated_entries"])

    const_units = [u for u in units if "ConstServlet#" in u.prefilter["entry_symbol"]]
    assert len(const_units) == 1
    assert const_units[0].applicable is False and const_units[0].status == "not_applicable"
    assert "#doPost(" in const_units[0].prefilter["entry_symbol"]
    assert any("#doGet(" in e for e in const_units[0].prefilter["entries"])

    dual_entries = {
        u.prefilter["entry_symbol"].split("#")[1].split("(")[0]
        for u in units if "DualPathController#" in u.prefilter["entry_symbol"]
    }
    assert dual_entries == {"entryA", "entryB"}


def test_find_hot_methods_avoids_repeated_edge_table_scans(store: BlackboardStore, monkeypatch: pytest.MonkeyPatch):
    from corvus.prefilter import unit_closure_symbols

    build_index(store, "run_001", SAMPLE_DIR)
    skills = list(discover_skills(SKILLS_DIR, enabled=["tenant-idor", "cmd-injection", "deserialization"]).values())
    generate_and_prefilter_units(store, "run_001", skills)

    edge_calls = 0
    orig_list_edges = store.list_edges

    def counting_list_edges(*args, **kwargs):
        nonlocal edge_calls
        edge_calls += 1
        return orig_list_edges(*args, **kwargs)

    monkeypatch.setattr(store, "list_edges", counting_list_edges)

    # Sink unit with precomputed chain short-circuits without scanning edges
    sink_unit = next(u for u in store.list_units(skill_id="cmd-injection") if u.applicable)
    closure = unit_closure_symbols(store, sink_unit)
    assert closure and edge_calls == 0

    # find_hot_methods scans edges only once regardless of unit count
    hot = find_hot_methods(store, skills, hot_threshold=2)
    assert len(hot) == 2
    assert edge_calls == 1


# ---------------------------------------------------------------- config mode: absent vs present

def test_config_mode_prefilter_present_and_absent(store: BlackboardStore, tmp_path: Path):
    shiro_skill = _config_skill("shiro-config", dep_patterns=["org.apache.shiro:shiro-core*"], filter_categories=["spring_security"])

    # Absent in examples/sample -> excluded not_applicable
    build_index(store, "run_001", SAMPLE_DIR)
    units_absent = generate_and_prefilter_units(store, "run_001", [shiro_skill])
    assert len(units_absent) == 1
    assert units_absent[0].applicable is False and units_absent[0].status == "not_applicable"

    # Present in a repo with shiro-core dependency and SecurityFilterChain -> retained applicable
    with BlackboardStore(tmp_path / "cfg.db") as db2:
        db2.init_schema()
        db2.create_project(m.Project(id="p2", repo_identity="demo/shiro", created_at="2026-11-27T00:00:00Z"))
        db2.create_run(m.AuditRun(id="run_002", project_id="p2"))
        repo = _write_repo(tmp_path / "shiro_app", {
            "pom.xml": """
                <project><dependencies>
                    <dependency>
                        <groupId>org.apache.shiro</groupId>
                        <artifactId>shiro-core</artifactId>
                        <version>1.5.3</version>
                    </dependency>
                </dependencies></project>
            """,
            "src/SecConfig.java": """
                package app;
                import org.springframework.security.web.SecurityFilterChain;
                public class SecConfig {
                    SecurityFilterChain chain() { return null; }
                }
            """,
        })
        build_index(db2, "run_002", repo)
        units_present = generate_and_prefilter_units(db2, "run_002", [shiro_skill])
        assert len(units_present) == 2
        assert all(u.applicable and u.status == "pending" for u in units_present)


# ---------------------------------------------------------------- planner: usage_stats, thresholds, budget alert

def test_planner_usage_stats_priority_inherited_and_budget_alert(store: BlackboardStore):
    build_index(store, "run_001", SAMPLE_DIR)
    skills = list(discover_skills(SKILLS_DIR, enabled=["tenant-idor", "cmd-injection"]).values())
    generate_and_prefilter_units(store, "run_001", skills)

    # Default hot_threshold=3 finds 0 hot methods on the 2-caller sample; threshold=2 finds both
    assert find_hot_methods(store, skills, hot_threshold=3) == []
    assert len(find_hot_methods(store, skills, hot_threshold=2)) == 2

    # Mark 1 unit as inherited -> excluded from to_analyze_units
    tenant_units = [u for u in store.list_units(skill_id="tenant-idor") if u.applicable]
    store.update_unit_state(tenant_units[0].id, m.UnitStatus.inherited, m.UnitConclusion.verified_safe)

    # Seed completed attempts -> record_usage_stats -> build_plan should prefer usage_stats over skill.cost_defaults
    cfg = default_config(repo=str(SAMPLE_DIR), skills=["tenant-idor", "cmd-injection"])
    cfg.summaries.hot_threshold = 2
    cfg.prefilter.ranker["enabled"] = True
    cfg.agents["analyze"].model = "claude-opus-5-5"

    for i, tokens in enumerate((200_000, 300_000, 500_000), start=1):
        tid = f"T-an-{i}"
        store.enqueue_task(m.TaskRecord(
            id=tid, type=m.TaskType.analyze, unit_id=tenant_units[1].id, dedup_key=f"an:{i}", status=m.TaskStatus.succeeded,
        ))
        store.insert_attempt(m.AttemptRecord(
            task_id=tid, no=1, agent_role="analyze", model="claude-opus-5-5",
            status="succeeded", tokens_in=tokens, tokens_out=0,
        ))
    stats = record_usage_stats(store, "run_001")
    assert any(s.skill_id == "tenant-idor" and s.task_type == "analyze" and s.tokens_p50 == 300_000 and s.tokens_p90 == 500_000 for s in stats)

    # Set tight budget so p90 triggers budget_exceeded
    cfg.budget["max_tokens"] = 500_000
    plan = build_plan(store, "run_001", cfg, skills)

    tenant_summary = next(s for s in plan.skills if s.skill_id == "tenant-idor")
    assert tenant_summary.inherited_units == 1
    assert tenant_summary.to_analyze_units == 3  # 4 applicable - 1 inherited

    roles = {r.role: r for r in plan.roles}
    # 3 tenant-idor (usage_stats: 300k/500k) + 3 cmd-injection (skill_defaults: 100k/200k) = 1200k / 2100k
    assert roles["analyze"].tasks == 6
    assert roles["analyze"].p50_k == 1200.0
    assert roles["analyze"].p90_k == 2100.0
    assert roles["analyze"].source == "mixed"
    assert roles["ranker"].tasks == 6 and roles["ranker"].p50_k > 0
    assert plan.budget_exceeded is True
    assert "exceeds configured budget" in plan.budget_warning
