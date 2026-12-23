"""End-to-end CLI, report, and 4-view HTML workbench integration tests for Goal-Driven Chain Mode (G05)."""

from __future__ import annotations

import json
from pathlib import Path
import re
from textwrap import dedent

from typer.testing import CliRunner

from corvus import models as m
from corvus.cli import app
from corvus.config import load_config
from corvus.goal_composer import compose_goal_chain_units, persist_auth_surface_facts
from corvus.goals import (
    AuthBypassPrimitive,
    EntryAuthVerdict,
    RoutingSemantics,
    resolve_goal,
)
from corvus.report import SECTION_TITLES, render_json_report, render_markdown_report
from corvus.review import load_skills, submit_review
from corvus.skills import discover_skills
from corvus.store import BlackboardStore
from corvus.validator import EvidenceInput, VerifiedEvidence, verify_evidence
from corvus.web import build_view_model, export_graph_html

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "sample"
SKILLS = discover_skills(ROOT / "skills")

runner = CliRunner()


def _cli(*args: str | Path, code: int = 0) -> str:
    res = runner.invoke(app, [str(a) for a in args])
    assert res.exit_code == code, (
        f"corvus {' '.join(map(str, args))} -> {res.exit_code}\n{res.output}\n{res.exception!r}"
    )
    return res.output


def _run_dir(ws: Path) -> Path:
    return ws / (ws / "current").read_text(encoding="utf-8").strip()


def _extract_html_view(html_text: str) -> dict:
    match = re.search(r'<script id="batch-data" type="application/json">(.*?)</script>', html_text, re.S)
    assert match is not None, "batch-data JSON script tag missing in exported HTML"
    return json.loads(match.group(1))


def _write_goal_demo_repo(root: Path) -> Path:
    files = {
        "pom.xml": """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>com.acme</groupId>
              <artifactId>goal-cli-app</artifactId>
              <version>1.0.0</version>
              <parent>
                <groupId>org.springframework.boot</groupId>
                <artifactId>spring-boot-starter-parent</artifactId>
                <version>3.2.4</version>
              </parent>
            </project>
        """,
        "src/main/java/com/acme/security/SecurityConfig.java": """
            package com.acme.security;

            import org.springframework.security.web.SecurityFilterChain;

            public class SecurityConfig {
                public SecurityFilterChain filterChain() {
                    String openRule = "requestMatchers(/api/public/**).permitAll()";
                    String adminRule = "requestMatchers(/api/admin/**).hasRole('ADMIN')";
                    return null;
                }
            }
        """,
        "src/main/java/com/acme/security/PrefixAuthFilter.java": """
            package com.acme.security;

            import jakarta.servlet.Filter;

            public abstract class PrefixAuthFilter implements Filter {
                public boolean isWhitelisted(String uri) {
                    return uri.startsWith("/api/v1");
                }
            }
        """,
        "src/main/java/com/acme/helper/CmdHelper.java": """
            package com.acme.helper;

            import java.io.IOException;
            import org.springframework.expression.spel.standard.SpelExpressionParser;

            public class CmdHelper {
                public Process execHost(String host) throws IOException {
                    return new ProcessBuilder("sh", "-c", host).start();
                }

                public Object evalExpr(String expr) {
                    return new SpelExpressionParser().parseExpression(expr).getValue();
                }

                public Process execFixedBanner() throws IOException {
                    return Runtime.getRuntime().exec("whoami");
                }
            }
        """,
        "src/main/java/com/acme/web/PublicDiagController.java": """
            package com.acme.web;

            import java.io.IOException;
            import com.acme.helper.CmdHelper;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/public")
            public class PublicDiagController {
                private final CmdHelper helper = new CmdHelper();

                @PostMapping("/ping")
                public String ping(String host) throws IOException {
                    helper.execFixedBanner();
                    helper.execHost(host);
                    return "ok";
                }
            }
        """,
        "src/main/java/com/acme/web/BypassEvalController.java": """
            package com.acme.web;

            import com.acme.helper.CmdHelper;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/v1/admin")
            public class BypassEvalController {
                private final CmdHelper helper = new CmdHelper();

                @PostMapping("/eval")
                public Object eval(String expr) {
                    return helper.evalExpr(expr);
                }
            }
        """,
        "src/main/java/com/acme/web/StrictAdminController.java": """
            package com.acme.web;

            import java.io.IOException;
            import com.acme.helper.CmdHelper;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/admin")
            public class StrictAdminController {
                private final CmdHelper helper = new CmdHelper();

                @PostMapping("/maint")
                public String maint(String cmd) throws IOException {
                    helper.execHost(cmd);
                    return "done";
                }
            }
        """,
    }
    root.mkdir(parents=True, exist_ok=True)
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(dedent(body).lstrip("\n"), encoding="utf-8")
    return root


def test_goals_list_and_show_cli_commands() -> None:
    list_out = _cli("goals", "list")
    for preset_id in ("unauth-rce", "unauth-sqli", "unauth-ssrf", "unauth-file"):
        assert preset_id in list_out
    assert "cmd-injection" in list_out
    assert "unauthenticated_or_bypass" in list_out

    show_out = _cli("goals", "show", "unauth-rce")
    assert "goal-unauth-rce@1.0.0" in show_out
    assert "prove_unauth_or_bypass" in show_out
    assert "verify_route_compatibility" in show_out
    assert "trace_taint_to_sink" in show_out
    assert "check_sanitization" in show_out
    assert "locate_impact_sink" in show_out
    assert "匿名请求 / 鉴权绕过面" in show_out
    assert "终端高危汇聚点 (Sink)" in show_out
    assert "references/auth-bypass-bfla--spring-shiro-jwt-bypass.md" in show_out

    # Invalid goal preset fails cleanly with exit code 1
    err_out = _cli("goals", "show", "nonexistent-goal", code=1)
    assert "unknown goal preset" in err_out


def test_full_goal_cli_pipeline_report_and_html_workbench(tmp_path: Path) -> None:
    repo = _write_goal_demo_repo(tmp_path / "demo_repo")
    ws = tmp_path / "ws_goal"

    # 1. `corvus init --goal unauth-rce` freezes only `goal-unauth-rce` and writes baseline funnel
    init_out = _cli(
        "init",
        repo,
        "--goal",
        "unauth-rce",
        "--maven-mode",
        "disabled",
        "--no-yasa",
        "--workspace",
        ws,
    )
    assert "goal: unauth-rce (goal-unauth-rce)" in init_out
    assert "goal funnel [unauth-rce" in init_out
    assert "3 units · 3 retained · 0 excluded" in init_out

    rd = _run_dir(ws)
    assert sorted(p.name for p in (rd / "skills").iterdir()) == ["goal-unauth-rce"]
    assert (rd / "goal_funnel.json").is_file()
    cfg = load_config(rd / "corvus.yaml")
    assert cfg.goal.id == "unauth-rce"
    assert cfg.goal.entry_exposure == "unauthenticated_or_bypass"

    # 2. `corvus recon --adapter mock` executes Phase 1–4 (including `auth_recon`) and prints funnel
    recon_out = _cli("recon", "--adapter", "mock", "--no-fetch-deps", "-w", ws)
    assert "goal phase4: goal=unauth-rce · auth_recon=yes" in recon_out
    assert "goal funnel [unauth-rce" in recon_out

    # 3. `corvus plan` & `corvus status` both display the Goal Chain Funnel
    plan_out = _cli("plan", "-w", ws)
    assert "goal-unauth-rce@1.0.0" in plan_out
    assert "goal funnel [unauth-rce" in plan_out

    status_before = _cli("status", "-w", ws)
    assert "goal-unauth-rce" in status_before
    assert "goal funnel [unauth-rce" in status_before

    # 4. `corvus run --adapter mock --no-challenge` -> `corvus challenge --adapter mock`
    run_out = _cli("run", "--adapter", "mock", "--no-challenge", "-w", ws)
    assert "run finished" in run_out and "units_complete=3" in run_out

    ch_out = _cli("challenge", "--adapter", "mock", "-w", ws)
    assert "challenge finished: enqueued=3, succeeded=3, failed=0" in ch_out

    # 5. `corvus review` queue & confirmation -> creates effective Finding F-001
    review_queue_out = _cli("review", "-w", ws)
    with BlackboardStore(rd / "run.db") as store:
        hyps = store.list_hypotheses()
        assert len(hyps) == 3
    for h in hyps:
        assert h.id in review_queue_out

    confirm_out = _cli(
        "review",
        hyps[0].id,
        "--confirm",
        "--reason",
        "verified unauthenticated reachability and unsanitized command execution sink",
        "--actor",
        "sec-lead",
        "-w",
        ws,
    )
    assert "→ confirmed (review r0001)" in confirm_out

    # 6. `corvus report` (Markdown + JSON) & `corvus export-html`
    md_cmd_out = _cli("report", "-w", ws)
    json_cmd_out = _cli("report", "--format", "json", "-w", ws)
    html_cmd_out = _cli("export-html", "-w", ws)

    assert "report-r0001.md" in md_cmd_out
    assert "report-r0001.json" in json_cmd_out
    assert "graph-r0001.html" in html_cmd_out

    md_text = (rd / "reports" / "report-r0001.md").read_text(encoding="utf-8")
    json_data = json.loads((rd / "reports" / "report-r0001.json").read_text(encoding="utf-8"))
    html_text = (rd / "reports" / "graph-r0001.html").read_text(encoding="utf-8")

    # Verify all 8 fixed SECTION_TITLES remain intact + goal funnel & auth_recon cost row exist
    for idx, title in enumerate(SECTION_TITLES, 1):
        assert f"## {idx}. {title}" in md_text, title
    assert "目标链路收敛漏斗" in md_text
    assert "F-001" in md_text
    assert "auth_recon" in {r["role"] for r in json_data["cost"]["rows"]}
    assert json_data["batch"]["goal_funnel"]["goal_id"] == "unauth-rce"

    # Verify exported single-file HTML CSP, offline integrity, auth_recon timeline mapping, and 4-column ViewModel
    assert "Content-Security-Policy" in html_text and "default-src 'none'" in html_text
    urls = set(re.findall(r"(?:https?:)?//[A-Za-z0-9.-]+\.[a-z]{2,}[^\s\"')]*", html_text))
    assert urls <= {"http://www.w3.org/2000/svg"}, urls
    view = _extract_html_view(html_text)
    assert view["skills"][0]["id"] == "goal-unauth-rce"
    assert "目标驱动双向会师" in view["skills"][0]["mode_label"]
    agent_roles = {a["role"]: a for a in view["agents"]}
    assert "auth_recon" in agent_roles
    assert "鉴权面" in agent_roles["auth_recon"]["title"]


def test_report_and_workbench_render_direct_bypass_and_pruned_badges_and_4col_bypass_path(tmp_path: Path) -> None:
    """Verify report & 4-column HTML path graph when `direct_unauth`, `bypass_join`, and `excluded_authenticated_entry` coexist."""
    repo = _write_goal_demo_repo(tmp_path / "repo_rich")
    ws = tmp_path / "ws_rich"
    _cli(
        "init",
        repo,
        "--goal",
        "unauth-rce",
        "--goal-exposure",
        "unauthenticated_or_bypass",
        "--goal-impact",
        "cmd-injection,expression-injection",
        "--maven-mode",
        "disabled",
        "--no-yasa",
        "--workspace",
        ws,
    )
    rd = _run_dir(ws)
    src_root = rd / "src"
    cfg = load_config(rd / "corvus.yaml")
    goal = resolve_goal(cfg, available_skills=SKILLS)
    assert goal is not None

    with BlackboardStore(rd / "run.db") as store:
        frozen_goal = load_skills(store, rd.name)[goal.skill_id]
        impact_specs = {sid: SKILLS[sid] for sid in goal.impact_skills}

        # Verify real quotes in snapshot for SecurityConfig & PrefixAuthFilter
        sec_lines = (src_root / "src/main/java/com/acme/security/SecurityConfig.java").read_text(encoding="utf-8").splitlines()
        flt_lines = (src_root / "src/main/java/com/acme/security/PrefixAuthFilter.java").read_text(encoding="utf-8").splitlines()
        ev_open = verify_evidence(
            src_root,
            store,
            rd.name,
            EvidenceInput(
                key="e_open",
                kind=m.EvidenceKind.code,
                path="src/main/java/com/acme/security/SecurityConfig.java",
                start_line=7,
                end_line=7,
                quote=sec_lines[6],
            ),
        )
        ev_admin = verify_evidence(
            src_root,
            store,
            rd.name,
            EvidenceInput(
                key="e_admin",
                kind=m.EvidenceKind.code,
                path="src/main/java/com/acme/security/SecurityConfig.java",
                start_line=8,
                end_line=8,
                quote=sec_lines[7],
            ),
        )
        ev_flt = verify_evidence(
            src_root,
            store,
            rd.name,
            EvidenceInput(
                key="e_flt",
                kind=m.EvidenceKind.code,
                path="src/main/java/com/acme/security/PrefixAuthFilter.java",
                start_line=7,
                end_line=7,
                quote=flt_lines[6],
            ),
        )
        assert isinstance(ev_open, VerifiedEvidence)
        assert isinstance(ev_admin, VerifiedEvidence)
        assert isinstance(ev_flt, VerifiedEvidence)
        store.insert_evidence(ev_open.to_evidence_record("EV-open", producer="auth_recon"))
        store.insert_evidence(ev_admin.to_evidence_record("EV-admin", producer="auth_recon"))
        store.insert_evidence(ev_flt.to_evidence_record("EV-flt", producer="auth_recon"))

        persist_auth_surface_facts(
            store,
            goal.skill_id,
            routing_semantics=RoutingSemantics(
                framework="spring-mvc",
                spring_boot_version="3.2.4",
                matcher_type="PathPatternParser",
                rejects_semicolon=True,
                suffix_pattern_enabled=False,
                trailing_slash_match_enabled=False,
            ),
            bypass_primitives=[
                AuthBypassPrimitive(
                    id="BP-V1",
                    mechanism="prefix_permit",
                    control_symbol_or_path="java:com.acme.security.PrefixAuthFilter#isWhitelisted",
                    applies_to_patterns=["/api/v1"],
                    summary="PrefixAuthFilter startsWith('/api/v1') allows /api/v1/admin/**.",
                    evidence=["k_flt"],
                )
            ],
            entry_verdicts=[
                EntryAuthVerdict(
                    entry_symbol="java:com.acme.web.PublicDiagController#ping(java.lang.String)",
                    route_pattern="/api/public/ping",
                    http_methods=["POST"],
                    auth_status="public",
                    evidence=["k_open"],
                ),
                EntryAuthVerdict(
                    entry_symbol="java:com.acme.web.BypassEvalController#eval(java.lang.String)",
                    route_pattern="/api/v1/admin/eval",
                    http_methods=["POST"],
                    auth_status="authenticated",
                    evidence=["k_flt"],
                ),
                EntryAuthVerdict(
                    entry_symbol="java:com.acme.web.StrictAdminController#maint(java.lang.String)",
                    route_pattern="/api/admin/maint",
                    http_methods=["POST"],
                    auth_status="authenticated",
                    evidence=["k_admin"],
                ),
            ],
            verified_ev_map={"k_open": "EV-open", "k_admin": "EV-admin", "k_flt": "EV-flt"},
        )
        compose_goal_chain_units(
            store, rd.name, goal, frozen_goal, impact_specs, src_root=src_root, run_dir=rd
        )

    # Run Analyze + Challenge on the 2 retained units (`direct_unauth` + `bypass_join`; `StrictAdminController` pruned!)
    _cli("run", "--adapter", "mock", "-w", ws)

    with BlackboardStore(rd / "run.db") as store:
        hyps = store.list_hypotheses()
        assert len(hyps) == 2
        for h in hyps:
            submit_review(store, rd.name, h.id, "confirmed", "end-to-end goal chain verified", "auditor")

        md_report = render_markdown_report(store, rd.name, src_root, run_dir=rd)
        json_report = render_json_report(store, rd.name, src_root, run_dir=rd)
        plain_md = md_report.replace("\\", "")
        assert "[直达未授权]" in plain_md
        assert "[鉴权绕过拼接]" in plain_md
        assert "[强鉴权排除]" in plain_md
        assert json_report["batch"]["goal_funnel"]["retained_direct_units"] == 1
        assert json_report["batch"]["goal_funnel"]["retained_bypass_units"] == 1
        assert json_report["batch"]["goal_funnel"]["pruned_authenticated_units"] == 1

        view = build_view_model(store, rd.name)
        bypass_case = next(u for u in view["units"] if u.get("chain_kind") == "bypass_join" and u.get("case_id"))
        assert bypass_case["chain_badge"] == "鉴权绕过拼接"
        assert "鉴权绕过拼接" in bypass_case["title"]
        assert "BP-V1" in bypass_case["reason"]

        # Verify 4-column path starts at Column 0 (`entry`: PrefixAuthFilter) -> Column 1 (`mapper`: BypassEvalController)
        # -> Column 2 (`statement`: CmdHelper) -> Column 3 (`table`: SpelExpressionParser#parseExpression)!
        first_edge_src, first_edge_dst, _ = bypass_case["path"][0]
        last_edge_dst = bypass_case["path"][-1][1]
        assert "PrefixAuthFilter" in first_edge_src
        assert view["symbols"][first_edge_src]["kind"] == "entry"
        assert "BypassEvalController" in first_edge_dst
        assert view["symbols"][first_edge_dst]["kind"] == "mapper"
        assert view["symbols"][last_edge_dst]["kind"] == "table"

        # Every referenced symbol in path graph exists in view["symbols"]
        referenced = set()
        for u in view["units"]:
            referenced.add(u["entry_symbol"])
            for a, b, _ in u.get("path", []):
                referenced |= {a, b}
            if "control" in u:
                referenced.add(u["control"]["at"])
        assert referenced <= set(view["symbols"])

        html_out = export_graph_html(store, rd.name, rd / "reports" / "graph-rich.html")
        assert html_out.is_file()


def test_without_goal_flag_sample_baseline_and_eval_gates_unchanged(tmp_path: Path) -> None:
    ws = tmp_path / "ws_sample"
    init_out = _cli(
        "init",
        SAMPLE,
        "--skills",
        "tenant-idor",
        "--skills",
        "cmd-injection",
        "--skills",
        "deserialization",
        "--no-yasa",
        "--workspace",
        ws,
    )
    assert "19 units · 10 retained · 9 excluded" in init_out
    assert "goal funnel" not in init_out

    rd = _run_dir(ws)
    assert not (rd / "goal_funnel.json").exists()
    assert "goal funnel" not in _cli("plan", "-w", ws)
    assert "goal funnel" not in _cli("status", "-w", ws)

    eval_out = _cli("eval", "all", "--adapter", "mock")
    assert "预筛召回率 | 100.0%" in eval_out
    assert "全部门禁达标" in eval_out
