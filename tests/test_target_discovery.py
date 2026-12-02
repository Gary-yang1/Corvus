"""Tests for the 3-stage Source/Sink Discovery Architecture.

Covers:
1. Full 3-stage Recon closed loop (Phase 1 rules -> Phase 2 re-index -> Phase 3 coverage audit)
   plus hallucination rejection and preservation of completed AuditUnits.
2. Deterministic `validate_discovery_rules` guardrails (stdlib/wildcard/hallucination/skill/caps).
3. High-precision weak-match fallback (`owner == ""`) & 5 new Java entry frameworks.
4. `SKILL.md` `fallback_patterns` scanning with comment/import skipping, AST dedup, and merging.
5. Manual target inclusion via `corvus.yaml` `targets.include` and `corvus targets list|add`.
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from corvus.agents import MockAgentAdapter
from corvus.cli import BUILTIN_SKILLS, app
from corvus.config import CorvusConfig, load_config
from corvus.discovery import (
    ControlRule,
    DiscoveryRules,
    EntryAnnotationRule,
    EntryBaseClassRule,
    MAX_EXTRA_SINKS,
    SinkRule,
    analyze_coverage_anomalies,
    load_discovery_rules,
    validate_discovery_rules,
)
from corvus.indexer.query import build_index, q_entries, q_filters, q_sinks
from corvus.mcp_broker import ToolBroker, default_adapters
from corvus.models import AuditRun, Project, UnitConclusion, UnitStatus
from corvus.prefilter import generate_and_prefilter_units
from corvus.scheduler import BlackboardScheduler
from corvus.skills import discover_skills
from corvus.snapshot import freeze_source_snapshot
from corvus.store import BlackboardStore
from corvus.tools import RunContext

runner = CliRunner()


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _setup_run(
    tmp_path: Path,
    files: dict[str, str],
    skill_ids: list[str],
) -> tuple[Path, Path, BlackboardStore, dict]:
    repo = tmp_path / "repo"
    _write_files(repo, files)
    run_dir = tmp_path / "run_001"
    run_dir.mkdir(parents=True)
    src_root = run_dir / "src"
    manifest, file_records = freeze_source_snapshot(repo, src_root)
    skills = discover_skills(BUILTIN_SKILLS, enabled=skill_ids)

    store = BlackboardStore(run_dir / "run.db")
    store.init_schema()
    store.create_project(Project(id="P-test", repo_identity=str(repo), created_at="2026-01-01T00:00:00Z"))
    store.create_run(AuditRun(
        id="run_001",
        project_id="P-test",
        manifest_sha256=manifest,
        skills_lock={sid: {"version": s.version, "skill_path": str(s.skill_path)} for sid, s in skills.items()},
    ))
    store.upsert_files(file_records)
    build_index(store, "run_001", src_root)
    generate_and_prefilter_units(store, "run_001", list(skills.values()), src_root=src_root)
    return run_dir, src_root, store, skills


# ---------------------------------------------------------------- 1. 3-stage Recon closed loop


def test_recon_three_stage_closed_loop_and_preserves_completed_units(tmp_path: Path) -> None:
    files = {
        "pom.xml": """\
<project>
  <dependencies>
    <dependency>
      <groupId>mysql</groupId>
      <artifactId>mysql-connector-java</artifactId>
      <version>8.0.28</version>
    </dependency>
    <dependency>
      <groupId>com.vendor</groupId>
      <artifactId>mini-expr</artifactId>
      <version>1.0.0</version>
    </dependency>
  </dependencies>
</project>
""",
        "src/main/java/com/acme/framework/CustomRoute.java": """\
package com.acme.framework;
public @interface CustomRoute {
    String value() default "";
}
""",
        "src/main/java/com/vendor/MiniExpr.java": """\
package com.vendor;
public class MiniExpr {
    public static Object evalRule(String expr) {
        return expr;
    }
}
""",
        "src/main/java/com/acme/web/RuleController.java": """\
package com.acme.web;
import com.acme.framework.CustomRoute;
import com.vendor.MiniExpr;
public class RuleController {
    @CustomRoute("/api/rule/eval")
    public Object eval(String expr) {
        return MiniExpr.evalRule(expr);
    }
}
""",
        "src/main/java/com/acme/web/BaselineController.java": """\
package com.acme.web;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.GetMapping;
@RestController
public class BaselineController {
    @GetMapping("/ping")
    public void ping(String host) throws Exception {
        Runtime.getRuntime().exec(host);
    }
}
""",
        "src/main/java/com/acme/db/CustomDbUtil.java": """\
package com.acme.db;
public class CustomDbUtil {
    public static Object rawConnect(String endpoint) {
        return endpoint;
    }
}
""",
        "src/main/java/com/acme/web/LeakController.java": """\
package com.acme.web;
import com.acme.db.CustomDbUtil;
public class LeakController {
    public Object testConn(String endpoint) {
        return CustomDbUtil.rawConnect(endpoint);
    }
}
""",
    }
    run_dir, src_root, store, skills = _setup_run(
        tmp_path,
        files,
        ["expression-injection", "jndi-jdbc-injection", "cmd-injection"],
    )
    try:
        # Baseline before Recon: @CustomRoute and MiniExpr#evalRule are NOT indexed yet.
        assert not any("RuleController#eval" in e.symbol_id for e in q_entries(store))
        assert not store.list_units(skill_id="expression-injection")
        assert not store.list_units(skill_id="jndi-jdbc-injection")

        cmd_units = store.list_units(skill_id="cmd-injection")
        assert len(cmd_units) == 1
        completed_uid = cmd_units[0].id
        store.update_unit_state(
            completed_uid,
            UnitStatus.complete,
            conclusion=UnitConclusion.verified_safe,
            reason="already audited before recon",
        )

        # Script Phase 1 (recon) and Phase 3 (recon_audit)
        captured_audit_prompts: list[str] = []
        mock = MockAgentAdapter()
        mock.add("recon", {
            "conventions": [],
            "active_references": {},
            "discovery_rules": {
                "frameworks": ["CustomRoute", "MiniExpr"],
                "entry_annotations": [
                    {"annotation": "CustomRoute", "kind": "web", "reason": "custom routing annotation"},
                ],
                "extra_sinks": [
                    {
                        "owner": "com.vendor.MiniExpr",
                        "method": "evalRule",
                        "skill_id": "expression-injection",
                        "category": "script_eval",
                        "reason": "custom expression evaluator",
                    },
                    # Deliberately noisy rule that guardrail MUST reject
                    {
                        "owner": "java.lang.String",
                        "method": "get",
                        "skill_id": "expression-injection",
                        "reason": "forbidden stdlib noise",
                    },
                ],
            },
            "extra_targets": [],
            "evidence": [],
        })

        def _audit_handler(req):
            captured_audit_prompts.append(req.user)
            return {
                "extra_targets": [
                    {
                        "symbol": "com.acme.web.LeakController#testConn",
                        "kind": "entry",
                        "reason": "unannotated controller entry",
                    },
                    {
                        "symbol": "com.acme.db.CustomDbUtil#rawConnect",
                        "kind": "sink",
                        "skill_id": "jndi-jdbc-injection",
                        "reason": "custom raw jdbc wrapper",
                    },
                    {
                        "symbol": "com.acme.ghost.NonExistent#hallucinated",
                        "kind": "sink",
                        "skill_id": "jndi-jdbc-injection",
                        "reason": "hallucinated target must be ignored",
                    },
                ],
                "extra_rules": {},
                "coverage_notes": ["Recovered LeakController and CustomDbUtil#rawConnect"],
                "evidence": [],
            }

        mock.add("recon_audit", _audit_handler)

        cfg = CorvusConfig()
        broker = ToolBroker(
            RunContext(store, "run_001", src_root, run_dir),
            adapters=default_adapters(cfg, store=store),
        )
        sched = BlackboardScheduler(
            store, run_dir, cfg, skills, {"default": mock}, broker, run_id="run_001",
        )
        sched.run_recon(audit_coverage=True)

        # Verify discovery_rules.json persisted with only validated rules
        rules_file = run_dir / "discovery_rules.json"
        assert rules_file.is_file()
        persisted = load_discovery_rules(run_dir)
        assert [a.annotation for a in persisted.entry_annotations] == ["CustomRoute"]
        assert [(s.owner, s.method) for s in persisted.extra_sinks] == [("com.vendor.MiniExpr", "evalRule")]

        # Verify Phase 2 re-indexed @CustomRoute + MiniExpr#evalRule and created expression-injection unit
        rule_entries = [e for e in q_entries(store) if "RuleController#eval" in e.symbol_id]
        assert len(rule_entries) == 1
        assert rule_entries[0].source == "recon_rule"

        mini_sinks = [s for s in q_sinks(store) if "MiniExpr#evalRule" in s.symbol_id]
        assert len(mini_sinks) == 1
        assert mini_sinks[0].source == "recon_rule"
        assert mini_sinks[0].skill_id == "expression-injection"

        expr_units = store.list_units(skill_id="expression-injection")
        assert len(expr_units) == 1
        assert expr_units[0].applicable is True
        assert expr_units[0].status == UnitStatus.pending
        assert expr_units[0].prefilter["verdict"] == "reach"
        assert expr_units[0].prefilter.get("discovery_source") == "recon_rule"
        assert any("RuleController#eval" in node for node in expr_units[0].prefilter["chain"])

        # Verify Phase 3 received accurate coverage anomaly report
        assert len(captured_audit_prompts) == 1
        report_prompt = captured_audit_prompts[0]
        assert "jndi-jdbc-injection" in report_prompt
        assert "mysql-connector-java" in report_prompt
        assert "LeakController.java" in report_prompt
        assert "java.lang.String#get" in report_prompt

        # Verify Phase 3 targets persisted (hallucination filtered out) & unit created
        all_targets = store.list_targets()
        assert any(t.source == "recon_audit" and "LeakController#testConn" in t.symbol_id for t in all_targets)
        assert any(t.source == "recon_audit" and "CustomDbUtil#rawConnect" in t.symbol_id for t in all_targets)
        assert not any("NonExistent" in t.symbol_id for t in all_targets)

        jndi_units = store.list_units(skill_id="jndi-jdbc-injection")
        assert len(jndi_units) == 1
        assert jndi_units[0].applicable is True
        assert jndi_units[0].status == UnitStatus.pending
        assert jndi_units[0].prefilter["verdict"] == "reach"
        assert jndi_units[0].prefilter.get("discovery_source") == "recon_audit"
        assert any("LeakController#testConn" in node for node in jndi_units[0].prefilter["chain"])

        # Verify completed baseline unit was NOT reset
        after_cmd = store.get_unit(completed_uid)
        assert after_cmd.status == UnitStatus.complete
        assert after_cmd.conclusion == UnitConclusion.verified_safe

        # Verify summary accounting
        summary = sched.last_recon_summary
        assert summary is not None
        assert summary.reindexed is True
        assert summary.audit_executed is True
        assert len(summary.rejected_rules) == 1
        assert any("NonExistent" in r for r in summary.rejected_extra_targets)
        assert summary.retained_after > summary.retained_before
    finally:
        store.close()


def test_recon_no_audit_skips_phase3(tmp_path: Path) -> None:
    files = {
        "src/main/java/com/acme/web/UnannotatedController.java": """\
package com.acme.web;
public class UnannotatedController {
    public String hello() { return "hi"; }
}
""",
    }
    run_dir, src_root, store, skills = _setup_run(tmp_path, files, ["cmd-injection"])
    try:
        mock = MockAgentAdapter()
        mock.add("recon", {"conventions": [], "discovery_rules": {}, "evidence": []})
        mock.add("recon_audit", {"extra_targets": [], "extra_rules": {}, "evidence": []})

        cfg = CorvusConfig()
        broker = ToolBroker(
            RunContext(store, "run_001", src_root, run_dir),
            adapters=default_adapters(cfg, store=store),
        )
        sched = BlackboardScheduler(
            store, run_dir, cfg, skills, {"default": mock}, broker, run_id="run_001",
        )
        sched.run_recon(audit_coverage=False)
        assert sched.last_recon_summary is not None
        assert sched.last_recon_summary.audit_executed is False
        assert len(mock.calls) == 1
        assert mock.calls[0].role == "recon"
    finally:
        store.close()


# ---------------------------------------------------------------- 2. Guardrail validation


def test_validate_discovery_rules_guardrails(tmp_path: Path) -> None:
    files = {
        "src/main/java/com/acme/MyEndpoint.java": """\
package com.acme;
public @interface MyEndpoint {}
""",
        "src/main/java/com/acme/BaseHandler.java": """\
package com.acme;
public abstract class BaseHandler {
    public abstract void handle();
}
""",
        "src/main/java/com/acme/ExprHelper.java": """\
package com.acme;
public class ExprHelper {
    public static Object exec(String s) { return s; }
    public static Object get(String s) { return s; }
}
""",
        "src/main/java/com/acme/SecurityGuard.java": """\
package com.acme;
public class SecurityGuard {}
""",
        "src/main/java/com/acme/AppEndpoint.java": """\
package com.acme;
public class AppEndpoint extends BaseHandler {
    @MyEndpoint
    public void handle() {
        ExprHelper.exec("x");
    }
}
""",
    }
    run_dir, src_root, store, skills = _setup_run(
        tmp_path, files, ["expression-injection", "cmd-injection"],
    )
    try:
        # Build 45 valid-looking sink candidates to verify MAX_EXTRA_SINKS cap as well
        many_sinks = [
            SinkRule(owner="com.acme.ExprHelper", method=f"execVariant{i}", skill_id="expression-injection")
            for i in range(MAX_EXTRA_SINKS + 5)
        ]
        raw = DiscoveryRules(
            frameworks=["MyFramework"],
            entry_annotations=[
                EntryAnnotationRule(annotation="@MyEndpoint", kind="web"),
                EntryAnnotationRule(annotation="Override", kind="web"),        # forbidden
                EntryAnnotationRule(annotation="*Route", kind="web"),          # wildcard
                EntryAnnotationRule(annotation="GhostAnn", kind="web"),        # nonexistent
            ],
            entry_base_classes=[
                EntryBaseClassRule(base_class="com.acme.BaseHandler", methods=["handle"], kind="rpc"),
                EntryBaseClassRule(base_class="java.lang.Object", methods=["toString"]),   # forbidden
                EntryBaseClassRule(base_class="com.fake.MissingBase", methods=["run"]),    # nonexistent
            ],
            extra_sinks=[
                SinkRule(owner="com.acme.ExprHelper", method="exec", skill_id="expression-injection"),  # valid
                SinkRule(owner="com.acme.ExprHelper", method="get", skill_id="expression-injection"),   # valid explicit FQCN
                SinkRule(owner="ExprHelper", method="get", skill_id="expression-injection"),            # rejected: short name + generic method
                SinkRule(owner="java.lang.String", method="get", skill_id="expression-injection"),      # rejected: stdlib
                SinkRule(owner="java.util.HashMap", method="get", skill_id="expression-injection"),     # rejected: java.util.*
                SinkRule(owner="com.acme.ExprHelper", method="toString", skill_id="expression-injection"),  # rejected: Object method
                SinkRule(owner="com.acme.*", method="exec", skill_id="expression-injection"),           # rejected: wildcard
                SinkRule(owner="com.acme.ExprHelper", method="*", skill_id="expression-injection"),     # rejected: wildcard
                SinkRule(owner="com.ghost.FakeSink", method="eval", skill_id="expression-injection"),   # rejected: nonexistent
                SinkRule(owner="com.acme.ExprHelper", method="exec", skill_id="not-enabled-skill"),     # rejected: unknown skill
                *many_sinks,
            ],
            extra_controls=[
                ControlRule(type_name="com.acme.SecurityGuard", category="custom_auth"),
                ControlRule(type_name="com.fake.GhostGuard", category="custom_auth"),
                ControlRule(type_name="java.lang.Object", category="custom_auth"),
            ],
            fallback_keywords={
                "expression-injection": [r"\bExprHelper\s*\.\s*exec\(", ".*", "[bad-regex"],
                "unknown-skill": [r"\bFoo\b"],
            },
        )
        clean, rejected = validate_discovery_rules(raw, store, skills, src_root=src_root)

        assert [a.annotation for a in clean.entry_annotations] == ["MyEndpoint"]
        assert [b.base_class for b in clean.entry_base_classes] == ["com.acme.BaseHandler"]
        assert [c.type_name for c in clean.extra_controls] == ["com.acme.SecurityGuard"]
        assert clean.fallback_keywords == {"expression-injection": [r"\bExprHelper\s*\.\s*exec\("]}
        assert len(clean.extra_sinks) == MAX_EXTRA_SINKS
        assert any(s.owner == "com.acme.ExprHelper" and s.method == "exec" for s in clean.extra_sinks)
        assert any(s.owner == "com.acme.ExprHelper" and s.method == "get" for s in clean.extra_sinks)
        assert not any("java.lang.String" in s.owner for s in clean.extra_sinks)
        assert not any(s.method == "toString" for s in clean.extra_sinks)

        joined = "\n".join(rejected)
        assert "Override" in joined
        assert "GhostAnn" in joined
        assert "java.lang.Object" in joined
        assert "java.lang.String#get" in joined
        assert "toString" in joined
        assert "not-enabled-skill" in joined
        assert "exceeds limit" in joined
        assert "invalid regex" in joined
    finally:
        store.close()


# ---------------------------------------------------------------- 3. Weak-match fallback + new entry frameworks


def test_weak_match_fallback_and_new_java_entry_frameworks(tmp_path: Path) -> None:
    files = {
        "src/main/java/com/acme/WeakCalls.java": """\
package com.acme;
import com.alibaba.fastjson.JSON;
import java.util.Map;
public class WeakCalls {
    public Object dynamicSpel(String expr) {
        var parser = UnknownFactory.createParser();
        return parser.parseExpression(expr);
    }
    public Object constWeakSpel() {
        return UnknownFactory.createParser().parseExpression("1 + 1");
    }
    public Object dynamicSql(String sql) {
        return UnknownDb.open().executeQuery(sql);
    }
    public Object importGatedFastjson(String body) {
        return UnknownJsonHolder.get().parseObject(body);
    }
    public Object safeNoise(Map<String, Object> map, String key) {
        Object a = map.get(key);
        Object b = UnknownHelper.parse(key);
        return a != null ? a : b;
    }
}
""",
        "src/main/java/com/acme/NoFastjsonImport.java": """\
package com.acme;
public class NoFastjsonImport {
    public Object customParseObject(String raw) {
        return UnknownMapper.get().parseObject(raw);
    }
    public Object customEvalWithoutImport(String raw) {
        return UnknownCustom.get().eval(raw);
    }
}
""",
        "src/main/java/com/acme/entries/ChatSocket.java": """\
package com.acme.entries;
import javax.websocket.OnMessage;
public class ChatSocket {
    @OnMessage
    public void onMessage(String msg) {}
}
""",
        "src/main/java/com/acme/entries/NettyServerHandler.java": """\
package com.acme.entries;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;
public class NettyServerHandler extends SimpleChannelInboundHandler<String> {
    @Override
    protected void channelRead0(ChannelHandlerContext ctx, String msg) {}
}
""",
        "src/main/java/com/acme/entries/OrderGraphqlController.java": """\
package com.acme.entries;
import org.springframework.graphql.data.method.annotation.MutationMapping;
import org.springframework.graphql.data.method.annotation.QueryMapping;
public class OrderGraphqlController {
    @QueryMapping
    public String orderById(String id) { return id; }
    @MutationMapping
    public String deleteOrder(String id) { return id; }
}
""",
        "src/main/java/com/acme/entries/LegacyServlet.java": """\
package com.acme.entries;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
public class LegacyServlet extends HttpServlet {
    @Override
    protected void doDelete(HttpServletRequest req, HttpServletResponse resp) {}
    @Override
    protected void doPut(HttpServletRequest req, HttpServletResponse resp) {}
}
""",
        "src/main/java/com/acme/entries/LegacyStrutsAction.java": """\
package com.acme.entries;
import com.opensymphony.xwork2.ActionSupport;
public class LegacyStrutsAction extends ActionSupport {
    @Override
    public String execute() { return "success"; }
}
""",
    }
    run_dir, src_root, store, skills = _setup_run(
        tmp_path,
        files,
        ["expression-injection", "sql-injection", "deserialization"],
    )
    try:
        sinks = q_sinks(store)

        # Weak matches captured with weak_match=True and all_args_constant=False
        spel_sinks = [s for s in sinks if "ExpressionParser#parseExpression" in s.path_or_pattern]
        assert len(spel_sinks) == 2
        assert all(s.weak_match is True for s in spel_sinks)
        assert all(s.all_args_constant is False for s in spel_sinks)

        # Even constWeakSpel MUST NOT be constant-pruned because weak_match=True
        expr_units = store.list_units(skill_id="expression-injection")
        assert len(expr_units) == 2
        assert all(u.applicable is True and u.status == UnitStatus.pending for u in expr_units)
        assert all(u.prefilter.get("weak_match") is True for u in expr_units)

        sql_sinks = [s for s in sinks if "Statement#executeQuery" in s.path_or_pattern]
        assert len(sql_sinks) == 1
        assert sql_sinks[0].weak_match is True

        fastjson_sinks = [s for s in sinks if "fastjson.JSON#parseObject" in s.path_or_pattern]
        assert len(fastjson_sinks) == 1
        assert "WeakCalls#importGatedFastjson" in (fastjson_sinks[0].caller_symbol or "")
        assert fastjson_sinks[0].weak_match is True

        # No false positives for map.get / helper.parse / unimported parseObject / unimported eval
        assert not any("WeakCalls#safeNoise" in (s.caller_symbol or "") for s in sinks)
        assert not any("NoFastjsonImport" in (s.caller_symbol or "") for s in sinks)

        # Verify all 5 new Java entry frameworks
        entries_by_sym = {e.symbol_id: e for e in q_entries(store)}
        assert entries_by_sym["java:com.acme.entries.ChatSocket#onMessage(java.lang.String)"].protocol_or_category == "websocket"
        assert entries_by_sym["java:com.acme.entries.NettyServerHandler#channelRead0(io.netty.channel.ChannelHandlerContext,java.lang.String)"].protocol_or_category == "netty"
        assert entries_by_sym["java:com.acme.entries.OrderGraphqlController#orderById(java.lang.String)"].protocol_or_category == "graphql"
        assert entries_by_sym["java:com.acme.entries.OrderGraphqlController#deleteOrder(java.lang.String)"].protocol_or_category == "graphql"
        assert entries_by_sym["java:com.acme.entries.LegacyServlet#doDelete(javax.servlet.http.HttpServletRequest,javax.servlet.http.HttpServletResponse)"].protocol_or_category == "servlet"
        assert entries_by_sym["java:com.acme.entries.LegacyServlet#doPut(javax.servlet.http.HttpServletRequest,javax.servlet.http.HttpServletResponse)"].protocol_or_category == "servlet"
        assert entries_by_sym["java:com.acme.entries.LegacyStrutsAction#execute()"].protocol_or_category == "web"
    finally:
        store.close()


# ---------------------------------------------------------------- 4. fallback_patterns scanning


def test_fallback_patterns_scan_dedup_merge_and_comment_skipping(tmp_path: Path) -> None:
    files = {
        "src/main/java/com/acme/AviatorService.java": """\
package com.acme;
import com.googlecode.aviator.AviatorEvaluator;
import org.springframework.expression.spel.standard.SpelExpressionParser;
public class AviatorService {
    public Object commentOnly(String expr) {
        // AviatorEvaluator.execute(expr);
        /*
         * AviatorEvaluator.compile(expr);
         */
        return expr;
    }

    public Object runDynamicRule(String expr) {
        Object compiled = AviatorEvaluator.compile(expr);
        return AviatorEvaluator.execute(expr);
    }

    public Object alreadyAstCovered(String expr) {
        SpelExpressionParser p = new SpelExpressionParser();
        p.parseExpression(expr);
        return AviatorEvaluator.execute(expr);
    }
}
""",
        "src/main/java/com/acme/JdbcBuilderService.java": """\
package com.acme;
public class JdbcBuilderService {
    public String commentedJdbc(String host) {
        // String url = "jdbc:mysql://" + host + "/db";
        return host;
    }

    public String buildUrl(String host, String db) {
        return "jdbc:mysql://" + host + ":3306/" + db;
    }
}
""",
    }
    run_dir, src_root, store, skills = _setup_run(
        tmp_path,
        files,
        ["expression-injection", "jndi-jdbc-injection"],
    )
    try:
        expr_units = store.list_units(skill_id="expression-injection")
        # 1 AST unit for alreadyAstCovered + 1 merged fallback unit for runDynamicRule (commentOnly skipped, alreadyAstCovered deduped)
        fb_expr = [u for u in expr_units if u.prefilter.get("verdict") == "fallback_match"]
        ast_expr = [u for u in expr_units if u.prefilter.get("verdict") != "fallback_match"]
        assert len(ast_expr) == 1
        assert "alreadyAstCovered" in ast_expr[0].prefilter["sink_caller"]
        assert len(fb_expr) == 1
        assert "runDynamicRule" in fb_expr[0].prefilter["sink_caller"]
        assert fb_expr[0].prefilter["priority"] == 1
        assert fb_expr[0].prefilter["discovery_source"] == "fallback"
        assert len(fb_expr[0].prefilter["matched_lines"]) == 2

        fb_targets = [t for t in store.list_targets("sink") if t.source == "fallback"]
        assert any("runDynamicRule" in t.symbol_id for t in fb_targets)
        assert not any("commentOnly" in t.symbol_id for t in fb_targets)
        assert not any("alreadyAstCovered" in t.symbol_id for t in fb_targets)

        jndi_units = store.list_units(skill_id="jndi-jdbc-injection")
        assert len(jndi_units) == 1
        assert jndi_units[0].prefilter["verdict"] == "fallback_match"
        assert jndi_units[0].prefilter["priority"] == 1
        assert "buildUrl" in jndi_units[0].prefilter["sink_caller"]
        assert not any("commentedJdbc" in u.prefilter.get("sink_caller", "") for u in jndi_units)
    finally:
        store.close()


# ---------------------------------------------------------------- 5. Manual targets (corvus.yaml + CLI)


def test_manual_targets_via_config_and_cli(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write_files(repo, {
        "src/main/java/com/acme/CustomShell.java": """\
package com.acme;
public class CustomShell {
    public String dangerOne(String cmd) { return cmd; }
    public String dangerTwo(String cmd) { return cmd; }
}
""",
        "corvus.yaml": """\
targets:
  include:
    - symbol: com.acme.CustomShell#dangerOne
      kind: sink
      skill: cmd-injection
      reason: custom native wrapper
""",
    })
    ws = tmp_path / ".corvus-ws"

    res_init = runner.invoke(app, ["init", str(repo), "--skills", "cmd-injection", "-w", str(ws)])
    assert res_init.exit_code == 0, res_init.output

    run_dir = ws / "run_001"
    with BlackboardStore(run_dir / "run.db") as store:
        units_after_init = store.list_units(skill_id="cmd-injection")
        assert len(units_after_init) == 1
        assert units_after_init[0].applicable is True
        assert units_after_init[0].prefilter.get("discovery_source") == "user"
        assert "dangerOne" in units_after_init[0].prefilter["sink_symbol"]

    # List user targets via CLI
    res_list = runner.invoke(app, ["targets", "list", "--source", "user", "-w", str(ws)])
    assert res_list.exit_code == 0, res_list.output
    assert "dangerOne" in res_list.output

    # Add second target via CLI
    res_add = runner.invoke(app, [
        "targets", "add", "com.acme.CustomShell#dangerTwo",
        "--kind", "sink",
        "--skill", "cmd-injection",
        "--reason", "added via cli",
        "-w", str(ws),
    ])
    assert res_add.exit_code == 0, res_add.output
    assert "1 new unit(s) generated" in res_add.output

    # Persisted into corvus.yaml and run.db
    saved_cfg = load_config(run_dir / "corvus.yaml")
    assert len(saved_cfg.targets.include) == 2
    assert any(
        isinstance(item, dict) and "dangerTwo" in str(item.get("symbol", ""))
        for item in saved_cfg.targets.include
    )

    with BlackboardStore(run_dir / "run.db") as store:
        units_after_add = store.list_units(skill_id="cmd-injection")
        assert len(units_after_add) == 2
        assert any("dangerTwo" in u.prefilter["sink_symbol"] for u in units_after_add)

    # Nonexistent symbol fails cleanly
    res_bad = runner.invoke(app, [
        "targets", "add", "com.acme.NoSuchClass#missing",
        "--kind", "sink", "--skill", "cmd-injection", "-w", str(ws),
    ])
    assert res_bad.exit_code != 0

    # `corvus recon --no-audit --adapter mock` runs cleanly and prints discovery summary + elapsed time
    res_recon = runner.invoke(app, ["recon", "--adapter", "mock", "--no-audit", "-w", str(ws)])
    assert res_recon.exit_code == 0, res_recon.output
    assert "discovery:" in res_recon.output
    assert "phase3_audit=no" in res_recon.output
    assert "recon (" in res_recon.output

    # Verify run_recon invokes on_progress across phases and forwards on_stream to AgentRequest
    cb_run_dir, _, cb_store, cb_skills = _setup_run(
        tmp_path / "cb_check",
        {"src/main/java/com/acme/Mini.java": "package com.acme;\npublic class Mini { public void ping() {} }\n"},
        ["cmd-injection"],
    )
    try:
        seen_progress: list[str] = []
        seen_stream: list[str] = []
        mock = MockAgentAdapter()

        def _recon_cb(req):
            if req.on_status is not None:
                req.on_status("streaming sample line")
            return {"conventions": [], "discovery_rules": {}, "evidence": []}

        mock.add("recon", _recon_cb)
        cfg = CorvusConfig()
        broker = ToolBroker(
            RunContext(cb_store, "run_001", cb_run_dir / "src", cb_run_dir),
            adapters=default_adapters(cfg, store=cb_store),
        )
        sched = BlackboardScheduler(cb_store, cb_run_dir, cfg, cb_skills, {"default": mock}, broker, run_id="run_001")
        sched.run_recon(audit_coverage=False, on_progress=seen_progress.append, on_stream=seen_stream.append)
        assert any("Phase 1/3" in m for m in seen_progress)
        assert any("Phase 2/3" in m for m in seen_progress)
        assert seen_stream == ["streaming sample line"]
    finally:
        cb_store.close()


def test_extra_rules_base_class_and_controls_do_not_leak_globals(tmp_path: Path) -> None:
    files = {
        "src/main/java/com/acme/JFinalController.java": """\
package com.acme;
public abstract class JFinalController {}
""",
        "src/main/java/com/acme/UserAction.java": """\
package com.acme;
public class UserAction extends JFinalController {
    public void listUsers() {}
    private void helper() {}
}
""",
        "src/main/java/com/acme/CustomAuthInterceptor.java": """\
package com.acme;
public class CustomAuthInterceptor {}
""",
        "src/main/java/com/acme/AppAuthGuard.java": """\
package com.acme;
public class AppAuthGuard extends CustomAuthInterceptor {}
""",
    }
    run_dir, src_root, store, skills = _setup_run(tmp_path, files, ["auth-bypass-bfla"])
    try:
        # Baseline has neither entry nor control
        assert not q_entries(store)
        assert not q_filters(store)

        rules = DiscoveryRules(
            frameworks=["JFinal"],
            entry_base_classes=[
                EntryBaseClassRule(base_class="com.acme.JFinalController", methods=[], kind="web"),
            ],
            extra_controls=[
                ControlRule(type_name="com.acme.CustomAuthInterceptor", category="custom_auth"),
            ],
        )
        build_index(store, "run_001", src_root, extra_rules=rules)
        entries = q_entries(store)
        assert any("UserAction#listUsers()" in e.symbol_id and e.source == "recon_rule" for e in entries)
        assert not any("UserAction#helper()" in e.symbol_id for e in entries)

        controls = q_filters(store)
        assert any("AppAuthGuard" in c.symbol_id and c.source == "recon_rule" for c in controls)

        # Verify a second run without extra_rules is NOT polluted by module-level globals
        run2_dir, src2_root, store2, _ = _setup_run(tmp_path / "isolated", files, ["auth-bypass-bfla"])
        try:
            assert not q_entries(store2)
            assert not q_filters(store2)
        finally:
            store2.close()
    finally:
        store.close()
