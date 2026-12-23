"""End-to-end offline integration tests for Goal-Driven Chain Mode scheduling & dual-ring blind challenge (G04)."""

from __future__ import annotations

from pathlib import Path
from textwrap import dedent
from typing import Any

from corvus import models as m
from corvus.agents.base import AgentRequest
from corvus.agents.mock_adapter import MockAgentAdapter
from corvus.agents.prompts import build_challenge_prompt
from corvus.challenge import (
    GOAL_DUAL_RING_CHALLENGE_GUIDE,
    build_effective_challenge_prompt,
    make_challenge_handler,
    run_challenge_for_hypothesis,
)
from corvus.config import default_config
from corvus.goal_composer import compose_goal_chain_units, load_goal_funnel
from corvus.goals import apply_goal_choice, materialize_goal_skill, resolve_goal
from corvus.indexer.query import build_index
from corvus.mcp_broker import ToolBroker
from corvus.prefilter import generate_and_prefilter_units
from corvus.scheduler import BlackboardScheduler
from corvus.skills import discover_skills, render_skill_lock
from corvus.snapshot import freeze_skills_snapshot, freeze_source_snapshot
from corvus.store import BlackboardStore
from corvus.tools import BuiltinIndexAdapter, RunContext

ROOT = Path(__file__).resolve().parents[1]
SKILLS = discover_skills(ROOT / "skills")


def _line_span(src_root: Path, rel_path: str, needle: str) -> dict[str, Any]:
    lines = (src_root / rel_path).read_text(encoding="utf-8").splitlines()
    line_no = next(idx for idx, line in enumerate(lines, 1) if needle in line)
    return {
        "path": rel_path,
        "start_line": line_no,
        "end_line": line_no,
        "quote": lines[line_no - 1],
    }


def _goal_mini_java_repo() -> dict[str, str]:
    """Mini Java repo with 5 entries testing true chains, Boot 3 false chain, strong auth, and hallucinated auth."""
    return {
        "pom.xml": """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>com.acme</groupId>
              <artifactId>goal-sched-demo</artifactId>
              <version>1.0.0</version>
              <parent>
                <groupId>org.springframework.boot</groupId>
                <artifactId>spring-boot-starter-parent</artifactId>
                <version>3.2.4</version>
              </parent>
              <dependencies>
                <dependency>
                  <groupId>org.springframework.boot</groupId>
                  <artifactId>spring-boot-starter-security</artifactId>
                  <version>3.2.4</version>
                </dependency>
              </dependencies>
            </project>
        """,
        "src/main/java/com/acme/security/SecurityConfig.java": """
            package com.acme.security;

            import org.springframework.security.web.SecurityFilterChain;

            public class SecurityConfig {
                public SecurityFilterChain securityFilterChain() {
                    String openDiag = "requestMatchers(/api/public/**).permitAll()";
                    String strictFirewall = "StrictHttpFirewall: setAllowSemicolon(false) rejects matrix semicolons";
                    String opsAuth = "requestMatchers(/api/ops/**).hasRole('OPS_ADMIN')";
                    String vaultAuth = "requestMatchers(/api/vault/**).hasAuthority('VAULT_ROOT')";
                    String shadowAuth = "requestMatchers(/api/shadow/**).authenticated()";
                    return null;
                }
            }
        """,
        "src/main/java/com/acme/security/LegacyPrefixFilter.java": """
            package com.acme.security;

            import jakarta.servlet.Filter;

            public abstract class LegacyPrefixFilter implements Filter {
                public boolean shouldSkipAuth(String requestUri) {
                    if (requestUri.startsWith("/api/v1")) {
                        return true;
                    }
                    return false;
                }
            }
        """,
        "src/main/java/com/acme/service/SinkExecutionHelper.java": """
            package com.acme.service;

            import java.io.IOException;
            import org.springframework.expression.spel.standard.SpelExpressionParser;

            public class SinkExecutionHelper {
                public Process execDiag(String hostInput) throws IOException {
                    return new ProcessBuilder("sh", "-c", hostInput).start();
                }

                public Object evalDynamicExpr(String exprInput) {
                    SpelExpressionParser parser = new SpelExpressionParser();
                    return parser.parseExpression(exprInput).getValue();
                }

                public Process runOpsScript(String scriptName) throws IOException {
                    return Runtime.getRuntime().exec(scriptName);
                }

                public Process runVaultArchive(String archiveName) throws IOException {
                    return Runtime.getRuntime().exec(archiveName);
                }

                public Process runShadowTask(String shadowCmd) throws IOException {
                    return Runtime.getRuntime().exec(shadowCmd);
                }
            }
        """,
        # ① Anonymous public command execution entry (true chain #1)
        "src/main/java/com/acme/web/PublicDiagController.java": """
            package com.acme.web;

            import java.io.IOException;
            import com.acme.service.SinkExecutionHelper;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/public")
            public class PublicDiagController {
                private final SinkExecutionHelper service = new SinkExecutionHelper();

                @PostMapping("/ping")
                public String ping(String target) throws IOException {
                    service.execDiag(target);
                    return "pong";
                }
            }
        """,
        # ② Filter-protected entry reachable via prefix bypass (true chain #2)
        "src/main/java/com/acme/web/LegacyExprController.java": """
            package com.acme.web;

            import com.acme.service.SinkExecutionHelper;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/v1/admin")
            public class LegacyExprController {
                private final SinkExecutionHelper service = new SinkExecutionHelper();

                @PostMapping("/eval")
                public Object eval(String expression) {
                    return service.evalDynamicExpr(expression);
                }
            }
        """,
        # ③ Filter-protected entry with ONLY Spring Boot 3 incompatible `.js` suffix bypass (false chain -> pruned!)
        "src/main/java/com/acme/web/StaticSuffixOpsController.java": """
            package com.acme.web;

            import java.io.IOException;
            import com.acme.service.SinkExecutionHelper;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/ops")
            public class StaticSuffixOpsController {
                private final SinkExecutionHelper service = new SinkExecutionHelper();

                @PostMapping("/script")
                public String runScript(String script) throws IOException {
                    service.runOpsScript(script);
                    return "ok";
                }
            }
        """,
        # ④ Strongly authenticated entry with zero bypass (pruned!)
        "src/main/java/com/acme/web/StrictVaultController.java": """
            package com.acme.web;

            import java.io.IOException;
            import com.acme.service.SinkExecutionHelper;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/vault")
            public class StrictVaultController {
                private final SinkExecutionHelper service = new SinkExecutionHelper();

                @PostMapping("/backup")
                public String backup(String archive) throws IOException {
                    service.runVaultArchive(archive);
                    return "archived";
                }
            }
        """,
        # ⑤ Entry with hallucinated auth evidence in auth_recon -> downgraded to unknown (not dropped!),
        #   then tentative semicolon-bypass hypothesis is refuted in Dual-Ring Challenge (Ring A)!
        "src/main/java/com/acme/web/ShadowInternalController.java": """
            package com.acme.web;

            import java.io.IOException;
            import com.acme.service.SinkExecutionHelper;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/shadow")
            public class ShadowInternalController {
                private final SinkExecutionHelper service = new SinkExecutionHelper();

                @PostMapping("/dispatch")
                public String dispatch(String cmd) throws IOException {
                    service.runShadowTask(cmd);
                    return "dispatched";
                }
            }
        """,
    }


def _setup_goal_run(tmp_path: Path, repo_files: dict[str, str]):
    raw_repo = tmp_path / "raw_repo"
    raw_repo.mkdir(parents=True, exist_ok=True)
    for rel, body in repo_files.items():
        path = raw_repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(dedent(body).lstrip("\n"), encoding="utf-8")

    run_dir = tmp_path / "run_001"
    src_root = run_dir / "src"
    skills_dir = run_dir / "skills"
    run_dir.mkdir(parents=True, exist_ok=True)

    cfg = default_config(repo=str(raw_repo))
    apply_goal_choice(cfg, goal_id="unauth-rce")
    cfg.concurrency["agents"] = 2

    goal = resolve_goal(cfg, available_skills=SKILLS)
    assert goal is not None
    goal_skill = materialize_goal_skill(goal, SKILLS, dst_skills_dir=skills_dir)
    impact_specs = {sid: SKILLS[sid] for sid in goal.impact_skills}

    manifest_sha, snap_files = freeze_source_snapshot(raw_repo, src_root)
    store = BlackboardStore(run_dir / "run.db")
    store.init_schema()
    store.create_project(m.Project(id="p_goal", repo_identity="acme/goal-demo", created_at="2026-12-23T00:00:00Z"))
    store.create_run(
        m.AuditRun(
            id="run_001",
            project_id="p_goal",
            commit_oid="cafebabe",
            manifest_sha256=manifest_sha,
            skills_lock=render_skill_lock([goal_skill]),
        )
    )
    store.upsert_files(snap_files)
    build_index(store, "run_001", src_root, run_dir=run_dir, enrich_yasa=False)
    compose_goal_chain_units(
        store,
        "run_001",
        goal,
        goal_skill,
        impact_specs,
        src_root=src_root,
        run_dir=run_dir,
    )

    broker = ToolBroker(RunContext(store, "run_001", src_root, run_dir), adapters=[BuiltinIndexAdapter()])
    return store, run_dir, src_root, cfg, goal, goal_skill, broker


def test_goal_recon_phase4_analyze_and_dual_ring_challenge_e2e(tmp_path: Path) -> None:
    store, run_dir, src_root, cfg, goal, goal_skill, broker = _setup_goal_run(
        tmp_path, _goal_mini_java_repo()
    )
    try:
        # Baseline after `init`: all 5 reachable sink candidates conservatively retained
        baseline_units = store.list_units(skill_id=goal_skill.id)
        assert len(baseline_units) == 5
        assert all(u.applicable and u.prefilter["chain_kind"] == "unverified_exposure" for u in baseline_units)

        sec_path = "src/main/java/com/acme/security/SecurityConfig.java"
        flt_path = "src/main/java/com/acme/security/LegacyPrefixFilter.java"
        svc_path = "src/main/java/com/acme/service/SinkExecutionHelper.java"
        pub_path = "src/main/java/com/acme/web/PublicDiagController.java"
        byp_path = "src/main/java/com/acme/web/LegacyExprController.java"
        shd_path = "src/main/java/com/acme/web/ShadowInternalController.java"

        # Script Phase 1 `recon` with cross-skill `active_references` (auth_skill + impact_skill + goal_skill!)
        recon_script = {
            "conventions": [],
            "active_references": {
                "auth-bypass-bfla": ["references/spring-shiro-jwt-bypass.md"],
                "jndi-jdbc-injection": ["references/jdbc-rce-drivers.md"],
                "goal-unauth-rce": ["references/fastjson-autotype.md"],
            },
            "extra_targets": [],
            "discovery_rules": {"frameworks": ["spring-boot", "spring-security"]},
            "missing_dependency_jars": [],
            "evidence": [],
        }

        # Script Phase 4 `auth_recon`
        auth_recon_script = {
            "routing_semantics": {
                "framework": "spring-mvc",
                "spring_boot_version": "3.2.4",
                "matcher_type": "PathPatternParser",
                "rejects_semicolon": True,
                "suffix_pattern_enabled": False,
                "trailing_slash_match_enabled": False,
                "evidence": ["ev_boot"],
            },
            "bypass_primitives": [
                {
                    "id": "BP-PREFIX",
                    "mechanism": "prefix_permit",
                    "control_symbol_or_path": "java:com.acme.security.LegacyPrefixFilter#shouldSkipAuth",
                    "applies_to_patterns": ["/api/v1"],
                    "allowed_http_methods": ["POST"],
                    "summary": "LegacyPrefixFilter uses startsWith('/api/v1'), permitting /api/v1/admin/** without auth.",
                    "confidence": "high",
                    "evidence": ["ev_prefix"],
                },
                {
                    "id": "BP-STATIC-JS",
                    "mechanism": "path_suffix",
                    "control_symbol_or_path": "java:com.acme.security.SecurityConfig#securityFilterChain",
                    "applies_to_patterns": ["/**/*.js"],
                    "requires_suffix_match": True,
                    "summary": "Static *.js suffix bypass candidate (incompatible with Spring Boot 3 PathPatternParser).",
                    "confidence": "low",
                    "evidence": ["ev_open"],
                },
            ],
            "entry_verdicts": [
                {
                    "entry_symbol": "java:com.acme.web.PublicDiagController#ping(java.lang.String)",
                    "route_pattern": "/api/public/ping",
                    "http_methods": ["POST"],
                    "auth_status": "public",
                    "reason": "Explicitly whitelisted by /api/public/** permitAll.",
                    "evidence": ["ev_open"],
                },
                {
                    "entry_symbol": "java:com.acme.web.LegacyExprController#eval(java.lang.String)",
                    "route_pattern": "/api/v1/admin/eval",
                    "http_methods": ["POST"],
                    "auth_status": "authenticated",
                    "enforcing_controls": ["LegacyPrefixFilter"],
                    "reason": "Behind LegacyPrefixFilter, but reachable via BP-PREFIX.",
                    "evidence": ["ev_prefix"],
                },
                {
                    "entry_symbol": "java:com.acme.web.StaticSuffixOpsController#runScript(java.lang.String)",
                    "route_pattern": "/api/ops/script",
                    "http_methods": ["POST"],
                    "auth_status": "authenticated",
                    "enforcing_controls": ["SecurityConfig"],
                    "reason": "Requires OPS_ADMIN role under /api/ops/**.",
                    "evidence": ["ev_ops"],
                },
                {
                    "entry_symbol": "java:com.acme.web.StrictVaultController#backup(java.lang.String)",
                    "route_pattern": "/api/vault/backup",
                    "http_methods": ["POST"],
                    "auth_status": "authenticated",
                    "enforcing_controls": ["SecurityConfig"],
                    "reason": "Requires VAULT_ROOT authority under /api/vault/**.",
                    "evidence": ["ev_vault"],
                },
                {
                    "entry_symbol": "java:com.acme.web.ShadowInternalController#dispatch(java.lang.String)",
                    "route_pattern": "/api/shadow/dispatch",
                    "http_methods": ["POST"],
                    "auth_status": "authenticated",
                    "enforcing_controls": ["ImaginaryRbacInterceptor"],
                    "reason": "Hallucinated auth verdict backed only by fabricated quote.",
                    "evidence": ["ev_hallucinated"],
                },
            ],
            "notes": ["Phase 4 auth_recon audit complete."],
            "evidence": [
                {"key": "ev_boot", "kind": "config", **_line_span(src_root, "pom.xml", "<version>3.2.4</version>")},
                {"key": "ev_open", "kind": "code", **_line_span(src_root, sec_path, "permitAll()")},
                {"key": "ev_ops", "kind": "code", **_line_span(src_root, sec_path, "OPS_ADMIN")},
                {"key": "ev_vault", "kind": "code", **_line_span(src_root, sec_path, "VAULT_ROOT")},
                {"key": "ev_prefix", "kind": "code", **_line_span(src_root, flt_path, 'startsWith("/api/v1")')},
                {
                    "key": "ev_hallucinated",
                    "kind": "code",
                    "path": sec_path,
                    "start_line": 1,
                    "end_line": 2,
                    "quote": "@PreAuthorize(\"THIS_QUOTE_DOES_NOT_EXIST_IN_SNAPSHOT\")",
                },
            ],
        }

        analyze_prompts_by_entry: dict[str, str] = {}

        def _analyze_responder(req: AgentRequest) -> dict[str, Any]:
            with BlackboardStore(run_dir / "run.db") as th_store:
                unit = th_store.get_unit(req.context["unit_id"])
            entry_sym = unit.prefilter["entry_symbol"]
            analyze_prompts_by_entry[entry_sym] = req.user
            sf_ids = list(unit.prefilter.get("shared_fact_ids") or [])

            if "PublicDiagController#ping" in entry_sym:
                return {
                    "steps": {
                        "prove_unauth_or_bypass": {
                            "answer": "SecurityConfig permits /api/public/** without authentication.",
                            "evidence": ["e_sec"],
                            "shared_facts": sf_ids[:1],
                        },
                        "verify_route_compatibility": {
                            "answer": "Direct POST /api/public/ping matches @RequestMapping + @PostMapping.",
                            "evidence": ["e_entry"],
                        },
                        "trace_taint_to_sink": {
                            "answer": "target parameter flows directly to SinkExecutionHelper#execDiag.",
                            "evidence": ["e_entry", "e_sink"],
                        },
                        "check_sanitization": {
                            "answer": "No whitelist or shell sanitization before ProcessBuilder.",
                            "evidence": ["e_sink"],
                        },
                        "locate_impact_sink": {
                            "answer": "ProcessBuilder(\"sh\", \"-c\", hostInput).start() executes shell command.",
                            "evidence": ["e_sink"],
                        },
                    },
                    "conclusion": "has_hypothesis",
                    "evidence": [
                        {
                            "key": "e_sec",
                            "kind": "code",
                            "observation": "PRIVATE_ANALYST_NOTE_DO_NOT_LEAK_PUBLIC",
                            **_line_span(src_root, sec_path, "permitAll()"),
                        },
                        {"key": "e_entry", "kind": "code", **_line_span(src_root, pub_path, "service.execDiag(target)")},
                        {"key": "e_sink", "kind": "code", **_line_span(src_root, svc_path, 'ProcessBuilder("sh", "-c", hostInput)')},
                    ],
                    "hypotheses": [
                        {
                            "chain": [
                                entry_sym,
                                "java:com.acme.service.SinkExecutionHelper#execDiag(java.lang.String)",
                                "java:java.lang.ProcessBuilder#start()",
                            ],
                            "sink": "java:java.lang.ProcessBuilder#start()",
                            "missing_control": "anonymous route authentication and command whitelist",
                            "claim": "POST /api/public/ping is anonymously accessible and passes target to ProcessBuilder sh -c.",
                            "stances": {"e_sec": "support", "e_entry": "support", "e_sink": "support"},
                            "confidence": "high",
                        }
                    ],
                }

            if "LegacyExprController#eval" in entry_sym:
                return {
                    "steps": {
                        "prove_unauth_or_bypass": {
                            "answer": "LegacyPrefixFilter skips auth when requestUri.startsWith('/api/v1').",
                            "evidence": ["e_flt"],
                            "shared_facts": sf_ids,
                        },
                        "verify_route_compatibility": {
                            "answer": "POST /api/v1/admin/eval satisfies startsWith('/api/v1') and routes directly to LegacyExprController#eval.",
                            "evidence": ["e_flt", "e_entry"],
                        },
                        "trace_taint_to_sink": {
                            "answer": "expression parameter flows into SinkExecutionHelper#evalDynamicExpr.",
                            "evidence": ["e_entry", "e_sink"],
                        },
                        "check_sanitization": {
                            "answer": "Standard SpelExpressionParser evaluates expression without SimpleEvaluationContext.",
                            "evidence": ["e_sink"],
                        },
                        "locate_impact_sink": {
                            "answer": "SpelExpressionParser#parseExpression evaluates untrusted expression.",
                            "evidence": ["e_sink"],
                        },
                    },
                    "conclusion": "has_hypothesis",
                    "evidence": [
                        {"key": "e_flt", "kind": "code", **_line_span(src_root, flt_path, 'startsWith("/api/v1")')},
                        {"key": "e_entry", "kind": "code", **_line_span(src_root, byp_path, "service.evalDynamicExpr(expression)")},
                        {"key": "e_sink", "kind": "code", **_line_span(src_root, svc_path, "parser.parseExpression(exprInput)")},
                    ],
                    "hypotheses": [
                        {
                            "chain": [
                                entry_sym,
                                "java:com.acme.service.SinkExecutionHelper#evalDynamicExpr(java.lang.String)",
                                "java:org.springframework.expression.spel.standard.SpelExpressionParser#parseExpression(java.lang.String)",
                            ],
                            "sink": "java:org.springframework.expression.spel.standard.SpelExpressionParser#parseExpression(java.lang.String)",
                            "missing_control": "exact prefix boundary in LegacyPrefixFilter and SimpleEvaluationContext",
                            "claim": "POST /api/v1/admin/eval bypasses LegacyPrefixFilter via /api/v1 prefix permit and reaches SpEL evaluation.",
                            "stances": {"e_flt": "support", "e_entry": "support", "e_sink": "support"},
                            "confidence": "high",
                        }
                    ],
                }

            # ⑤ ShadowInternalController (retained due to hallucination downgrade):
            # Analyst tentatively claims a semicolon matrix bypass -> Dual-Ring Challenge Ring A will refute it!
            return {
                "steps": {
                    "prove_unauth_or_bypass": {
                        "answer": "Tentatively assuming semicolon matrix path traversal reaches /api/shadow/dispatch.",
                        "evidence": ["e_entry"],
                    },
                    "verify_route_compatibility": {
                        "answer": "Controller maps POST /api/shadow/dispatch.",
                        "evidence": ["e_entry"],
                    },
                    "trace_taint_to_sink": {
                        "answer": "cmd parameter flows to runShadowTask.",
                        "evidence": ["e_entry", "e_sink"],
                    },
                    "check_sanitization": {
                        "answer": "No command argument validation in runShadowTask.",
                        "evidence": ["e_sink"],
                    },
                    "locate_impact_sink": {
                        "answer": "Runtime.getRuntime().exec(shadowCmd) invoked.",
                        "evidence": ["e_sink"],
                    },
                },
                "conclusion": "has_hypothesis",
                "evidence": [
                    {
                        "key": "e_entry",
                        "kind": "code",
                        "observation": "PRIVATE_ANALYST_NOTE_DO_NOT_LEAK_SHADOW",
                        **_line_span(src_root, shd_path, "service.runShadowTask(cmd)"),
                    },
                    {"key": "e_sink", "kind": "code", **_line_span(src_root, svc_path, "Runtime.getRuntime().exec(shadowCmd)")},
                ],
                "hypotheses": [
                    {
                        "chain": [
                            entry_sym,
                            "java:com.acme.service.SinkExecutionHelper#runShadowTask(java.lang.String)",
                            "java:java.lang.Runtime#exec(java.lang.String)",
                        ],
                        "sink": "java:java.lang.Runtime#exec(java.lang.String)",
                        "missing_control": "semicolon path normalization check",
                        "claim": "POST /api/shadow/dispatch might be reached via semicolon matrix URI bypass to execute Runtime.exec.",
                        "stances": {"e_entry": "support", "e_sink": "support"},
                        "confidence": "low",
                    }
                ],
            }

        challenge_prompts_by_hyp: dict[str, str] = {}

        def _challenge_responder(req: AgentRequest) -> dict[str, Any]:
            hyp_id = req.context["target_id"]
            challenge_prompts_by_hyp[hyp_id] = req.user
            with BlackboardStore(run_dir / "run.db") as th_store:
                hyp = th_store.get_hypothesis(hyp_id)
                with ToolBroker(
                    RunContext(th_store, "run_001", src_root, run_dir),
                    adapters=[BuiltinIndexAdapter()],
                ) as th_broker:
                    inv = th_broker.invoke("q.filters", {}, attempt_token=req.attempt_token)
            assert inv.policy_decision == "allow" and inv.tool_call_id

            if "/api/shadow/dispatch" in hyp.claim:
                # Ring A counter-proof: StrictHttpFirewall rejects semicolons AND /api/shadow/** requires authentication!
                return {
                    "verdict": "refuted",
                    "counter_claim": "Ring A counter-proof: SecurityConfig enforces authenticated() on /api/shadow/** and StrictHttpFirewall rejects semicolons.",
                    "evidence": [
                        {"key": "c_fw", "kind": "code", **_line_span(src_root, sec_path, "StrictHttpFirewall")},
                        {"key": "c_shd", "kind": "code", **_line_span(src_root, sec_path, "/api/shadow/**")},
                    ],
                    "searched": [inv.tool_call_id],
                }

            return {
                "verdict": "not_found",
                "counter_claim": "Independently checked Ring A (auth & Boot 3 routing) and Ring B (sanitization); both rings hold.",
                "evidence": [],
                "searched": [inv.tool_call_id],
            }

        mock = MockAgentAdapter({
            "recon": [recon_script],
            "auth_recon": [auth_recon_script],
            "analyze": [_analyze_responder, _analyze_responder, _analyze_responder],
            "challenge": [_challenge_responder, _challenge_responder, _challenge_responder],
        })

        sched = BlackboardScheduler(
            store,
            run_dir,
            cfg,
            [goal_skill],
            {"default": mock},
            broker,
            challenge_handler=make_challenge_handler(src_root, config=cfg),
        )

        # ---- Step 1: Execute Recon Phase 1–4
        sched.run_recon(audit_coverage=True)
        recon_summary = sched.last_recon_summary
        assert recon_summary is not None
        assert recon_summary.goal_id == "unauth-rce"
        assert recon_summary.auth_recon_executed is True
        assert recon_summary.units_after == 5
        assert recon_summary.retained_after == 3  # ① direct_unauth + ② bypass_join + ⑤ unknown_exposure
        assert recon_summary.goal_funnel["retained_direct_units"] == 1
        assert recon_summary.goal_funnel["retained_bypass_units"] == 1
        assert recon_summary.goal_funnel["retained_unknown_units"] == 1
        assert recon_summary.goal_funnel["pruned_authenticated_units"] == 2  # ③ suffix false chain + ④ vault
        assert recon_summary.goal_funnel["pruned_route_incompatible_joins"] >= 1
        assert load_goal_funnel(run_dir) == recon_summary.goal_funnel

        # Verify cross-skill `active_references` were normalized onto `goal-unauth-rce`!
        active_refs = sched._active_refs_for_skill(store, goal_skill)
        assert set(active_refs) == {
            "references/auth-bypass-bfla--spring-shiro-jwt-bypass.md",
            "references/jndi-jdbc-injection--jdbc-rce-drivers.md",
            "references/deserialization--fastjson-autotype.md",
        }

        # Verify Phase 4 convergence statuses on all 5 units
        units_by_entry = {u.prefilter["entry_symbol"]: u for u in store.list_units(skill_id=goal_skill.id)}
        u_pub = next(u for k, u in units_by_entry.items() if "PublicDiagController#ping" in k)
        u_byp = next(u for k, u in units_by_entry.items() if "LegacyExprController#eval" in k)
        u_ops = next(u for k, u in units_by_entry.items() if "StaticSuffixOpsController#runScript" in k)
        u_vlt = next(u for k, u in units_by_entry.items() if "StrictVaultController#backup" in k)
        u_shd = next(u for k, u in units_by_entry.items() if "ShadowInternalController#dispatch" in k)

        assert u_pub.applicable is True and u_pub.prefilter["chain_kind"] == "direct_unauth"
        assert u_byp.applicable is True and u_byp.prefilter["chain_kind"] == "bypass_join"
        assert u_ops.applicable is False and u_ops.reason == "excluded_authenticated_entry"
        assert u_vlt.applicable is False and u_vlt.reason == "excluded_authenticated_entry"
        # Hallucinated auth evidence was rejected by SHA-256 check -> downgraded to unknown, NOT pruned!
        assert u_shd.applicable is True and u_shd.prefilter["chain_kind"] == "unknown_exposure"

        # ---- Step 2: Execute Analyze + automatic Dual-Ring Blind Challenge via `sched.run()`
        run_summary = sched.run(accept_plan=True)
        assert run_summary.tasks_failed == 0
        assert run_summary.units_complete == 3

        # Verify `Analyze` prompts received cross-skill references + `auth.routing_semantics` & matched SharedFacts!
        byp_prompt_text = analyze_prompts_by_entry[u_byp.prefilter["entry_symbol"]]
        assert "references/auth-bypass-bfla--spring-shiro-jwt-bypass.md" in byp_prompt_text
        assert "references/deserialization--fastjson-autotype.md" in byp_prompt_text
        assert '"auth.routing_semantics"' in byp_prompt_text
        assert '"BP-PREFIX"' in byp_prompt_text
        # Sibling entry's private verdict should NOT pollute LegacyExprController's Analyze prompt
        assert "StrictVaultController#backup" not in byp_prompt_text

        # ---- Step 3: Verify Dual-Ring Blind Challenge isolation & verdicts
        hyps = store.list_hypotheses()
        assert len(hyps) == 3
        hyp_pub = next(h for h in hyps if h.unit_id == u_pub.id)
        hyp_byp = next(h for h in hyps if h.unit_id == u_byp.id)
        hyp_shd = next(h for h in hyps if h.unit_id == u_shd.id)

        ch_pub = store.list_challenges(target_id=hyp_pub.id)[-1]
        ch_byp = store.list_challenges(target_id=hyp_byp.id)[-1]
        ch_shd = store.list_challenges(target_id=hyp_shd.id)[-1]

        assert ch_pub.verdict == m.ChallengeVerdict.not_found
        assert ch_byp.verdict == m.ChallengeVerdict.not_found
        assert ch_shd.verdict == m.ChallengeVerdict.refuted
        assert hyp_pub.score > 0.75
        assert hyp_byp.score > 0.75
        assert hyp_shd.score < hyp_pub.score

        # Verify dual-ring blind challenge directive was injected AND strict blind isolation held!
        for hid, ch_user in challenge_prompts_by_hyp.items():
            assert "复合目标链路双环独立反证核查要求" in ch_user
            assert "环 A（入口鉴权覆盖与路由可达性反证）" in ch_user
            assert "环 B（跨层参数净化与汇聚点阻断反证）" in ch_user
            assert "PRIVATE_ANALYST_NOTE_DO_NOT_LEAK" not in ch_user
            assert "prove_unauth_or_bypass" not in ch_user
    finally:
        broker.close()
        store.close()


def test_non_goal_mode_recon_and_challenge_zero_intrusion(tmp_path: Path) -> None:
    raw_repo = tmp_path / "plain_repo"
    raw_repo.mkdir()
    (raw_repo / "src" / "main" / "java" / "demo").mkdir(parents=True)
    (raw_repo / "src" / "main" / "java" / "demo" / "CmdApp.java").write_text(
        dedent(
            """
            package demo;
            import java.io.IOException;
            public class CmdApp {
                // @entry
                public void run(String arg) throws IOException {
                    Runtime.getRuntime().exec(arg);
                }
            }
            """
        ).lstrip("\n"),
        encoding="utf-8",
    )

    run_dir = tmp_path / "run_plain"
    src_root = run_dir / "src"
    skills_dir = run_dir / "skills"
    run_dir.mkdir()
    cmd_spec = SKILLS["cmd-injection"]
    freeze_skills_snapshot([cmd_spec], skills_dir)
    manifest_sha, snap_files = freeze_source_snapshot(raw_repo, src_root)

    store = BlackboardStore(run_dir / "run.db")
    store.init_schema()
    store.create_project(m.Project(id="p_plain", repo_identity="demo/plain", created_at="2026-12-23T00:00:00Z"))
    store.create_run(
        m.AuditRun(
            id="run_plain",
            project_id="p_plain",
            commit_oid="111111",
            manifest_sha256=manifest_sha,
            skills_lock=render_skill_lock([cmd_spec]),
        )
    )
    store.upsert_files(snap_files)
    build_index(store, "run_plain", src_root, run_dir=run_dir, enrich_yasa=False)
    generate_and_prefilter_units(store, "run_plain", [cmd_spec], src_root=src_root)

    cfg = default_config(repo=str(raw_repo), skills=["cmd-injection"])
    broker = ToolBroker(RunContext(store, "run_plain", src_root, run_dir), adapters=[BuiltinIndexAdapter()])
    try:
        mock = MockAgentAdapter()
        sched = BlackboardScheduler(store, run_dir, cfg, [cmd_spec], {"default": mock}, broker)
        sched.run_recon(audit_coverage=True)

        assert [c.role for c in mock.calls] == ["recon"]
        assert sched.last_recon_summary is not None
        assert sched.last_recon_summary.goal_id is None
        assert sched.last_recon_summary.auth_recon_executed is False
        assert sched.last_recon_summary.goal_funnel == {}
        assert load_goal_funnel(run_dir) is None

        # Non-goal challenge prompt remains 100% byte-for-byte identical to `build_challenge_prompt`
        hyp = m.HypothesisRecord(
            id="H-plain",
            unit_id=store.list_units()[0].id,
            path_key="pk",
            root_key="rk",
            claim="CmdApp#run passes arg to Runtime.exec",
            score=0.8,
            status=m.HypStatus.pending_challenge,
        )
        base_p = build_challenge_prompt(cmd_spec, [], hyp, [])
        eff_p = build_effective_challenge_prompt(cmd_spec, [], hyp, [], unit_skill_id=cmd_spec.id)
        assert eff_p == base_p
        assert GOAL_DUAL_RING_CHALLENGE_GUIDE not in eff_p.user
    finally:
        broker.close()
        store.close()


def test_goal_challenge_ring_b_sanitization_refutation_and_unverified_refusal_downgrade(tmp_path: Path) -> None:
    repo = {
        "src/main/java/com/acme/web/SafeDiagController.java": """
            package com.acme.web;

            import java.io.IOException;
            import java.util.Set;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/public")
            public class SafeDiagController {
                private static final Set<String> ALLOWED_TARGETS = Set.of("10.0.0.1", "10.0.0.2");

                @PostMapping("/check")
                public void check(String target) throws IOException {
                    if (!ALLOWED_TARGETS.contains(target)) {
                        throw new IllegalArgumentException("disallowed host");
                    }
                    Runtime.getRuntime().exec(target);
                }
            }
        """,
    }
    store, run_dir, src_root, cfg, goal, goal_skill, broker = _setup_goal_run(tmp_path, repo)
    try:
        unit = store.list_units(skill_id=goal_skill.id)[0]
        hyp = m.HypothesisRecord(
            id="H-ringb",
            unit_id=unit.id,
            path_key="pk-b",
            root_key="rk-b",
            claim="POST /api/public/check executes Runtime.exec with target.",
            missing_control="target whitelist",
            agent_confidence=0.9,
            score=0.80,
            status=m.HypStatus.pending_challenge,
        )
        store.upsert_hypothesis(hyp)

        # 1) Fabricated counter-evidence must NOT refute the hypothesis (downgraded to undetermined)
        unbacked_mock = MockAgentAdapter({
            "challenge": [
                {
                    "verdict": "refuted",
                    "counter_claim": "Claiming whitelist without real quote",
                    "evidence": [
                        {
                            "key": "c_fake",
                            "kind": "code",
                            "path": "src/main/java/com/acme/web/SafeDiagController.java",
                            "start_line": 1,
                            "end_line": 2,
                            "quote": "FABRICATED_SANITIZER_LINE",
                        }
                    ],
                    "searched": [],
                }
            ]
        })
        res_downgraded = run_challenge_for_hypothesis(
            store, "run_001", hyp.id, goal_skill, [], unbacked_mock, broker, src_root=src_root, config=cfg
        )
        assert res_downgraded.downgraded_from_refuted is True
        assert res_downgraded.challenge.verdict == m.ChallengeVerdict.undetermined

        # 2) Real Ring B SHA-256 whitelist counter-evidence refutes the hypothesis cleanly
        ring_b_mock = MockAgentAdapter({
            "challenge": [
                {
                    "verdict": "refuted",
                    "counter_claim": "Ring B counter-proof: ALLOWED_TARGETS strict exact-match whitelist blocks arbitrary input.",
                    "evidence": [
                        {
                            "key": "c_wl",
                            "kind": "code",
                            **_line_span(
                                src_root,
                                "src/main/java/com/acme/web/SafeDiagController.java",
                                "ALLOWED_TARGETS.contains(target)",
                            ),
                        }
                    ],
                    "searched": [],
                }
            ]
        })
        res_refuted = run_challenge_for_hypothesis(
            store, "run_001", hyp.id, goal_skill, [], ring_b_mock, broker, src_root=src_root, config=cfg
        )
        assert res_refuted.downgraded_from_refuted is False
        assert res_refuted.challenge.verdict == m.ChallengeVerdict.refuted
        assert res_refuted.new_score < res_refuted.previous_score
    finally:
        broker.close()
        store.close()
