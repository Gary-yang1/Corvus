"""Integration tests for Sink-first candidate extraction, bidirectional goal-chain composer, and route anti-false-chain gates (G03)."""

from __future__ import annotations

import ast
from pathlib import Path
from textwrap import dedent

import pytest

from corvus import models as m
from corvus.goal_composer import (
    GOAL_FUNNEL_FILENAME,
    check_bypass_route_compatibility,
    compose_goal_chain_units,
    extract_goal_candidate_chains,
    load_goal_funnel,
    persist_auth_surface_facts,
)
from corvus.goals import (
    AuthBypassPrimitive,
    EntryAuthVerdict,
    RoutingSemantics,
    build_goal_skill_spec,
    resolve_goal,
)
from corvus.indexer.query import build_index
from corvus.prefilter import compute_sink_skill_units, generate_and_prefilter_units, include_excluded_unit
from corvus.skills import discover_skills
from corvus.snapshot import freeze_source_snapshot
from corvus.store import BlackboardStore
from corvus.validator import (
    EvidenceInput,
    Rejection,
    VerifiedEvidence,
    build_relevance_context,
    verify_evidence,
)

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DIR = ROOT / "examples" / "sample"
SKILLS = discover_skills(ROOT / "skills")


def _init_run_store(tmp_path: Path, repo_files: dict[str, str] | None = None) -> tuple[BlackboardStore, Path, Path]:
    run_dir = tmp_path / "run_001"
    src_root = run_dir / "src"
    run_dir.mkdir(parents=True, exist_ok=True)
    db = BlackboardStore(run_dir / "run.db")
    db.init_schema()
    db.create_project(m.Project(id="proj_goal", repo_identity="demo/goal-app", created_at="2026-12-23T00:00:00Z"))
    db.create_run(m.AuditRun(id="run_001", project_id="proj_goal", commit_oid="deadbeef"))

    if repo_files is not None:
        raw_repo = tmp_path / "raw_repo"
        raw_repo.mkdir(parents=True, exist_ok=True)
        for rel, content in repo_files.items():
            target = raw_repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(dedent(content).lstrip("\n"), encoding="utf-8")
        manifest_sha, snap_files = freeze_source_snapshot(raw_repo, src_root)
        db.upsert_files(snap_files)
        db.update_run_manifest("run_001", manifest_sha)
        build_index(db, "run_001", src_root, run_dir=run_dir, enrich_yasa=False)

    return db, run_dir, src_root


def _verify_and_store_quote(
    store: BlackboardStore,
    src_root: Path,
    ev_id: str,
    rel_path: str,
    needle: str,
    *,
    kind: m.EvidenceKind = m.EvidenceKind.code,
) -> m.EvidenceRecord:
    lines = (src_root / rel_path).read_text(encoding="utf-8").splitlines()
    line_no = next(idx for idx, line in enumerate(lines, 1) if needle in line)
    quote = lines[line_no - 1]
    res = verify_evidence(
        src_root,
        store,
        "run_001",
        EvidenceInput(key=ev_id, kind=kind, path=rel_path, start_line=line_no, end_line=line_no, quote=quote),
    )
    assert isinstance(res, VerifiedEvidence), f"expected VerifiedEvidence for {rel_path}:{line_no}, got {res}"
    rec = m.EvidenceRecord(
        id=ev_id,
        kind=kind,
        path=res.path,
        start_line=res.start_line,
        end_line=res.end_line,
        sha256=res.sha256,
        quote=res.quote,
        status="verified",
        producer="auth_recon",
    )
    store.insert_evidence(rec)
    return rec


def _mini_rce_repo() -> dict[str, str]:
    return {
        "pom.xml": """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>com.acme</groupId>
              <artifactId>goal-demo</artifactId>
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

            public class SecurityConfig {
                public void configureHttp() {
                    // Explicit public route for /api/diag/**; /api/ops/** requires ROLE_ADMIN
                    String publicRule = "/api/diag/** -> permitAll";
                    String adminRule = "/api/ops/** -> hasRole('ADMIN')";
                }
            }
        """,
        "src/main/java/com/acme/security/CustomPrefixGate.java": """
            package com.acme.security;

            public class CustomPrefixGate {
                public boolean allowRequest(String requestUri) {
                    if (requestUri.startsWith("/api/legacy")) {
                        return true;
                    }
                    return false;
                }
            }
        """,
        "src/main/java/com/acme/service/ExecHelper.java": """
            package com.acme.service;

            import java.io.IOException;
            import org.springframework.expression.spel.standard.SpelExpressionParser;

            public class ExecHelper {
                public Process runPing(String targetHost) throws IOException {
                    return Runtime.getRuntime().exec(targetHost);
                }

                public Object evalRule(String ruleText) {
                    SpelExpressionParser parser = new SpelExpressionParser();
                    return parser.parseExpression(ruleText).getValue();
                }

                public Process runMaint(String taskName) throws IOException {
                    return new ProcessBuilder("sh", "-c", taskName).start();
                }

                public Process runBannerConstant() throws IOException {
                    return Runtime.getRuntime().exec("uname -a");
                }
            }
        """,
        "src/main/java/com/acme/web/PublicDiagController.java": """
            package com.acme.web;

            import java.io.IOException;
            import com.acme.service.ExecHelper;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/diag")
            public class PublicDiagController {
                private final ExecHelper helper = new ExecHelper();

                @PostMapping("/ping")
                public String ping(String host) throws IOException {
                    helper.runBannerConstant();
                    helper.runPing(host);
                    return "ok";
                }
            }
        """,
        "src/main/java/com/acme/web/LegacyReportController.java": """
            package com.acme.web;

            import com.acme.service.ExecHelper;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/legacy/admin")
            public class LegacyReportController {
                private final ExecHelper helper = new ExecHelper();

                @PostMapping("/compute")
                public Object compute(String expr) {
                    return helper.evalRule(expr);
                }
            }
        """,
        "src/main/java/com/acme/web/StrictOpsController.java": """
            package com.acme.web;

            import java.io.IOException;
            import com.acme.service.ExecHelper;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/ops")
            public class StrictOpsController {
                private final ExecHelper helper = new ExecHelper();

                @PostMapping("/maint")
                public String maint(String task) throws IOException {
                    helper.runMaint(task);
                    return "done";
                }
            }
        """,
        "src/main/java/com/acme/web/InternalSyncController.java": """
            package com.acme.web;

            import java.io.IOException;
            import com.acme.service.ExecHelper;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/internal")
            public class InternalSyncController {
                private final ExecHelper helper = new ExecHelper();

                @PostMapping("/sync")
                public String sync(String cmd) throws IOException {
                    helper.runPing(cmd);
                    return "synced";
                }
            }
        """,
        "src/main/java/com/acme/unrelated/MetricsHelper.java": """
            package com.acme.unrelated;

            public class MetricsHelper {
                public int currentCount() {
                    return 42;
                }
            }
        """,
    }


def test_goal_composer_has_zero_dependency_on_agents_schemas() -> None:
    composer_src = (ROOT / "src" / "corvus" / "goal_composer.py").read_text(encoding="utf-8")
    tree = ast.parse(composer_src)
    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module)
    assert not any("agents" in mod for mod in imported_modules), imported_modules


def test_compute_sink_skill_units_is_pure_and_preserves_sample_baseline(tmp_path: Path) -> None:
    db, run_dir, _ = _init_run_store(tmp_path)
    try:
        build_index(db, "run_001", SAMPLE_DIR, run_dir=run_dir, enrich_yasa=False)
        computed_cmd = compute_sink_skill_units(db, SKILLS["cmd-injection"], src_root=SAMPLE_DIR)
        assert len([u for u in computed_cmd if u.applicable]) == 3
        assert len([u for u in computed_cmd if not u.applicable]) == 1
        # Pure computation: must NOT write to `units` or `explore_events`
        assert db.list_units() == []
        assert db.list_explore_events("run_001") == []

        # Standard 3-skill baseline on examples/sample remains 19 units / 10 retained / 9 excluded
        three_skills = [SKILLS["tenant-idor"], SKILLS["cmd-injection"], SKILLS["deserialization"]]
        all_units = generate_and_prefilter_units(db, "run_001", three_skills, src_root=SAMPLE_DIR)
        retained = [u for u in db.list_units() if u.applicable and u.status != "not_applicable"]
        excluded = [u for u in db.list_units() if not u.applicable or u.status == "not_applicable"]
        assert (len(all_units), len(retained), len(excluded)) == (19, 10, 9)
    finally:
        db.close()


def test_check_bypass_route_compatibility_anti_false_chain_matrix() -> None:
    admin_post_entry = EntryAuthVerdict(
        entry_symbol="java:com.acme.web.StrictOpsController#maint(java.lang.String)",
        route_pattern="/api/ops/maint",
        http_methods=["POST"],
        auth_status="authenticated",
    )
    boot3_routing = RoutingSemantics(
        framework="spring-mvc",
        spring_boot_version="3.2.4",
        matcher_type="PathPatternParser",
        rejects_semicolon=True,
        suffix_pattern_enabled=False,
        trailing_slash_match_enabled=False,
    )

    # 1. Spring Boot 3 PathPatternParser + static .js suffix bypass -> blocked false chain
    suffix_bp = AuthBypassPrimitive(
        id="BP-SUFFIX",
        mechanism="path_suffix",
        control_symbol_or_path="java:com.acme.security.AuthFilter",
        applies_to_patterns=["/**/*.js"],
        requires_suffix_match=True,
        summary="Filter skips static *.js requests.",
    )
    assert check_bypass_route_compatibility(admin_post_entry, suffix_bp, boot3_routing) == (
        False,
        "suffix_pattern_disabled_in_router",
    )
    # Explicit AntPathMatcher with useSuffixPatternMatch=false -> also blocked
    boot26_no_suffix = RoutingSemantics(
        framework="spring-mvc",
        spring_boot_version="2.6.15",
        matcher_type="AntPathMatcher",
        suffix_pattern_enabled=False,
    )
    assert check_bypass_route_compatibility(admin_post_entry, suffix_bp, boot26_no_suffix) == (
        False,
        "suffix_pattern_disabled_in_router",
    )
    # Legacy Spring MVC AntPathMatcher with suffix_pattern_enabled=True -> compatible candidate
    legacy_suffix_on = RoutingSemantics(
        framework="spring-mvc",
        spring_boot_version="2.2.0",
        matcher_type="AntPathMatcher",
        suffix_pattern_enabled=True,
    )
    assert check_bypass_route_compatibility(admin_post_entry, suffix_bp, legacy_suffix_on) == (
        True,
        "compatible_or_needs_code_check",
    )

    # 2. StrictHttpFirewall rejects semicolon -> blocks semicolon_matrix bypass
    semi_bp = AuthBypassPrimitive(
        id="BP-SEMI",
        mechanism="semicolon_matrix",
        control_symbol_or_path="java:com.acme.security.ShiroConfig",
        applies_to_patterns=["/api/ops/**"],
        requires_semicolon=True,
        summary="Filter compares raw requestURI before semicolon stripping.",
    )
    assert check_bypass_route_compatibility(admin_post_entry, semi_bp, boot3_routing) == (
        False,
        "semicolon_rejected_by_firewall_or_container",
    )

    # 3. Spring Boot 3 trailing slash disabled -> blocks trailing_slash bypass
    slash_bp = AuthBypassPrimitive(
        id="BP-SLASH",
        mechanism="trailing_slash",
        control_symbol_or_path="java:com.acme.security.ExactPathFilter",
        applies_to_patterns=["/api/ops/maint/"],
        requires_trailing_slash_match=True,
        summary="Filter checks exact path without trailing slash.",
    )
    assert check_bypass_route_compatibility(admin_post_entry, slash_bp, boot3_routing) == (
        False,
        "trailing_slash_match_disabled",
    )
    boot2_slash_on = boot3_routing.model_copy(update={"trailing_slash_match_enabled": True})
    assert check_bypass_route_compatibility(admin_post_entry, slash_bp, boot2_slash_on) == (
        True,
        "compatible_or_needs_code_check",
    )

    # 4. HTTP method conflict (GET/OPTIONS bypass vs @PostMapping entry) -> blocked
    get_only_bp = AuthBypassPrimitive(
        id="BP-METHOD",
        mechanism="method_mismatch",
        control_symbol_or_path="java:com.acme.security.MethodFilter",
        applies_to_patterns=["/api/ops/**"],
        allowed_http_methods=["GET", "OPTIONS"],
        summary="Filter only inspects POST auth token on wrong branch or allows GET/OPTIONS.",
    )
    assert check_bypass_route_compatibility(admin_post_entry, get_only_bp, boot3_routing) == (
        False,
        "http_method_disjoint",
    )

    # 5. Disjoint URL pattern (/public/** vs /api/ops/maint) -> blocked
    public_only_bp = AuthBypassPrimitive(
        id="BP-DISJOINT",
        mechanism="prefix_permit",
        control_symbol_or_path="java:com.acme.security.SecurityConfig",
        applies_to_patterns=["/public/**", "/health/*"],
        summary="Only /public/** is whitelisted.",
    )
    assert check_bypass_route_compatibility(admin_post_entry, public_only_bp, boot3_routing) == (
        False,
        "route_pattern_disjoint",
    )


def test_init_baseline_and_bidirectional_convergence_with_cross_file_relevance(tmp_path: Path) -> None:
    db, run_dir, src_root = _init_run_store(tmp_path, _mini_rce_repo())
    try:
        goal = resolve_goal(override_goal="unauth-rce", available_skills=SKILLS)
        assert goal is not None
        goal_skill = build_goal_skill_spec(goal, SKILLS)
        impact_specs = {sid: SKILLS[sid] for sid in goal.impact_skills}

        # 1. Sink-first extraction drops constant `uname -a` sink and extracts 4 reachable chains + 4 entries
        cands, cand_entries = extract_goal_candidate_chains(db, "run_001", goal, impact_specs, src_root=src_root)
        assert len(cands) == 4
        assert len(cand_entries) == 4
        entries_by_route = {e["route_pattern"]: e for e in cand_entries}
        assert set(entries_by_route) == {
            "/api/diag/ping",
            "/api/legacy/admin/compute",
            "/api/ops/maint",
            "/api/internal/sync",
        }
        assert entries_by_route["/api/diag/ping"]["http_methods"] == ["POST"]
        assert entries_by_route["/api/legacy/admin/compute"]["impact_skills"] == ["expression-injection"]

        # 2. `corvus init` baseline (zero auth.* SharedFacts): conservatively retains all 4 reachable chains
        init_units, init_stats = compose_goal_chain_units(
            db, "run_001", goal, goal_skill, impact_specs, src_root=src_root, run_dir=run_dir
        )
        assert len(init_units) == 4
        assert all(u.applicable and u.status == m.UnitStatus.pending for u in init_units)
        assert all(u.prefilter["chain_kind"] == "unverified_exposure" for u in init_units)
        assert init_stats.total_sink_targets == 5  # 4 dynamic + 1 constant `runBannerConstant`
        assert init_stats.reachable_sink_candidates == 4
        assert init_stats.retained_unknown_units == 4
        assert (run_dir / GOAL_FUNNEL_FILENAME).is_file()
        assert load_goal_funnel(run_dir) == init_stats.to_dict()
        init_unit_ids = {u.prefilter["entry_symbol"]: u.id for u in init_units}

        # 3. Verify real code quotes in store (intentionally omitting evidence for InternalSyncController!)
        ev_sec = _verify_and_store_quote(
            db, src_root, "EV-sec-1", "src/main/java/com/acme/security/SecurityConfig.java", "permitAll"
        )
        ev_ops = _verify_and_store_quote(
            db, src_root, "EV-sec-2", "src/main/java/com/acme/security/SecurityConfig.java", "hasRole('ADMIN')"
        )
        ev_gate = _verify_and_store_quote(
            db, src_root, "EV-gate-1", "src/main/java/com/acme/security/CustomPrefixGate.java", 'startsWith("/api/legacy")'
        )
        verified_ev_map = {
            "k_public": ev_sec.id,
            "k_admin": ev_ops.id,
            "k_prefix_gate": ev_gate.id,
        }

        routing = RoutingSemantics(
            framework="spring-mvc",
            spring_boot_version="3.2.4",
            matcher_type="PathPatternParser",
            rejects_semicolon=True,
            suffix_pattern_enabled=False,
            trailing_slash_match_enabled=False,
        )
        bypasses = [
            AuthBypassPrimitive(
                id="BP-PREFIX",
                mechanism="prefix_permit",
                # Intentionally omit parameter types / java: prefix or method sig as LLMs often do
                control_symbol_or_path="java:com.acme.security.CustomPrefixGate#allowRequest",
                applies_to_patterns=["/api/legacy"],
                summary="CustomPrefixGate uses startsWith('/api/legacy'), inadvertently permitting /api/legacy/admin/**.",
                confidence="high",
                evidence=["k_prefix_gate"],
            ),
            AuthBypassPrimitive(
                id="BP-STATIC-JS",
                mechanism="path_suffix",
                control_symbol_or_path="java:com.acme.security.SecurityConfig#configureHttp",
                applies_to_patterns=["/**/*.js"],
                requires_suffix_match=True,
                summary="Static *.js requests bypass auth filter, but Spring Boot 3 PathPatternParser disables suffix matching.",
                confidence="low",
                evidence=["k_public"],
            ),
        ]
        verdicts = [
            EntryAuthVerdict(
                entry_symbol=entries_by_route["/api/diag/ping"]["entry_symbol"],
                route_pattern="/api/diag/ping",
                http_methods=["POST"],
                auth_status="public",
                reason="Whitelisted by /api/diag/** permitAll.",
                evidence=["k_public"],
            ),
            EntryAuthVerdict(
                entry_symbol=entries_by_route["/api/legacy/admin/compute"]["entry_symbol"],
                route_pattern="/api/legacy/admin/compute",
                http_methods=["POST"],
                auth_status="authenticated",
                enforcing_controls=["AdminRoleInterceptor"],
                reason="Protected by admin role check behind CustomPrefixGate.",
                evidence=["k_admin"],
            ),
            EntryAuthVerdict(
                entry_symbol=entries_by_route["/api/ops/maint"]["entry_symbol"],
                route_pattern="/api/ops/maint",
                http_methods=["POST"],
                auth_status="authenticated",
                enforcing_controls=["SecurityConfig"],
                reason="Requires ADMIN role under /api/ops/**.",
                evidence=["k_admin"],
            ),
            EntryAuthVerdict(
                entry_symbol=entries_by_route["/api/internal/sync"]["entry_symbol"],
                route_pattern="/api/internal/sync",
                http_methods=["POST"],
                auth_status="authenticated",
                enforcing_controls=["HallucinatedInterceptor"],
                reason="Unverified hallucinated claim with no valid SHA-256 evidence.",
                evidence=["k_nonexistent_hallucinated"],
            ),
        ]

        fact_map = persist_auth_surface_facts(
            db,
            goal.skill_id,
            routing_semantics=routing,
            bypass_primitives=bypasses,
            entry_verdicts=verdicts,
            verified_ev_map=verified_ev_map,
            producer_attempt="T-recon#1",
        )
        # Idempotency check: re-persisting updates in-place without duplicate rows
        fact_map_again = persist_auth_surface_facts(
            db,
            goal.skill_id,
            routing_semantics=routing,
            bypass_primitives=bypasses,
            entry_verdicts=verdicts,
            verified_ev_map=verified_ev_map,
            producer_attempt="T-recon#1",
        )
        assert fact_map == fact_map_again
        assert len(db.list_shared_facts(skill_id=goal.skill_id)) == 1 + len(bypasses) + len(verdicts)

        # Confirm ADR-007 downgrade on unverified `authenticated` verdict
        internal_sf_id = fact_map[f"entry:{entries_by_route['/api/internal/sync']['entry_symbol']}"]
        internal_sf = next(sf for sf in db.list_shared_facts(skill_id=goal.skill_id) if sf.id == internal_sf_id)
        assert internal_sf.fact["auth_status"] == "unknown"
        assert internal_sf.fact["original_auth_status"] == "authenticated"
        assert internal_sf.fact["downgraded_reason"] == "unverified_auth_evidence"

        # 4. Run Phase 4 bidirectional convergence
        recon_units, stats = compose_goal_chain_units(
            db, "run_001", goal, goal_skill, impact_specs, src_root=src_root, run_dir=run_dir
        )
        units_by_entry = {u.prefilter["entry_symbol"]: u for u in recon_units}

        # Unit IDs smoothly upgraded in-place from `corvus init` baseline!
        assert {k: u.id for k, u in units_by_entry.items()} == init_unit_ids

        u_direct = units_by_entry[entries_by_route["/api/diag/ping"]["entry_symbol"]]
        u_bypass = units_by_entry[entries_by_route["/api/legacy/admin/compute"]["entry_symbol"]]
        u_pruned = units_by_entry[entries_by_route["/api/ops/maint"]["entry_symbol"]]
        u_unknown = units_by_entry[entries_by_route["/api/internal/sync"]["entry_symbol"]]

        # (a) direct_unauth
        assert u_direct.applicable is True and u_direct.status == m.UnitStatus.pending
        assert u_direct.prefilter["chain_kind"] == "direct_unauth"
        assert u_direct.prefilter["priority"] == 3
        assert fact_map[f"entry:{entries_by_route['/api/diag/ping']['entry_symbol']}"] in u_direct.prefilter["shared_fact_ids"]

        # (b) bypass_join + cross-file Filter evidence relevance verification via validator.py!
        assert u_bypass.applicable is True and u_bypass.status == m.UnitStatus.pending
        assert u_bypass.prefilter["chain_kind"] == "bypass_join"
        assert u_bypass.prefilter["priority"] == 3
        assert "src/main/java/com/acme/security/CustomPrefixGate.java" in u_bypass.dep_files
        assert fact_map["bypass:BP-PREFIX"] in u_bypass.prefilter["shared_fact_ids"]

        rel_ctx = build_relevance_context(db, u_bypass.id)
        gate_lines = (src_root / "src/main/java/com/acme/security/CustomPrefixGate.java").read_text(encoding="utf-8").splitlines()
        gate_res = verify_evidence(
            src_root,
            db,
            "run_001",
            EvidenceInput(
                key="an_gate",
                kind=m.EvidenceKind.code,
                path="src/main/java/com/acme/security/CustomPrefixGate.java",
                start_line=4,
                end_line=6,
                quote="\n".join(gate_lines[3:6]),
            ),
            unit_id=u_bypass.id,
            relevance_ctx=rel_ctx,
        )
        assert isinstance(gate_res, VerifiedEvidence) and gate_res.relevant is True

        # Unrelated business class remains marked `relevant=False` for u_bypass!
        unrelated_lines = (src_root / "src/main/java/com/acme/unrelated/MetricsHelper.java").read_text(encoding="utf-8").splitlines()
        unrelated_res = verify_evidence(
            src_root,
            db,
            "run_001",
            EvidenceInput(
                key="an_unrelated",
                kind=m.EvidenceKind.code,
                path="src/main/java/com/acme/unrelated/MetricsHelper.java",
                start_line=4,
                end_line=6,
                quote="\n".join(unrelated_lines[3:6]),
            ),
            unit_id=u_bypass.id,
            relevance_ctx=rel_ctx,
        )
        assert isinstance(unrelated_res, VerifiedEvidence) and unrelated_res.relevant is False

        # (c) Strong authenticated entry with only Boot 3 incompatible `.js` suffix bypass -> pruned!
        assert u_pruned.applicable is False and u_pruned.status == m.UnitStatus.not_applicable
        assert u_pruned.reason == "excluded_authenticated_entry"
        assert u_pruned.prefilter["chain_kind"] == "excluded_authenticated_entry"
        assert any(
            rb["bypass_id"] == "BP-STATIC-JS" and rb["reason"] == "suffix_pattern_disabled_in_router"
            for rb in u_pruned.prefilter["rejected_bypasses"]
        )

        # (d) Hallucinated authenticated entry (no verified SHA-256 evidence) -> retained as unknown_exposure!
        assert u_unknown.applicable is True and u_unknown.status == m.UnitStatus.pending
        assert u_unknown.prefilter["chain_kind"] == "unknown_exposure"

        # (e) Funnel stats & ExploreEvents check
        assert stats.public_entries == 1
        assert stats.bypass_matched_entries == 1
        assert stats.unknown_auth_entries == 1
        assert stats.retained_direct_units == 1
        assert stats.retained_bypass_units == 1
        assert stats.retained_unknown_units == 1
        assert stats.pruned_authenticated_units == 1
        assert stats.pruned_route_incompatible_joins >= 1
        assert load_goal_funnel(run_dir) == stats.to_dict()

        badges = {e.badge for e in db.list_explore_events("run_001") if e.stage == "recon"}
        assert badges == {"直达未授权", "鉴权绕过拼接", "强鉴权排除", "待核验暴露面"}

        # (f) Preserved unit statuses & force_included units are protected on subsequent re-composition
        db.update_unit_state(u_direct.id, m.UnitStatus.complete, m.UnitConclusion.has_hypothesis, "analyzed")
        re_admitted = include_excluded_unit(db, "run_001", u_pruned.id, reason="manual audit override")
        assert re_admitted.applicable is True and re_admitted.prefilter["force_included"] is True

        rerun_units, _ = compose_goal_chain_units(
            db, "run_001", goal, goal_skill, impact_specs, src_root=src_root, run_dir=run_dir
        )
        rerun_by_id = {u.id: u for u in rerun_units}
        assert rerun_by_id[u_direct.id].status == m.UnitStatus.complete
        assert rerun_by_id[u_pruned.id].applicable is True
        assert rerun_by_id[u_pruned.id].prefilter["force_included"] is True
    finally:
        db.close()


def test_open_closure_and_public_only_exposure_respect_adr007(tmp_path: Path) -> None:
    repo = {
        "src/main/java/com/acme/bg/DynamicPluginExecutor.java": """
            package com.acme.bg;

            import java.io.IOException;

            public class DynamicPluginExecutor {
                // Standalone sink without indexed web entry (e.g. invoked dynamically by plugin bus)
                public Process executeFromEvent(String rawCmd) throws IOException {
                    return Runtime.getRuntime().exec(rawCmd);
                }
            }
        """,
        "src/main/java/com/acme/security/Gate.java": """
            package com.acme.security;

            public class Gate {
                public boolean check(String uri) {
                    return uri.startsWith("/api/v1");
                }
            }
        """,
        "src/main/java/com/acme/web/ProtectedController.java": """
            package com.acme.web;

            import java.io.IOException;
            import org.springframework.web.bind.annotation.PostMapping;
            import org.springframework.web.bind.annotation.RequestMapping;
            import org.springframework.web.bind.annotation.RestController;

            @RestController
            @RequestMapping("/api/v1/admin")
            public class ProtectedController {
                @PostMapping("/run")
                public void run(String cmd) throws IOException {
                    Runtime.getRuntime().exec(cmd);
                }
            }
        """,
    }
    db, run_dir, src_root = _init_run_store(tmp_path, repo)
    try:
        goal_public_only = resolve_goal(
            override_goal="unauth-rce",
            override_exposure="public_only",
            override_impact_skills=["cmd-injection"],
            available_skills=SKILLS,
        )
        assert goal_public_only is not None
        goal_skill = build_goal_skill_spec(goal_public_only, SKILLS)
        impact_specs = {"cmd-injection": SKILLS["cmd-injection"]}

        ev_gate = _verify_and_store_quote(
            db, src_root, "EV-g1", "src/main/java/com/acme/security/Gate.java", 'startsWith("/api/v1")'
        )
        cands, cand_entries = extract_goal_candidate_chains(
            db, "run_001", goal_public_only, impact_specs, src_root=src_root
        )
        assert len(cands) == 2
        assert len(cand_entries) == 1
        protected_sym = cand_entries[0]["entry_symbol"]

        persist_auth_surface_facts(
            db,
            goal_public_only.skill_id,
            bypass_primitives=[
                AuthBypassPrimitive(
                    id="BP-V1",
                    mechanism="prefix_permit",
                    control_symbol_or_path="java:com.acme.security.Gate#check",
                    applies_to_patterns=["/api/v1"],
                    summary="Prefix permit.",
                    evidence=["ev_g"],
                )
            ],
            entry_verdicts=[
                EntryAuthVerdict(
                    entry_symbol=protected_sym,
                    route_pattern="/api/v1/admin/run",
                    http_methods=["POST"],
                    auth_status="authenticated",
                    evidence=["ev_g"],
                )
            ],
            verified_ev_map={"ev_g": ev_gate.id},
        )

        units, stats = compose_goal_chain_units(
            db, "run_001", goal_public_only, goal_skill, impact_specs, src_root=src_root, run_dir=run_dir
        )
        standalone_unit = next(u for u in units if "DynamicPluginExecutor" in u.prefilter["entry_symbol"])
        protected_unit = next(u for u in units if u.prefilter["entry_symbol"] == protected_sym)

        # Standalone unclosed sink is NEVER pruned (ADR-007)
        assert standalone_unit.applicable is True
        assert standalone_unit.prefilter["chain_kind"] == "unknown_exposure"

        # Under `public_only`, bypass joins are disabled so authenticated entry is pruned
        assert protected_unit.applicable is False
        assert protected_unit.reason == "excluded_authenticated_entry"
        assert stats.pruned_authenticated_units == 1
        assert stats.retained_unknown_units == 1
    finally:
        db.close()
