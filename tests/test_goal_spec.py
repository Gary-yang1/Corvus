"""Tests for G01: GoalConfig, built-in goal presets, shared auth models, and composite SKILL.md materialization."""

from __future__ import annotations

import hashlib
from pathlib import Path
import stat

import pytest
from pydantic import ValidationError

from corvus import models as m
from corvus.config import GOAL_EXPOSURES, CorvusConfig, GoalConfig, default_config, load_config, save_config
from corvus.goals import (
    AUTH_FACT_KINDS,
    BUILTIN_GOALS,
    GOAL_REQUIRED_STEP_IDS,
    GOAL_SKILL_PREFIX,
    AuthBypassPrimitive,
    EntryAuthVerdict,
    GoalPreset,
    ResolvedGoal,
    RoutingSemantics,
    apply_goal_choice,
    build_goal_skill_spec,
    is_goal_skill_id,
    list_builtin_goals,
    materialize_goal_skill,
    resolve_goal,
    resolve_goal_reference_path,
)
from corvus.skills import discover_skills, parse_skill_file
from corvus.snapshot import freeze_skills_snapshot
from corvus.store import BlackboardStore
from corvus.validator import derive_unit_status

ROOT = Path(__file__).resolve().parents[1]
SKILLS_DIR = ROOT / "skills"


def test_goal_config_defaults_and_yaml_roundtrip(tmp_path: Path) -> None:
    # Default config keeps goal mode disabled for 100% backward compatibility
    base_cfg = CorvusConfig()
    assert base_cfg.goal == GoalConfig(
        id=None,
        entry_exposure="unauthenticated_or_bypass",
        impact_skills=[],
        allow_bypass_join=True,
        prune_authenticated=True,
    )
    assert resolve_goal(base_cfg) is None

    # Legacy YAML without a `goal:` key loads cleanly with default disabled GoalConfig
    legacy_yaml = tmp_path / "legacy.yaml"
    legacy_yaml.write_text("source:\n  repo: .\n  commit: abc\n", encoding="utf-8")
    loaded_legacy = load_config(legacy_yaml)
    assert loaded_legacy.goal.id is None
    assert resolve_goal(loaded_legacy) is None

    # `default_config` with goal options + YAML save/load roundtrip
    goal_cfg = default_config(
        repo="/srv/app",
        commit="deadbeef",
        goal_id="goal-unauth-rce",
        goal_exposure="public_only",
        goal_impact_skills=["cmd-injection", "expression-injection"],
    )
    goal_cfg.goal.allow_bypass_join = False
    assert goal_cfg.goal.id == "unauth-rce"
    assert goal_cfg.goal.entry_exposure == "public_only"
    assert goal_cfg.goal.impact_skills == ["cmd-injection", "expression-injection"]

    cfg_path = tmp_path / "corvus.yaml"
    save_config(goal_cfg, cfg_path)
    reloaded = load_config(cfg_path)
    assert reloaded == goal_cfg
    assert reloaded.goal.id == "unauth-rce"
    assert reloaded.goal.allow_bypass_join is False


def test_builtin_goals_registry_and_resolve_goal_variants() -> None:
    all_skills = discover_skills(SKILLS_DIR)
    presets = list_builtin_goals()
    assert [p.id for p in presets] == ["unauth-rce", "unauth-sqli", "unauth-ssrf", "unauth-file"]
    assert all(isinstance(p, GoalPreset) for p in presets)
    assert GOAL_SKILL_PREFIX == "goal-"
    assert AUTH_FACT_KINDS == ("auth.routing_semantics", "auth.entry_surface", "auth.bypass_primitive")
    assert GOAL_EXPOSURES == ("unauthenticated_or_bypass", "public_only", "any")

    assert is_goal_skill_id("goal-unauth-rce") is True
    assert is_goal_skill_id("goal-unauth-rce@1.0.0") is True
    assert is_goal_skill_id("goal-") is False
    assert is_goal_skill_id("cmd-injection") is False

    # Built-in presets resolve cleanly and strip redundant `goal-` prefix
    for preset_id, expected_impacts in (
        ("unauth-rce", ("cmd-injection", "expression-injection", "jndi-jdbc-injection", "deserialization")),
        ("goal-unauth-sqli", ("sql-injection",)),
        ("unauth-ssrf", ("ssrf",)),
        ("unauth-file", ("path-traversal-file",)),
    ):
        resolved = resolve_goal(override_goal=preset_id, available_skills=all_skills)
        assert isinstance(resolved, ResolvedGoal)
        assert resolved.id == preset_id.removeprefix("goal-")
        assert resolved.skill_id == f"goal-{resolved.id}"
        assert not resolved.skill_id.startswith("goal-goal-")
        assert resolved.impact_skills == expected_impacts
        assert resolved.entry_exposure == "unauthenticated_or_bypass"

    # Partial overrides on built-in preset + custom goal ID with comma-separated / versioned impact skills
    cfg = CorvusConfig()
    apply_goal_choice(
        cfg,
        goal_id="custom-chain",
        entry_exposure="any",
        impact_skills=["cmd-injection@1.0.0, xxe", "cmd-injection"],
        allow_bypass_join=False,
        prune_authenticated=False,
    )
    custom = resolve_goal(cfg, available_skills=all_skills)
    assert custom is not None
    assert custom.id == "custom-chain"
    assert custom.skill_id == "goal-custom-chain"
    assert custom.entry_exposure == "any"
    assert custom.impact_skills == ("cmd-injection", "xxe")
    assert custom.allow_bypass_join is False
    assert custom.prune_authenticated is False
    assert custom.severity_default == "critical"


def test_resolve_goal_rejects_invalid_exposure_unknown_or_non_sink_skills() -> None:
    all_skills = discover_skills(SKILLS_DIR)

    # Invalid exposure
    with pytest.raises(ValueError, match="entry_exposure"):
        resolve_goal(override_goal="unauth-rce", override_exposure="internal_only", available_skills=all_skills)

    # Unknown preset without explicit impact_skills
    with pytest.raises(ValueError, match="unknown goal preset"):
        resolve_goal(override_goal="unauth-magic", available_skills=all_skills)

    # Nonexistent underlying skill
    with pytest.raises(ValueError, match="unknown impact skill"):
        resolve_goal(
            override_goal="custom-chain",
            override_impact_skills=["no-such-skill"],
            available_skills=all_skills,
        )

    # Non-sink skills (`config` and `entry` mode) must be rejected for impact_skills
    for bad_skill in ("spring-config-exposure", "auth-bypass-bfla", "tenant-idor"):
        with pytest.raises(ValueError, match="unit_mode='sink'"):
            resolve_goal(
                override_goal="unauth-rce",
                override_impact_skills=[bad_skill],
                available_skills=all_skills,
            )

    # Recursive `goal-*` impact skill & unsafe slug IDs rejected
    with pytest.raises(ValueError, match="composite goal skill"):
        apply_goal_choice(CorvusConfig(), goal_id="custom", impact_skills=["goal-unauth-rce"])
    with pytest.raises(ValueError, match="invalid goal id"):
        apply_goal_choice(CorvusConfig(), goal_id="../escape")


def test_shared_auth_surface_models_enforce_strict_schema() -> None:
    routing = RoutingSemantics(
        framework="spring-mvc",
        spring_boot_version="3.2.4",
        matcher_type="PathPatternParser",
        rejects_semicolon=True,
        suffix_pattern_enabled=False,
        trailing_slash_match_enabled=False,
        evidence=["ev_route"],
    )
    assert routing.matcher_type == "PathPatternParser"
    assert routing.rejects_semicolon is True

    primitive = AuthBypassPrimitive(
        id="BP-01",
        mechanism="prefix_permit",
        control_symbol_or_path="java:demo.SecurityConfig#filterChain",
        applies_to_patterns=["/api/public/**", "/api/admin/**"],
        summary="Overbroad prefix whitelist in filter chain allows unauthenticated pass-through.",
        confidence="high",
        evidence=["ev_bp"],
    )
    assert primitive.id == "BP-01"

    verdict = EntryAuthVerdict(
        entry_symbol="java:demo.AdminController#exec(java.lang.String)",
        route_pattern="/api/admin/exec",
        http_methods=["POST"],
        auth_status="authenticated",
        enforcing_controls=["java:demo.SecurityConfig#filterChain"],
        reason="Covered by /api/admin/** authenticated rule.",
        evidence=["ev_auth"],
    )
    assert verdict.auth_status == "authenticated"

    with pytest.raises(ValidationError):
        RoutingSemantics(matcher_type="AntPathMatcher", unexpected_field=True)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        AuthBypassPrimitive(
            id="BP-X",
            mechanism="not_a_valid_mechanism",  # type: ignore[arg-type]
            control_symbol_or_path="x",
            summary="invalid",
        )
    with pytest.raises(ValidationError):
        EntryAuthVerdict(entry_symbol="java:X#y()", auth_status="maybe")  # type: ignore[arg-type]


def test_build_and_freeze_goal_skill_snapshot_roundtrip(tmp_path: Path) -> None:
    all_skills = discover_skills(SKILLS_DIR)
    goal = resolve_goal(override_goal="unauth-rce", available_skills=all_skills)
    assert goal is not None

    spec = build_goal_skill_spec(goal, all_skills)
    assert spec.id == "goal-unauth-rce"
    assert spec.unit_mode == "sink"
    assert spec.severity_default == "critical"
    assert "goal" in spec.tags
    assert len(spec.graph_columns) == 4
    assert tuple(step.id for step in spec.required_steps) == GOAL_REQUIRED_STEP_IDS
    assert all(step.title and step.ask and step.accepts for step in spec.required_steps)
    assert set(spec.sections.keys()) == {"recon", "analyze", "summarize", "challenge", "verify"}
    assert all(spec.sections[role].strip() for role in ("recon", "analyze", "summarize", "challenge", "verify"))

    # Sink patterns & fallback patterns are merged and deduplicated across all 4 underlying RCE skills
    sinks = spec.prefilter.sink_patterns
    assert len(sinks) == len(set(sinks))
    for expected_sink in (
        "java.lang.Runtime#exec",
        "org.springframework.expression.spel.standard.SpelExpressionParser#parseExpression",
        "javax.naming.InitialContext#lookup",
        "java.io.ObjectInputStream#readObject",
    ):
        assert expected_sink in sinks
    assert spec.prefilter.fallback_patterns

    # Flattened `references/<source_skill>--<file>.md` from auth-bypass-bfla + RCE impact skills
    expected_refs = {
        "references/auth-bypass-bfla--spring-shiro-jwt-bypass.md",
        "references/jndi-jdbc-injection--jdbc-rce-drivers.md",
        "references/deserialization--fastjson-autotype.md",
        "references/deserialization--jdk-readobject.md",
    }
    assert expected_refs <= set(spec.references.keys())

    # Must pass `freeze_skills_snapshot()` SHA-256 + `parse_skill_file()` re-parse check with zero errors
    frozen_dir = tmp_path / "frozen_skills"
    lock = freeze_skills_snapshot([spec], frozen_dir)
    assert "goal-unauth-rce" in lock
    frozen_md = frozen_dir / "goal-unauth-rce" / "SKILL.md"
    assert frozen_md.is_file()
    assert (stat.S_IMODE(frozen_md.stat().st_mode) & 0o222) == 0

    reparsed = parse_skill_file(frozen_md)
    assert reparsed.sha256 == spec.sha256
    assert reparsed.references == spec.references
    assert tuple(s.id for s in reparsed.required_steps) == GOAL_REQUIRED_STEP_IDS

    # `materialize_goal_skill` convenience wrapper (in-memory and on-disk)
    mem_spec = materialize_goal_skill(goal, all_skills)
    assert mem_spec.sha256 == spec.sha256
    mat_dir = tmp_path / "materialized_skills"
    disk_spec = materialize_goal_skill(goal, all_skills, dst_skills_dir=mat_dir)
    assert disk_spec.sha256 == spec.sha256
    assert Path(disk_spec.skill_path).is_file()


def test_resolve_goal_reference_path_normalizes_cross_skill_cards() -> None:
    all_skills = dict(discover_skills(SKILLS_DIR))
    # Attach a synthetic `cmd-injection` reference card (`references/processbuilder.md`) to test exact spec cases
    cmd_orig = all_skills["cmd-injection"]
    pb_content = "# ProcessBuilder 参数隔离审计参考\n\n核对参数列表与解释器调用差异。\n"
    pb_ref = m.ReferenceDoc(
        path="references/processbuilder.md",
        title="ProcessBuilder 参数隔离审计参考",
        sha256=hashlib.sha256(pb_content.encode("utf-8")).hexdigest(),
        content=pb_content,
    )
    all_skills["cmd-injection"] = cmd_orig.model_copy(
        update={"references": {**cmd_orig.references, "references/processbuilder.md": pb_ref}}
    )

    goal = resolve_goal(override_goal="unauth-rce", available_skills=all_skills)
    assert goal is not None
    goal_spec = build_goal_skill_spec(goal, all_skills)

    # Underlying skill key -> flattened goal reference path
    assert (
        resolve_goal_reference_path(goal_spec, "cmd-injection", "references/processbuilder.md")
        == "references/cmd-injection--processbuilder.md"
    )
    assert (
        resolve_goal_reference_path(goal_spec, "auth-bypass-bfla", "references/spring-shiro-jwt-bypass.md")
        == "references/auth-bypass-bfla--spring-shiro-jwt-bypass.md"
    )
    assert (
        resolve_goal_reference_path(goal_spec, "deserialization@1.2.0", "fastjson-autotype.md")
        == "references/deserialization--fastjson-autotype.md"
    )

    # Goal skill key with either unprefixed or already-flattened path
    assert (
        resolve_goal_reference_path(goal_spec, "goal-unauth-rce", "references/processbuilder.md")
        == "references/cmd-injection--processbuilder.md"
    )
    assert (
        resolve_goal_reference_path(
            goal_spec, "goal-unauth-rce", "references/deserialization--jdk-readobject.md"
        )
        == "references/deserialization--jdk-readobject.md"
    )

    # Unknown or traversal paths return None safely
    assert resolve_goal_reference_path(goal_spec, "cmd-injection", "references/missing.md") is None
    assert resolve_goal_reference_path(goal_spec, "cmd-injection", "../SKILL.md") is None


def test_goal_skill_steps_validate_with_evidence_and_shared_facts(tmp_path: Path) -> None:
    """Verify the 5 composite required_steps satisfy `validator.derive_unit_status` via SharedFact + Evidence."""
    all_skills = discover_skills(SKILLS_DIR)
    goal = resolve_goal(override_goal="unauth-rce", available_skills=all_skills)
    assert goal is not None
    goal_spec = materialize_goal_skill(goal, all_skills, dst_skills_dir=tmp_path / "skills")

    with BlackboardStore(tmp_path / "run.db") as store:
        store.init_schema()
        store.create_project(m.Project(id="p1", repo_identity="test/goal", created_at="2026-12-23T00:00:00Z"))
        store.create_run(m.AuditRun(id="run_001", project_id="p1"))
        sink_sym = "java:demo.ExecService#runCommand(java.lang.String)"
        store.upsert_targets([
            m.TargetSymbol(id="t_sink", symbol_id=sink_sym, target_kind=m.UnitMode.sink, protocol_or_category="cmd_injection")
        ])
        store.upsert_unit(
            m.AuditUnit(id="u_goal_1", unit_mode="sink", target_id="t_sink", skill_id=goal_spec.id)
        )

        # Verified config/code evidence backing auth SharedFact and taint/sink steps
        store.insert_evidence(m.EvidenceRecord(
            id="ev_auth", kind="config", path="src/SecurityConfig.java", start_line=12, end_line=15,
            sha256="a" * 64, quote='http.authorizeHttpRequests(a -> a.requestMatchers("/api/open/**").permitAll());',
            status="verified", relevant=True,
        ))
        store.insert_evidence(m.EvidenceRecord(
            id="ev_code", kind="code", path="src/OpenController.java", start_line=20, end_line=28,
            sha256="b" * 64, quote="execService.runCommand(cmd);",
            status="verified", relevant=True,
        ))
        store.insert_shared_fact(m.SharedFact(
            id="SF-auth-entry-1",
            scope_symbol_or_path="java:demo.OpenController#exec(java.lang.String)",
            skill_id=goal_spec.id,
            kind="auth.entry_surface",
            fact={"auth_status": "public", "route_pattern": "/api/open/exec"},
            evidence_ids=["ev_auth"],
        ))

        # Step 1 satisfied via `shared_fact_ids` (whose verified `ev_auth` expands in `validate_step_answer`),
        # Steps 2-5 satisfied via verified `code` / `config` evidence.
        store.upsert_step_answer(m.StepAnswerRecord(
            unit_id="u_goal_1", step_id="prove_unauth_or_bypass",
            answer="Matched permitAll rule on /api/open/**.", shared_fact_ids=["SF-auth-entry-1"],
        ))
        for step_id in (
            "verify_route_compatibility",
            "trace_taint_to_sink",
            "check_sanitization",
            "locate_impact_sink",
        ):
            store.upsert_step_answer(m.StepAnswerRecord(
                unit_id="u_goal_1", step_id=step_id,
                answer=f"Verified {step_id}.", evidence_ids=["ev_code"],
            ))

        store.upsert_hypothesis(m.HypothesisRecord(
            id="H-goal-1", unit_id="u_goal_1", path_key="pk1", root_key="rk1",
            claim="Unauthenticated /api/open/exec reaches ProcessBuilder without whitelist.", score=0.85,
        ))

        res = derive_unit_status(store, "run_001", "u_goal_1", goal_spec)
        assert res.status == m.UnitStatus.complete
        assert res.conclusion == m.UnitConclusion.has_hypothesis
