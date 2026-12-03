"""Tests for 4-tier skill grouping, preset tags, exclusion syntax, and batched init/plan/run."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from corvus.cli import app
from corvus.models import TaskRecord, TaskStatus, TaskType, UnitStatus
from corvus.skills import (
    BUILTIN_SKILL_TAGS,
    BUILTIN_SKILL_TIERS,
    builtin_skills_dir,
    discover_skills,
    effective_skill_tags,
    effective_skill_tier,
    select_skills,
)
from corvus.store import BlackboardStore
from corvus.summaries import add_task_dependencies, enqueue_hot_summary_tasks

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "sample"
BUILTIN = builtin_skills_dir()


def test_builtin_skills_four_tier_and_preset_tag_coverage():
    all_skills = discover_skills(BUILTIN)
    assert len(all_skills) == 15

    critical = select_skills(all_skills, ["critical"])
    high = select_skills(all_skills, ["high"])
    medium = select_skills(all_skills, ["medium"])
    low = select_skills(all_skills, ["low"])

    assert set(critical) == {
        "cmd-injection", "sql-injection", "expression-injection", "jndi-jdbc-injection", "deserialization",
    }
    assert set(high) == {
        "auth-bypass-bfla", "path-traversal-file", "ssrf", "xxe",
        "ldap-xpath-nosql-injection", "spring-config-exposure",
    }
    assert set(medium) == {"tenant-idor", "dependency-cve-reachability", "xss-open-redirect"}
    assert set(low) == {"crypto-secrets"}

    # Disjoint partition of all 15 skills
    union = set(critical) | set(high) | set(medium) | set(low)
    assert union == set(all_skills)
    assert len(critical) + len(high) + len(medium) + len(low) == 15

    # Preset groups
    assert set(select_skills(all_skills, ["rce"])) == {
        "cmd-injection", "deserialization", "expression-injection", "jndi-jdbc-injection",
    }
    assert set(select_skills(all_skills, ["auth"])) == {"auth-bypass-bfla", "tenant-idor"}
    assert set(select_skills(all_skills, ["config"])) == {
        "spring-config-exposure", "dependency-cve-reachability", "crypto-secrets",
    }
    assert set(select_skills(all_skills, ["injection"])) == {
        "cmd-injection", "sql-injection", "expression-injection",
        "jndi-jdbc-injection", "ldap-xpath-nosql-injection", "xxe",
    }
    fast = select_skills(all_skills, ["fast"])
    assert "sql-injection" in fast and "cmd-injection" in fast and "jndi-jdbc-injection" in fast
    assert "auth-bypass-bfla" not in fast and "tenant-idor" not in fast and "deserialization" not in fast


def test_select_skills_combinations_exclusions_legacy_fallback_and_errors():
    all_skills = discover_skills(BUILTIN)

    # Comma-separated + repeatable + exclusion
    picked = select_skills(all_skills, ["critical,-deserialization", "xxe"])
    assert set(picked) == {
        "cmd-injection", "sql-injection", "expression-injection", "jndi-jdbc-injection", "xxe",
    }

    # all minus preset group
    no_auth = select_skills(all_skills, ["all,-auth"])
    assert len(no_auth) == 13
    assert "auth-bypass-bfla" not in no_auth and "tenant-idor" not in no_auth

    # Pure exclusion starts from all
    pure_excl = select_skills(all_skills, ["-auth,-low"])
    assert len(pure_excl) == 12
    assert "crypto-secrets" not in pure_excl and "tenant-idor" not in pure_excl

    # Legacy frozen snapshots (where tier=None and tags=[]) still map via built-in fallbacks!
    legacy = {
        sid: spec.model_copy(update={"tier": None, "tags": []})
        for sid, spec in all_skills.items()
    }
    assert set(select_skills(legacy, ["critical"])) == set(select_skills(all_skills, ["critical"]))
    assert set(select_skills(legacy, ["fast"])) == set(select_skills(all_skills, ["fast"]))
    assert effective_skill_tier(legacy["crypto-secrets"]) == "low"
    assert "auth" in effective_skill_tags(legacy["tenant-idor"])

    # Errors: unknown group/skill, version mismatch, empty result
    with pytest.raises(KeyError, match="not found"):
        select_skills(all_skills, ["nonexistent-group"])
    with pytest.raises(ValueError, match="requested version"):
        select_skills(all_skills, ["cmd-injection@9.9.9"])
    with pytest.raises(ValueError, match="no skills selected"):
        select_skills(all_skills, ["low,-crypto-secrets"])


def test_cli_skills_list_and_init_with_groups_and_exclusions(tmp_path: Path):
    # `corvus skills list --group critical,-deserialization`
    res_list = runner.invoke(app, ["skills", "list", "--group", "critical,-deserialization"])
    assert res_list.exit_code == 0, res_list.output
    assert "sql-injection" in res_list.output and "cmd-injection" in res_list.output
    assert "deserialization" not in res_list.output and "tenant-idor" not in res_list.output

    # `corvus init` with tier + exclusion
    ws = tmp_path / "ws-crit"
    res_init = runner.invoke(
        app,
        ["init", str(SAMPLE), "--skills", "critical,-deserialization", "-w", str(ws)],
    )
    assert res_init.exit_code == 0, res_init.output
    assert "sql-injection@1.0.0" in res_init.output and "cmd-injection@1.0.0" in res_init.output
    assert "deserialization@" not in res_init.output

    # Bad group exits cleanly with non-zero code (no raw traceback)
    res_bad = runner.invoke(app, ["init", str(SAMPLE), "--skills", "bogus-tier", "-w", str(tmp_path / "ws-bad")])
    assert res_bad.exit_code != 0 and "not found" in res_bad.output


def test_batched_plan_and_run_on_all_skills_workspace_with_leftover_tasks(tmp_path: Path):
    """Verify `corvus plan --skills` and `corvus run --skills --no-summaries` isolate execution
    even when pending summarize/analyze tasks for other skills already exist in `run.db`.
    """
    ws = tmp_path / "ws-batch"
    res_init = runner.invoke(app, ["init", str(SAMPLE), "--skills", "all", "-w", str(ws)])
    assert res_init.exit_code == 0, res_init.output

    # 1) `corvus plan --skills critical,-deserialization --no-summaries`
    res_plan = runner.invoke(
        app,
        ["plan", "--skills", "critical,-deserialization", "--no-summaries", "-w", str(ws)],
    )
    assert res_plan.exit_code == 0, res_plan.output
    assert "cmd-injection" in res_plan.output and "sql-injection" in res_plan.output
    assert "tenant-idor" not in res_plan.output and "deserialization" not in res_plan.output
    # Summarize row has 0 tasks when --no-summaries is passed
    sum_line = next(ln for ln in res_plan.output.splitlines() if ln.strip().startswith("summarize"))
    assert sum_line.split()[1] == "0"

    # 2) Simulate an interrupted full run that ALREADY enqueued summarize & analyze tasks for OTHER skills
    #    (including a summarize task blocking cmd-injection analyze via scheduler_task_deps!)
    run_dir = ws / (ws / "current").read_text(encoding="utf-8").strip()
    with BlackboardStore(run_dir / "run.db") as store:
        cmd_units = [u for u in store.list_units(skill_id="cmd-injection") if u.applicable]
        tenant_units = [u for u in store.list_units(skill_id="tenant-idor") if u.applicable]
        assert cmd_units and tenant_units

        # Enqueue leftover pending summarize + analyze tasks for tenant-idor
        store.enqueue_task(TaskRecord(
            id="T-sum-tenant-leftover",
            type=TaskType.summarize,
            symbol_id="java:demo.Shared#foo()",
            question="tenant-idor",
            dedup_key="summarize:tenant-idor:java:demo.Shared#foo()",
            status=TaskStatus.pending,
            attempts_left=2,
        ))
        store.enqueue_task(TaskRecord(
            id="T-an-tenant-leftover",
            type=TaskType.analyze,
            unit_id=tenant_units[0].id,
            dedup_key=f"analyze:{tenant_units[0].id}",
            status=TaskStatus.pending,
            attempts_left=2,
        ))
        # Also enqueue a pending summarize task for cmd-injection blocking its analyze task
        store.enqueue_task(TaskRecord(
            id="T-sum-cmd-leftover",
            type=TaskType.summarize,
            symbol_id="java:demo.Shared#bar()",
            question="cmd-injection",
            dedup_key="summarize:cmd-injection:java:demo.Shared#bar()",
            status=TaskStatus.pending,
            attempts_left=2,
        ))
        cmd_an_id = f"T-an-cmd-leftover"
        store.enqueue_task(TaskRecord(
            id=cmd_an_id,
            type=TaskType.analyze,
            unit_id=cmd_units[0].id,
            dedup_key=f"analyze:{cmd_units[0].id}",
            status=TaskStatus.pending,
            attempts_left=2,
        ))
        # Create scheduler_task_deps table & block cmd-injection analyze on the leftover summarize task
        with store.transaction(immediate=True) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS scheduler_task_deps "
                "(task_id TEXT NOT NULL, depends_on_task_id TEXT NOT NULL, PRIMARY KEY (task_id, depends_on_task_id))"
            )
        add_task_dependencies(store, [(cmd_an_id, "T-sum-cmd-leftover")])

    # 3) Run ONLY `cmd-injection` with `--no-summaries`:
    #    - MUST NOT be blocked by unconfirmed `tenant-idor` conventions!
    #    - MUST NOT claim `T-sum-tenant-leftover`, `T-an-tenant-leftover`, or `T-sum-cmd-leftover`!
    #    - MUST NOT deadlock on `T-sum-cmd-leftover` dependency!
    res_run = runner.invoke(
        app,
        [
            "run",
            "--skills", "cmd-injection",
            "--no-summaries",
            "--concurrency", "2",
            "--adapter", "mock",
            "--no-challenge",
            "-w", str(ws),
        ],
    )
    assert res_run.exit_code == 0, res_run.output
    assert "skills batch (1/15): cmd-injection" in res_run.output

    with BlackboardStore(run_dir / "run.db") as store:
        tasks = {t.id: t for t in store.list_tasks()}
        # Leftover tasks from other skills & summarize tasks stay untouched pending
        assert tasks["T-sum-tenant-leftover"].status == TaskStatus.pending
        assert tasks["T-an-tenant-leftover"].status == TaskStatus.pending
        assert tasks["T-sum-cmd-leftover"].status == TaskStatus.pending
        # All applicable cmd-injection units ran to terminal status (complete/partial)
        for u in store.list_units(skill_id="cmd-injection"):
            if u.applicable:
                assert u.status in (UnitStatus.complete, UnitStatus.partial)
        # Other skills' units (e.g. tenant-idor, deserialization) stay untouched pending
        for u in store.list_units(skill_id="tenant-idor"):
            if u.applicable:
                assert u.status == UnitStatus.pending


def test_cli_budget_wind_down_warning_and_retry_skipped_with_max_tokens(tmp_path: Path):
    """Verify prominent budget wind-down warning, status `skipped` column, `--max-tokens`, and `--retry-skipped`."""
    from corvus.models import AttemptRecord

    ws = tmp_path / "ws_budget"
    res_init = runner.invoke(app, ["init", str(SAMPLE), "--skills", "cmd-injection,tenant-idor", "-w", str(ws)])
    assert res_init.exit_code == 0, res_init.output

    run_id = (ws / "current").read_text(encoding="utf-8").strip()
    run_dir = ws / run_id

    # Seed historical spent tokens (85,000) so a 100,000 budget immediately hits 80% wind-down
    with BlackboardStore(run_dir / "run.db") as store:
        store.enqueue_task(TaskRecord(
            id="T-spent-hist",
            type=TaskType.recon,
            dedup_key="spent:hist",
            status=TaskStatus.succeeded,
            attempts_left=0,
        ))
        store.insert_attempt(AttemptRecord(
            task_id="T-spent-hist",
            no=1,
            agent_role="recon",
            model="claude",
            status="succeeded",
            tokens_in=80_000,
            tokens_out=5_000,
        ))
        other_units = [u for u in store.list_units(skill_id="tenant-idor") if u.applicable]
        assert other_units, "expected tenant-idor units in sample"
        # Also mark one tenant-idor unit skipped_budget & cancelled to verify skill isolation on retry
        store.update_unit_state(other_units[0].id, UnitStatus.skipped_budget, reason="prior budget stop")
        store.enqueue_task(TaskRecord(
            id="T-an-other-cancelled",
            type=TaskType.analyze,
            unit_id=other_units[0].id,
            dedup_key=f"analyze:{other_units[0].id}",
            status=TaskStatus.cancelled,
            attempts_left=2,
        ))
        # Seed a cancelled summarize task for cmd-injection (must NOT be revived when --no-summaries is passed)
        store.enqueue_task(TaskRecord(
            id="T-sum-cmd-cancelled",
            type=TaskType.summarize,
            symbol_id="java:demo.Shared#foo()",
            question="cmd-injection",
            dedup_key="summarize:cmd-injection:java:demo.Shared#foo()",
            status=TaskStatus.cancelled,
            attempts_left=2,
        ))

    # 1) Run cmd-injection under tight --max-tokens 100000 -> hits 80% wind-down & prints prominent warning
    res_stop = runner.invoke(
        app,
        [
            "run",
            "--skills", "cmd-injection",
            "--no-summaries",
            "--max-tokens", "100000",
            "--accept-plan",
            "--adapter", "mock",
            "--no-challenge",
            "-w", str(ws),
        ],
    )
    assert res_stop.exit_code == 0, res_stop.output
    assert "budget 80% wind-down" in res_stop.output
    assert "budget limit reached" in res_stop.output
    assert "--retry-skipped --max-tokens 0" in res_stop.output
    assert "skipped_budget" in res_stop.output
    assert "skipped" in res_stop.output

    with BlackboardStore(run_dir / "run.db") as store:
        cmd_units = [u for u in store.list_units(skill_id="cmd-injection") if u.applicable]
        assert cmd_units and all(u.status == UnitStatus.skipped_budget for u in cmd_units)

    # 2) `corvus plan --max-tokens 0` clears over-budget warning
    res_plan_unlim = runner.invoke(
        app,
        ["plan", "--skills", "cmd-injection", "--no-summaries", "--max-tokens", "0", "-w", str(ws)],
    )
    assert res_plan_unlim.exit_code == 0, res_plan_unlim.output
    assert "exceeds configured budget" not in res_plan_unlim.output

    # 3) Re-run cmd-injection with --retry-skipped --max-tokens 0 -> revives & completes ONLY cmd-injection
    res_retry = runner.invoke(
        app,
        [
            "run",
            "--skills", "cmd-injection",
            "--no-summaries",
            "--retry-skipped",
            "--max-tokens", "0",
            "--adapter", "mock",
            "--no-challenge",
            "-w", str(ws),
        ],
    )
    assert res_retry.exit_code == 0, res_retry.output
    assert "budget override: max_tokens=unlimited" in res_retry.output
    assert "retry-skipped:" in res_retry.output
    assert "budget limit reached" not in res_retry.output

    with BlackboardStore(run_dir / "run.db") as store:
        for u in store.list_units(skill_id="cmd-injection"):
            if u.applicable:
                assert u.status in (UnitStatus.complete, UnitStatus.partial)
        # tenant-idor's skipped_budget unit & cancelled task stayed completely untouched!
        assert store.get_unit(other_units[0].id).status == UnitStatus.skipped_budget
        tasks = {t.id: t for t in store.list_tasks()}
        assert tasks["T-an-other-cancelled"].status == TaskStatus.cancelled
        # cmd-injection's cancelled summarize task stayed cancelled under --no-summaries!
        assert tasks["T-sum-cmd-cancelled"].status == TaskStatus.cancelled
