from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest

from corvus.agents.prompts import build_analyze_prompt
from corvus.config import CorvusConfig, save_config
from corvus.incremental import (
    accept_inherited_conventions,
    apply_incremental_inheritance,
    check_full_reaudit_reasons,
    compute_finding_deltas,
    compute_summary_validity_key,
    confirm_finding_fixed,
    get_incremental_plan,
    list_inherited_conventions,
)
from corvus.indexer.query import build_index, q_filters
from corvus.models import (
    AuditRun,
    Convention,
    EvidenceRecord,
    HypEvidenceLink,
    HypothesisRecord,
    MethodSummary,
    Project,
    StepAnswerRecord,
    SummaryUse,
    ToolCallRecord,
)
from corvus.prefilter import generate_and_prefilter_units
from corvus.report import export_report
from corvus.review import submit_review
from corvus.skills import parse_skill_file
from corvus.snapshot import freeze_skills_snapshot, freeze_source_snapshot
from corvus.store import BlackboardStore
from corvus.validator import EvidenceInput, verify_code_or_config_evidence


PROJECT = Path(__file__).resolve().parents[1]
STABLE = "src/main/java/demo/StableQueries.java"
CHANGED = "src/main/java/demo/ChangedQueries.java"
MAPPER = "src/main/java/demo/RecordMapper.java"
STABLE_SYMBOL = "java:demo.StableQueries#find(java.lang.String)"
CHANGED_SYMBOL = "java:demo.ChangedQueries#find(java.lang.String)"
MAPPER_SYMBOL = "java:demo.RecordMapper#title(java.lang.String)"
CONFIG = "src/main/resources/application.yml"


@pytest.fixture
def repository(tmp_path):
    repo = tmp_path / "repo"
    java = repo / "src/main/java/demo"
    resources = repo / "src/main/resources"
    java.mkdir(parents=True)
    resources.mkdir(parents=True)
    (repo / MAPPER).write_text("package demo;\ninterface RecordMapper { String title(String code); }\n", encoding="utf-8")
    for name in ("Stable", "Changed"):
        (java / f"{name}Queries.java").write_text(
            f"package demo;\nclass {name}Queries {{\n"
            "    RecordMapper mapper;\n"
            "    public String find(String code) { return mapper.title(code); }\n"
            "}\n",
            encoding="utf-8",
        )
    (resources / "RecordMapper.xml").write_text(
        '<mapper namespace="demo.RecordMapper">\n'
        '  <select id="title">SELECT title FROM records WHERE code = #{code}</select>\n'
        '</mapper>\n',
        encoding="utf-8",
    )
    (repo / CONFIG).write_text("service:\n  language: en\n", encoding="utf-8")
    return repo


@pytest.fixture
def skill():
    return parse_skill_file(PROJECT / "skills/tenant-idor/SKILL.md")


@contextmanager
def batch(repo, skill, run_id, *, base=None, config=None, project_id="project"):
    run_dir = repo.parent / run_id
    config = config or CorvusConfig()
    manifest, files = freeze_source_snapshot(repo, run_dir / "src")
    lock = freeze_skills_snapshot([skill], run_dir / "skills")
    save_config(config, run_dir / "corvus.yaml")
    with BlackboardStore(run_dir / "run.db") as store:
        store.init_schema()
        store.create_project(Project(id=project_id, repo_identity="local-test-project", created_at="2026-10-01"))
        store.create_run(AuditRun(
            id=run_id, project_id=project_id, skills_lock=lock, commit_oid=f"commit-{run_id}",
            manifest_sha256=manifest, base_run_id=base, status="initialized",
        ))
        store.upsert_files(files)
        build_index(store, run_id, run_dir / "src")
        generate_and_prefilter_units(store, run_id, [skill], config.prefilter.closure_depth)
        yield store


def unit_for(store, entry):
    return next(unit for unit in store.list_units() if unit.prefilter.get("entry_symbol") == entry)


def complete(store, entry, conclusion="verified_safe"):
    unit = unit_for(store, entry)
    store.update_unit_state(unit.id, "complete", conclusion)
    return unit.id


def anchor(store, eid, path, line):
    source = store.db_path.parent / "src"
    text = (source / path).read_text(encoding="utf-8").splitlines()[line - 1]
    verified = verify_code_or_config_evidence(
        source, EvidenceInput(kind="code", path=path, start_line=line, end_line=line, quote=text),
    )
    assert verified.sha256
    evidence = verified.to_evidence_record(eid)
    store.insert_evidence(evidence)
    return evidence


def finding(store, run_id, entry, key, *, evidence_id=None):
    uid = complete(store, entry, "has_hypothesis")
    hyp = HypothesisRecord(id=f"H-{key}", unit_id=uid, path_key=f"path-{key}", root_key=key, claim=f"Finding {key}")
    store.upsert_hypothesis(hyp)
    if evidence_id:
        store.link_hyp_evidence(HypEvidenceLink(hyp_id=hyp.id, evidence_id=evidence_id, stance="support"))
    submit_review(store, run_id, hyp.id, "confirmed", "Reviewed source", "reviewer", expected_prev_review_id=0)
    return hyp


def summary(store, run_id, skill, sid, symbol, evidence_ids, *, uses=()):
    key = compute_summary_validity_key(store, run_id, symbol, skill, list(uses))
    assert key
    store.upsert_summary(MethodSummary(
        id=sid, symbol_id=symbol, skill_id=skill.id, validity_key=key, evidence_ids=evidence_ids,
    ))
    for dep in uses:
        store.add_summary_use(SummaryUse(summary_id=dep, step_id=f"summary:{sid}"))
    return key


def change(repo, path, old, new):
    file = repo / path
    text = file.read_text(encoding="utf-8")
    assert old in text
    file.write_text(text.replace(old, new), encoding="utf-8")


def test_unchanged_objects_inherit_and_changed_finding_keeps_identity(repository, skill):
    with batch(repository, skill, "run_1") as base:
        stable_ev = anchor(base, "ev-stable", STABLE, 4)
        anchor(base, "ev-changed", CHANGED, 4)
        anchor(base, "ev-mapper", MAPPER, 2)
        stable = finding(base, "run_1", STABLE_SYMBOL, "stable", evidence_id=stable_ev.id)
        changed = finding(base, "run_1", CHANGED_SYMBOL, "changed", evidence_id="ev-changed")
        submit_review(base, "run_1", stable.id, "dismissed", "Check again", "reviewer")
        latest = submit_review(base, "run_1", stable.id, "confirmed", "Final baseline decision", "reviewer")
        base.insert_tool_call(ToolCallRecord(
            id="tc-base", tool="index", op="q.filters", result_sha256=sha256(b"[]").hexdigest(),
        ))
        base.insert_evidence(EvidenceRecord(
            id="ev-tool", kind="tool", tool_call_id="tc-base", status="verified", relevant=True,
        ))
        base.link_hyp_evidence(HypEvidenceLink(hyp_id=stable.id, evidence_id="ev-tool", stance="context"))
        base.upsert_step_answer(StepAnswerRecord(
            unit_id=stable.unit_id, step_id="mapper", answer="Reviewed indexed mapper",
            evidence_ids=["ev-stable", "tc-base"], summary_ids=["S-stable"],
        ))
        summary(base, "run_1", skill, "S-mapper", MAPPER_SYMBOL, ["ev-mapper"])
        stable_key = summary(base, "run_1", skill, "S-stable", STABLE_SYMBOL, ["ev-stable"], uses=["S-mapper"])
        summary(base, "run_1", skill, "S-changed", CHANGED_SYMBOL, ["ev-changed"], uses=["S-mapper"])
        base.update_run_status("run_1", "closed")
        ids = {f.root_key: f.id for f in base.list_findings()}

        change(repository, CHANGED, "mapper.title(code)", "mapper.title(code.trim())")
        with batch(repository, skill, "run_2", base="run_1") as cur:
            plan = apply_incremental_inheritance(cur, "run_2", base, "run_1", [skill])
            assert plan == get_incremental_plan(cur, "run_2")
            assert (plan.inherited_units, plan.reanalyze_units) == ([stable.unit_id], [changed.unit_id])
            assert plan.inherited_summaries == ["S-mapper", "S-stable"]
            assert plan.inherited_hypotheses == [stable.id]
            assert plan.chain_depth == 1
            assert not plan.full_reaudit_reasons

            inherited = cur.get_unit(stable.unit_id)
            assert (inherited.status, inherited.conclusion, inherited.inherited_from) == ("inherited", "has_hypothesis", "run_1")
            assert inherited.prefilter["inherited_status"] == "complete"
            current = cur.get_unit(changed.unit_id)
            assert current.status == "pending" and current.prefilter["historical_hypotheses"][0]["path_key"] == changed.path_key
            assert "必须重新取证" in current.prefilter["history_note"]
            prompt = build_analyze_prompt(skill, [], current, [], [], [])
            assert changed.claim in prompt.user and "必须重新取证" in prompt.user
            assert not cur.list_hypotheses(unit_id=changed.unit_id)

            (review,) = cur.list_reviews(stable.id)
            assert (review.verdict, review.reason, review.inherited_from, review.prev_review_id) == (
                "confirmed", latest.reason, "run_1", None,
            )
            assert len(base.list_reviews(stable.id)) == 3
            assert [(e.id, e.sha256) for e in cur.list_evidence(["ev-stable"])] == [(stable_ev.id, stable_ev.sha256)]
            assert {e.id for e in cur.list_evidence()} == {"ev-stable", "ev-mapper"}
            assert cur.list_evidence(["ev-stable"])[0].inherited_from == "run_1"
            assert not cur.list_tool_calls()
            assert {(r.owner_kind, r.tool_call_id, r.run_id) for r in plan.baseline_tool_references} == {
                ("hypothesis", "tc-base", "run_1"), ("step", "tc-base", "run_1"),
            }
            assert cur.list_summaries(symbol_id=STABLE_SYMBOL)[0].validity_key == stable_key
            assert cur.list_step_answers(stable.unit_id)[0].summary_ids == ["S-stable"]

            finding(cur, "run_2", CHANGED_SYMBOL, "changed")
            deltas = {d.root_key: d for d in compute_finding_deltas(cur, "run_2", base, "run_1")}
            assert {k: (d.status, d.finding_id, d.first_seen_run) for k, d in deltas.items()} == {
                "stable": ("persisting", ids["stable"], "run_1"), "changed": ("persisting", ids["changed"], "run_1"),
            }
            assert apply_incremental_inheritance(cur, "run_2", base, "run_1", [skill]) == plan
            assert len(cur.list_reviews(stable.id)) == 1


def test_new_dispatch_edge_invalidates_unchanged_dependency_files(repository, skill):
    with batch(repository, skill, "run_1") as base:
        unit = complete(base, STABLE_SYMBOL)
        base.update_run_status("run_1", "closed")
        (repository / "src/main/java/demo/NewMapper.java").write_text(
            "package demo;\nclass NewMapper implements RecordMapper {\n"
            "    public String title(String code) { return code; }\n}\n",
            encoding="utf-8",
        )
        with batch(repository, skill, "run_2", base="run_1") as cur:
            before = {f.path: f.blob_oid_or_sha256 for f in base.list_files()}
            after = {f.path: f.blob_oid_or_sha256 for f in cur.list_files()}
            assert all(before[path] == after[path] for path in base.get_unit(unit).dep_files)
            plan = apply_incremental_inheritance(cur, "run_2", base, "run_1", [skill])
            assert not plan.full_reaudit_reasons
            assert unit in plan.reanalyze_units and cur.get_unit(unit).status == "pending"


@pytest.mark.parametrize("kind,reason", [
    ("config", f"global_sensitive_file:{CONFIG}"),
    ("filter", "global_controls_changed"),
])
def test_global_changes_disable_inheritance(repository, skill, kind, reason):
    with batch(repository, skill, "run_1") as base:
        stable = complete(base, STABLE_SYMBOL)
        base.update_run_status("run_1", "closed")
        if kind == "config":
            change(repository, CONFIG, "language: en", "language: fr")
        else:
            # The file name also avoids the Skill's *Filter*.java glob.
            (repository / "src/main/java/demo/RequestControl.java").write_text(
                "package demo;\nimport jakarta.servlet.Filter;\nabstract class RequestControl implements Filter {}\n",
                encoding="utf-8",
            )
        with batch(repository, skill, "run_2", base="run_1") as cur:
            plan = apply_incremental_inheritance(cur, "run_2", base, "run_1", [skill])
            assert reason in plan.full_reaudit_reasons[skill.id]
            assert stable in plan.reanalyze_units
            assert not plan.inherited_units


def test_reaudit_reasons_compare_scope_conventions_versions_age_and_chain(repository, skill):
    major, minor, patch = map(int, skill.version.split("."))
    patched = skill.model_copy(update={"version": f"{major}.{minor}.{patch + 1}"})
    minor_bump = skill.model_copy(update={"version": f"{major}.{minor + 1}.0"})
    with batch(repository, skill, "run_1") as base:
        base.upsert_convention(Convention(key="tenant.column", value="tenant_id", status="confirmed"))
        complete(base, STABLE_SYMBOL)
        base.update_run_status("run_1", "closed")
        with batch(repository, skill, "run_2", base="run_1") as cur:
            current = cur.get_run("run_2")
            assert check_full_reaudit_reasons(base, "run_1", current, [patched], [], [], cur_store=cur) == []
            assert check_full_reaudit_reasons(base, "run_1", current, [minor_bump], [], [], cur_store=cur) == [
                f"skill_version_changed:{skill.id}",
            ]
            cur.upsert_convention(Convention(key="tenant.column", value="owner_id", status="confirmed"))
            new_config = CorvusConfig(source={"scope": {"include": ["src/main/java/**"]}})
            reasons = check_full_reaudit_reasons(
                base, "run_1", current, [skill], [], [], cur_store=cur, cur_config=new_config,
                now=datetime.now(UTC) + timedelta(days=91),
            )
            assert set(reasons) == {"scope_changed", "confirmed_conventions_changed", "baseline_too_old"}
            cur.upsert_convention(Convention(key="tenant.column", value="tenant_id", status="confirmed"))
            assert apply_incremental_inheritance(cur, "run_2", base, "run_1", [skill]).chain_depth == 1
            cur.update_run_status("run_2", "closed")
            limited = CorvusConfig(incremental={"max_chain": 1})
            with batch(repository, skill, "run_3", base="run_2", config=limited) as last:
                assert check_full_reaudit_reasons(
                    cur, "run_2", last.get_run("run_3"), [skill], [], q_filters(last), cur_store=last,
                ) == ["inheritance_chain_limit"]
                removed_skill = current.model_copy(update={"skills_lock": {}})
                assert "enabled_skills_changed" in check_full_reaudit_reasons(
                    base, "run_1", removed_skill, [skill], [], [], cur_store=cur,
                )


def test_convention_bulk_accept_requires_unchanged_anchor(repository, skill):
    with batch(repository, skill, "run_1") as base:
        anchor(base, "stable", STABLE, 4)
        anchor(base, "changed", CHANGED, 4)
        base.upsert_convention(Convention(key="stable.rule", value="fixed", status="confirmed", evidence_ids=["stable"]))
        base.upsert_convention(Convention(key="changed.rule", value="old", status="confirmed", evidence_ids=["changed"]))
        uid = complete(base, STABLE_SYMBOL)
        base.upsert_step_answer(StepAnswerRecord(
            unit_id=uid, step_id="convention", answer="Follow confirmed rule", evidence_ids=["convention:changed.rule"],
        ))
        base.update_run_status("run_1", "closed")
        change(repository, CHANGED, "mapper.title(code)", "mapper.title(code.trim())")
        with batch(repository, skill, "run_2", base="run_1") as cur:
            plan = apply_incremental_inheritance(cur, "run_2", base, "run_1", [skill])
            assert {item.key: (item.status, item.can_accept) for item in plan.pending_conventions} == {
                "changed.rule": ("inherited_pending", False), "stable.rule": ("inherited_pending", True),
            }
            assert uid in plan.reanalyze_units
            before = next(c for c in cur.list_conventions() if c.key == "stable.rule")
            cur.upsert_convention(before.model_copy(update={"evidence_ids": []}))
            assert accept_inherited_conventions(cur, "run_2") == []
            cur.upsert_convention(before)
            assert accept_inherited_conventions(cur, "run_2") == ["stable.rule"]
            assert [c.key for c in cur.list_conventions("confirmed")] == ["stable.rule"]
            assert [c.evidence_ids for c in cur.list_conventions("proposed")] == [[]]
            assert [c.key for c in list_inherited_conventions(cur, "run_2")] == ["changed.rule"]
            assert not accept_inherited_conventions(cur, "run_2")


def test_findings_removed_possible_fixed_and_new(repository, skill):
    with batch(repository, skill, "run_1") as base:
        removed = finding(base, "run_1", STABLE_SYMBOL, "removed")
        finding(base, "run_1", CHANGED_SYMBOL, "fixed")
        base.update_run_status("run_1", "closed")
        ids = {f.root_key: f.id for f in base.list_findings()}
        (repository / STABLE).unlink()
        change(repository, CHANGED, "mapper.title(code)", "mapper.title(code.strip())")
        (repository / "src/main/java/demo/NewQueries.java").write_text(
            "package demo;\nclass NewQueries {\n"
            "    RecordMapper mapper;\n"
            "    String find(String key) { return mapper.title(key); }\n}\n",
            encoding="utf-8",
        )
        with batch(repository, skill, "run_2", base="run_1") as cur:
            plan = apply_incremental_inheritance(cur, "run_2", base, "run_1", [skill])
            assert plan.removed_units == [removed.unit_id]
            before = {d.root_key: d.status for d in compute_finding_deltas(cur, "run_2", base, "run_1")}
            assert before == {"removed": "entry_removed"}
            complete(cur, CHANGED_SYMBOL)
            new = "java:demo.NewQueries#find(java.lang.String)"
            finding(cur, "run_2", new, "new")
            maybe = {d.root_key: d for d in compute_finding_deltas(cur, "run_2", base, "run_1")}
            assert {k: d.status for k, d in maybe.items()} == {"removed": "entry_removed", "fixed": "possibly_fixed", "new": "new"}
            assert maybe["fixed"].finding_id == ids["fixed"] and maybe["new"].first_seen_run == "run_2"
            confirm_finding_fixed(cur, "run_2", base, "run_1", "fixed", reviewer="reviewer", reason="Checked the fix")
            after = {d.root_key: d.status for d in compute_finding_deltas(cur, "run_2", base, "run_1")}
            assert after["fixed"] == "fixed"
            with pytest.raises(ValueError, match="possibly fixed"):
                confirm_finding_fixed(cur, "run_2", base, "run_1", "removed", reviewer="reviewer", reason="Removed")
            cur.update_run_status("run_2", "closed")
            with batch(repository, skill, "run_3", base="run_2") as third:
                apply_incremental_inheritance(third, "run_3", cur, "run_2", [skill])
                deltas = {d.root_key: d.status for d in compute_finding_deltas(third, "run_3", cur, "run_2")}
                assert deltas == {"fixed": "fixed", "new": "persisting", "removed": "entry_removed"}


def test_changed_lower_summary_invalidates_reuse_and_baseline_must_be_finalized(repository, skill):
    with batch(repository, skill, "run_1") as base:
        anchor(base, "stable", STABLE, 4)
        anchor(base, "mapper", MAPPER, 2)
        summary(base, "run_1", skill, "S-mapper", MAPPER_SYMBOL, ["mapper"])
        summary(base, "run_1", skill, "S-stable", STABLE_SYMBOL, ["stable"], uses=["S-mapper"])
        uid = complete(base, STABLE_SYMBOL)
        base.add_summary_use(SummaryUse(summary_id="S-stable", unit_id=uid))
        change(repository, MAPPER, "interface RecordMapper", "/* comment */ interface RecordMapper")
        with batch(repository, skill, "run_2", base="run_1") as cur:
            with pytest.raises(ValueError, match="closed or have an exported report"):
                apply_incremental_inheritance(cur, "run_2", base, "run_1", [skill])
            assert get_incremental_plan(cur, "run_2") is None
            reports = base.db_path.parent / "reports"
            assert export_report(base, "run_1", reports).name == "report-r0000.md"
            plan = apply_incremental_inheritance(cur, "run_2", base, "run_1", [skill])
            assert not plan.inherited_summaries and not cur.list_summaries()
            assert uid in plan.reanalyze_units
