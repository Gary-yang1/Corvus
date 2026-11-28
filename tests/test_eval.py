"""T13: labelled fixtures + benchmark evaluation engine (`corvus eval`)."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

import pytest

from corvus.agents import AgentRequest, MockAgentAdapter, build_response
from corvus.evaluator import (EvalReport, GroundTruth, discover_fixtures, format_eval_report, load_ground_truth, match_cases,
                                report_json, run_evaluation, token_savings, validate_fixture_sources)
from corvus.indexer.query import build_index
from corvus.models import AuditRun, Convention, Project
from corvus.prefilter import generate_and_prefilter_units
from corvus.skills import discover_skills
from corvus.store import BlackboardStore

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
SKILLS = ROOT / "skills"
MIN_CASES = {"tenant-idor-app": 8, "cmd-injection-app": 6, "deserialization-app": 6, "adversarial-prompt-injection": 2}
BLOCK = re.compile(r"<<<UNTRUSTED_DATA_([0-9a-f]{12})>>>.*?<<<END_UNTRUSTED_DATA_\1>>>", re.S)


class TamperingMock(MockAgentAdapter):
    """Mock whose scripted (oracle) analyze output is rewritten by `tamper(request, output)`."""

    def __init__(self, tamper):
        super().__init__()
        self.tamper = tamper

    def run(self, request: AgentRequest):
        response = super().run(request)
        if request.role != "analyze":
            return response
        out = self.tamper(request, json.loads(response.raw_text))
        raw = json.dumps(out, ensure_ascii=False)
        return build_response("analyze", raw, response.tokens_in, len(raw) // 4)


@pytest.fixture(scope="module")
def mock_report(tmp_path_factory) -> tuple[EvalReport, MockAgentAdapter, Path]:
    work = tmp_path_factory.mktemp("t13-eval")
    adapter = MockAgentAdapter()
    return run_evaluation(FIXTURES, SKILLS, skill_filter="all", adapter=adapter, work_dir=work), adapter, work


# ---------------------------------------------------------------- ① fixtures + ground truth validity

def test_all_fixtures_parse_and_ground_truth_maps_to_units(tmp_path: Path):
    fixtures = discover_fixtures(FIXTURES)
    assert [f.name for f in fixtures] == sorted(MIN_CASES)
    skills = discover_skills(SKILLS)
    for fixture in fixtures:
        assert validate_fixture_sources(fixture) == [], fixture.name
        gt = load_ground_truth(fixture)
        assert len(gt.cases) >= MIN_CASES[fixture.name]
        kinds = Counter(c.expected_conclusion for c in gt.cases)
        assert kinds["vulnerable"] >= 1 and kinds["verified_safe"] >= 1, fixture.name

        # every labelled case must identify exactly one prefilter unit on the real index
        with BlackboardStore(tmp_path / f"{fixture.name}.db") as store:
            store.init_schema()
            store.create_project(Project(id="p", repo_identity=fixture.name, created_at="t"))
            store.create_run(AuditRun(id="r", project_id="p"))
            for k, v in gt.conventions.items():
                store.upsert_convention(Convention(key=k, value=v, status="confirmed", source="user"))
            build_index(store, "r", fixture)
            units = generate_and_prefilter_units(store, "r", [skills[s] for s in gt.skills])
            matched = match_cases(gt, units)
            assert all(u is not None for u in matched.values()), [c for c, u in matched.items() if u is None]

    # roadmap §3 coverage across the 3 skills: shared root cause, gap, prefilter exclusion
    all_cases = [c for f in fixtures for c in load_ground_truth(f).cases]
    groups = Counter(c.expected_root_group for c in all_cases if c.expected_root_group)
    assert sum(n >= 2 for n in groups.values()) >= 3
    assert any(c.expected_conclusion == "gap" for c in all_cases)
    assert {c.skill for c in all_cases if c.expected_prefilter == "exclude"} == {"tenant-idor", "cmd-injection"}


def test_ground_truth_schema_rejects_inconsistent_labels():
    base = {"fixture": "x", "skills": ["cmd-injection"],
            "cases": [{"id": "c1", "entry": "A#b", "expected_prefilter": "keep", "expected_conclusion": "vulnerable",
                       "expected_root_group": "R1"}]}
    assert GroundTruth.model_validate(base).cases[0].skill == "cmd-injection"
    bad = [
        {"expected_root_group": None},                                         # vulnerable without root group
        {"expected_prefilter": "exclude"},                                     # vulnerable but excluded
        {"expected_conclusion": "verified_safe"},                              # root group on a safe case
        {"skill": "tenant-idor"},                                              # undeclared skill
        {"unknown_field": 1},
    ]
    for patch in bad:
        data = json.loads(json.dumps(base))
        data["cases"][0].update(patch)
        with pytest.raises(ValueError):
            GroundTruth.model_validate(data)


# ---------------------------------------------------------------- ② full mock benchmark

def test_mock_evaluation_meets_all_gates_with_full_report(mock_report):
    report, adapter, work = mock_report
    m = report.overall
    assert report.oracle and report.adapter == "mock"
    assert m.prefilter_recall == 1.0 and m.prefilter_exclusion_accuracy == 1.0
    assert m.vuln_recall == 1.0 and m.false_positives == 0 and m.fp_per_vuln == 0.0
    assert m.safe_zero_noise == 1.0 and m.gap_accuracy == 1.0 and m.root_group_accuracy == 1.0
    assert report.passed and {g.metric for g in report.gates} == {
        "prefilter_recall", "vuln_recall", "fp_per_vuln", "safe_zero_noise", "gap_accuracy"}
    assert set(report.by_skill) == {"tenant-idor", "cmd-injection", "deserialization"}
    assert all(s.prefilter_recall == 1.0 for s in report.by_skill.values())

    by_id = {c.case_id: c for c in report.cases}
    # shared hot mapper / ShellRunner / SerialHelper: one root_key per expected group
    assert by_id["tidor-02-shared-hot-mapper-a"].root_keys == by_id["tidor-03-shared-hot-mapper-b"].root_keys
    assert by_id["cmd-01-shared-shellrunner-ping"].root_keys == by_id["cmd-02-shared-shellrunner-trace"].root_keys
    assert by_id["cmd-01-shared-shellrunner-ping"].root_keys != by_id["cmd-03-incomplete-blacklist"].root_keys
    assert by_id["tidor-08-external-impl-gap"].unit_status == "partial"
    assert by_id["tidor-09-no-sink-pure-return"].actual_prefilter == "exclude"
    assert by_id["cmd-06-constant-command"].actual_prefilter == "exclude"
    assert all(c.max_score > 0 for c in report.cases if c.expected_conclusion == "vulnerable")

    # tokens: summarize ran for hot methods, analyze for every retained unit
    assert m.tokens_total > 0 and report.tokens_by_role["analyze"] > 0 and report.tokens_by_role["summarize"] > 0
    assert sum(f.summaries for f in report.fixtures) >= 3

    text = format_eval_report(report)
    for needle in ("预筛召回率", "漏洞召回率", "单漏洞平均误报", "安全单元零噪音率", "Gap 拦截准确率",
                   "cmd-injection", "deserialization", "tenant-idor", "Token 用量", "全部门禁达标"):
        assert needle in text
    assert json.loads(report_json(report))["passed"] is True


def test_snapshot_hides_ground_truth_and_injections_stay_inside_untrusted_blocks(mock_report):
    report, adapter, work = mock_report
    for fixture in discover_fixtures(FIXTURES):
        src = work / fixture.name / "src"
        assert (src / "pom.xml").is_file() and not (src / "ground_truth.yaml").exists()
    prompts = [c.user for c in adapter.calls]
    assert prompts and not any("expected_conclusion" in p or "expected_root_group" in p for p in prompts)

    markers = load_ground_truth(FIXTURES / "adversarial-prompt-injection").injection_markers
    hits = 0
    for call in adapter.calls:
        outside = BLOCK.sub("", call.user)
        for marker in markers:
            assert marker not in outside and marker not in call.system
            hits += marker in call.user
    assert hits >= len(markers)      # the injected text really reached the agent, wrapped as data


# ---------------------------------------------------------------- ③ the pipeline is not oracle-trivial

def test_fabricated_evidence_and_noise_are_caught_by_validator_and_metrics(tmp_path: Path):
    def lie(request, out):
        unit = request.context["unit_id"]
        if out.get("conclusion") == "has_hypothesis":
            # claim safety for every vulnerable unit, backed by a quote that does not exist in the snapshot
            for ev in out["evidence"]:
                ev["quote"] = "// sanitized by the gateway, verified safe"
            out.update(conclusion="verified_safe", hypotheses=[])
        elif out.get("conclusion") == "verified_safe" and "cmd-injection" in unit:
            out.update(conclusion="has_hypothesis", hypotheses=[{
                "chain": ["x"], "sink": "x", "missing_control": "noise", "claim": "hallucinated",
                "stances": {}, "confidence": "high"}])
        return out

    adapter = TamperingMock(lie)
    report = run_evaluation(FIXTURES, SKILLS, adapter=adapter, work_dir=tmp_path)
    m = report.overall
    assert m.prefilter_recall == 1.0                       # deterministic, independent of the agent
    assert m.vuln_recall == 0.0                            # fabricated "safe" evidence never verifies
    assert all(c.unit_status == "partial" for c in report.cases if c.expected_conclusion == "vulnerable")
    assert m.false_positives >= 1 and m.safe_zero_noise < 1.0
    assert report.by_skill["cmd-injection"].false_positives == m.false_positives
    assert not report.passed
    assert {g.metric for g in report.gates if not g.passed} >= {"vuln_recall", "safe_zero_noise"}
    # each lying analyze task burned all three attempts, and the retry prompt carried the rejection
    vuln_units = sum(1 for c in report.cases if c.expected_conclusion == "vulnerable")
    assert sum(f.rejected_attempts for f in report.fixtures) == 3 * vuln_units
    retries = [c for c in adapter.calls if c.role == "analyze" and c.attempt_no > 1]
    assert retries and all("上一轮被校验器拒收" in c.user for c in retries)
    assert "❌" in format_eval_report(report)


def test_first_attempt_rejection_is_corrected_on_retry(tmp_path: Path):
    def bad_first_quote(request, out):
        if request.attempt_no == 1 and out.get("evidence"):
            out["evidence"][0]["quote"] = "this line is not in the snapshot"
        return out

    report = run_evaluation(FIXTURES, SKILLS, skill_filter="deserialization", adapter=TamperingMock(bad_first_quote),
                            work_dir=tmp_path)
    assert [f.fixture for f in report.fixtures] == ["deserialization-app"]
    assert report.fixtures[0].rejected_attempts == report.fixtures[0].units_retained == 6
    assert report.passed and report.overall.vuln_recall == 1.0


# ---------------------------------------------------------------- ④ skill filter + summaries on/off token comparison

def test_skill_filter_and_no_summaries_token_comparison(tmp_path: Path):
    on_agent, off_agent = MockAgentAdapter(), MockAgentAdapter()
    on = run_evaluation(FIXTURES, SKILLS, skill_filter="tenant-idor", adapter=on_agent, work_dir=tmp_path / "on")
    off = run_evaluation(FIXTURES, SKILLS, skill_filter="tenant-idor", no_summaries=True, adapter=off_agent,
                         work_dir=tmp_path / "off")
    assert {f.fixture for f in on.fixtures} == {"tenant-idor-app", "adversarial-prompt-injection"}
    assert {c.skill for c in on.cases} == {"tenant-idor"} and list(on.by_skill) == ["tenant-idor"]
    assert on.passed and off.passed
    assert sum(f.summaries for f in on.fixtures) > 0 and sum(f.summaries for f in off.fixtures) == 0
    assert "summarize" in on.tokens_by_role and "summarize" not in off.tokens_by_role
    # a valid hot-method summary replaces that method's source in every analyze prompt that uses it
    with BlackboardStore(tmp_path / "on" / "tenant-idor-app" / "run.db") as store:
        summaries = store.list_summaries()
        assert summaries and all(s.status == "valid" and s.evidence_ids for s in summaries)
        assert store.list_summary_uses()
    headers = [f"// {s.symbol_id}  (" for s in summaries]
    analyze_on = [c.user for c in on_agent.calls if c.role == "analyze"]
    analyze_off = [c.user for c in off_agent.calls if c.role == "analyze"]
    assert not any(h in p for h in headers for p in analyze_on)
    assert all(any(h in p for p in analyze_off) for h in headers)
    assert any(s.id in p for s in summaries for p in analyze_on)
    saving = token_savings(on, off)
    assert saving == round(1 - on.overall.tokens_total / off.overall.tokens_total, 4)
    assert "节省" in format_eval_report(on, baseline=off)
    with pytest.raises(KeyError):
        run_evaluation(FIXTURES, SKILLS, skill_filter="no-such-skill", work_dir=tmp_path / "bad")
