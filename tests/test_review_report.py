"""Integration tests for T09: review verdicts, root-cause Finding merge, and MD/JSON reports."""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from corvus import models as m
from corvus.report import DISCLAIMER, SECTION_TITLES, export_report, render_json_report, render_markdown_report
from corvus.review import (
    GapBlockedError,
    ReviewConflict,
    batch_review_by_root,
    get_review_queue,
    submit_review,
    sync_findings,
)
from corvus.scoring import compute_path_key, compute_root_key
from corvus.skills import discover_skills
from corvus.snapshot import freeze_skills_snapshot
from corvus.store import BlackboardStore
from corvus.validator import EvidenceInput, VerifiedEvidence, verify_code_or_config_evidence

ROOT = Path(__file__).resolve().parents[1]
RUN = "run_001"

CONTROLLER_JAVA = "src/main/java/demo/cards/CardController.java"
QUERIES_JAVA = "src/main/java/demo/cards/CardQueries.java"
MAPPER_XML = "src/main/resources/demo/cards/CardMapper.xml"
SHELL_JAVA = "src/main/java/demo/ops/ShellRunner.java"

CONTROLLER_PREVIEW = m.java_symbol_id("demo.cards.CardController", "preview", ["demo.cards.MemberContext", "java.lang.String"])
CONTROLLER_LEGACY = m.java_symbol_id("demo.cards.CardController", "legacy", ["demo.cards.MemberContext", "java.lang.String"])
PREVIEW_TITLE = m.java_symbol_id("demo.cards.CardQueries", "previewTitle", ["demo.cards.MemberContext", "java.lang.String"])
MEMBER_TITLE = m.java_symbol_id("demo.cards.CardQueries", "memberTitle", ["demo.cards.MemberContext", "java.lang.String"])
EXPORT = m.java_symbol_id("demo.cards.CardQueries", "export", ["demo.cards.MemberContext", "java.lang.String"])
EDITION = m.java_symbol_id("demo.cards.CardQueries", "editionLabel", ["java.lang.String"])
STATS = m.java_symbol_id("demo.cards.CardQueries", "stats")
MAPPER_PREVIEW = m.java_symbol_id("demo.cards.CardMapper", "previewTitle", ["java.lang.String"])
SQL_PREVIEW = m.mybatis_symbol_id("demo.cards.CardMapper", "previewTitle")
SQL_MEMBER = m.mybatis_symbol_id("demo.cards.CardMapper", "memberTitle")
RUN_SHELL = m.java_symbol_id("demo.ops.ShellRunner", "runShell", ["java.lang.String"])

# two controller entries share one tenant-less SQL; `previewTitle` itself is a third path to it
ROOT_SHARED_SQL = compute_root_key("tenant-idor", SQL_PREVIEW, "tenant_condition")
ROOT_HOT_METHOD = compute_root_key("tenant-idor", PREVIEW_TITLE, "tenant_condition")
ROOT_SHELL = compute_root_key("cmd-injection", RUN_SHELL, "shell_concat")
ROOT_STATS = compute_root_key("tenant-idor", STATS, "tenant_condition")

PREVIEW_CHAIN = [CONTROLLER_PREVIEW, PREVIEW_TITLE, MAPPER_PREVIEW, SQL_PREVIEW]


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.fixture
def board(tmp_path):
    """A real run.db over a real 2-skill snapshot: 8 units, 6 hypotheses under 4 root keys, 2 gaps."""
    src, run_dir = tmp_path / "src", tmp_path / "run"
    _write(src, CONTROLLER_JAVA, """\
package demo.cards;

public class CardController {
    private final CardQueries cardQueries;

    public String preview(MemberContext member, String cardCode) {
        return cardQueries.previewTitle(member, cardCode);
    }

    public String legacy(MemberContext member, String cardCode) {
        return cardQueries.previewTitle(member, cardCode);
    }
}
""")
    _write(src, QUERIES_JAVA, """\
package demo.cards;

public class CardQueries {
    private final CardMapper cardMapper;

    public String previewTitle(MemberContext member, String cardCode) {
        String code = cardCode.trim();
        return cardMapper.previewTitle(code);
    }

    public String memberTitle(MemberContext member, String cardCode) {
        String code = cardCode.trim();
        return cardMapper.memberTitle(member.tenantId(), code);
    }

    public String export(MemberContext member, String cardCode) {
        return cardMapper.previewTitle(cardCode);
    }

    public String editionLabel(String cardCode) {
        return "2026";
    }
}
""")
    _write(src, MAPPER_XML, """\
<mapper namespace="demo.cards.CardMapper">
    <select id="previewTitle" resultType="string">
        SELECT title FROM training_card WHERE card_code = #{cardCode}
    </select>
    <select id="memberTitle" resultType="string">
        SELECT title FROM training_card
        WHERE tenant_id = #{tenantId} AND card_code = #{cardCode}
    </select>
</mapper>
""")
    _write(src, SHELL_JAVA, """\
package demo.ops;

public class ShellRunner {
    public int runShell(String cmd) {
        return new ProcessBuilder("sh", "-c", cmd).start().waitFor();
    }
}
""")
    _write(src, "pom.xml", """\
<project>
    <properties>
        <fastjson.version>1.2.47</fastjson.version>
    </properties>
    <dependencies>
        <dependency>
            <groupId>com.alibaba</groupId>
            <artifactId>fastjson</artifactId>
            <version>${fastjson.version}</version>
        </dependency>
    </dependencies>
</project>
""")

    skills = discover_skills(ROOT / "skills", enabled=["tenant-idor", "cmd-injection"])
    lock = freeze_skills_snapshot(list(skills.values()), run_dir / "skills")
    store = BlackboardStore(run_dir / "run.db")
    store.init_schema()
    store.create_project(m.Project(id="p1", repo_identity="demo/training-cards", created_at="2026-11-27T11:00:00Z"))
    store.create_run(m.AuditRun(
        id=RUN, project_id="p1", commit_oid="abc123", manifest_sha256="f" * 64, tools_lock_sha256="d" * 64,
        skills_lock=lock, budget={"max_tokens": 2_000_000}, status="review_pending",
        agents={role: {"adapter": "mock", "model": model} for role, model in (
            ("recon", "mock-opus"), ("summarize", "mock-opus"), ("analyze", "mock-opus"),
            ("followup", "mock-opus"), ("challenge", "mock-codex"))},
    ))
    store.upsert_artifacts([m.Artifact(id="a1", filename="app.jar", sha256="c" * 64, role="app")])
    store.insert_symbols([
        m.SymbolRecord(id=CONTROLLER_PREVIEW, kind="method", path=CONTROLLER_JAVA, start_line=6, end_line=8),
        m.SymbolRecord(id=CONTROLLER_LEGACY, kind="method", path=CONTROLLER_JAVA, start_line=10, end_line=12),
        m.SymbolRecord(id=PREVIEW_TITLE, kind="method", path=QUERIES_JAVA, start_line=6, end_line=9),
        m.SymbolRecord(id=MEMBER_TITLE, kind="method", path=QUERIES_JAVA, start_line=11, end_line=14),
        m.SymbolRecord(id=EXPORT, kind="method", path=QUERIES_JAVA, start_line=16, end_line=18),
        m.SymbolRecord(id=MAPPER_PREVIEW, kind="method", path=QUERIES_JAVA, start_line=4, end_line=4),
        m.SymbolRecord(id=SQL_PREVIEW, kind="sql", path=MAPPER_XML, start_line=2, end_line=4),
        m.SymbolRecord(id=SQL_MEMBER, kind="sql", path=MAPPER_XML, start_line=5, end_line=8),
        m.SymbolRecord(id=RUN_SHELL, kind="method", path=SHELL_JAVA, start_line=4, end_line=6),
    ])
    store.insert_edges([
        m.EdgeRecord(src=CONTROLLER_PREVIEW, dst=PREVIEW_TITLE, kind="call"),
        m.EdgeRecord(src=CONTROLLER_LEGACY, dst=PREVIEW_TITLE, kind="call"),
        m.EdgeRecord(src=PREVIEW_TITLE, dst=MAPPER_PREVIEW, kind="call"),
        m.EdgeRecord(src=EXPORT, dst=MAPPER_PREVIEW, kind="call"),
        m.EdgeRecord(src=MAPPER_PREVIEW, dst=SQL_PREVIEW, kind="mapper"),
        m.EdgeRecord(src=MEMBER_TITLE, dst=SQL_MEMBER, kind="mapper"),
    ])
    store.upsert_targets([m.TargetSymbol(id=tid, symbol_id=sym, target_kind=kind) for tid, sym, kind in (
        ("t_preview", CONTROLLER_PREVIEW, "entry"), ("t_legacy", CONTROLLER_LEGACY, "entry"),
        ("t_member", MEMBER_TITLE, "entry"), ("t_export", EXPORT, "entry"), ("t_hot", PREVIEW_TITLE, "entry"),
        ("t_edition", EDITION, "entry"), ("t_stats", STATS, "entry"), ("t_shell", RUN_SHELL, "sink"),
    )])
    reach = {"verdict": "reach", "sinks": [SQL_PREVIEW]}
    store.upsert_unit(m.AuditUnit(id="U-001", unit_mode="entry", target_id="t_preview", skill_id="tenant-idor",
                                  prefilter={**reach, "chain": PREVIEW_CHAIN}, status="complete", conclusion="has_hypothesis",
                                  reason="all 4 required steps verified; 1 active hypothesis(es)"))
    store.upsert_unit(m.AuditUnit(id="U-002", unit_mode="entry", target_id="t_legacy", skill_id="tenant-idor",
                                  prefilter={**reach, "chain": [CONTROLLER_LEGACY, *PREVIEW_CHAIN[1:]]},
                                  status="complete", conclusion="has_hypothesis",
                                  reason="all 4 required steps verified; 1 active hypothesis(es)"))
    store.upsert_unit(m.AuditUnit(id="U-003", unit_mode="entry", target_id="t_member", skill_id="tenant-idor",
                                  prefilter={"verdict": "reach", "sinks": [SQL_MEMBER]}, status="complete",
                                  conclusion="verified_safe",
                                  reason="all 4 required steps verified; control confirmed safe"))
    store.upsert_unit(m.AuditUnit(id="U-004", unit_mode="entry", target_id="t_edition", skill_id="tenant-idor",
                                  applicable=False, prefilter={"verdict": "no_reach_closed", "chain": [EDITION], "sinks": []},
                                  status="not_applicable",
                                  reason="prefilter excluded (no_reach_closed): closed call graph reaches no target sink"))
    store.upsert_unit(m.AuditUnit(id="U-101", unit_mode="sink", target_id="t_shell", skill_id="cmd-injection",
                                  prefilter={"verdict": "reach", "chain": [RUN_SHELL], "sinks": [RUN_SHELL]},
                                  status="partial", conclusion="incomplete", reason="unresolved gaps: G-1"))
    store.upsert_unit(m.AuditUnit(id="U-102", unit_mode="entry", target_id="t_export", skill_id="tenant-idor",
                                  prefilter={**reach, "chain": [EXPORT, MAPPER_PREVIEW, SQL_PREVIEW]},
                                  status="complete", conclusion="has_hypothesis",
                                  reason="all 4 required steps verified; 1 active hypothesis(es)"))
    store.upsert_unit(m.AuditUnit(id="U-104", unit_mode="entry", target_id="t_hot", skill_id="tenant-idor",
                                  prefilter={**reach, "chain": PREVIEW_CHAIN[1:]}, status="complete",
                                  conclusion="has_hypothesis", reason="all 4 required steps verified; 1 active hypothesis(es)"))
    store.upsert_unit(m.AuditUnit(id="U-105", unit_mode="entry", target_id="t_stats", skill_id="tenant-idor",
                                  prefilter=reach, status="partial", conclusion="incomplete",
                                  reason="invalid steps: global_filter"))

    # evidence with real SHA-256 from the snapshot, via the T04 verifier
    def evidence(eid, kind, path, start, end, quote, role):
        res = verify_code_or_config_evidence(src, EvidenceInput(
            kind=kind, path=path, start_line=start, end_line=end, quote=quote, role=role))
        assert isinstance(res, VerifiedEvidence)
        return res.to_evidence_record(eid)

    preview_method = ("public String previewTitle(MemberContext member, String cardCode) {\n"
                      "String code = cardCode.trim();\nreturn cardMapper.previewTitle(code);\n}")
    sql_quote = ('<select id="previewTitle" resultType="string">\n'
                 "SELECT title FROM training_card WHERE card_code = #{cardCode}\n</select>")
    store.insert_tool_call(m.ToolCallRecord(id="tc_1", tool="builtin_index", op="q.filters", result_sha256="9" * 64))
    for record in [
            evidence("e1", "code", CONTROLLER_JAVA, 6, 8, "public String preview(MemberContext member, String cardCode) {\n"
                    "return cardQueries.previewTitle(member, cardCode);\n}", "入口传参"),
            evidence("e2", "code", QUERIES_JAVA, 6, 9, preview_method, "热点方法"),
            evidence("e3", "code", MAPPER_XML, 2, 4, sql_quote, "查询条件"),
            evidence("e4", "code", CONTROLLER_JAVA, 10, 12, "public String legacy(MemberContext member, String cardCode) {\n"
                    "return cardQueries.previewTitle(member, cardCode);\n}", "入口传参"),
            evidence("e5", "config", "pom.xml", 6, 10, "<dependency>\n<groupId>com.alibaba</groupId>\n"
                    "<artifactId>fastjson</artifactId>\n<version>${fastjson.version}</version>\n</dependency>", "依赖版本声明"),
            evidence("e6", "code", SHELL_JAVA, 5, 5, 'return new ProcessBuilder("sh", "-c", cmd).start().waitFor();', "sh -c 进程调用"),
            evidence("e7", "code", QUERIES_JAVA, 11, 14, "public String memberTitle(MemberContext member, String cardCode) {\n"
                    "String code = cardCode.trim();\nreturn cardMapper.memberTitle(member.tenantId(), code);\n}", "入口传参"),
            evidence("e8", "code", MAPPER_XML, 5, 8, '<select id="memberTitle" resultType="string">\nSELECT title FROM training_card\n'
                    "WHERE tenant_id = #{tenantId} AND card_code = #{cardCode}\n</select>", "查询条件"),
            evidence("e9", "code", QUERIES_JAVA, 16, 18, "public String export(MemberContext member, String cardCode) {\n"
                    "return cardMapper.previewTitle(cardCode);\n}", "入口传参"),
            # a rejected (fabricated) record must never reach a Finding
            m.EvidenceRecord(id="e_rej", kind="code", path=MAPPER_XML, start_line=3, end_line=3, sha256="0" * 64,
                             quote="SELECT title FROM training_card WHERE 1=1", role="伪造的查询条件", status="rejected"),
            m.EvidenceRecord(id="e_neg", kind="tool", tool_call_id="tc_1", sha256="9" * 64,
                             observation="q.filters 未发现租户拦截器", item="0", status="verified", relevant=True),
    ]:
        store.insert_evidence(record)

    def hyp(hid, unit, skill_id, root, score, claim, control=""):
        store.upsert_hypothesis(m.HypothesisRecord(
            id=hid, unit_id=unit, path_key=compute_path_key(skill_id, unit, [], hid), root_key=root, claim=claim,
            missing_control=control, score=score, status="pending_review"))

    T, C = "tenant-idor", "cmd-injection"
    hyp("H-001", "U-001", T, ROOT_SHARED_SQL, 0.9, "previewTitle 只按卡号读取，未限制租户", "缺少租户条件")
    hyp("H-002", "U-002", T, ROOT_SHARED_SQL, 0.8, "legacy 复用同一条无租户条件的 SQL", "缺少租户条件")
    hyp("H-102", "U-102", T, ROOT_HOT_METHOD, 0.7, "export 丢弃 member 直接查询", "缺少租户条件")
    hyp("H-101", "U-101", C, ROOT_SHELL, 0.5, "runShell 使用 sh -c 拼接参数", "缺少参数白名单")
    hyp("H-104", "U-104", T, ROOT_HOT_METHOD, 0.4, "热点方法 previewTitle 自身不接收租户值", "缺少租户条件")
    hyp("H-105", "U-105", T, ROOT_STATS, 0.3, "stats 未受租户约束")
    for hid, eid, stance in (("H-001", "e1", "support"), ("H-001", "e3", "support"), ("H-001", "e5", "context"),
                             ("H-001", "e_rej", "support"), ("H-002", "e4", "support"), ("H-002", "e3", "support"),
                             ("H-101", "e6", "support"), ("H-102", "e9", "support"), ("H-104", "e2", "support")):
        store.link_hyp_evidence(m.HypEvidenceLink(hyp_id=hid, evidence_id=eid, stance=stance))

    store.upsert_summary(m.MethodSummary(id="S-001", symbol_id=PREVIEW_TITLE, skill_id="tenant-idor",
                                         facts=[{"control_status": "absent"}], evidence_ids=["e3"], producer_attempt="T-sm-1#1"))
    store.upsert_summary(m.MethodSummary(id="S-002", symbol_id=MAPPER_PREVIEW, skill_id="tenant-idor",
                                         facts=[{"control_status": "unknown"}], status="superseded",
                                         producer_attempt="T-sm-2#1"))
    for unit in ("U-001", "U-002"):
        for step, answer, extra in (("resolve_sink", "命中摘要 S-001", {"evidence_ids": ["e1"], "summary_ids": ["S-001"]}),
                                    ("tenant_in_query", "WHERE 只有 card_code", {"evidence_ids": ["e3"]}),
                                    ("global_filter", "q.filters 未发现拦截器", {"evidence_ids": ["e_neg"]}),
                                    ("caller_restriction", "无上层限制", {"shared_fact_ids": ["convention:tenant.column"]})):
            store.upsert_step_answer(m.StepAnswerRecord(unit_id=unit, step_id=step, answer=answer, **extra))
        store.add_summary_use(m.SummaryUse(summary_id="S-001", unit_id=unit, step_id="resolve_sink"))
    for step in ("resolve_sink", "tenant_in_query", "global_filter", "caller_restriction"):
        store.upsert_step_answer(m.StepAnswerRecord(
            unit_id="U-003", step_id=step, answer="租户条件来自当前登录身份",
            evidence_ids=["e7"] if step == "resolve_sink" else ["e8"]))
    store.upsert_step_answer(m.StepAnswerRecord(unit_id="U-102", step_id="resolve_sink", answer="曾依赖 S-002",
                                                summary_ids=["S-002"], revoked=True))
    store.upsert_step_answer(m.StepAnswerRecord(unit_id="U-102", step_id="tenant_in_query", answer="缺少租户条件",
                                                evidence_ids=["e9"]))
    store.upsert_step_answer(m.StepAnswerRecord(unit_id="U-101", step_id="caller_exposure", answer="缺材料", gap_id="G-1"))
    store.upsert_convention(m.Convention(key="tenant.column", value="tenant_id", status="confirmed",
                                         active_refs=["references/mybatis-plus-tenant.md"]))
    store.upsert_convention(m.Convention(key="tenant.identity_source", value="MemberContext.tenantId()"))

    store.insert_gap(m.GapRecord(id="G-1", unit_id="U-101", step_id="caller_exposure", type="missing_artifact",
                                 need="网关路由配置未随附"))
    store.insert_gap(m.GapRecord(id="G-2", hyp_id="H-102", type="external_config", need="对象存储桶策略"))
    store.insert_challenge(m.ChallengeRecord(id="CH-1", target_type="hypothesis", target_id="H-001",
                                             model="mock-codex", verdict="not_found",
                                             counter_claim="未发现隐式租户拦截器", searched_tool_calls=["tc_1"]))
    store.insert_challenge(m.ChallengeRecord(id="CH-2", target_type="hypothesis", target_id="H-101",
                                             model="mock-codex", verdict="refuted", counter_claim="cmd 仅来自常量",
                                             evidence_ids=["e6"]))

    for tid, ttype, unit in (("T-tp-1", "tool_prepare", None), ("T-recon", "recon", None), ("T-sm-1", "summarize", None),
                             ("T-an-1", "analyze", "U-001"), ("T-an-2", "analyze", "U-002"),
                             ("T-fu-1", "followup", "U-101"), ("T-ch-1", "challenge", "U-001")):
        store.enqueue_task(m.TaskRecord(id=tid, type=ttype, unit_id=unit, dedup_key=tid, status="succeeded"))
    for task, no, role, model, status, tin, tout, cost in (
            ("T-recon", 1, "recon", "mock-opus", "succeeded", 50_000, 2_000, 0.5),
            ("T-sm-1", 1, "summarize", "mock-opus", "succeeded", 30_000, 5_000, 0.2),
            ("T-an-1", 1, "analyze", "mock-opus", "rejected", 40_000, 4_000, 0.3),
            ("T-an-1", 2, "analyze", "mock-opus", "succeeded", 20_000, 3_000, 0.2),
            ("T-an-2", 1, "analyze", "mock-opus", "succeeded", 25_000, 2_000, 0.2),
            ("T-fu-1", 1, "followup", "mock-opus", "blocked", 8_000, 1_000, 0.05),
            ("T-ch-1", 1, "challenge", "mock-codex", "succeeded", 15_000, 1_000, 0.1)):
        store.insert_attempt(m.AttemptRecord(task_id=task, no=no, agent_role=role, model=model, status=status,
                                             tokens_in=tin, tokens_out=tout, cost=cost))
    # measured history takes precedence over SKILL.md cost_defaults for analyze
    store.upsert_usage_stat(m.UsageStat(skill_id="tenant-idor", task_type="analyze", model="mock-opus",
                                        tokens_p50=30_000, tokens_p90=45_000, samples=3))
    for seq, stage, event_type, role, detail in (
            (1, "summarize", "summary_hit", "summarize", {"summary_id": "S-001", "detail": "生成热点摘要 S-001"}),
            (2, "invalidation", "summary_superseded", "human", {"summary_id": "S-002", "detail": "人工标记有误，级联撤销步骤回答"}),
            (3, "analyze", "gap_blocked", "followup", {"detail": "网关路由配置不在快照中"})):
        store.insert_explore_event(m.ExploreEvent(run_id=RUN, seq=seq, stage=stage, event_type=event_type, agent_role=role,
                                                  detail=detail, created_at="2026-11-27T11:10:00Z"))

    yield store, run_dir, src
    store.close()


def review_all_but_one(store):
    """A human reviewed every hypothesis except H-102 (7 reviews => revision r0007)."""
    submit_review(store, RUN, "H-001", "confirmed", "入口丢弃 member，SQL 只有卡号条件", "alice")
    submit_review(store, RUN, "H-001", "dismissed", "网关已补租户校验（误判）", "alice")
    submit_review(store, RUN, "H-001", "confirmed", "网关校验不覆盖该路由，确认存在", "alice")
    submit_review(store, RUN, "H-002", "confirmed", "legacy 复用同一条 SQL", "bob")
    submit_review(store, RUN, "H-101", "inconclusive", "网关路由配置未随附", "carol")
    submit_review(store, RUN, "H-104", "inconclusive", "对象存储桶策略", "carol")
    submit_review(store, RUN, "H-105", "dismissed", "stats 只读常量", "carol")
    # its summary was invalidated: the confirmation is kept as history, flagged for re-verification
    store.update_hypothesis("H-002", status="stale")


# ---------------------------------------------------------------- ①② queue, gap hard block, optimistic lock

def test_review_queue_is_score_ordered_and_skips_safe_or_stale(board):
    store, _, _ = board
    queue = get_review_queue(store, RUN)
    assert [i.hyp.id for i in queue] == ["H-001", "H-002", "H-102", "H-101", "H-104", "H-105"]

    h1, h101, h102 = queue[0], queue[3], queue[2]
    assert (h1.unit.id, h1.skill_version, h1.score, h1.finding_id) == ("U-001", "1.2.0", 0.9, None)
    assert h1.target_symbol == CONTROLLER_PREVIEW and h1.path == PREVIEW_CHAIN
    assert [e.id for e in h1.evidences] == ["e1", "e3", "e5", "e_rej"] and h1.stances["e5"] == "context"
    assert h1.summaries == ["S-001"] and [s.step_id for s in h1.steps] == [
        "resolve_sink", "tenant_in_query", "global_filter", "caller_restriction"]
    assert (h1.challenge.verdict, h1.challenge.model, h1.challenge.counter_claim) == (
        "not_found", "mock-codex", "未发现隐式租户拦截器")
    assert h1.gaps == [] and h1.reviews == [] and h1.root_group == ["H-001", "H-002"]
    assert h101.gaps[0].id == "G-1" and h101.challenge.verdict == "refuted"     # unit-level gap
    assert h102.gaps[0].id == "G-2" and h102.root_group == ["H-102", "H-104"]  # hypothesis-level gap

    # a verified_safe unit and a stale hypothesis never enter the queue
    store.upsert_hypothesis(m.HypothesisRecord(id="H-009", unit_id="U-003", path_key="pk9", root_key="rk9",
                                               claim="should not be queued", score=0.99, status="pending_review"))
    store.upsert_hypothesis(m.HypothesisRecord(id="H-008", unit_id="U-001", path_key="pk8", root_key="rk8",
                                               claim="stale", score=0.98, status="stale"))
    for include in (False, True):
        assert "H-009" not in [i.hyp.id for i in get_review_queue(store, RUN, include_reviewed=include)]
        assert "H-008" not in [i.hyp.id for i in get_review_queue(store, RUN, include_reviewed=include)]

    # once judged, a hypothesis leaves the default queue; include_reviewed brings it back with its verdict
    first = submit_review(store, RUN, "H-001", "confirmed", "入口丢弃 member", "alice")
    assert [i.hyp.id for i in get_review_queue(store, RUN)] == ["H-002", "H-102", "H-101", "H-104", "H-105"]
    again = {i.hyp.id: i for i in get_review_queue(store, RUN, include_reviewed=True)}
    assert again["H-001"].reviews == [first] and again["H-001"].finding_id == "F-001"
    assert again["H-001"].hyp.status == "confirmed" and again["H-002"].finding_id is None


def test_confirm_refused_while_gap_open(board):
    store, _, _ = board
    # unit-level gap (+ partial unit)
    with pytest.raises(GapBlockedError) as unit_gap:
        submit_review(store, RUN, "H-101", "confirmed", "看起来可达", "alice")
    assert "G-1" in str(unit_gap.value) and "网关路由配置未随附" in str(unit_gap.value) and "partial" in str(unit_gap.value)
    # hypothesis-level gap
    with pytest.raises(GapBlockedError) as hyp_gap:
        submit_review(store, RUN, "H-102", "confirmed", "看起来可达", "alice")
    assert "G-2" in str(hyp_gap.value) and "inconclusive 或 dismissed" in str(hyp_gap.value)
    # a partial unit blocks even without any gap row
    with pytest.raises(GapBlockedError) as partial:
        submit_review(store, RUN, "H-105", "confirmed", "看起来可达", "alice")
    assert "U-105" in str(partial.value) and "invalid steps: global_filter" in str(partial.value)
    assert store.list_reviews() == [] and store.list_findings() == []
    assert store.get_hypothesis("H-101").status == "pending_review"

    # the two other verdicts stay allowed and become the hypothesis status
    r1 = submit_review(store, RUN, "H-101", "inconclusive", "网关路由配置未随附", "alice")
    r2 = submit_review(store, RUN, "H-102", "dismissed", "入口已下线", "alice")
    assert (r1.verdict, r2.verdict) == ("inconclusive", "dismissed")
    assert store.get_hypothesis("H-101").status == "inconclusive" and store.list_findings() == []


def test_optimistic_lock_and_append_only_reviews(board):
    store, _, _ = board
    first = submit_review(store, RUN, "H-001", "confirmed", "入口丢弃 member", "alice", expected_prev_review_id=0)
    assert first.id == 1 and first.prev_review_id is None
    # a stale expectation is refused and writes nothing
    with pytest.raises(ReviewConflict):
        submit_review(store, RUN, "H-001", "dismissed", "旧页面提交", "bob", expected_prev_review_id=0)
    assert len(store.list_reviews(hyp_id="H-001")) == 1
    # a re-verdict on top of the newest review links the chain
    second = submit_review(store, RUN, "H-001", "dismissed", "误报", "bob", expected_prev_review_id=first.id)
    assert second.prev_review_id == first.id and store.get_hypothesis("H-001").status == "dismissed"
    # None skips the lock: what the workbench sends for a never-reviewed hypothesis
    third = submit_review(store, RUN, "H-001", "confirmed", "复核后确认", "alice")
    assert third.prev_review_id == second.id

    # reviews are append-only
    with pytest.raises(sqlite3.IntegrityError):
        store.conn.execute("UPDATE reviews SET verdict='dismissed' WHERE id=?", (first.id,))
    # a verdict needs a reason, a reviewer and a known value
    for verdict, reason, reviewer in (("confirmed", "  ", "alice"), ("confirmed", "有据", ""),
                                       ("maybe", "有据", "alice")):
        with pytest.raises(ValueError):
            submit_review(store, RUN, "H-002", verdict, reason, reviewer)
    assert store.current_revision(RUN) == 3


# ---------------------------------------------------------------- ③ root merge, real-time change, stable numbering

def test_same_root_merges_into_one_finding_and_changes_in_real_time(board):
    store, _, _ = board
    submit_review(store, RUN, "H-001", "confirmed", "入口丢弃 member", "alice")
    f1 = sync_findings(store, RUN)[0]
    assert (f1.id, f1.root_key, f1.severity, f1.skill_id, f1.first_seen_run) == (
        "F-001", ROOT_SHARED_SQL, "high", "tenant-idor", RUN)                # severity defaults to the skill's
    assert f1.title == "previewTitle 只按卡号读取，未限制租户" and f1.remediation == "补全缺失的控制：缺少租户条件"
    assert f1.impact == "H-001 CardController#preview()"

    # the second confirmed hypothesis of the same root joins the same Finding
    submit_review(store, RUN, "H-002", "confirmed", "legacy 同样未限制租户", "bob")
    assert [f.id for f in sync_findings(store, RUN)] == ["F-001"]
    assert store.list_findings()[0].impact == "H-001 CardController#preview()；H-002 CardController#legacy()"
    # another root gets the next number; an explicit severity overrides the skill default
    submit_review(store, RUN, "H-104", "confirmed", "热点方法自身丢弃 member", "bob", severity="critical")
    assert [(f.id, f.severity) for f in sync_findings(store, RUN)] == [("F-001", "high"), ("F-002", "critical")]
    reviews_before = [tuple(r) for r in store.conn.execute("SELECT * FROM reviews ORDER BY id")]

    # dismissing one member shrinks the merge result immediately
    submit_review(store, RUN, "H-002", "dismissed", "legacy 已下线", "bob")
    assert store.list_findings()[0].impact == "H-001 CardController#preview()"
    # dismissing the last member retires F-001 from the effective list; nothing is deleted or rewritten
    submit_review(store, RUN, "H-001", "dismissed", "已修复", "bob")
    assert [f.id for f in sync_findings(store, RUN)] == ["F-002"]
    assert sorted(f.id for f in store.list_findings()) == ["F-001", "F-002"]
    reviews_after = [tuple(r) for r in store.conn.execute("SELECT * FROM reviews ORDER BY id")]
    assert reviews_after[:len(reviews_before)] == reviews_before and len(reviews_after) == len(reviews_before) + 2
    # re-confirming revives the same number instead of allocating a new one
    revived = submit_review(store, RUN, "H-001", "confirmed", "回归验证仍存在", "alice")
    assert revived.prev_review_id == 5
    assert [(f.id, f.first_seen_run) for f in sync_findings(store, RUN)] == [("F-001", RUN), ("F-002", RUN)]


def test_finding_keeps_baseline_number_and_new_findings_continue_after_it(board):
    store, _, _ = board
    # what T12's inheritance leaves in the new batch: the baseline row for the same root_key
    store.upsert_finding(m.FindingRecord(id="F-007", root_key=ROOT_SHARED_SQL, skill_id="tenant-idor", severity="high",
                                         title="基线标题", remediation="基线修复建议", first_seen_run="run_000"))
    submit_review(store, RUN, "H-001", "confirmed", "入口丢弃 member", "alice")
    submit_review(store, RUN, "H-104", "confirmed", "热点方法自身丢弃 member", "bob")
    f7, f8 = sync_findings(store, RUN)
    # the inherited row keeps number, name and first-seen batch; only its members are this batch's
    assert (f7.id, f7.first_seen_run, f7.severity, f7.title, f7.remediation) == (
        "F-007", "run_000", "high", "基线标题", "基线修复建议")
    assert f7.impact == "H-001 CardController#preview()"
    # a root first confirmed in this batch continues numbering after the inherited one
    assert (f8.id, f8.first_seen_run, f8.title) == ("F-008", RUN, "热点方法 previewTitle 自身不接收租户值")


def test_batch_review_by_root_is_all_or_nothing(board):
    store, _, _ = board
    reviews = batch_review_by_root(store, RUN, ROOT_SHARED_SQL, "confirmed", "同一条无租户条件 SQL", "alice")
    assert [r.hyp_id for r in reviews] == ["H-001", "H-002"]
    assert [(f.id, f.impact.count("H-")) for f in store.list_findings()] == [("F-001", 2)]
    assert {store.get_hypothesis(h).status for h in ("H-001", "H-002")} == {"confirmed"}
    assert [i.hyp.id for i in get_review_queue(store, RUN)] == ["H-102", "H-101", "H-104", "H-105"]

    # one blocked member refuses the whole root before anything is written
    with pytest.raises(GapBlockedError) as blocked:
        batch_review_by_root(store, RUN, ROOT_HOT_METHOD, "confirmed", "同一条链", "alice")
    assert "H-102" in str(blocked.value) and "G-2" in str(blocked.value) and "整批" in str(blocked.value)
    assert store.list_reviews(hyp_id="H-102") == [] and store.list_reviews(hyp_id="H-104") == []
    assert store.get_hypothesis("H-104").status == "pending_review" and len(store.list_findings()) == 1
    # the non-confirming verdicts go through for every member of the root
    assert [r.verdict for r in batch_review_by_root(
        store, RUN, ROOT_HOT_METHOD, "inconclusive", "对象存储桶策略", "carol")] == ["inconclusive", "inconclusive"]
    with pytest.raises(KeyError):
        batch_review_by_root(store, RUN, "rk-unknown", "dismissed", "x", "carol")


# ---------------------------------------------------------------- ④ Markdown / JSON report, versioned export

def _sha256_of(src: Path, rel: str, start: int, end: int) -> str:
    return hashlib.sha256(b"".join((src / rel).read_bytes().splitlines(keepends=True)[start - 1:end])).hexdigest()


def test_markdown_and_json_reports_cover_all_eight_sections(board, tmp_path):
    store, _, src = board
    review_all_but_one(store)
    text = render_markdown_report(store, RUN, src)
    plain = text.replace("\\", "")                      # undo markdown escaping before matching
    assert plain.startswith("# demo/training-cards · run_001 · 阶段报告\n")
    assert "裁决版本 r0007" in text
    for number, title in enumerate(SECTION_TITLES, 1):
        assert f"## {number}. {title}" in text, title

    # 1 batch & skills: commit, snapshot hash, SKILL.md versions, active references, agent models, artifacts
    assert "`abc123`" in text and "f" * 64 in text and "d" * 64 in text
    assert "租户隔离 / 水平越权读取 (`tenant-idor`) | entry | 1.2.0" in text
    assert "references/mybatis-plus-tenant.md" in text
    assert "challenge　mock-codex（adapter mock）" in text and "app.jar" in text and "c" * 64 in text
    # 2 cost: plan estimate vs measured attempts per agent role
    assert "| analyze | mock-opus | 2 | 3 | 60.0 | 90.0 | 94.0 | 0.70 |" in text       # usage_stats over cost_defaults
    assert "| recon | mock-opus | 1 | 1 | 100.0 | 200.0 | 52.0 | 0.50 |" in text         # run-level task: both skills
    assert "| followup | mock-opus | 1 | 1 | 50.0 | 100.0 | 9.0 | 0.05 |" in text
    assert "| 合计 |  | 6 | 7 | 440.0 | 830.0 | 206.0 | 1.55 |" in text
    assert "tool_prepare" not in text
    # 3 coverage per skill with the fixed disclaimer (8 units: 7 applicable, 5 complete, 2 partial)
    assert "| tenant-idor | 6 | 5/6 | 1 | 4 | 1 | 0 | 0 | 0 | 0 | 1 | 1 / 1 / 0 / 0 | 1 | 1 |" in text
    assert "| cmd-injection | 1 | 0/1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 / 0 / 0 / 0 | 0 | 1 |" in text
    assert "| 全部检查项 | 7 | 5/7 | 1 | 4 | 2 | 0 | 0 | 0 | 0 | 1 | 1 / 1 / 0 / 0 | 1 | 2 |" in text
    assert DISCLAIMER in text
    # 4 findings merged by root cause: entries, SHA-256 snippets, summaries, challenge, reviewer & reason
    assert "### F-001 · [tenant-idor] previewTitle 只按卡号读取，未限制租户" in text
    assert "- 受影响入口　H-001 CardController#preview()；H-002 CardController#legacy()" in text
    assert "| H-002（待重新核实） | U-002 | CardController#legacy() | 0.80 |" in text
    assert "mock-codex → 未找到反证：未发现隐式租户拦截器" in text
    assert "| alice | 网关校验不覆盖该路由，确认存在 |" in text and "| bob | legacy 复用同一条 SQL |" in text
    assert "- 关联方法摘要　S-001" in text and "- 修复建议　补全缺失的控制：缺少租户条件" in text
    sql_sha = _sha256_of(src, MAPPER_XML, 2, 4)
    assert f"[支持] e3 · code · 查询条件 · {MAPPER_XML}:2-4 · sha256 `{sql_sha}`" in text
    assert f"- **H-001、H-002** [支持] e3" in text                 # shared by both entries: merged view shows it once
    assert text.count(f"sha256 `{sql_sha}`") == 1
    assert "```xml\n    <select id=\"previewTitle\" resultType=\"string\">\n        SELECT title FROM training_card WHERE card_code = #{cardCode}\n    </select>\n```" in text
    assert "[背景] e5 · config · 依赖版本声明 · pom.xml:6-10" in text
    assert "e_rej" not in text and "伪造的查询条件" not in text and "SHA-256 与当前快照不一致" not in text
    assert "尚无生效的 Finding" not in text and "已退出生效列表" not in text
    # 5 open items aggregated by the material that is missing
    assert "### 需要：网关路由配置未随附\n\n- 缺口 G-1（missing_artifact）· 单元 U-101 · 步骤 caller_exposure\n" \
           "- 假设 H-101（cmd-injection · ShellRunner#runShell()，得分 0.50）· 裁决 #5（carol）判为证据不足" in plain
    assert "### 需要：对象存储桶策略\n\n- 缺口 G-2（external_config）· 假设 H-102\n" in plain
    assert "待重新核实（依赖的方法摘要或共享事实已失效，历史裁决保留）" in text
    assert "- H-002 · 单元 U-002 · CardController#legacy() · 最近裁决 已确认" in text
    # 6 unit coverage incl. verified_safe and the prefilter basis of excluded units
    assert "| U-003 | tenant-idor | entry | CardQueries#memberTitle() | complete / verified_safe | — | 0 | " \
           "预筛 reach · all 4 required steps verified; control confirmed safe |" in text
    assert "| U-004 | tenant-idor | entry | CardQueries#editionLabel() | not_applicable | — | 0 | " \
           "预筛 no_reach_closed · prefilter excluded (no_reach_closed): closed call graph reaches no target sink |" in plain
    assert "| U-101 | cmd-injection | sink | ShellRunner#runShell() | partial / incomplete | H-101 | 1 |" in text
    # 7 summary reuse and invalidation records
    assert "| S-001 | tenant-idor | CardQueries#previewTitle() | valid | T-sm-1#1 | 2 | U-001、U-002 |" in text
    assert "- S-002 · CardMapper#previewTitle() · superseded" in text
    assert "- #2 · invalidation / summary_superseded · human · 摘要 S-002 · 人工标记有误，级联撤销步骤回答" in plain
    assert "- 已撤销步骤回答　U-102 / resolve_sink" in plain
    # 8 append-only re-verdict history
    assert "| 1 | H-001 | U-001 | tenant-idor | 已确认（历史） | — | alice | 入口丢弃 member，SQL 只有卡号条件 | — |" in text
    assert "| 2 | H-001 | U-001 | tenant-idor | 已排除（历史） | 已确认 → 已排除 | alice | 网关已补租户校验（误判） | — |" in text
    assert "| 3 | H-001 | U-001 | tenant-idor | 已确认 | 已排除 → 已确认 | alice | 网关校验不覆盖该路由，确认存在 | — |" in text
    assert "| 7 | H-105 | U-105 | tenant-idor | 已排除 | — | carol | stats 只读常量 | — |" in text

    # the same document as JSON: complete, self-consistent and serialisable
    data = render_json_report(store, RUN)
    assert json.loads(json.dumps(data, ensure_ascii=False)) == data
    for key in ("batch", "cost", "summary", "findings", "open_items", "units", "summaries", "review_history"):
        assert key in data, key
    assert (data["stage"], data["revision"], data["batch"]["commit"], data["batch"]["manifest_sha256"]) == (
        "待复核", 7, "abc123", "f" * 64)
    skill = next(s for s in data["batch"]["skills"] if s["id"] == "tenant-idor")
    reference_sha = store.get_run(RUN).skills_lock["tenant-idor"]["references"]["references/mybatis-plus-tenant.md"]
    assert skill["active_references"] == [{"path": "references/mybatis-plus-tenant.md", "sha256": reference_sha}]
    assert next(s for s in data["batch"]["skills"] if s["id"] == "cmd-injection")["active_references"] == []
    assert data["batch"]["agents"]["challenge"] == {"adapter": "mock", "model": "mock-codex"}
    cost = {r["role"]: r for r in data["cost"]["rows"]}
    assert set(cost) == {"recon", "summarize", "analyze", "followup", "challenge"}
    assert cost["analyze"] == {"role": "analyze", "model": "mock-opus", "planned_tasks": 2, "attempts": 3,
                               "p50_k": 60.0, "p90_k": 90.0, "actual_k": 94.0, "cost": 0.7}
    assert data["cost"]["totals"] == {"planned_tasks": 6, "attempts": 7, "p50_k": 440.0, "p90_k": 830.0,
                                      "actual_k": 206.0, "cost": 1.55}
    summary = {s["skill_id"]: s for s in data["summary"]["by_skill"]}
    assert summary["tenant-idor"]["coverage"] == "5/6" and summary["tenant-idor"]["findings_new"] == 1
    assert (summary["cmd-injection"]["partial"], summary["cmd-injection"]["excluded"]) == (1, 0)
    assert data["summary"]["total"]["pending_review"] == 1 and data["summary"]["disclaimer"] == DISCLAIMER

    finding = data["findings"]["active"][0]
    assert (finding["id"], finding["severity"], finding["summaries"], finding["first_seen_run"]) == (
        "F-001", "high", ["S-001"], RUN)
    assert [(e["hyp_id"], e["stale"], e["label"], e["score"]) for e in finding["entries"]] == [
        ("H-001", False, "CardController#preview()", 0.9), ("H-002", True, "CardController#legacy()", 0.8)]
    entry = finding["entries"][0]
    assert [(e["id"], e["stance"], e["hash_matches_snapshot"]) for e in entry["evidences"]] == [
        ("e1", "support", None), ("e3", "support", None), ("e5", "context", None)]
    assert entry["evidences"][1]["sha256"] == sql_sha and entry["evidences"][1]["snippet"] == (
        '<select id="previewTitle" resultType="string">\nSELECT title FROM training_card WHERE card_code = #{cardCode}\n'
        "</select>")
    assert entry["evidences"][1]["path"] == MAPPER_XML and (entry["evidences"][1]["start_line"],
                                                            entry["evidences"][1]["end_line"]) == (2, 4)
    assert entry["challenge"] == {"id": "CH-1", "model": "mock-codex", "verdict": "not_found",
                                  "counter_claim": "未发现隐式租户拦截器", "searched_tool_calls": ["tc_1"]}
    assert entry["review"] == {"id": 3, "reviewer": "alice", "reason": "网关校验不覆盖该路由，确认存在",
                               "inherited_from": None}
    assert entry["path"] == PREVIEW_CHAIN and data["findings"]["retired"] == []

    materials = {x["need"]: x for x in data["open_items"]["by_material"]}
    assert set(materials) == {"网关路由配置未随附", "对象存储桶策略"}
    assert [g["id"] for g in materials["网关路由配置未随附"]["gaps"]] == ["G-1"]
    assert [(h["hyp_id"], h["reviewer"]) for h in materials["网关路由配置未随附"]["hypotheses"]] == [("H-101", "carol")]
    assert [g["id"] for g in materials["对象存储桶策略"]["gaps"]] == ["G-2"]
    assert [(h["hyp_id"], h["reviewer"]) for h in materials["对象存储桶策略"]["hypotheses"]] == [("H-104", "carol")]
    assert data["open_items"]["stale_hypotheses"] == [{
        "hyp_id": "H-002", "unit_id": "U-002", "skill_id": "tenant-idor", "target_symbol": CONTROLLER_LEGACY,
        "label": "CardController#legacy()", "claim": "legacy 复用同一条无租户条件的 SQL", "latest_verdict": "confirmed"}]

    units = {u["id"]: u for u in data["units"]}
    assert (units["U-003"]["status"], units["U-003"]["conclusion"]) == ("complete", "verified_safe")
    assert (units["U-004"]["status"], units["U-004"]["prefilter_verdict"]) == ("not_applicable", "no_reach_closed")
    assert (units["U-101"]["hypotheses"], units["U-101"]["gaps"], units["U-102"]["gaps"]) == (["H-101"], 1, 1)
    assert len(units) == 8
    summaries = {s["id"]: s for s in data["summaries"]["items"]}
    assert (summaries["S-001"]["uses"], summaries["S-001"]["used_by_units"]) == (2, ["U-001", "U-002"])
    assert data["summaries"]["invalid"] == [summaries["S-002"]]
    assert data["summaries"]["invalidations"] == [{
        "id": 2, "seq": 2, "stage": "invalidation", "event_type": "summary_superseded", "agent_role": "human",
        "task_id": None, "summary_id": "S-002", "detail": "人工标记有误，级联撤销步骤回答"}]
    assert data["summaries"]["revoked_step_answers"] == [{
        "unit_id": "U-102", "step_id": "resolve_sink", "gap_id": None, "attempt_ref": None}]
    assert [(r["id"], r["verdict"], r["re_verdict"], r["latest"]) for r in data["review_history"]] == [
        (1, "confirmed", None, False), (2, "dismissed", "confirmed", False), (3, "confirmed", "dismissed", True),
        (4, "confirmed", None, True), (5, "inconclusive", None, True), (6, "inconclusive", None, True),
        (7, "dismissed", None, True)]

    # with a snapshot that no longer matches, the snippet hash is flagged instead of silently trusted
    tampered = tmp_path / "tampered"
    shutil.copytree(src, tampered)
    (tampered / MAPPER_XML).write_text(
        (src / MAPPER_XML).read_text(encoding="utf-8").replace("#{cardCode}", "1 OR 1=1"), encoding="utf-8")
    tampered_text = render_markdown_report(store, RUN, tampered)
    assert tampered_text.count("SHA-256 与当前快照不一致") == 1          # e3, shared by H-001 and H-002
    assert "1 OR 1=1" in tampered_text


def test_export_is_versioned_and_never_overwrites_silently(board):
    store, run_dir, _ = board
    reports = run_dir / "reports"
    # a batch nobody has reviewed yet is revision r0000, with all eight sections in place
    fresh = export_report(store, RUN, reports)
    assert fresh == reports / "report-r0000.md"
    fresh_text = fresh.read_text(encoding="utf-8")
    for number, title in enumerate(SECTION_TITLES, 1):
        assert f"## {number}. {title}" in fresh_text, title
    assert "尚无生效的 Finding" in fresh_text and "尚无人工裁决" in fresh_text
    assert render_json_report(store, RUN)["findings"] == {"active": [], "retired": []}

    review_all_but_one(store)
    path = export_report(store, RUN, reports)
    assert path == reports / "report-r0007.md"
    assert path.read_text(encoding="utf-8") == render_markdown_report(store, RUN)
    assert export_report(store, RUN, reports) == path            # same revision, same content: kept as is

    path.write_text("edited by hand", encoding="utf-8")
    with pytest.raises(FileExistsError):
        export_report(store, RUN, reports)
    assert path.read_text(encoding="utf-8") == "edited by hand"   # never silently overwritten

    as_json = export_report(store, RUN, reports, fmt="json")
    assert as_json == reports / "report-r0007.json"
    assert json.loads(as_json.read_text(encoding="utf-8"))["findings"]["active"][0]["id"] == "F-001"
    with pytest.raises(ValueError):
        export_report(store, RUN, reports, fmt="pdf")
    # judging the last open hypothesis moves on to the next revision as a fully reviewed report
    submit_review(store, RUN, "H-102", "dismissed", "入口仅内部可达", "carol")
    closed = export_report(store, RUN, reports)
    assert closed == reports / "report-r0008.md"
    assert closed.read_text(encoding="utf-8").startswith("# demo/training-cards · run\\_001 · 已复核报告\n")
    # dismissing every member retires F-001: listed as retired, number and name kept
    for hid in ("H-001", "H-002"):                       # H-001 goes first: the title must not drift to H-002's
        submit_review(store, RUN, hid, "dismissed", "已修复", "bob")
    retired = render_json_report(store, RUN)
    assert retired["findings"]["active"] == []
    assert [(f["id"], f["reason"]) for f in retired["findings"]["retired"]] == [
        ("F-001", "当前无已确认假设（H-001: dismissed；H-002: dismissed）")]
    assert "| F-001 | tenant-idor | previewTitle 只按卡号读取，未限制租户 | run\\_001 | 当前无已确认假设（H-001: dismissed；H-002: dismissed） |" \
        in render_markdown_report(store, RUN)
    assert (retired["summary"]["total"]["findings"], retired["summary"]["total"]["findings_retired"]) == (0, 1)
    assert sorted(p.name for p in reports.iterdir()) == [
        "report-r0000.md", "report-r0007.json", "report-r0007.md", "report-r0008.md"]
