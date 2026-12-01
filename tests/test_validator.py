"""Integration tests for T04: evidence verification, relevance, unit status derivation, and scoring."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from corvus import models as m
from corvus.scoring import compute_hypothesis_score, compute_path_key, compute_root_key
from corvus.store import BlackboardStore
from corvus.validator import (
    EvidenceInput,
    Rejection,
    VerifiedEvidence,
    check_relevance,
    derive_unit_status,
    validate_step_answer,
    verify_code_or_config_evidence,
    verify_evidence,
    verify_tool_evidence,
)

CARD_QUERIES_JAVA = """\
package demo.cards;

public class CardQueries {
    private final CardMapper cardMapper;

    public CardQueries(CardMapper cardMapper) {
        this.cardMapper = cardMapper;
    }

    public String previewTitle(MemberContext member, String cardCode) {
        String code = cardCode.trim();
        return cardMapper.previewTitle(code);
    }

    public String memberTitle(MemberContext member, String cardCode) {
        String code = cardCode.trim();
        return cardMapper.memberTitle(member.tenantId(), code);
    }
}
"""

CARD_MAPPER_XML = """\
<mapper namespace="demo.cards.CardMapper">
    <select id="previewTitle" resultType="string">
        SELECT title FROM training_card WHERE card_code = #{cardCode}
    </select>
    <select id="memberTitle" resultType="string">
        SELECT title FROM training_card
        WHERE tenant_id = #{tenantId} AND card_code = #{cardCode}
    </select>
</mapper>
"""

TENANT_INTERCEPTOR_JAVA = """\
package demo.security;

public class TenantInterceptor {
    public boolean ignoreTable(String tableName) {
        return "training_card".equals(tableName);
    }
}
"""

UNRELATED_JAVA = """\
package demo.misc;

public class UnrelatedHelper {
    public String version() {
        return "1.0.0";
    }
}
"""

POM_XML = """\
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
"""

APP_YML = """\
spring:
  application:
    name: training-service
fastjson:
  parser:
    safeMode: false
"""

PREVIEW_SYM = m.java_symbol_id("demo.cards.CardQueries", "previewTitle", ["demo.cards.MemberContext", "java.lang.String"])
MEMBER_SYM = m.java_symbol_id("demo.cards.CardQueries", "memberTitle", ["demo.cards.MemberContext", "java.lang.String"])
MAPPER_PREVIEW_SYM = m.java_symbol_id("demo.cards.CardMapper", "previewTitle", ["java.lang.String"])
SQL_PREVIEW_SYM = m.mybatis_symbol_id("demo.cards.CardMapper", "previewTitle")
SQL_MEMBER_SYM = m.mybatis_symbol_id("demo.cards.CardMapper", "memberTitle")
INTERCEPTOR_SYM = m.java_symbol_id("demo.security.TenantInterceptor")
UNRELATED_SYM = m.java_symbol_id("demo.misc.UnrelatedHelper", "version")


def _make_tenant_skill() -> m.SkillSpec:
    return m.SkillSpec(
        id="tenant-idor",
        version="1.2.0",
        title="租户隔离 / 水平越权读取",
        unit_mode=m.UnitMode.entry,
        skill_path="skills/tenant-idor/SKILL.md",
        sha256="a" * 64,
        raw_markdown="# tenant-idor",
        required_steps=[
            m.RequiredStep(id="resolve_sink", title="定位数据读取", accepts=["code", "summary"]),
            m.RequiredStep(id="tenant_in_query", title="查询中的租户条件", accepts=["code", "summary", "convention"]),
            m.RequiredStep(id="global_filter", title="全局过滤控制", accepts=["code", "config", "convention", "negative_index_proof"]),
            m.RequiredStep(id="caller_restriction", title="调用方限制", accepts=["code", "convention", "negative_index_proof"]),
        ],
    )


@pytest.fixture
def snapshot_root(tmp_path: Path) -> Path:
    src = tmp_path / "src"
    (src / "src/demo/cards").mkdir(parents=True)
    (src / "src/demo/security").mkdir(parents=True)
    (src / "src/demo/misc").mkdir(parents=True)
    (src / "src/main/resources").mkdir(parents=True)

    (src / "src/demo/cards/CardQueries.java").write_text(CARD_QUERIES_JAVA, encoding="utf-8")
    (src / "src/demo/cards/CardMapper.xml").write_text(CARD_MAPPER_XML, encoding="utf-8")
    (src / "src/demo/security/TenantInterceptor.java").write_text(TENANT_INTERCEPTOR_JAVA, encoding="utf-8")
    (src / "src/demo/misc/UnrelatedHelper.java").write_text(UNRELATED_JAVA, encoding="utf-8")
    (src / "pom.xml").write_text(POM_XML, encoding="utf-8")
    (src / "src/main/resources/application.yml").write_text(APP_YML, encoding="utf-8")
    return src


@pytest.fixture
def blackboard(tmp_path: Path) -> BlackboardStore:
    store = BlackboardStore(tmp_path / "run.db")
    store.init_schema()
    store.create_project(m.Project(id="p1", repo_identity="demo/cards", created_at="2026-11-27T00:00:00Z"))
    store.create_run(m.AuditRun(id="run_001", project_id="p1", commit_oid="deadbeef"))
    store.insert_symbols([
        m.SymbolRecord(id=PREVIEW_SYM, kind="method", path="src/demo/cards/CardQueries.java", start_line=10, end_line=13),
        m.SymbolRecord(id=MEMBER_SYM, kind="method", path="src/demo/cards/CardQueries.java", start_line=15, end_line=18),
        m.SymbolRecord(id=MAPPER_PREVIEW_SYM, kind="method", path="src/demo/cards/CardMapper.java", start_line=4, end_line=4),
        m.SymbolRecord(id=SQL_PREVIEW_SYM, kind="sql", path="src/demo/cards/CardMapper.xml", start_line=2, end_line=4),
        m.SymbolRecord(id=SQL_MEMBER_SYM, kind="sql", path="src/demo/cards/CardMapper.xml", start_line=5, end_line=8),
        m.SymbolRecord(id=INTERCEPTOR_SYM, kind="class", path="src/demo/security/TenantInterceptor.java", start_line=3, end_line=7),
        m.SymbolRecord(id=UNRELATED_SYM, kind="method", path="src/demo/misc/UnrelatedHelper.java", start_line=4, end_line=6),
    ])
    store.insert_edges([
        m.EdgeRecord(src=PREVIEW_SYM, dst=MAPPER_PREVIEW_SYM, kind="call"),
        m.EdgeRecord(src=MAPPER_PREVIEW_SYM, dst=SQL_PREVIEW_SYM, kind="mapper"),
        m.EdgeRecord(src=MEMBER_SYM, dst=SQL_MEMBER_SYM, kind="mapper"),
    ])
    store.upsert_targets([
        m.TargetSymbol(id="t_preview", symbol_id=PREVIEW_SYM, target_kind=m.UnitMode.entry),
        m.TargetSymbol(id="t_member", symbol_id=MEMBER_SYM, target_kind=m.UnitMode.entry),
        m.TargetSymbol(id="t_filter", symbol_id=INTERCEPTOR_SYM, target_kind=m.UnitMode.config),
    ])
    store.upsert_unit(m.AuditUnit(id="u_preview", unit_mode=m.UnitMode.entry, target_id="t_preview", skill_id="tenant-idor"))
    store.upsert_unit(m.AuditUnit(id="u_member", unit_mode=m.UnitMode.entry, target_id="t_member", skill_id="tenant-idor"))
    yield store
    store.close()


# ---------------------------------------------------------------- ① exact hit & config metadata

def test_exact_hit_sha256_and_config_metadata(snapshot_root: Path):
    rel = "src/demo/cards/CardQueries.java"
    raw_lines = (snapshot_root / rel).read_bytes().splitlines(keepends=True)
    expected_sha = hashlib.sha256(b"".join(raw_lines[9:13])).hexdigest()

    # Quote with CRLF and dedented leading spaces should still match directly (relocated=False)
    ev = EvidenceInput(
        kind="code",
        path=rel,
        start_line=10,
        end_line=13,
        quote=(
            "public String previewTitle(MemberContext member, String cardCode) {\r\n"
            "  String code = cardCode.trim();\r\n"
            "  return cardMapper.previewTitle(code);\r\n"
            "}\r\n"
        ),
        role="入口传参",
    )
    res = verify_code_or_config_evidence(snapshot_root, ev)
    assert isinstance(res, VerifiedEvidence)
    assert res.relocated is False
    assert (res.start_line, res.end_line) == (10, 13)
    assert res.sha256 == expected_sha

    # pom.xml config evidence extracts resolved Maven coordinates
    pom_ev = EvidenceInput(
        kind="config",
        path="pom.xml",
        start_line=6,
        end_line=10,
        quote=(
            "<dependency>\n"
            "    <groupId>com.alibaba</groupId>\n"
            "    <artifactId>fastjson</artifactId>\n"
            "    <version>${fastjson.version}</version>\n"
            "</dependency>"
        ),
        role="依赖版本声明",
    )
    pom_res = verify_code_or_config_evidence(snapshot_root, pom_ev)
    assert isinstance(pom_res, VerifiedEvidence)
    assert pom_res.relocated is False
    assert pom_res.extracted_meta["dependencies"] == ["com.alibaba:fastjson:1.2.47"]
    assert pom_res.extracted_meta["symbol_ids"] == ["dep:com.alibaba:fastjson:1.2.47"]

    # application.yml config evidence extracts full nested YAML key
    yml_ev = EvidenceInput(
        kind="config",
        path="src/main/resources/application.yml",
        start_line=6,
        end_line=6,
        quote="safeMode: false",
        role="全局配置",
    )
    yml_res = verify_code_or_config_evidence(snapshot_root, yml_ev)
    assert isinstance(yml_res, VerifiedEvidence)
    assert yml_res.extracted_meta["config_keys"] == {"fastjson.parser.safeMode": "false"}


# ---------------------------------------------------------------- ② 1-line offset relocation & ③ rejections

def test_relocated_and_reject_fabricated_ambiguous_and_oversized(snapshot_root: Path):
    rel = "src/demo/cards/CardQueries.java"
    raw_lines = (snapshot_root / rel).read_bytes().splitlines(keepends=True)
    expected_sha = hashlib.sha256(b"".join(raw_lines[11:12])).hexdigest()

    # 1-line offset (claims line 13, actual line 12) -> uniquely relocated
    shifted = EvidenceInput(
        kind="code",
        path=rel,
        start_line=13,
        end_line=13,
        quote="return cardMapper.previewTitle(code);",
    )
    res = verify_code_or_config_evidence(snapshot_root, shifted)
    assert isinstance(res, VerifiedEvidence)
    assert res.relocated is True
    assert (res.start_line, res.end_line) == (12, 12)
    assert res.sha256 == expected_sha

    # Fabricated quote -> rejected with match_count=0
    fabricated = EvidenceInput(
        kind="code",
        path=rel,
        start_line=12,
        end_line=12,
        quote="return cardMapper.previewTitle(member.tenantId(), code);",
    )
    rej = verify_code_or_config_evidence(snapshot_root, fabricated)
    assert isinstance(rej, Rejection)
    assert rej.code == "quote_not_found" and rej.match_count == 0

    # Duplicate line (`String code = cardCode.trim();` is on lines 11 and 16) with wrong line -> ambiguous rejection
    ambiguous = EvidenceInput(
        kind="code",
        path=rel,
        start_line=12,
        end_line=12,
        quote="String code = cardCode.trim();",
    )
    rej_dup = verify_code_or_config_evidence(snapshot_root, ambiguous)
    assert isinstance(rej_dup, Rejection)
    assert rej_dup.code == "quote_ambiguous" and rej_dup.match_count == 2

    # Same duplicate line WITH exact line number -> accepted directly without ambiguity
    exact_dup = EvidenceInput(kind="code", path=rel, start_line=11, end_line=11, quote="String code = cardCode.trim();")
    ok_dup = verify_code_or_config_evidence(snapshot_root, exact_dup)
    assert isinstance(ok_dup, VerifiedEvidence) and ok_dup.relocated is False

    # Exceeding 80-line limit -> rejected
    long_file = snapshot_root / "src/Long.java"
    long_file.write_text("\n".join(f"int x{i} = {i};" for i in range(90)) + "\n", encoding="utf-8")
    too_long = EvidenceInput(
        kind="code",
        path="src/Long.java",
        start_line=1,
        end_line=81,
        quote="\n".join(f"int x{i} = {i};" for i in range(81)),
    )
    rej_len = verify_code_or_config_evidence(snapshot_root, too_long)
    assert isinstance(rej_len, Rejection) and rej_len.code == "line_limit_exceeded"


# ---------------------------------------------------------------- ④ out-of-scope path rejection

def test_out_of_scope_path_and_manifest_rejections(snapshot_root: Path, tmp_path: Path):
    outside = tmp_path / "secret.txt"
    outside.write_text("secret=123\n", encoding="utf-8")

    # Path traversal via ..
    rej_traverse = verify_code_or_config_evidence(
        snapshot_root,
        EvidenceInput(kind="code", path="../secret.txt", start_line=1, end_line=1, quote="secret=123"),
    )
    assert isinstance(rej_traverse, Rejection)
    assert rej_traverse.code == "out_of_scope"
    assert rej_traverse.needs_gap is True and rej_traverse.gap_type == "out_of_scope"

    # Symlink escaping src_root
    escape_link = snapshot_root / "src/leak.txt"
    escape_link.symlink_to(outside)
    rej_link = verify_code_or_config_evidence(
        snapshot_root,
        EvidenceInput(kind="code", path="src/leak.txt", start_line=1, end_line=1, quote="secret=123"),
    )
    assert isinstance(rej_link, Rejection)
    assert rej_link.code == "out_of_scope" and rej_link.needs_gap is True

    # Missing file (e.g. external jar class)
    rej_missing = verify_code_or_config_evidence(
        snapshot_root,
        EvidenceInput(kind="code", path="src/demo/ExternalImpl.java", start_line=1, end_line=1, quote="class X {}"),
    )
    assert isinstance(rej_missing, Rejection)
    assert rej_missing.code == "out_of_scope" and rej_missing.needs_gap is True

    # File exists in snapshot, but excluded from in_scope_paths manifest
    rej_manifest = verify_code_or_config_evidence(
        snapshot_root,
        EvidenceInput(kind="code", path="src/demo/misc/UnrelatedHelper.java", start_line=5, end_line=5, quote='return "1.0.0";'),
        in_scope_paths={"src/demo/cards/CardQueries.java"},
    )
    assert isinstance(rej_manifest, Rejection)
    assert rej_manifest.code == "out_of_scope" and rej_manifest.needs_gap is True


# ---------------------------------------------------------------- relevance & tool evidence

def test_relevance_check_and_tool_evidence_verification(snapshot_root: Path, blackboard: BlackboardStore):
    # On-path entry & SQL are relevant to u_preview
    ev_entry = verify_evidence(
        snapshot_root, blackboard, "run_001",
        EvidenceInput(kind="code", path="src/demo/cards/CardQueries.java", start_line=12, end_line=12,
                      quote="return cardMapper.previewTitle(code);"),
        unit_id="u_preview",
    )
    assert isinstance(ev_entry, VerifiedEvidence) and ev_entry.relevant is True

    ev_sql = verify_evidence(
        snapshot_root, blackboard, "run_001",
        EvidenceInput(kind="code", path="src/demo/cards/CardMapper.xml", start_line=3, end_line=3,
                      quote="SELECT title FROM training_card WHERE card_code = #{cardCode}"),
        unit_id="u_preview",
    )
    assert isinstance(ev_sql, VerifiedEvidence) and ev_sql.relevant is True

    # Sibling safe method in the SAME file is NOT relevant to u_preview (blocks prompt-injection spoofing)
    ev_sibling = verify_evidence(
        snapshot_root, blackboard, "run_001",
        EvidenceInput(kind="code", path="src/demo/cards/CardQueries.java", start_line=17, end_line=17,
                      quote="return cardMapper.memberTitle(member.tenantId(), code);"),
        unit_id="u_preview",
    )
    assert isinstance(ev_sibling, VerifiedEvidence) and ev_sibling.relevant is False

    # Unrelated file is NOT relevant
    ev_unrelated = verify_evidence(
        snapshot_root, blackboard, "run_001",
        EvidenceInput(kind="code", path="src/demo/misc/UnrelatedHelper.java", start_line=5, end_line=5,
                      quote='return "1.0.0";'),
        unit_id="u_preview",
    )
    assert isinstance(ev_unrelated, VerifiedEvidence) and ev_unrelated.relevant is False

    # Global control class (target_kind=config) and pom.xml ARE relevant
    ev_ctrl = verify_evidence(
        snapshot_root, blackboard, "run_001",
        EvidenceInput(kind="code", path="src/demo/security/TenantInterceptor.java", start_line=5, end_line=5,
                      quote='return "training_card".equals(tableName);'),
        unit_id="u_preview",
    )
    assert isinstance(ev_ctrl, VerifiedEvidence) and ev_ctrl.relevant is True

    ev_pom = verify_evidence(
        snapshot_root, blackboard, "run_001",
        EvidenceInput(kind="config", path="pom.xml", start_line=8, end_line=9,
                      quote="<artifactId>fastjson</artifactId>\n<version>${fastjson.version}</version>"),
        unit_id="u_preview",
    )
    assert isinstance(ev_pom, VerifiedEvidence) and ev_pom.relevant is True

    # Adding a valid SharedFact makes UnrelatedHelper relevant
    blackboard.insert_shared_fact(m.SharedFact(
        id="sf_1", scope_symbol_or_path=UNRELATED_SYM, skill_id="tenant-idor", kind="helper_fact", status="valid",
    ))
    assert check_relevance(blackboard, "u_preview", ev_unrelated) is True

    # Tool evidence validation
    blackboard.insert_tool_call(m.ToolCallRecord(
        id="tc_ok", tool="builtin_index", op="q.filters", result_sha256="1" * 64, policy_decision="allow",
    ))
    blackboard.insert_tool_call(m.ToolCallRecord(
        id="tc_deny", tool="builtin_index", op="fs.read_lines", result_sha256="2" * 64, policy_decision="deny",
        policy_reason="out of root",
    ))
    blackboard.insert_tool_call(m.ToolCallRecord(
        id="tc_nohash", tool="builtin_index", op="q.filters", result_sha256="", policy_decision="allow",
    ))

    t_ok = verify_tool_evidence(blackboard, "run_001", EvidenceInput(kind="tool", tool_call_id="tc_ok", item="0"))
    assert isinstance(t_ok, VerifiedEvidence)
    assert t_ok.sha256 == "1" * 64 and t_ok.extracted_meta["is_negative_proof"] is True

    t_deny = verify_tool_evidence(blackboard, "run_001", EvidenceInput(kind="tool", tool_call_id="tc_deny"))
    assert isinstance(t_deny, Rejection) and t_deny.code == "tool_call_denied"

    t_nohash = verify_tool_evidence(blackboard, "run_001", EvidenceInput(kind="tool", tool_call_id="tc_nohash"))
    assert isinstance(t_nohash, Rejection) and t_nohash.code == "tool_call_missing_hash"

    t_wrong_run = verify_tool_evidence(blackboard, "run_999", EvidenceInput(kind="tool", tool_call_id="tc_ok"))
    assert isinstance(t_wrong_run, Rejection) and t_wrong_run.code == "tool_call_wrong_run"


# ---------------------------------------------------------------- ⑤ partial on missing step / irrelevant / gap

def test_derive_unit_status_partial_on_missing_step_irrelevant_or_gap(
    snapshot_root: Path, blackboard: BlackboardStore
):
    skill = _make_tenant_skill()

    # Seed verified relevant evidence + one irrelevant evidence + negative index proof + confirmed convention
    ev_entry = verify_evidence(
        snapshot_root, blackboard, "run_001",
        EvidenceInput(kind="code", path="src/demo/cards/CardQueries.java", start_line=10, end_line=13,
                      quote="public String previewTitle(MemberContext member, String cardCode) {\n"
                            "String code = cardCode.trim();\n"
                            "return cardMapper.previewTitle(code);\n}"),
        unit_id="u_preview",
    )
    ev_sql = verify_evidence(
        snapshot_root, blackboard, "run_001",
        EvidenceInput(kind="code", path="src/demo/cards/CardMapper.xml", start_line=2, end_line=4,
                      quote='<select id="previewTitle" resultType="string">\n'
                            'SELECT title FROM training_card WHERE card_code = #{cardCode}\n</select>'),
        unit_id="u_preview",
    )
    ev_irrelevant = verify_evidence(
        snapshot_root, blackboard, "run_001",
        EvidenceInput(kind="code", path="src/demo/misc/UnrelatedHelper.java", start_line=5, end_line=5,
                      quote='return "1.0.0";'),
        unit_id="u_preview",
    )
    assert isinstance(ev_entry, VerifiedEvidence) and ev_entry.relevant
    assert isinstance(ev_sql, VerifiedEvidence) and ev_sql.relevant
    assert isinstance(ev_irrelevant, VerifiedEvidence) and not ev_irrelevant.relevant

    blackboard.insert_evidence(ev_entry.to_evidence_record("e_entry"))
    blackboard.insert_evidence(ev_sql.to_evidence_record("e_sql"))
    blackboard.insert_evidence(ev_irrelevant.to_evidence_record("e_irrel"))

    blackboard.insert_tool_call(m.ToolCallRecord(
        id="tc_filters", tool="builtin_index", op="q.filters", result_sha256="9" * 64, policy_decision="allow",
    ))
    ev_neg = verify_tool_evidence(blackboard, "run_001", EvidenceInput(kind="tool", tool_call_id="tc_filters"))
    assert isinstance(ev_neg, VerifiedEvidence)
    blackboard.insert_evidence(ev_neg.to_evidence_record("e_neg"))
    blackboard.upsert_convention(m.Convention(key="tenant.caller_guard", value="none", status="confirmed"))

    # Case 5a: only 2 of 4 required steps answered -> forced partial
    blackboard.upsert_step_answer(m.StepAnswerRecord(
        unit_id="u_preview", step_id="resolve_sink", answer="reaches CardMapper.previewTitle", evidence_ids=["e_entry"],
    ))
    blackboard.upsert_step_answer(m.StepAnswerRecord(
        unit_id="u_preview", step_id="tenant_in_query", answer="WHERE lacks tenant_id", evidence_ids=["e_sql"],
    ))
    r_missing = derive_unit_status(blackboard, "run_001", "u_preview", skill)
    assert r_missing.status == "partial" and r_missing.conclusion == "incomplete"
    assert set(r_missing.missing_steps) == {"global_filter", "caller_restriction"}
    assert blackboard.get_unit("u_preview").status == "partial"

    # Case 5b: remaining steps answered, but one relies ONLY on relevant=False evidence -> still partial
    blackboard.upsert_step_answer(m.StepAnswerRecord(
        unit_id="u_preview", step_id="global_filter", answer="checked", evidence_ids=["e_neg"],
    ))
    blackboard.upsert_step_answer(m.StepAnswerRecord(
        unit_id="u_preview", step_id="caller_restriction", answer="fake irrelevant code", evidence_ids=["e_irrel"],
    ))
    r_irrel = derive_unit_status(blackboard, "run_001", "u_preview", skill)
    assert r_irrel.status == "partial" and r_irrel.conclusion == "incomplete"
    assert "caller_restriction" in r_irrel.invalid_steps

    # Proposed (unconfirmed) convention or non-index tool op must NOT satisfy negative_index_proof / convention
    blackboard.upsert_convention(m.Convention(key="tenant.proposed_only", value="none", status="proposed"))
    blackboard.upsert_step_answer(m.StepAnswerRecord(
        unit_id="u_preview", step_id="caller_restriction", answer="proposed conv only",
        shared_fact_ids=["tenant.proposed_only"],
    ))
    r_prop = derive_unit_status(blackboard, "run_001", "u_preview", skill)
    assert r_prop.status == "partial" and "caller_restriction" in r_prop.invalid_steps

    blackboard.insert_tool_call(m.ToolCallRecord(
        id="tc_non_index", tool="decompiler", op="decompile.class", result_sha256="7" * 64, policy_decision="allow",
    ))
    ev_non_idx = verify_tool_evidence(blackboard, "run_001", EvidenceInput(kind="tool", tool_call_id="tc_non_index"))
    assert isinstance(ev_non_idx, VerifiedEvidence) and ev_non_idx.extracted_meta["is_negative_proof"] is False
    blackboard.insert_evidence(ev_non_idx.to_evidence_record("e_non_idx"))
    blackboard.upsert_step_answer(m.StepAnswerRecord(
        unit_id="u_preview", step_id="global_filter", answer="not an exhaustive index scan", evidence_ids=["e_non_idx"],
    ))
    r_non_idx = derive_unit_status(blackboard, "run_001", "u_preview", skill)
    assert r_non_idx.status == "partial" and "global_filter" in r_non_idx.invalid_steps

    # Restore valid negative_index_proof + confirmed convention, then test revocation -> partial
    blackboard.upsert_step_answer(m.StepAnswerRecord(
        unit_id="u_preview", step_id="global_filter", answer="checked", evidence_ids=["e_neg"],
    ))
    blackboard.upsert_step_answer(m.StepAnswerRecord(
        unit_id="u_preview", step_id="caller_restriction", answer="confirmed by convention",
        shared_fact_ids=["tenant.caller_guard"],
    ))
    assert blackboard.revoke_step_answers("u_preview", ["tenant_in_query"]) == 1
    r_rev = derive_unit_status(blackboard, "run_001", "u_preview", skill)
    assert r_rev.status == "partial" and r_rev.missing_steps == ["tenant_in_query"]

    # Case 5c: re-answer revoked step, but add an unresolved Gap -> STILL forced partial
    blackboard.upsert_step_answer(m.StepAnswerRecord(
        unit_id="u_preview", step_id="tenant_in_query", answer="WHERE lacks tenant_id", evidence_ids=["e_sql"],
    ))
    blackboard.insert_gap(m.GapRecord(
        id="g_ext", unit_id="u_preview", step_id="global_filter", type="external_config", need="Nacos config",
    ))
    r_gap = derive_unit_status(blackboard, "run_001", "u_preview", skill)
    assert r_gap.status == "partial" and r_gap.conclusion == "incomplete"
    assert r_gap.gap_ids == ["g_ext"]


# ---------------------------------------------------------------- ⑥ complete verified_safe & has_hypothesis

def test_derive_unit_status_complete_verified_safe_and_has_hypothesis(
    snapshot_root: Path, blackboard: BlackboardStore
):
    skill = _make_tenant_skill()

    ev_member = verify_evidence(
        snapshot_root, blackboard, "run_001",
        EvidenceInput(kind="code", path="src/demo/cards/CardQueries.java", start_line=15, end_line=18,
                      quote="public String memberTitle(MemberContext member, String cardCode) {\n"
                            "String code = cardCode.trim();\n"
                            "return cardMapper.memberTitle(member.tenantId(), code);\n}"),
        unit_id="u_member",
    )
    ev_member_sql = verify_evidence(
        snapshot_root, blackboard, "run_001",
        EvidenceInput(kind="code", path="src/demo/cards/CardMapper.xml", start_line=5, end_line=8,
                      quote='<select id="memberTitle" resultType="string">\n'
                            'SELECT title FROM training_card\n'
                            'WHERE tenant_id = #{tenantId} AND card_code = #{cardCode}\n</select>'),
        unit_id="u_member",
    )
    assert isinstance(ev_member, VerifiedEvidence) and ev_member.relevant
    assert isinstance(ev_member_sql, VerifiedEvidence) and ev_member_sql.relevant
    blackboard.insert_evidence(ev_member.to_evidence_record("e_mem"))
    blackboard.insert_evidence(ev_member_sql.to_evidence_record("e_mem_sql"))

    # Valid MethodSummary backed by verified SQL evidence
    blackboard.upsert_summary(m.MethodSummary(
        id="S-001", symbol_id=SQL_MEMBER_SYM, skill_id="tenant-idor",
        facts=[{"control_status": "applied"}], evidence_ids=["e_mem_sql"], status="valid",
    ))
    # Negative index proof for global_filter + confirmed convention for caller_restriction
    blackboard.insert_tool_call(m.ToolCallRecord(
        id="tc_f", tool="builtin_index", op="q.filters", result_sha256="8" * 64, policy_decision="allow",
    ))
    ev_tool = verify_tool_evidence(blackboard, "run_001", EvidenceInput(kind="tool", tool_call_id="tc_f"))
    assert isinstance(ev_tool, VerifiedEvidence)
    blackboard.insert_evidence(ev_tool.to_evidence_record("e_tool"))
    blackboard.upsert_convention(m.Convention(key="tenant.identity_source", value="MemberContext", status="confirmed"))

    # Answer all 4 required steps with verified control evidence, summary, negative proof, convention — NO hypotheses
    blackboard.upsert_step_answer(m.StepAnswerRecord(
        unit_id="u_member", step_id="resolve_sink", answer="calls CardMapper.memberTitle", evidence_ids=["e_mem"],
    ))
    blackboard.upsert_step_answer(m.StepAnswerRecord(
        unit_id="u_member", step_id="tenant_in_query", answer="binds member.tenantId() in WHERE", summary_ids=["S-001"],
    ))
    blackboard.upsert_step_answer(m.StepAnswerRecord(
        unit_id="u_member", step_id="global_filter", answer="no global filter needed", evidence_ids=["e_tool"],
    ))
    blackboard.upsert_step_answer(m.StepAnswerRecord(
        unit_id="u_member", step_id="caller_restriction", answer="MemberContext injected by gateway",
        shared_fact_ids=["convention:tenant.identity_source"],
    ))

    res_safe = derive_unit_status(blackboard, "run_001", "u_member", skill)
    assert res_safe.status == "complete"
    assert res_safe.conclusion == "verified_safe"
    assert blackboard.list_hypotheses(unit_id="u_member") == []
    assert blackboard.get_unit("u_member").conclusion == "verified_safe"

    # Superseding the relied-upon summary immediately fails the step check -> drops back to partial
    blackboard.update_summary_status("S-001", "superseded")
    chk = validate_step_answer(blackboard, "run_001", skill.required_steps[1],
                               blackboard.list_step_answers("u_member")[1], skill.id)
    assert chk.satisfied is False
    res_sup = derive_unit_status(blackboard, "run_001", "u_member", skill)
    assert res_sup.status == "partial" and res_sup.conclusion == "incomplete"

    # Restoring summary and adding a non-stale hypothesis -> complete (has_hypothesis)
    blackboard.update_summary_status("S-001", "valid")
    blackboard.upsert_hypothesis(m.HypothesisRecord(
        id="H-001", unit_id="u_member",
        path_key=compute_path_key("tenant-idor", MEMBER_SYM, [SQL_MEMBER_SYM], SQL_MEMBER_SYM),
        root_key=compute_root_key("tenant-idor", SQL_MEMBER_SYM, "tenant_condition"),
        claim="test hypothesis",
    ))
    res_hyp = derive_unit_status(blackboard, "run_001", "u_member", skill)
    assert res_hyp.status == "complete" and res_hyp.conclusion == "has_hypothesis"


# ---------------------------------------------------------------- ⑦ keys & hypothesis scoring

def test_path_root_keys_and_hypothesis_scoring():
    # Stable 16-hex SHA-256 keys; root_key merges two entries hitting the same sink
    pk1 = compute_path_key("tenant-idor@1.2.0", PREVIEW_SYM, [MAPPER_PREVIEW_SYM], SQL_PREVIEW_SYM)
    pk1_nov = compute_path_key("tenant-idor", PREVIEW_SYM, [MAPPER_PREVIEW_SYM], SQL_PREVIEW_SYM)
    pk2 = compute_path_key("tenant-idor", MEMBER_SYM, [MAPPER_PREVIEW_SYM], SQL_PREVIEW_SYM)
    assert pk1 == pk1_nov and len(pk1) == 16 and pk1 != pk2

    rk1 = compute_root_key("tenant-idor@1.2.0", SQL_PREVIEW_SYM, "Tenant_Condition")
    rk2 = compute_root_key("tenant-idor", SQL_PREVIEW_SYM, "tenant_condition")
    assert rk1 == rk2 and len(rk1) == 16

    def mk_ev(eid: str, kind: str = "code", *, relocated: bool = False, relevant: bool = True) -> m.EvidenceRecord:
        return m.EvidenceRecord(
            id=eid, kind=kind, path="src/A.java", start_line=1, end_line=2,
            sha256="a" * 64, status="verified", relocated=relocated, relevant=relevant,
        )

    hyp_low_conf = m.HypothesisRecord(
        id="H-1", unit_id="u1", path_key=pk1, root_key=rk1, claim="missing tenant filter", agent_confidence=0.1,
    )
    hyp_high_conf = m.HypothesisRecord(
        id="H-2", unit_id="u1", path_key=pk1, root_key=rk1, claim="missing tenant filter", agent_confidence=0.99,
    )

    evs_1 = [mk_ev("e1")]
    evs_2 = [mk_ev("e1"), mk_ev("e2")]
    evs_3 = [mk_ev("e1"), mk_ev("e2"), mk_ev("e3", kind="config")]

    # Score increases with verified code/config evidence and ignores agent_confidence
    s1 = compute_hypothesis_score(hyp_low_conf, evs_1)
    s2 = compute_hypothesis_score(hyp_low_conf, evs_2)
    s3 = compute_hypothesis_score(hyp_low_conf, evs_3)
    s3_high_conf = compute_hypothesis_score(hyp_high_conf, evs_3)
    assert 0.0 < s1 < s2 < s3 <= 1.0
    assert s3 == s3_high_conf

    # Challenge verdicts: not_found > undetermined (neutral) >> refuted (<= 0.15)
    ch_not_found = m.ChallengeRecord(
        id="c1", target_type="hypothesis", target_id="H-1", verdict=m.ChallengeVerdict.not_found,
    )
    ch_undet = m.ChallengeRecord(
        id="c2", target_type="hypothesis", target_id="H-1", verdict=m.ChallengeVerdict.undetermined,
    )
    ch_refuted = m.ChallengeRecord(
        id="c3", target_type="hypothesis", target_id="H-1", verdict=m.ChallengeVerdict.refuted, evidence_ids=["e_ref"],
    )
    s_not_found = compute_hypothesis_score(hyp_low_conf, evs_3, challenge=ch_not_found)
    s_undet = compute_hypothesis_score(hyp_low_conf, evs_3, challenge=ch_undet)
    s_refuted = compute_hypothesis_score(hyp_low_conf, evs_3, challenge=ch_refuted)
    assert s_not_found > s_undet == s3
    assert s_refuted <= 0.15
    assert s_not_found - s_refuted >= 0.65

    # Gap caps score at <= 0.55 even with strong evidence + not_found challenge
    s_gap = compute_hypothesis_score(hyp_low_conf, evs_3, challenge=ch_not_found, has_gap=True)
    assert s_gap <= 0.55

    # Relocated evidence and disputed summary apply small penalties
    s_reloc = compute_hypothesis_score(hyp_low_conf, [mk_ev("e1", relocated=True), mk_ev("e2"), mk_ev("e3")])
    s_disputed = compute_hypothesis_score(hyp_low_conf, evs_3, summary_disputed=True)
    assert s_reloc < s3 and s_disputed < s3


def test_relevance_context_avoids_pydantic_full_table_scans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Relevance check uses indexed SQL on symbols(path) and reuses RelevanceContext across evidence items."""
    from corvus.indexer.query import build_index
    from corvus.prefilter import generate_and_prefilter_units
    from corvus.skills import discover_skills
    from corvus.validator import build_relevance_context, check_relevance

    root = Path(__file__).resolve().parents[1]
    sample_dir = root / "examples" / "sample"
    with BlackboardStore(tmp_path / "run.db") as store:
        store.init_schema()
        store.create_project(m.Project(id="p1", repo_identity="demo/sample", created_at="2026-12-01T00:00:00Z"))
        store.create_run(m.AuditRun(id="run_001", project_id="p1"))
        build_index(store, "run_001", sample_dir)
        skills = list(discover_skills(root / "skills", enabled=["tenant-idor"]).values())
        generate_and_prefilter_units(store, "run_001", skills)
        preview = next(
            u for u in store.list_units(skill_id="tenant-idor")
            if u.applicable and "previewTitle" in u.prefilter["entry_symbol"]
        )

        # Ensure neither list_edges() nor list_symbols() Pydantic full scans are called
        monkeypatch.setattr(store, "list_edges", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("list_edges called")))
        monkeypatch.setattr(store, "list_symbols", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("list_symbols called")))

        ctx = build_relevance_context(store, preview.id)
        in_path = EvidenceInput(
            id="e1", kind="code",
            path="src/main/java/demo/cards/CardQueries.java",
            start_line=1, end_line=40, quote="previewTitle",
        )
        unrelated = EvidenceInput(
            id="e2", kind="code",
            path="src/main/java/demo/ops/ShellRunner.java",
            start_line=1, end_line=25, quote="runShell",
        )
        assert check_relevance(store, preview.id, in_path, relevance_ctx=ctx) is True
        assert check_relevance(store, preview.id, unrelated, relevance_ctx=ctx) is False
