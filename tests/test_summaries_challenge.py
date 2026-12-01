"""Integration tests for T11: hot method summaries, cascading invalidation, blind challenge, and ranker."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from shutil import copytree
import threading

import pytest

from corvus import models as m
from corvus.agents.base import AgentRequest
from corvus.agents.mock_adapter import MockAgentAdapter, refuting_challenge
from corvus.agents.schemas import SummarizeOutput, SummaryDispute
from corvus.challenge import (
    make_challenge_handler,
    make_ranker_handler,
    run_challenge_for_hypothesis,
    run_challenge_for_summary,
    run_ranker,
)
from corvus.config import default_config
from corvus.incremental import compute_summary_validity_key
from corvus.indexer.query import build_index
from corvus.mcp_broker import ToolBroker
from corvus.prefilter import generate_and_prefilter_units
from corvus.scheduler import BlackboardScheduler
from corvus.scoring import compute_hypothesis_score, compute_path_key, compute_root_key
from corvus.skills import discover_skills, render_skill_lock
from corvus.snapshot import freeze_source_snapshot
from corvus.store import BlackboardStore
from corvus.summaries import (
    SummaryValidationError,
    compute_validity_key,
    enqueue_hot_summary_tasks,
    find_hot_methods_topo,
    handle_summary_dispute,
    invalidate_summary,
    make_summary_handler,
    save_method_summary,
)
from corvus.tools import BuiltinIndexAdapter, RunContext
from corvus.validator import EvidenceInput, VerifiedEvidence, verify_code_or_config_evidence

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DIR = ROOT / "examples" / "sample"
SKILLS_DIR = ROOT / "skills"

OPS_PATH = "src/main/java/demo/ops/NodeDiagnostics.java"
SHELL_PATH = "src/main/java/demo/ops/ShellRunner.java"
SERIAL_PATH = "src/main/java/demo/serial/SessionDeserializers.java"
MAPPER_JAVA = "src/main/java/demo/cards/CardMapper.java"
MAPPER_XML = "src/main/resources/demo/cards/CardMapper.xml"
QUERIES_JAVA = "src/main/java/demo/cards/CardQueries.java"


def _setup_sample_run(tmp_path: Path, skill_ids: list[str] | None = None):
    run_dir = tmp_path / "run_001"
    src_root = run_dir / "src"
    manifest, snap_files = freeze_source_snapshot(SAMPLE_DIR, src_root)
    skills_map = discover_skills(SKILLS_DIR, enabled=skill_ids or ["tenant-idor", "cmd-injection", "deserialization"])
    skills = list(skills_map.values())

    store = BlackboardStore(run_dir / "run.db")
    store.init_schema()
    store.create_project(m.Project(id="p1", repo_identity="demo/sample", created_at="2026-11-27T00:00:00Z"))
    store.create_run(m.AuditRun(
        id="run_001",
        project_id="p1",
        commit_oid="abc",
        manifest_sha256=manifest,
        skills_lock=render_skill_lock(skills),
    ))
    store.upsert_files(snap_files)
    build_index(store, "run_001", src_root)
    generate_and_prefilter_units(store, "run_001", skills)

    ctx = RunContext(store, "run_001", src_root, run_dir)
    broker = ToolBroker(ctx, adapters=[BuiltinIndexAdapter()])
    cfg = default_config(repo=str(SAMPLE_DIR), skills=list(skills_map))
    return store, run_dir, src_root, cfg, skills_map, broker


# ---------------------------------------------------------------- ① inverse topological sort & cycle breaking

def test_find_hot_methods_inverse_topo_order_and_cycle_breaking(tmp_path: Path):
    with BlackboardStore(tmp_path / "topo.db") as store:
        store.init_schema()
        store.create_project(m.Project(id="p1", repo_identity="demo/topo", created_at="2026-11-27T00:00:00Z"))
        store.create_run(m.AuditRun(id="run_topo", project_id="p1"))

        e1 = "java:demo.Controller#a()"
        e2 = "java:demo.Controller#b()"
        e3 = "java:demo.Controller#c()"
        svc = "java:demo.CardService#getTitle(java.lang.String)"
        mid = "java:demo.CardHelper#wrap(java.lang.String)"
        mapper = "java:demo.CardMapper#previewTitle(java.lang.String)"
        cyc_a = "java:demo.Cycle#ping()"
        cyc_b = "java:demo.Cycle#pong()"

        store.insert_symbols([
            m.SymbolRecord(id=s, kind="method", path=f"src/{s.split(':')[1].split('#')[0]}.java", start_line=1, end_line=10)
            for s in (e1, e2, e3, svc, mid, mapper, cyc_a, cyc_b)
        ])
        # e1,e2,e3 -> svc -> mid (non-hot if threshold=3? no, all 3 pass mid too) -> mapper; plus cycle cyc_a <-> cyc_b
        store.insert_edges([
            m.EdgeRecord(src=e1, dst=svc, kind="call"),
            m.EdgeRecord(src=e2, dst=svc, kind="call"),
            m.EdgeRecord(src=e3, dst=svc, kind="call"),
            m.EdgeRecord(src=svc, dst=mid, kind="call"),
            m.EdgeRecord(src=mid, dst=mapper, kind="call"),
            m.EdgeRecord(src=e1, dst=cyc_a, kind="call"),
            m.EdgeRecord(src=e2, dst=cyc_a, kind="call"),
            m.EdgeRecord(src=e3, dst=cyc_a, kind="call"),
            m.EdgeRecord(src=cyc_a, dst=cyc_b, kind="call"),
            m.EdgeRecord(src=cyc_b, dst=cyc_a, kind="call"),
        ])
        for idx, sym in enumerate((e1, e2, e3), start=1):
            tid = f"t{idx}"
            store.upsert_targets([m.TargetSymbol(id=tid, symbol_id=sym, target_kind=m.UnitMode.entry)])
            store.upsert_unit(m.AuditUnit(
                id=f"u{idx}", unit_mode=m.UnitMode.entry, target_id=tid, skill_id="tenant-idor",
                applicable=True, status=m.UnitStatus.pending,
            ))

        ordered = find_hot_methods_topo(store, "run_topo", "tenant-idor", hot_threshold=3)
        # ① Bottom-most CardMapper#previewTitle MUST precede mid and upper CardService#getTitle
        assert ordered.index(mapper) < ordered.index(mid) < ordered.index(svc)
        # Mutual recursion cycle cyc_a <-> cyc_b terminates and both are present
        assert cyc_a in ordered and cyc_b in ordered


# ---------------------------------------------------------------- ② validity_key, save, dispute & cascade invalidation

def test_save_summary_validity_key_high_citation_and_cascade_invalidation(tmp_path: Path):
    store, run_dir, src_root, cfg, skills_map, broker = _setup_sample_run(tmp_path, ["tenant-idor"])
    try:
        skill = skills_map["tenant-idor"]
        mapper_sym = "java:demo.cards.CardMapper#previewTitle(java.lang.String)"

        # Reject summary without verified evidence
        with pytest.raises(SummaryValidationError):
            save_method_summary(
                store, "run_001", mapper_sym, skill,
                SummarizeOutput(facts={"control_status": "absent"}, taint_flows=[], evidence=[], uses=[]),
                src_root=src_root,
            )

        sum_out = SummarizeOutput(
            facts={"control_status": "absent", "sinks_reached": ["mybatis:demo.cards.CardMapper.previewTitle"]},
            taint_flows=[],
            evidence=[{
                "key": "m1",
                "kind": "code",
                "path": MAPPER_JAVA,
                "start_line": 6,
                "end_line": 6,
                "quote": '    String previewTitle(@Param("code") String cardCode);',
                "role": "参数绑定",
            }],
            uses=[],
        )
        # Save S-001 with citation_count=10 -> triggers high-citation challenge task automatically
        s1 = save_method_summary(
            store, "run_001", mapper_sym, skill, sum_out,
            attempt_ref="T-sum#1", src_root=src_root, summary_id="S-001",
            challenge_threshold=10, citation_count=10,
        )
        assert s1.id == "S-001" and s1.status == "valid"
        # Validity key matches T12 incremental.compute_summary_validity_key bit-for-bit
        assert s1.validity_key == compute_validity_key(store, "run_001", mapper_sym, skill, [])
        assert s1.validity_key == compute_summary_validity_key(store, "run_001", mapper_sym, skill, [])
        assert any(t.type == "challenge" and t.symbol_id == "S-001" for t in store.list_tasks())

        # Save an upper summary S-002 depending on S-001
        upper_sym = "java:demo.cards.CardQueries#previewTitle(demo.cards.MemberContext,java.lang.String)"
        s2 = save_method_summary(
            store, "run_001", upper_sym, skill,
            SummarizeOutput(facts={"control_status": "absent"}, taint_flows=[], evidence=[], uses=["S-001"]),
            src_root=src_root, summary_id="S-002", challenge_threshold=10, citation_count=2,
        )
        assert s2.validity_key == compute_summary_validity_key(store, "run_001", upper_sym, skill, ["S-001"])

        # Wire two units (previewTitle -> H-001, shareTitle -> H-003) using S-001 / S-002
        units = store.list_units(skill_id="tenant-idor")
        u_prev = next(u for u in units if "previewTitle" in u.prefilter["entry_symbol"])
        u_share = next(u for u in units if "shareTitle" in u.prefilter["entry_symbol"])

        store.upsert_step_answer(m.StepAnswerRecord(
            unit_id=u_prev.id, step_id="resolve_sink", answer="via S-001", summary_ids=["S-001"],
        ))
        store.upsert_step_answer(m.StepAnswerRecord(
            unit_id=u_prev.id, step_id="tenant_in_query", answer="via S-001", summary_ids=["S-001"],
        ))
        store.upsert_step_answer(m.StepAnswerRecord(
            unit_id=u_share.id, step_id="resolve_sink", answer="via S-002", summary_ids=["S-002"],
        ))
        store.upsert_hypothesis(m.HypothesisRecord(
            id="H-001", unit_id=u_prev.id, path_key="pk1", root_key="rk1", claim="preview IDOR",
            score=0.9, status=m.HypStatus.pending_review,
        ))
        store.upsert_hypothesis(m.HypothesisRecord(
            id="H-003", unit_id=u_share.id, path_key="pk3", root_key="rk1", claim="share IDOR",
            score=0.9, status=m.HypStatus.pending_review,
        ))
        store.add_summary_use(m.SummaryUse(summary_id="S-001", unit_id=u_prev.id, hyp_id="H-001", step_id="resolve_sink"))
        store.add_summary_use(m.SummaryUse(summary_id="S-001", unit_id=u_prev.id, hyp_id="H-001", step_id="tenant_in_query"))
        store.add_summary_use(m.SummaryUse(summary_id="S-002", unit_id=u_share.id, hyp_id="H-003", step_id="resolve_sink"))
        # Simulate that both units already ran an analyze task earlier
        for uid in (u_prev.id, u_share.id):
            store.update_unit_state(uid, m.UnitStatus.complete, m.UnitConclusion.has_hypothesis)
            store.enqueue_task(m.TaskRecord(
                id=f"T-old-{uid}", type=m.TaskType.analyze, unit_id=uid,
                dedup_key=f"analyze:{uid}", status=m.TaskStatus.succeeded,
            ))

        # Threshold confirmation gate: confirm_over=1 with 2 affected units pauses for confirmation
        preview_rep = invalidate_summary(store, "run_001", "S-001", "wrong branch", "human", force=False, confirm_over=1)
        assert preview_rep.needs_confirm is True and preview_rep.executed is False
        assert set(preview_rep.affected_units) == {u_prev.id, u_share.id}
        assert store.list_summaries(status="valid")  # untouched prior to confirmation

        # ② Confirmed execution cascades to S-001 & S-002, revokes steps, marks H-001 & H-003 stale, re-enqueues tasks
        rep = invalidate_summary(store, "run_001", "S-001", "missed tenant branch", "human", force=True, confirm_over=1)
        assert rep.executed is True and rep.needs_confirm is False
        assert set(rep.affected_summaries) == {"S-001", "S-002"}
        assert set(rep.affected_hypotheses) == {"H-001", "H-003"}
        assert len(rep.reenqueued_tasks) == 2

        sums = {s.id: s.status for s in store.list_summaries()}
        assert sums["S-001"] == "superseded" and sums["S-002"] == "superseded"
        assert store.get_hypothesis("H-001").status == "stale"
        assert store.get_hypothesis("H-003").status == "stale"
        assert store.list_step_answers(u_prev.id, include_revoked=False) == []
        assert all(a.revoked for a in store.list_step_answers(u_prev.id, include_revoked=True))
        assert store.list_step_answers(u_share.id, include_revoked=False) == []
        assert store.get_unit(u_prev.id).status == "pending"
        assert store.get_unit(u_share.id).status == "pending"
        pending_an = [t for t in store.list_tasks(status="pending", type="analyze") if t.unit_id in {u_prev.id, u_share.id}]
        assert len(pending_an) == 2
        assert len(rep.resummarized_tasks) == 1
        assert any(t.type == "summarize" and t.status == "pending" for t in store.list_tasks())
        assert any(e.event_type == "summary_superseded" for e in store.list_explore_events("run_001"))

        # Restoring S-001 rolls back status, pending re-tasks, revoked step answers, and stale hypotheses
        from corvus.summaries import restore_summary
        restored = restore_summary(store, "run_001", "S-001")
        assert restored.status == "valid"
        assert {s.id: s.status for s in store.list_summaries()} == {"S-001": "valid", "S-002": "valid"}
        assert store.get_hypothesis("H-001").status == "pending_review"
        assert store.get_hypothesis("H-003").status == "pending_review"
        assert store.list_step_answers(u_prev.id, include_revoked=False)
        assert not [t for t in store.list_tasks(status="pending") if "after:S-001" in t.dedup_key]
    finally:
        store.close()


def test_handle_summary_dispute_triggers_resummarize_and_invalidation(tmp_path: Path):
    store, run_dir, src_root, cfg, skills_map, broker = _setup_sample_run(tmp_path, ["tenant-idor"])
    try:
        skill = skills_map["tenant-idor"]
        mapper_sym = "java:demo.cards.CardMapper#previewTitle(java.lang.String)"

        s1 = save_method_summary(
            store, "run_001", mapper_sym, skill,
            SummarizeOutput(
                facts={"control_status": "absent"},
                taint_flows=[],
                evidence=[{
                    "key": "m1", "kind": "code", "path": MAPPER_JAVA, "start_line": 6, "end_line": 6,
                    "quote": '    String previewTitle(@Param("code") String cardCode);',
                }],
            ),
            src_root=src_root, summary_id="S-001",
        )
        # Dispute with NO verified evidence is rejected
        bad_res = handle_summary_dispute(
            store, "run_001",
            SummaryDispute(summary=s1.id, reason="no proof", evidence=["missing_ev"]),
            skill, MockAgentAdapter(), src_root=src_root,
        )
        assert bad_res.accepted is False and bad_res.changed is False

        # Insert verified dispute evidence and re-evaluate -> changed conclusion supersedes S-001 and writes S-002
        vr = verify_code_or_config_evidence(
            src_root,
            EvidenceInput(
                kind="code", path=MAPPER_XML, start_line=8, end_line=11,
                quote='    <select id="memberTitle" resultType="string">\n'
                      "        SELECT title FROM training_card\n"
                      "        WHERE tenant_id = #{tenantId} AND card_code = #{code}\n"
                      "    </select>",
            ),
        )
        assert isinstance(vr, VerifiedEvidence)
        store.insert_evidence(vr.to_evidence_record("e_dispute"))

        revised = {
            "facts": {"control_status": "applied", "conditions": "tenant branch enforced"},
            "taint_flows": [],
            "evidence": [{
                "key": "m2", "kind": "code", "path": MAPPER_XML, "start_line": 8, "end_line": 11,
                "quote": '    <select id="memberTitle" resultType="string">\n'
                         "        SELECT title FROM training_card\n"
                         "        WHERE tenant_id = #{tenantId} AND card_code = #{code}\n"
                         "    </select>",
            }],
            "uses": [],
        }
        res = handle_summary_dispute(
            store, "run_001",
            SummaryDispute(summary="S-001", reason="missed tenant filter branch", evidence=["e_dispute"]),
            skill, MockAgentAdapter({"summarize": [revised]}), src_root=src_root, broker=broker,
        )
        assert res.accepted is True and res.changed is True
        assert res.invalidation is not None and res.invalidation.executed is True
        assert res.new_summary_id == "S-002"
        statuses = {s.id: s.status for s in store.list_summaries()}
        assert statuses == {"S-001": "superseded", "S-002": "valid"}
    finally:
        store.close()


# ---------------------------------------------------------------- ③ blind challenge on H-103 / H-203 & summary challenge

def test_blind_challenge_refutes_h103_h203_enforces_isolation_and_downgrades_unbacked(tmp_path: Path):
    store, run_dir, src_root, cfg, skills_map, broker = _setup_sample_run(
        tmp_path, ["cmd-injection", "deserialization"],
    )
    try:
        # Prepare H-103 (safeArpLookup: has HOST_WHITELIST regex + runArgs array)
        u_arp = next(
            u for u in store.list_units(skill_id="cmd-injection")
            if "safeArpLookup" in u.prefilter["entry_symbol"]
        )
        ev_shell = verify_code_or_config_evidence(
            src_root,
            EvidenceInput(
                kind="code", path=SHELL_PATH, start_line=15, end_line=18,
                quote="    String runArgs(String... command) {\n        try {\n"
                      "            Process p = new ProcessBuilder(command).start();\n"
                      "            return new String(p.getInputStream().readAllBytes());",
            ),
        )
        assert isinstance(ev_shell, VerifiedEvidence)
        store.insert_evidence(ev_shell.to_evidence_record("e_103_sink"))
        # Add an analyze step answer & observation with a secret sentinel string to verify blind isolation!
        secret_history = "ANALYZE_SECRET_CHAIN_OF_THOUGHT_XYZ_999"
        store.upsert_step_answer(m.StepAnswerRecord(
            unit_id=u_arp.id, step_id="locate_exec_sink", answer=f"secret {secret_history}", evidence_ids=["e_103_sink"],
        ))
        h103 = m.HypothesisRecord(
            id="H-103", unit_id=u_arp.id,
            path_key=compute_path_key("cmd-injection", u_arp.prefilter["entry_symbol"], [], "ProcessBuilder#start"),
            root_key=compute_root_key("cmd-injection", "ShellRunner#runArgs", "cmd_exec"),
            claim="safeArpLookup passes host to ProcessBuilder",
            missing_control="host_whitelist",
            agent_confidence=0.95,
            status=m.HypStatus.pending_challenge,
        )
        h103.score = compute_hypothesis_score(h103, [store.list_evidence(["e_103_sink"])[0]])
        store.upsert_hypothesis(h103)
        store.link_hyp_evidence(m.HypEvidenceLink(hyp_id="H-103", evidence_id="e_103_sink", stance=m.Stance.support))

        # Prepare H-203 (importSafeProfile: has ObjectInputFilter whitelist)
        u_safe_ser = next(
            u for u in store.list_units(skill_id="deserialization")
            if "importSafeProfile" in u.prefilter["entry_symbol"]
        )
        ev_read = verify_code_or_config_evidence(
            src_root,
            EvidenceInput(
                kind="code", path=SERIAL_PATH, start_line=23, end_line=25,
                quote='            ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("demo.serial.CardProfile;!*"));\n'
                      "            return (CardProfile) ois.readObject();\n        }",
            ),
        )
        assert isinstance(ev_read, VerifiedEvidence)
        store.insert_evidence(ev_read.to_evidence_record("e_203_sink"))
        h203 = m.HypothesisRecord(
            id="H-203", unit_id=u_safe_ser.id,
            path_key=compute_path_key("deserialization", u_safe_ser.prefilter["entry_symbol"], [], "readObject"),
            root_key=compute_root_key("deserialization", "importSafeProfile", "raw_readobject"),
            claim="importSafeProfile calls ObjectInputStream#readObject",
            missing_control="type_whitelist",
            status=m.HypStatus.pending_challenge,
        )
        h203.score = compute_hypothesis_score(h203, [store.list_evidence(["e_203_sink"])[0]])
        store.upsert_hypothesis(h203)
        store.link_hyp_evidence(m.HypEvidenceLink(hyp_id="H-203", evidence_id="e_203_sink", stance=m.Stance.support))

        # ③ Challenge finds real whitelist counter-evidence for H-103 and H-203
        ch_adapter = MockAgentAdapter({
            "challenge": [
                refuting_challenge(
                    "HOST_WHITELIST regex + array args isolate command execution",
                    evidence=[{
                        "key": "c4", "kind": "code", "path": OPS_PATH, "start_line": 21, "end_line": 26,
                        "quote": "    String safeArpLookup(String host) {\n"
                                 "        if (!HOST_WHITELIST.matcher(host).matches()) {\n"
                                 '            throw new IllegalArgumentException("Invalid host");\n'
                                 "        }\n"
                                 '        return shell.runArgs("arp", "-n", host);\n'
                                 "    }",
                    }],
                ),
                refuting_challenge(
                    "ObjectInputFilter enforces strict demo.serial.CardProfile;!* whitelist",
                    evidence=[{
                        "key": "d5", "kind": "code", "path": SERIAL_PATH, "start_line": 23, "end_line": 24,
                        "quote": '            ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("demo.serial.CardProfile;!*"));\n'
                                 "            return (CardProfile) ois.readObject();",
                    }],
                ),
                # Third call: fabricated counter-evidence -> MUST be downgraded to undetermined!
                refuting_challenge(
                    "hallucinated counter-evidence",
                    evidence=[{
                        "key": "fake", "kind": "code", "path": OPS_PATH, "start_line": 1, "end_line": 1,
                        "quote": "this line does not exist anywhere in file",
                    }],
                ),
            ],
        })

        res_103 = run_challenge_for_hypothesis(
            store, "run_001", "H-103", skills_map["cmd-injection"], [], ch_adapter, broker,
        )
        res_203 = run_challenge_for_hypothesis(
            store, "run_001", "H-203", skills_map["deserialization"], [], ch_adapter, broker,
        )

        # Verify blind isolation: Challenge prompt NEVER contains Analyze step history or confidence
        req_103 = ch_adapter.calls[0]
        assert secret_history not in req_103.user and secret_history not in req_103.system
        assert "agent_confidence" not in req_103.user and "0.95" not in req_103.user

        # Verify scores dramatically suppressed to <= 0.15 and pruned events recorded
        assert res_103.challenge.verdict == "refuted" and res_103.new_score <= 0.15
        assert res_103.new_score < res_103.previous_score and res_103.pruned is True
        assert res_203.challenge.verdict == "refuted" and res_203.new_score <= 0.15
        assert res_203.new_score < res_203.previous_score and res_203.pruned is True
        assert store.get_hypothesis("H-103").score == res_103.new_score
        assert store.get_hypothesis("H-203").score == res_203.new_score
        events = store.list_explore_events("run_001")
        assert sum(1 for e in events if e.event_type == "challenge_scan") >= 2
        assert any(e.stage == "challenge" and e.event_type == "pruned" for e in events)

        # Fabricated counter-evidence -> downgraded to undetermined (does NOT drop score to <= 0.15)
        store.update_hypothesis("H-103", score=0.72)
        res_fake = run_challenge_for_hypothesis(
            store, "run_001", "H-103", skills_map["cmd-injection"], [], ch_adapter, broker,
        )
        assert res_fake.downgraded_from_refuted is True
        assert res_fake.challenge.verdict == "undetermined"
        assert res_fake.new_score > 0.15
    finally:
        store.close()


def test_challenge_for_summary_invalidates_on_refutation_and_ranker_never_excludes(tmp_path: Path):
    store, run_dir, src_root, cfg, skills_map, broker = _setup_sample_run(tmp_path, ["cmd-injection"])
    try:
        skill = skills_map["cmd-injection"]
        shell_sym = "java:demo.ops.ShellRunner#runArgs(java.lang.String[])"

        # Create a wrong summary claiming runArgs uses sh -c
        s_bad = save_method_summary(
            store, "run_001", shell_sym, skill,
            SummarizeOutput(
                facts={"control_status": "absent"},
                taint_flows=[{"from": "param[0]", "to": "ProcessBuilder#start", "transform": "shell_c_concat", "sanitized": False}],
                evidence=[{
                    "key": "c5", "kind": "code", "path": SHELL_PATH, "start_line": 15, "end_line": 17,
                    "quote": "    String runArgs(String... command) {\n        try {\n"
                             "            Process p = new ProcessBuilder(command).start();",
                }],
            ),
            src_root=src_root, summary_id="S-010",
        )
        u_arp = next(u for u in store.list_units(skill_id="cmd-injection") if "safeArpLookup" in u.prefilter["entry_symbol"])
        store.upsert_step_answer(m.StepAnswerRecord(
            unit_id=u_arp.id, step_id="locate_exec_sink", answer="used S-010", summary_ids=["S-010"],
        ))
        store.add_summary_use(m.SummaryUse(summary_id="S-010", unit_id=u_arp.id, step_id="locate_exec_sink"))

        ch_adapter = MockAgentAdapter({
            "challenge": [
                refuting_challenge(
                    "runArgs passes String[] directly without sh -c",
                    evidence=[{
                        "key": "c5b", "kind": "code", "path": SHELL_PATH, "start_line": 15, "end_line": 17,
                        "quote": "    String runArgs(String... command) {\n        try {\n"
                                 "            Process p = new ProcessBuilder(command).start();",
                    }],
                ),
            ],
        })
        res = run_challenge_for_summary(
            store, "run_001", s_bad.id, skill, [], ch_adapter, broker,
        )
        assert res.challenge.verdict == "refuted"
        assert res.invalidation is not None and res.invalidation.executed is True
        assert store.list_summaries(status="superseded")[0].id == "S-010"
        assert store.list_step_answers(u_arp.id, include_revoked=False) == []

        # Ranker scores all retained cmd-injection units (0..3) and NEVER excludes any unit (even score=0!)
        retained = [u for u in store.list_units(skill_id="cmd-injection") if u.applicable]
        assert len(retained) == 3
        rank_adapter = MockAgentAdapter({
            "rank": [
                {"score": 3, "reason": "direct sh -c"},
                {"score": 2, "reason": "secondary sh -c"},
                {"score": 0, "reason": "looks sanitized"},
            ],
        })
        scores = run_ranker(store, "run_001", retained, rank_adapter, skills=skills_map, src_root=src_root)
        assert set(scores.values()) == {3, 2, 0}
        # Score 0 MUST remain applicable and NOT become not_applicable!
        for u in store.list_units(skill_id="cmd-injection"):
            if u.id in scores:
                assert u.applicable is True and u.status != "not_applicable"
                assert u.prefilter["rank_score"] == scores[u.id]
    finally:
        store.close()


# ---------------------------------------------------------------- T10 + T11 full scheduler integration

def test_t10_scheduler_with_t11_summary_ranker_and_challenge_hooks(tmp_path: Path):
    store, run_dir, src_root, cfg, skills_map, broker = _setup_sample_run(tmp_path, ["cmd-injection"])
    try:
        skill = skills_map["cmd-injection"]
        # Enqueue hot method summarize task (ShellRunner#runShell, hot_threshold=2)
        sum_tasks = enqueue_hot_summary_tasks(store, "run_001", [skill], hot_threshold=2)
        assert len(sum_tasks) == 1 and "ShellRunner#runShell" in sum_tasks[0].symbol_id

        tc = broker.invoke("q.filters", {}, attempt_ref="human")
        sum_resp = {
            "facts": {"control_status": "absent"},
            "taint_flows": [{"from": "param[0]", "to": "ProcessBuilder#start", "transform": "shell_c_concat", "sanitized": False}],
            "evidence": [{
                "key": "s1", "kind": "code", "path": SHELL_PATH, "start_line": 6, "end_line": 8,
                "quote": '    String runShell(String cmdExpr) {\n        try {\n'
                         '            Process p = new ProcessBuilder("sh", "-c", cmdExpr).start();',
            }],
            "uses": [],
        }

        unit_entry_map = {
            u.id: str(u.prefilter.get("entry_symbol") or "")
            for u in store.list_units(skill_id="cmd-injection")
        }

        def analyze_unit(req: AgentRequest) -> dict:
            sym = unit_entry_map.get(req.context["unit_id"], "") or req.context["target_symbol"]
            if "safeArpLookup" in sym:
                return {
                    "steps": {
                        "locate_exec_sink": {"answer": "runArgs", "evidence": ["e1"]},
                        "trace_taint_source": {"answer": "host param", "evidence": ["e2"]},
                        "check_sanitization": {"answer": "HOST_WHITELIST regex", "evidence": ["e2"]},
                        "caller_exposure": {"answer": "ops diag", "evidence": ["e2"]},
                    },
                    "conclusion": "verified_safe",
                    "evidence": [
                        {
                            "key": "e1", "kind": "code", "path": SHELL_PATH, "start_line": 15, "end_line": 17,
                            "quote": "    String runArgs(String... command) {\n        try {\n"
                                     "            Process p = new ProcessBuilder(command).start();",
                        },
                        {
                            "key": "e2", "kind": "code", "path": OPS_PATH, "start_line": 21, "end_line": 26,
                            "quote": "    String safeArpLookup(String host) {\n"
                                     "        if (!HOST_WHITELIST.matcher(host).matches()) {\n"
                                     '            throw new IllegalArgumentException("Invalid host");\n'
                                     "        }\n"
                                     '        return shell.runArgs("arp", "-n", host);\n'
                                     "    }",
                        },
                    ],
                    "hypotheses": [],
                    "candidate_summaries": [], "shared_facts": [], "summary_disputes": [], "gaps": [], "followups": [],
                }
            # pingNode / traceNode reuse S-001 summary and emit a hypothesis
            is_ping = "pingNode" in sym
            return {
                "steps": {
                    "locate_exec_sink": {"answer": "via S-001", "summaries": ["S-001"]},
                    "trace_taint_source": {"answer": "concat arg", "evidence": ["e1"]},
                    "check_sanitization": {"answer": "none", "evidence": ["e1"]},
                    "caller_exposure": {"answer": "diag endpoint", "evidence": ["e1"]},
                },
                "conclusion": "has_hypothesis",
                "evidence": [{
                    "key": "e1", "kind": "code", "path": OPS_PATH,
                    "start_line": 13 if is_ping else 17,
                    "end_line": 15 if is_ping else 19,
                    "quote": (
                        '    String pingNode(String targetHost) {\n        return shell.runShell("ping -c 1 " + targetHost);\n    }'
                        if is_ping else
                        '    String traceNode(String routeTarget) {\n        return shell.runShell("traceroute -m 4 " + routeTarget);\n    }'
                    ),
                }],
                "hypotheses": [{
                    "chain": [sym, "java:demo.ops.ShellRunner#runShell(java.lang.String)"],
                    "sink": "java:demo.ops.ShellRunner#runShell(java.lang.String)",
                    "missing_control": "shell_c_concat",
                    "claim": "command injection via ShellRunner#runShell",
                    "stances": {"e1": "support", "S-001": "support"},
                    "confidence": "high",
                }],
                "candidate_summaries": [], "shared_facts": [], "summary_disputes": [], "gaps": [], "followups": [],
            }

        mock_primary = MockAgentAdapter({
            "rank": [
                {"score": 3, "reason": "high"},
                {"score": 2, "reason": "mid"},
                {"score": 1, "reason": "low"},
            ],
            "summarize": [sum_resp],
            "analyze": [analyze_unit, analyze_unit, analyze_unit],
        })
        mock_challenge = MockAgentAdapter({
            "challenge": [
                {"verdict": "not_found", "counter_claim": "no sanitizer found", "evidence": [], "searched": [tc.tool_call_id], "refutes_summary_facts": []},
                {"verdict": "not_found", "counter_claim": "no sanitizer found", "evidence": [], "searched": [tc.tool_call_id], "refutes_summary_facts": []},
            ],
        })
        cfg.concurrency["agents"] = 1
        sched = BlackboardScheduler(
            store, run_dir, cfg, [skill],
            {"default": mock_primary, "challenge": mock_challenge},
            broker,
            ranker_handler=make_ranker_handler(skills_map, src_root),
            summary_handler=make_summary_handler(src_root),
            challenge_handler=make_challenge_handler(src_root),
        )
        summary = sched.run()

        assert summary.units_complete == 3
        assert len(store.list_summaries(status="valid")) == 1
        hyps = store.list_hypotheses()
        assert len(hyps) == 2
        # Both hypotheses were blind-challenged by heterogenous challenge adapter and received boosted scores
        assert len(store.list_challenges()) == 2
        assert all(h.status == "pending_review" and h.score >= 0.70 for h in hyps)
        assert len(mock_challenge.calls) == 2
    finally:
        store.close()


# ---------------------------------------------------------------- concurrency regression (agents >= 2)

def test_concurrent_summary_and_challenge_id_allocation_no_overwrite(tmp_path: Path):
    """Verify BEGIN IMMEDIATE prevents S-NNN / C-NNN ID collisions across concurrent worker connections."""
    store, run_dir, src_root, cfg, skills_map, broker = _setup_sample_run(tmp_path, ["cmd-injection"])
    db_path = run_dir / "run.db"
    try:
        skill = skills_map["cmd-injection"]
        tc = broker.invoke("q.filters", {}, attempt_ref="human")
        ev_shell = verify_code_or_config_evidence(
            src_root,
            EvidenceInput(
                kind="code", path=SHELL_PATH, start_line=6, end_line=8,
                quote='    String runShell(String cmdExpr) {\n        try {\n'
                      '            Process p = new ProcessBuilder("sh", "-c", cmdExpr).start();',
            ),
        )
        assert isinstance(ev_shell, VerifiedEvidence)
        store.insert_evidence(ev_shell.to_evidence_record("e_shared_sink"))

        # 1) 4 threads hit save_method_summary at the exact same instant via Barrier(4)
        n_workers = 4
        sum_barrier = threading.Barrier(n_workers, timeout=5.0)
        symbols = [
            "java:demo.ops.ShellRunner#runShell(java.lang.String)",
            "java:demo.ops.ShellRunner#runArgs(java.lang.String[])",
            "java:demo.ops.NodeDiagnostics#pingNode(java.lang.String)",
            "java:demo.ops.NodeDiagnostics#traceNode(java.lang.String)",
        ]

        def save_worker(sym: str) -> str:
            sum_barrier.wait()
            with BlackboardStore(db_path) as w_store:
                out = SummarizeOutput(
                    facts={"control_status": "absent", "symbol": sym},
                    taint_flows=[],
                    evidence=[{
                        "key": "s1", "kind": "code", "path": SHELL_PATH, "start_line": 6, "end_line": 8,
                        "quote": '    String runShell(String cmdExpr) {\n        try {\n'
                                 '            Process p = new ProcessBuilder("sh", "-c", cmdExpr).start();',
                    }],
                )
                saved = save_method_summary(
                    w_store, "run_001", sym, skill, out,
                    src_root=src_root, challenge_threshold=100,
                )
                return saved.id

        with ThreadPoolExecutor(max_workers=n_workers) as pool:
            saved_ids = list(pool.map(save_worker, symbols))

        assert sorted(saved_ids) == ["S-001", "S-002", "S-003", "S-004"]
        persisted = store.list_summaries(status="valid")
        assert len(persisted) == n_workers
        assert {s.id for s in persisted} == {"S-001", "S-002", "S-003", "S-004"}
        assert {s.symbol_id for s in persisted} == set(symbols)

        # 2) 4 threads hit run_challenge_for_hypothesis at the exact same instant via Barrier(4)
        units = [u for u in store.list_units(skill_id="cmd-injection") if u.applicable]
        hyp_ids: list[str] = []
        for idx in range(n_workers):
            hid = f"H-conc-{idx}"
            u = units[idx % len(units)]
            store.upsert_hypothesis(m.HypothesisRecord(
                id=hid, unit_id=u.id, path_key=f"pk-{idx}", root_key=f"rk-{idx}",
                claim=f"concurrent hyp {idx}", score=0.58, status=m.HypStatus.pending_challenge,
            ))
            store.link_hyp_evidence(m.HypEvidenceLink(hyp_id=hid, evidence_id="e_shared_sink", stance=m.Stance.support))
            hyp_ids.append(hid)

        ch_barrier = threading.Barrier(n_workers, timeout=5.0)

        def challenge_worker(hid: str) -> str:
            adapter = MockAgentAdapter({
                "challenge": [{
                    "verdict": "not_found",
                    "counter_claim": f"no sanitizer for {hid}",
                    "evidence": [],
                    "searched": [tc.tool_call_id],
                    "refutes_summary_facts": [],
                }],
            })
            ch_barrier.wait()
            with BlackboardStore(db_path) as w_store:
                res = run_challenge_for_hypothesis(
                    w_store, "run_001", hid, skill, [], adapter, src_root=src_root,
                )
                return res.challenge.id

        with ThreadPoolExecutor(max_workers=n_workers) as pool:
            ch_ids = list(pool.map(challenge_worker, hyp_ids))

        assert sorted(ch_ids) == ["C-001", "C-002", "C-003", "C-004"]
        persisted_ch = store.list_challenges()
        assert len(persisted_ch) == n_workers
        assert {c.id for c in persisted_ch} == {"C-001", "C-002", "C-003", "C-004"}
        assert {c.target_id for c in persisted_ch} == set(hyp_ids)
    finally:
        store.close()


def test_concurrent_scheduler_sample_preserves_all_hot_summaries_and_challenges(tmp_path: Path):
    """Reproduce examples/sample with hot_threshold=2 and default concurrency.agents=2: zero lost summaries."""
    store, run_dir, src_root, cfg, skills_map, broker = _setup_sample_run(
        tmp_path, ["tenant-idor", "cmd-injection"],
    )
    try:
        # Confirm required tenant-idor conventions so scheduler gate passes
        for key, val in (("tenant.identity_source", "MemberContext#tenantId"), ("tenant.column", "tenant_id")):
            store.upsert_convention(m.Convention(key=key, value=val, status="confirmed", source="user"))

        skills = list(skills_map.values())
        sum_tasks = enqueue_hot_summary_tasks(store, "run_001", skills, hot_threshold=2)
        assert len(sum_tasks) == 2

        # Synchronize the two concurrent summarize workers so both commit at the same instant
        sum_barrier = threading.Barrier(2, timeout=5.0)
        tc = broker.invoke("q.filters", {}, attempt_ref="human")

        def summarize_cb(req: AgentRequest) -> dict:
            sym = req.context["symbol_id"]
            sum_barrier.wait()
            if "CardMapper" in sym:
                return {
                    "facts": {"control_status": "absent"},
                    "taint_flows": [],
                    "evidence": [{
                        "key": "m1", "kind": "code", "path": MAPPER_JAVA, "start_line": 6, "end_line": 6,
                        "quote": '    String previewTitle(@Param("code") String cardCode);',
                    }],
                    "uses": [],
                }
            return {
                "facts": {"control_status": "absent"},
                "taint_flows": [{"from": "param[0]", "to": "ProcessBuilder#start", "transform": "shell_c_concat", "sanitized": False}],
                "evidence": [{
                    "key": "s1", "kind": "code", "path": SHELL_PATH, "start_line": 6, "end_line": 8,
                    "quote": '    String runShell(String cmdExpr) {\n        try {\n'
                             '            Process p = new ProcessBuilder("sh", "-c", cmdExpr).start();',
                }],
                "uses": [],
            }

        def analyze_cb(req: AgentRequest) -> dict:
            # Return verified_safe-free incomplete gaps so we focus strictly on parallel summarize + cmd hypotheses
            sid = req.context["skill_id"]
            if sid == "cmd-injection":
                return {
                    "steps": {
                        "locate_exec_sink": {"answer": "runShell", "evidence": ["e1"]},
                        "trace_taint_source": {"answer": "arg", "evidence": ["e1"]},
                        "check_sanitization": {"answer": "none", "evidence": ["e1"]},
                        "caller_exposure": {"answer": "diag", "evidence": ["e1"]},
                    },
                    "conclusion": "has_hypothesis",
                    "evidence": [{
                        "key": "e1", "kind": "code", "path": SHELL_PATH, "start_line": 6, "end_line": 8,
                        "quote": '    String runShell(String cmdExpr) {\n        try {\n'
                                 '            Process p = new ProcessBuilder("sh", "-c", cmdExpr).start();',
                    }],
                    "hypotheses": [{
                        "chain": [req.context["unit_id"], "java:demo.ops.ShellRunner#runShell(java.lang.String)"],
                        "sink": "java:demo.ops.ShellRunner#runShell(java.lang.String)",
                        "missing_control": "shell_c_concat",
                        "claim": f"cmd injection in {req.context['unit_id']}",
                        "stances": {"e1": "support"},
                        "confidence": "high",
                    }],
                    "candidate_summaries": [], "shared_facts": [], "summary_disputes": [], "gaps": [], "followups": [],
                }
            step_ids = req.context["step_ids"]
            return {
                "steps": {k: {"answer": "gap", "gap": "g1"} for k in step_ids},
                "conclusion": "incomplete",
                "evidence": [],
                "hypotheses": [],
                "candidate_summaries": [], "shared_facts": [], "summary_disputes": [],
                "gaps": [{"key": "g1", "type": "unknown", "need": "skip for summary test"}],
                "followups": [],
            }

        def challenge_cb(req: AgentRequest) -> dict:
            return {
                "verdict": "not_found",
                "counter_claim": "no sanitizer found",
                "evidence": [],
                "searched": [tc.tool_call_id],
                "refutes_summary_facts": [],
            }

        mock_primary = MockAgentAdapter({
            "summarize": [summarize_cb, summarize_cb],
            "analyze": [analyze_cb] * 10,
        })
        mock_challenge = MockAgentAdapter({
            "challenge": [challenge_cb] * 5,
        })
        assert cfg.concurrency["agents"] == 2  # verify default concurrency = 2
        sched = BlackboardScheduler(
            store, run_dir, cfg, skills,
            {"default": mock_primary, "challenge": mock_challenge},
            broker,
            summary_handler=make_summary_handler(src_root),
            challenge_handler=make_challenge_handler(src_root),
        )
        sched.run(accept_plan=True)

        summaries = store.list_summaries(status="valid")
        assert len(summaries) == 2
        assert {s.id for s in summaries} == {"S-001", "S-002"}
        assert {s.skill_id for s in summaries} == {"tenant-idor", "cmd-injection"}

        # All cmd-injection hypotheses were challenged concurrently without C-NNN collisions
        hyps = store.list_hypotheses()
        challenges = store.list_challenges()
        assert len(hyps) >= 2
        assert len(challenges) == len(hyps)
        assert len({c.id for c in challenges}) == len(challenges)
    finally:
        store.close()
