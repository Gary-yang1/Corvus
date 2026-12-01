"""Integration tests for T10: multi-agent blackboard scheduler and explore_events projection."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from shutil import copytree
import time

import pytest

from corvus import models as m
from corvus.agents.base import AgentRequest
from corvus.agents.mock_adapter import MockAgentAdapter
from corvus.config import default_config
from corvus.explore_events import ExploreEventRecorder
from corvus.indexer.query import build_index
from corvus.mcp_broker import ToolBroker
from corvus.prefilter import generate_and_prefilter_units
from corvus.scheduler import BlackboardScheduler, GateBlockedError, StaleAttemptError
from corvus.skills import discover_skills, render_skill_lock
from corvus.store import BlackboardStore
from corvus.tools import BuiltinIndexAdapter, RunContext
from corvus.web.live_graph import build_explore_graph

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DIR = ROOT / "examples" / "sample"
SKILLS_DIR = ROOT / "skills"

QUERIES_PATH = "src/main/java/demo/cards/CardQueries.java"
MAPPER_XML_PATH = "src/main/resources/demo/cards/CardMapper.xml"


def _setup_workspace(tmp_path: Path, skill_ids: list[str] | None = None):
    run_dir = tmp_path / "run_001"
    src_root = run_dir / "src"
    copytree(SAMPLE_DIR, src_root)
    skills_map = discover_skills(SKILLS_DIR, enabled=skill_ids or ["tenant-idor"])
    skills = list(skills_map.values())

    store = BlackboardStore(run_dir / "run.db")
    store.init_schema()
    store.create_project(m.Project(id="p1", repo_identity="demo/sample", created_at="2026-11-27T00:00:00Z"))
    store.create_run(m.AuditRun(
        id="run_001",
        project_id="p1",
        commit_oid="abc123",
        skills_lock=render_skill_lock(skills),
    ))
    build_index(store, "run_001", src_root)
    generate_and_prefilter_units(store, "run_001", skills)

    ctx = RunContext(store, "run_001", src_root, run_dir)
    broker = ToolBroker(ctx, adapters=[BuiltinIndexAdapter()])
    cfg = default_config(repo=str(SAMPLE_DIR), skills=list(skills_map))
    cfg.concurrency["agents"] = 2
    return store, run_dir, src_root, cfg, skills, broker


def _confirm_tenant_conventions(store: BlackboardStore) -> None:
    store.upsert_convention(m.Convention(key="tenant.identity_source", value="MemberContext#tenantId", status="confirmed"))
    store.upsert_convention(m.Convention(key="tenant.column", value="tenant_id", status="confirmed"))


def _preview_valid_output(tc_filters_id: str) -> dict:
    return {
        "steps": {
            "resolve_sink": {"answer": "previewTitle calls CardMapper.previewTitle", "evidence": ["e1", "e2"]},
            "tenant_in_query": {"answer": "SQL lacks tenant_id predicate", "evidence": ["e2"]},
            "global_filter": {"answer": "no global tenant interceptor found", "searched": [tc_filters_id]},
            "caller_restriction": {"answer": "confirmed caller relies on query method", "conventions": ["tenant.identity_source"]},
        },
        "conclusion": "has_hypothesis",
        "evidence": [
            {
                "key": "e1",
                "kind": "code",
                "path": QUERIES_PATH,
                "start_line": 18,
                "end_line": 20,
                "quote": (
                    "    String previewTitle(MemberContext member, String cardCode) {\n"
                    "        return cards.previewTitle(cardCode);\n"
                    "    }"
                ),
                "role": "入口传参",
                "observation": "drops member.tenantId()",
            },
            {
                "key": "e2",
                "kind": "code",
                "path": MAPPER_XML_PATH,
                "start_line": 3,
                "end_line": 6,
                "quote": (
                    '    <select id="previewTitle" resultType="string">\n'
                    "        SELECT title FROM training_card\n"
                    "        WHERE card_code = #{code}\n"
                    "    </select>"
                ),
                "role": "查询条件",
                "observation": "WHERE clause misses tenant_id",
            },
        ],
        "hypotheses": [
            {
                "chain": [
                    "java:demo.cards.CardQueries#previewTitle(demo.cards.MemberContext,java.lang.String)",
                    "java:demo.cards.CardMapper#previewTitle(java.lang.String)",
                    "mybatis:demo.cards.CardMapper.previewTitle",
                ],
                "sink": "mybatis:demo.cards.CardMapper.previewTitle",
                "missing_control": "tenant_condition",
                "claim": "previewTitle reads training_card without tenant_id constraint",
                "stances": {"e1": "support", "e2": "support"},
                "confidence": "high",
            }
        ],
        "candidate_summaries": [],
        "shared_facts": [],
        "summary_disputes": [],
        "gaps": [],
        "followups": [],
    }


def _member_safe_output(tc_filters_id: str) -> dict:
    return {
        "steps": {
            "resolve_sink": {"answer": "memberTitle calls CardMapper.memberTitle", "evidence": ["m1", "m2"]},
            "tenant_in_query": {"answer": "binds member.tenantId() to WHERE tenant_id = #{tenantId}", "evidence": ["m1", "m2"]},
            "global_filter": {"answer": "local query already scoped; index checked", "searched": [tc_filters_id]},
            "caller_restriction": {"answer": "MemberContext verified", "conventions": ["tenant.identity_source"]},
        },
        "conclusion": "verified_safe",
        "evidence": [
            {
                "key": "m1",
                "kind": "code",
                "path": QUERIES_PATH,
                "start_line": 22,
                "end_line": 24,
                "quote": (
                    "    String memberTitle(MemberContext member, String cardCode) {\n"
                    "        return cards.memberTitle(member.tenantId(), cardCode);\n"
                    "    }"
                ),
                "role": "入口传参",
                "observation": "passes member.tenantId()",
            },
            {
                "key": "m2",
                "kind": "code",
                "path": MAPPER_XML_PATH,
                "start_line": 8,
                "end_line": 11,
                "quote": (
                    '    <select id="memberTitle" resultType="string">\n'
                    "        SELECT title FROM training_card\n"
                    "        WHERE tenant_id = #{tenantId} AND card_code = #{code}\n"
                    "    </select>"
                ),
                "role": "查询条件",
                "observation": "filters by tenant_id",
            },
        ],
        "hypotheses": [],
        "candidate_summaries": [],
        "shared_facts": [],
        "summary_disputes": [],
        "gaps": [],
        "followups": [],
    }


# ---------------------------------------------------------------- ① gate blocks unconfirmed conventions & budget

def test_recon_and_human_gate_blocks_unconfirmed_conventions_and_budget(tmp_path: Path):
    store, run_dir, _, cfg, skills, broker = _setup_workspace(tmp_path, ["tenant-idor", "deserialization"])
    try:
        mock = MockAgentAdapter({
            "recon": [{
                "conventions": [
                    {"key": "tenant.identity_source", "value": "MemberContext#tenantId", "evidence": [], "confidence": "high"},
                    {"key": "tenant.column", "value": "tenant_id", "evidence": [], "confidence": "high"},
                ],
                "active_references": {"deserialization": ["references/fastjson-autotype.md"]},
                "extra_targets": [],
                "evidence": [],
            }],
        })
        sched = BlackboardScheduler(store, run_dir, cfg, skills, {"default": mock}, broker)

        recon_out = sched.run_recon()
        assert len(recon_out.conventions) == 2
        assert store.get_run("run_001").status == "recon_pending"
        convs = {c.key: c for c in store.list_conventions()}
        assert convs["tenant.column"].status == "proposed"
        assert "references/fastjson-autotype.md" in {r for c in convs.values() for r in c.active_refs}

        # ① Gate blocks run() while required conventions are still unconfirmed
        with pytest.raises(GateBlockedError) as exc_info:
            sched.run()
        assert set(exc_info.value.missing_conventions) == {"tenant.column", "tenant.identity_source"}
        assert store.get_run("run_001").status == "recon_pending"

        # Confirm conventions, then test budget gate interception when p90 > max_tokens
        _confirm_tenant_conventions(store)
        cfg.budget["max_tokens"] = 10_000
        with pytest.raises(GateBlockedError) as budget_exc:
            sched.run(accept_plan=False)
        assert budget_exc.value.budget_exceeded is True
        assert store.get_run("run_001").status == "recon_pending"
    finally:
        store.close()


# ---------------------------------------------------------------- ② validation retry & explore_events

def test_validation_retry_attempt1_rejected_attempt2_verified_and_live_graph(tmp_path: Path):
    store, run_dir, _, cfg, skills, broker = _setup_workspace(tmp_path, ["tenant-idor"])
    try:
        _confirm_tenant_conventions(store)
        # Keep only previewTitle (will retry) and memberTitle (will verify safe) as pending units
        units = store.list_units(skill_id="tenant-idor")
        u_preview = next(u for u in units if "previewTitle" in u.prefilter["entry_symbol"])
        u_member = next(u for u in units if "memberTitle" in u.prefilter["entry_symbol"])
        for u in units:
            if u.id not in (u_preview.id, u_member.id):
                store.update_unit_state(u.id, m.UnitStatus.not_applicable)

        tc = broker.invoke("q.filters", {}, attempt_ref="human")
        valid_preview = _preview_valid_output(tc.tool_call_id)
        safe_member = _member_safe_output(tc.tool_call_id)

        def preview_script(req: AgentRequest) -> dict:
            if req.context["unit_id"] == u_member.id:
                return safe_member
            if req.attempt_no == 1:
                # Fabricated/wrong quote at line 18 -> validator MUST reject Attempt #1
                bad = {
                    **valid_preview,
                    "evidence": [
                        {
                            "key": "e1",
                            "kind": "code",
                            "path": QUERIES_PATH,
                            "start_line": 18,
                            "end_line": 20,
                            "quote": "return cards.nonExistentLine(cardCode);",
                            "role": "入口传参",
                            "observation": "wrong quote",
                        }
                    ],
                }
                return bad
            # Attempt #2 receives prev_rejection in prompt and submits the corrected evidence
            assert "quote_not_found" in req.user and "上一轮被校验器拒收" in req.user
            return valid_preview

        mock = MockAgentAdapter({"analyze": [preview_script, preview_script, preview_script]})
        cfg.concurrency["agents"] = 1
        sched = BlackboardScheduler(store, run_dir, cfg, skills, {"default": mock}, broker)
        summary = sched.run()

        assert summary.status == "review_pending"
        assert store.get_run("run_001").status == "review_pending"
        assert store.get_unit(u_preview.id).status == "complete"
        assert store.get_unit(u_preview.id).conclusion == "has_hypothesis"
        assert store.get_unit(u_member.id).status == "complete"
        assert store.get_unit(u_member.id).conclusion == "verified_safe"
        assert store.list_hypotheses(unit_id=u_member.id) == []  # ADR-011: zero review noise
        assert len(store.list_hypotheses(unit_id=u_preview.id)) == 1

        # Explore events captured BOTH Attempt #1 rejection and Attempt #2 verified retry
        events = store.list_explore_events("run_001")
        analyze_events = [e for e in events if e.stage == "analyze"]
        rejected_ev = [e for e in analyze_events if e.event_type == "attempt_rejected"]
        retried_ev = [e for e in analyze_events if e.event_type == "attempt_verified" and e.state == "retry_relocated"]
        locked_ev = [e for e in analyze_events if e.state == "vuln_locked"]
        assert len(rejected_ev) == 1 and rejected_ev[0].attempt_no == 1
        assert len(retried_ev) == 1 and retried_ev[0].attempt_no == 2
        assert len(locked_ev) == 1

        # T05 live_graph consumes the emitted explore_events cleanly
        graph = build_explore_graph(store, "run_001")
        assert graph["nodes"] and graph["edges"]
        assert any(any(a["status"] == "rejected" for a in edge["attempts"]) for edge in graph["edges"])
    finally:
        store.close()


# ---------------------------------------------------------------- ③ followup dedup & depth limit

def test_followup_dedup_depth_limit_and_unit_finalization(tmp_path: Path):
    store, run_dir, _, cfg, skills, broker = _setup_workspace(tmp_path, ["tenant-idor"])
    try:
        _confirm_tenant_conventions(store)
        units = store.list_units(skill_id="tenant-idor")
        u_archived = next(u for u in units if "archivedTitle" in u.prefilter["entry_symbol"])
        for u in units:
            if u.id != u_archived.id:
                store.update_unit_state(u.id, m.UnitStatus.not_applicable)

        tc = broker.invoke("q.filters", {}, attempt_ref="human")
        # Analyze returns 2 DUPLICATE followups for the same (type, target_symbol)
        analyze_out = {
            "steps": {
                "global_filter": {"answer": "no global interceptor", "searched": [tc.tool_call_id]},
                "caller_restriction": {"answer": "confirmed convention", "conventions": ["tenant.identity_source"]},
            },
            "conclusion": "incomplete",
            "evidence": [],
            "hypotheses": [],
            "candidate_summaries": [],
            "shared_facts": [],
            "summary_disputes": [],
            "gaps": [],
            "followups": [
                {"type": "resolve_impl", "target_symbol": "java:demo.cards.ArchiveCatalog#titleFor", "question": "find impl #1"},
                {"type": "resolve_impl", "target_symbol": "java:demo.cards.ArchiveCatalog#titleFor", "question": "duplicate impl #2"},
            ],
        }
        followup_out = {
            "steps": {
                "resolve_sink": {"answer": "ArchiveCatalog implementation absent from snapshot", "gap": "g_arch"},
            },
            "evidence": [],
            "gaps": [
                {"key": "g_arch", "step": "resolve_sink", "type": "missing_artifact", "need": "ArchiveCatalog jar"},
            ],
        }

        mock = MockAgentAdapter({"analyze": [analyze_out], "followup": [followup_out]})
        cfg.concurrency["agents"] = 1
        sched = BlackboardScheduler(store, run_dir, cfg, skills, {"default": mock}, broker)
        sched.run()

        fu_tasks = store.list_tasks(type=m.TaskType.followup)
        assert len(fu_tasks) == 1  # deduplicated by (unit_id, type, target_symbol)
        assert fu_tasks[0].depth == 1 and fu_tasks[0].status == "succeeded"
        assert store.get_unit(u_archived.id).status == "partial"
        assert store.get_unit(u_archived.id).conclusion == "incomplete"
        assert len(store.list_gaps(unit_id=u_archived.id)) == 1
        assert any(e.event_type == "gap_blocked" for e in store.list_explore_events("run_001"))

        # Depth limit enforcement: with max_followup_depth == 0, analyze cannot spawn depth-1 followups
        skills[0].max_followup_depth = 0
        u_other = next(u for u in units if "previewTitle" in u.prefilter["entry_symbol"])
        store.update_unit_state(u_other.id, m.UnitStatus.pending)
        mock2 = MockAgentAdapter({"analyze": [analyze_out]})
        sched2 = BlackboardScheduler(store, run_dir, cfg, skills, {"default": mock2}, broker)
        sched2.run()
        assert [t for t in store.list_tasks(type=m.TaskType.followup) if t.unit_id == u_other.id] == []
    finally:
        store.close()


# ---------------------------------------------------------------- ④ budget 80% wind-down & 100% hard stop

def test_budget_80_wind_down_and_100_hard_stop(tmp_path: Path):
    # Case A: 80% wind-down -> dispatches followup/challenge, skips new analyze units
    store, run_dir, _, cfg, skills, broker = _setup_workspace(tmp_path, ["tenant-idor"])
    try:
        _confirm_tenant_conventions(store)
        units = [u for u in store.list_units(skill_id="tenant-idor") if u.applicable]
        u1, u2 = units[0], units[1]
        for u in units[2:]:
            store.update_unit_state(u.id, m.UnitStatus.not_applicable)

        # Seed prior usage at 8,500 / 10,000 tokens (85% -> wind-down mode, enough headroom for closing tasks)
        store.enqueue_task(m.TaskRecord(
            id="T-prev", type=m.TaskType.recon, dedup_key="prev", status=m.TaskStatus.succeeded,
        ))
        store.insert_attempt(m.AttemptRecord(
            task_id="T-prev", no=1, agent_role="recon", status="succeeded", tokens_in=8500, tokens_out=0,
        ))
        # Seed a pending followup for u1 (should RUN) while u2 is pending analyze (should be SKIPPED)
        store.update_unit_state(u1.id, m.UnitStatus.in_progress)
        store.enqueue_task(m.TaskRecord(
            id="T-fu-close", type=m.TaskType.followup, unit_id=u1.id, depth=1,
            question="finish u1", dedup_key=f"fu:{u1.id}", status=m.TaskStatus.pending,
        ))
        ch_ran: list[str] = []
        store.enqueue_task(m.TaskRecord(
            id="T-ch-close", type=m.TaskType.challenge, unit_id=u1.id, symbol_id="H-1",
            dedup_key="ch:H-1", status=m.TaskStatus.pending,
        ))

        def ch_hook(**kwargs):
            ch_ran.append(kwargs["task"].id)
            return {"tokens_in": 20, "tokens_out": 10}

        mock = MockAgentAdapter({
            "followup": [{"steps": {}, "evidence": [], "gaps": []}],
        })
        cfg.budget["max_tokens"] = 10_000
        cfg.concurrency["agents"] = 1
        sched = BlackboardScheduler(
            store, run_dir, cfg, skills, {"default": mock}, broker, challenge_handler=ch_hook,
        )
        summary = sched.run(accept_plan=True)

        assert summary.budget_wind_down is True
        assert summary.budget_exhausted is False
        assert store.get_task("T-fu-close").status == "succeeded"
        assert ch_ran == ["T-ch-close"] and store.get_task("T-ch-close").status == "succeeded"
        # New analyze unit u2 was NOT analyzed; cancelled & marked skipped_budget
        assert store.get_unit(u2.id).status == "skipped_budget"
        assert summary.units_skipped_budget >= 1
    finally:
        store.close()

    # Case B: 100% hard stop -> even closing tasks are cancelled immediately
    store2, run_dir2, _, cfg2, skills2, broker2 = _setup_workspace(tmp_path / "b100", ["tenant-idor"])
    try:
        _confirm_tenant_conventions(store2)
        store2.enqueue_task(m.TaskRecord(id="T-spent", type=m.TaskType.recon, dedup_key="spent", status=m.TaskStatus.succeeded))
        store2.insert_attempt(m.AttemptRecord(
            task_id="T-spent", no=1, agent_role="recon", status="succeeded", tokens_in=1000, tokens_out=50,
        ))
        u_first = next(u for u in store2.list_units() if u.applicable)
        store2.enqueue_task(m.TaskRecord(
            id="T-fu-blocked", type=m.TaskType.followup, unit_id=u_first.id, depth=1,
            dedup_key="fu:blocked", status=m.TaskStatus.pending,
        ))
        mock2 = MockAgentAdapter()
        cfg2.budget["max_tokens"] = 1000
        sched2 = BlackboardScheduler(store2, run_dir2, cfg2, skills2, {"default": mock2}, broker2)
        summary2 = sched2.run(accept_plan=True)

        assert summary2.budget_exhausted is True
        assert mock2.calls == []
        assert store2.get_task("T-fu-blocked").status == "cancelled"
        assert all(u.status == "skipped_budget" for u in store2.list_units() if u.applicable)
    finally:
        store2.close()


# ---------------------------------------------------------------- ⑤ crash recovery & idempotent commit + heartbeat

def test_crash_recovery_requeues_stale_attempts_and_reruns(tmp_path: Path):
    store, run_dir, _, cfg, skills, broker = _setup_workspace(tmp_path, ["tenant-idor"])
    try:
        _confirm_tenant_conventions(store)
        units = store.list_units(skill_id="tenant-idor")
        u_member = next(u for u in units if "memberTitle" in u.prefilter["entry_symbol"])
        for u in units:
            if u.id != u_member.id:
                store.update_unit_state(u.id, m.UnitStatus.not_applicable)

        # Simulate a crashed process leaving a running task with an expired lease
        stale_task_id = "T-crashed-member"
        store.enqueue_task(m.TaskRecord(
            id=stale_task_id, type=m.TaskType.analyze, unit_id=u_member.id,
            dedup_key=f"analyze:{u_member.id}", status=m.TaskStatus.running, attempts_left=2,
        ))
        expired = (datetime.now(UTC) - timedelta(seconds=300)).isoformat()
        store.insert_attempt(m.AttemptRecord(
            task_id=stale_task_id, no=1, agent_role="analyze", model="mock",
            lease_until=expired, status="running",
        ))
        store.update_unit_state(u_member.id, m.UnitStatus.in_progress)

        tc = broker.invoke("q.filters", {}, attempt_ref="human")
        mock = MockAgentAdapter({"analyze": [_member_safe_output(tc.tool_call_id)]})
        sched = BlackboardScheduler(store, run_dir, cfg, skills, {"default": mock}, broker)

        recovered = sched.recover_stale_attempts()
        assert recovered == [stale_task_id]
        attempts_after_rec = store.list_attempts(stale_task_id)
        assert [a.status for a in attempts_after_rec] == ["running", "abandoned"]
        assert store.get_task(stale_task_id).status == "pending"

        # Running scheduler picks up the recovered task and finishes the unit cleanly
        summary = sched.run()
        assert store.get_task(stale_task_id).status == "succeeded"
        assert store.get_unit(u_member.id).status == "complete"
        assert store.get_unit(u_member.id).conclusion == "verified_safe"
        assert summary.units_complete == 1
    finally:
        store.close()


def test_idempotent_commit_stale_lease_error_and_lease_heartbeat(tmp_path: Path):
    store, run_dir, _, cfg, skills, broker = _setup_workspace(tmp_path, ["tenant-idor"])
    try:
        _confirm_tenant_conventions(store)
        units = store.list_units(skill_id="tenant-idor")
        u_member = next(u for u in units if "memberTitle" in u.prefilter["entry_symbol"])
        for u in units:
            if u.id != u_member.id:
                store.update_unit_state(u.id, m.UnitStatus.not_applicable)

        tc = broker.invoke("q.filters", {}, attempt_ref="human")
        token_still_valid: list[bool] = []

        def slow_adapter(req: AgentRequest) -> dict:
            # Sleep longer than initial lease_ttl_s (0.35s); background heartbeat (0.08s) must keep token alive
            time.sleep(0.55)
            with BlackboardStore(store.db_path) as ts:
                tb = ToolBroker(RunContext(ts, "run_001", run_dir / "src", run_dir), adapters=[BuiltinIndexAdapter()])
                token_still_valid.append(tb.validate_attempt_token(req.attempt_token) is not None)
            return _member_safe_output(tc.tool_call_id)

        mock = MockAgentAdapter({"analyze": [slow_adapter]})
        sched = BlackboardScheduler(
            store, run_dir, cfg, skills, {"default": mock}, broker,
            lease_ttl_s=0.35, renew_interval_s=0.08,
        )
        sched.run()
        assert token_still_valid == [True]
        assert store.get_unit(u_member.id).conclusion == "verified_safe"

        # Idempotent commit returns cached receipt on identical re-submission; expired lease raises StaleAttemptError
        from corvus.agents.schemas import AnalyzeOutput
        an_task = store.list_tasks(type=m.TaskType.analyze)[0]
        succeeded_attempt = next(a for a in store.list_attempts(an_task.id) if a.status == "succeeded")
        assert succeeded_attempt.idem_key
        normalized = AnalyzeOutput.model_validate(_member_safe_output(tc.tool_call_id)).model_dump(mode="json")
        idem_key, receipt = sched.check_idempotent_commit(store, an_task.id, 1, normalized)
        assert idem_key == succeeded_attempt.idem_key and receipt == succeeded_attempt.receipt

        store.enqueue_task(m.TaskRecord(
            id="T-exp", type=m.TaskType.analyze, unit_id=u_member.id, dedup_key="exp", status=m.TaskStatus.running,
        ))
        store.insert_attempt(m.AttemptRecord(
            task_id="T-exp", no=1, agent_role="analyze",
            lease_until=(datetime.now(UTC) - timedelta(seconds=10)).isoformat(), status="running",
        ))
        with pytest.raises(StaleAttemptError):
            sched.check_idempotent_commit(store, "T-exp", 1, {"different": True})
    finally:
        store.close()


# ---------------------------------------------------------------- parallel execution & v1 hooks

def test_parallel_workers_priority_order_and_v1_hooks(tmp_path: Path):
    store, run_dir, _, cfg, skills, broker = _setup_workspace(tmp_path, ["tenant-idor"])
    try:
        _confirm_tenant_conventions(store)
        units = store.list_units(skill_id="tenant-idor")
        u_preview = next(u for u in units if "previewTitle" in u.prefilter["entry_symbol"])
        u_member = next(u for u in units if "memberTitle" in u.prefilter["entry_symbol"])
        for u in units:
            if u.id not in (u_preview.id, u_member.id):
                store.update_unit_state(u.id, m.UnitStatus.not_applicable)

        tc = broker.invoke("q.filters", {}, attempt_ref="human")
        order: list[str] = []

        # Enqueue a summarize task that MUST execute before analyze due to priority order
        store.enqueue_task(m.TaskRecord(
            id="T-sum-1", type=m.TaskType.summarize, symbol_id="java:demo.cards.CardMapper#previewTitle(java.lang.String)",
            dedup_key="sum:previewTitle", status=m.TaskStatus.pending,
        ))

        def ranker_hook(**kwargs):
            order.append("ranker")
            return {u_preview.id: 3, u_member.id: 1}

        def summary_hook(**kwargs):
            order.append("summarize")
            kwargs["events"].record_summary_superseded(
                summary_id="S-000", reason="smoke test event", store=kwargs["store"],
            )
            return {"tokens_in": 50, "tokens_out": 25}

        def challenge_hook(**kwargs):
            order.append("challenge")
            kwargs["events"].record_challenge_scan(
                verdict="not_found", counter_claim="no global filter",
                hyp_id=kwargs["task"].symbol_id, store=kwargs["store"],
            )
            return {"tokens_in": 40, "tokens_out": 20}

        def analyze_dispatch(req: AgentRequest) -> dict:
            order.append(f"analyze:{req.context['unit_id']}")
            if req.context["unit_id"] == u_preview.id:
                return _preview_valid_output(tc.tool_call_id)
            return _member_safe_output(tc.tool_call_id)

        mock = MockAgentAdapter({"analyze": [analyze_dispatch, analyze_dispatch]})
        cfg.concurrency["agents"] = 1  # deterministic serial verification of priority order
        sched = BlackboardScheduler(
            store, run_dir, cfg, skills, {"default": mock}, broker,
            ranker_handler=ranker_hook,
            summary_handler=summary_hook,
            challenge_handler=challenge_hook,
        )
        summary = sched.run()

        assert order == [
            "ranker",
            "summarize",
            f"analyze:{u_preview.id}",  # rank score 3 beats score 1
            f"analyze:{u_member.id}",
            "challenge",                # challenge runs for hypothesis produced by u_preview
        ]
        assert summary.units_complete == 2
        assert summary.tasks_succeeded == 4
        assert any(e.event_type == "challenge_scan" for e in store.list_explore_events("run_001"))
        assert any(e.event_type == "summary_superseded" for e in store.list_explore_events("run_001"))

        # Verify concurrent ThreadPoolExecutor execution (max_workers=3) across 3 units
        store_par, run_dir_par, _, cfg_par, skills_par, broker_par = _setup_workspace(tmp_path / "par", ["tenant-idor"])
        try:
            _confirm_tenant_conventions(store_par)
            tc_par = broker_par.invoke("q.filters", {}, attempt_ref="human")
            u_par = [u for u in store_par.list_units(skill_id="tenant-idor") if u.applicable]
            assert len(u_par) == 4

            def par_script(req: AgentRequest) -> dict:
                time.sleep(0.03)
                if "previewTitle" in req.context["target_symbol"]:
                    return _preview_valid_output(tc_par.tool_call_id)
                if "memberTitle" in req.context["target_symbol"]:
                    return _member_safe_output(tc_par.tool_call_id)
                return {
                    "steps": {}, "conclusion": "incomplete", "evidence": [], "hypotheses": [],
                    "candidate_summaries": [], "shared_facts": [], "summary_disputes": [],
                    "gaps": [{"key": "g", "step": "resolve_sink", "type": "missing_artifact", "need": "external"}],
                    "followups": [],
                }

            mock_par = MockAgentAdapter({"analyze": [par_script] * 4})
            cfg_par.concurrency["agents"] = 3
            sched_par = BlackboardScheduler(store_par, run_dir_par, cfg_par, skills_par, {"default": mock_par}, broker_par)
            par_summary = sched_par.run()
            assert par_summary.units_complete == 2 and par_summary.units_partial == 2
            assert par_summary.tasks_succeeded == 4
        finally:
            store_par.close()

        rec = ExploreEventRecorder(store, "run_001")
        assert rec.record_pruned(stage="analyze", agent_role="analyze", reason="smoke") > 0
    finally:
        store.close()


def test_unknown_summary_and_forged_searched_reject_cleanly_without_fk_crash(tmp_path: Path):
    """Hallucinated step `summaries` or forged `searched` tool_call_ids reject + retry instead of FK IntegrityError."""
    store, run_dir, _, cfg, skills, broker = _setup_workspace(tmp_path / "fk", ["tenant-idor"])
    try:
        _confirm_tenant_conventions(store)
        tc = broker.invoke("q.filters", {}, attempt_ref="human")
        preview = next(
            u for u in store.list_units(skill_id="tenant-idor")
            if u.applicable and "previewTitle" in u.prefilter["entry_symbol"]
        )
        for u in store.list_units(skill_id="tenant-idor"):
            if u.id != preview.id:
                store.update_unit_state(u.id, m.UnitStatus.not_applicable)

        # Attempt 1 cites a nonexistent summary id; Attempt 2 cites a forged searched id; Attempt 3 succeeds cleanly
        bad_summary = _preview_valid_output(tc.tool_call_id)
        bad_summary["steps"]["resolve_sink"]["summaries"] = ["S-FAKE-PROSE"]
        bad_searched = _preview_valid_output(tc.tool_call_id)
        bad_searched["steps"]["global_filter"]["searched"] = ["tc_forged_999"]
        good = _preview_valid_output(tc.tool_call_id)

        seen_rejections: list[str | None] = []
        payloads = [bad_summary, bad_searched, good]

        def scripted(req: AgentRequest) -> dict:
            seen_rejections.append(req.context.get("prev_rejection"))
            return payloads[len(seen_rejections) - 1]

        mock = MockAgentAdapter({"analyze": [scripted, scripted, scripted]})
        cfg.concurrency["agents"] = 1
        sched = BlackboardScheduler(store, run_dir, cfg, skills, {"default": mock}, broker)
        summary = sched.run()

        assert summary.units_complete == 1
        assert summary.tasks_succeeded == 1
        assert seen_rejections[0] is None
        assert "unknown_summary" in (seen_rejections[1] or "") and "S-FAKE-PROSE" in (seen_rejections[1] or "")
        assert "unknown_tool_call" in (seen_rejections[2] or "") and "tc_forged_999" in (seen_rejections[2] or "")
        attempts = [a for a in store.list_attempts() if a.status != "running"]
        assert [a.status for a in attempts] == ["rejected", "rejected", "succeeded"]
    finally:
        store.close()


def test_heartbeat_survives_transient_db_error_and_stale_attempt_is_isolated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    """Transient DB lock errors must not kill the heartbeat thread, and StaleAttemptError must not crash the batch."""
    import sqlite3
    import threading
    import corvus.scheduler as sched_mod

    # Part A: First 2 heartbeat store opens raise sqlite3.OperationalError; heartbeat retries and keeps lease alive
    store, run_dir, _, cfg, skills, broker = _setup_workspace(tmp_path / "hb", ["tenant-idor"])
    try:
        _confirm_tenant_conventions(store)
        u_member = next(
            u for u in store.list_units(skill_id="tenant-idor")
            if u.applicable and "memberTitle" in u.prefilter["entry_symbol"]
        )
        for u in store.list_units(skill_id="tenant-idor"):
            if u.id != u_member.id:
                store.update_unit_state(u.id, m.UnitStatus.not_applicable)

        tc = broker.invoke("q.filters", {}, attempt_ref="human")
        orig_store_cls = sched_mod.BlackboardStore
        hb_failures = {"left": 2}

        def flaky_store(db_path):
            if threading.current_thread().name.startswith("lease-") and hb_failures["left"] > 0:
                hb_failures["left"] -= 1
                raise sqlite3.OperationalError("database is locked")
            return orig_store_cls(db_path)

        monkeypatch.setattr(sched_mod, "BlackboardStore", flaky_store)
        token_valid: list[bool] = []

        def slow_adapter(req: AgentRequest) -> dict:
            time.sleep(0.45)
            with orig_store_cls(store.db_path) as ts:
                tb = ToolBroker(RunContext(ts, "run_001", run_dir / "src", run_dir), adapters=[BuiltinIndexAdapter()])
                token_valid.append(tb.validate_attempt_token(req.attempt_token) is not None)
            return _member_safe_output(tc.tool_call_id)

        mock = MockAgentAdapter({"analyze": [slow_adapter]})
        sched = BlackboardScheduler(
            store, run_dir, cfg, skills, {"default": mock}, broker,
            lease_ttl_s=0.35, renew_interval_s=0.06,
        )
        summary = sched.run()
        assert hb_failures["left"] == 0
        assert token_valid == [True]
        assert summary.units_complete == 1 and summary.tasks_succeeded == 1
    finally:
        monkeypatch.undo()
        store.close()

    # Part B: A genuine StaleAttemptError on one attempt is isolated (retried cleanly) without crashing other tasks
    store2, run_dir2, _, cfg2, skills2, broker2 = _setup_workspace(tmp_path / "stale", ["tenant-idor"])
    try:
        _confirm_tenant_conventions(store2)
        units = store2.list_units(skill_id="tenant-idor")
        u_preview = next(u for u in units if u.applicable and "previewTitle" in u.prefilter["entry_symbol"])
        u_member = next(u for u in units if u.applicable and "memberTitle" in u.prefilter["entry_symbol"])
        for u in units:
            if u.id not in (u_preview.id, u_member.id):
                store2.update_unit_state(u.id, m.UnitStatus.not_applicable)

        tc2 = broker2.invoke("q.filters", {}, attempt_ref="human")

        def responder(req: AgentRequest) -> dict:
            if "previewTitle" in req.context["target_symbol"]:
                return _preview_valid_output(tc2.tool_call_id)
            return _member_safe_output(tc2.tool_call_id)

        mock2 = MockAgentAdapter({"analyze": [responder, responder, responder]})
        cfg2.concurrency["agents"] = 1
        sched2 = BlackboardScheduler(store2, run_dir2, cfg2, skills2, {"default": mock2}, broker2)

        orig_commit = sched2.check_idempotent_commit
        stale_once = {"done": False}

        def flaky_commit(conn_store, task_id, attempt_no, payload, **kw):
            if not stale_once["done"]:
                stale_once["done"] = True
                raise StaleAttemptError(f"attempt {task_id}#{attempt_no} lease expired (simulated)")
            return orig_commit(conn_store, task_id, attempt_no, payload, **kw)

        monkeypatch.setattr(sched2, "check_idempotent_commit", flaky_commit)
        summary2 = sched2.run()
        assert stale_once["done"] is True
        assert summary2.units_complete == 2 and summary2.tasks_succeeded == 2
    finally:
        store2.close()
