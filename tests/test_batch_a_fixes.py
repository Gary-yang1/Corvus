"""Comprehensive regression tests for Batch A improvements (P0-1 .. P0-5 + P1-4)."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from textwrap import dedent
import threading
import time
import zipfile

import pytest
from pydantic import ValidationError
from rich.console import Console

from corvus.agents import AgentRequest, MockAgentAdapter
from corvus.agents.schemas import AnalyzeOutput, ChallengeOutput, FollowupOutput
from corvus.challenge import make_challenge_handler
from corvus.config import default_config
from corvus.indexer.query import build_index
from corvus.mcp_broker import ToolBroker
from corvus.models import (
    Artifact,
    AuditRun,
    AuditUnit,
    Convention,
    EdgeRecord,
    EvidenceKind,
    EvidenceRecord,
    GapRecord,
    HypEvidenceLink,
    HypothesisRecord,
    HypStatus,
    MethodSummary,
    Project,
    ReviewRecord,
    SharedFact,
    SnapshotFile,
    Stance,
    SymbolRecord,
    TargetSymbol,
    TaskRecord,
    TaskStatus,
    TaskType,
    ToolCallRecord,
    UnitMode,
    UnitStatus,
)
from corvus.prefilter import generate_and_prefilter_units
from corvus.report import render_json_report, render_markdown_report
from corvus.review import build_review_item, submit_review
from corvus.scheduler import BlackboardScheduler
from corvus.skills import builtin_skills_dir, discover_skills
from corvus.snapshot import freeze_skills_snapshot
from corvus.store import BlackboardStore
from corvus.summaries import (
    enqueue_hot_summary_tasks,
    make_dispute_handler,
    make_summary_handler,
    save_method_summary,
)
from corvus.tools import BuiltinIndexAdapter, DecompilerAdapter, RunContext
from corvus.tools.protocol import OperationSpec, ToolHealth, ToolOutput
from corvus.tui_review import render_item
from corvus.validator import (
    EvidenceInput,
    Rejection,
    VerifiedEvidence,
    resolve_evidence_file,
    validate_step_answer,
    verify_evidence,
)

ROOT = Path(__file__).resolve().parents[1]
SKILLS_DIR = ROOT / "skills"


def _make_jar(path: Path, entries: dict[str, bytes]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ======================================================================== P0-1

def test_p0_1_decompiled_evidence_verifies_relevance_report_and_tui(tmp_path: Path):
    """On-demand `decompiled/...` files pass verify_evidence + check_relevance + fs.read_lines + report + TUI."""
    run_dir = tmp_path / "run_001"
    src_root = run_dir / "src"
    src_root.mkdir(parents=True)

    app_java = src_root / "src/main/java/demo/AppController.java"
    app_java.parent.mkdir(parents=True, exist_ok=True)
    app_java.write_text(
        dedent("""
            package demo;
            import com.vendor.lib.UnsafeExec;
            import org.springframework.web.bind.annotation.*;
            @RestController
            public class AppController {
                @GetMapping("/run")
                public void run(@RequestParam String cmd) {
                    UnsafeExec.run(cmd);
                }
            }
        """).lstrip("\n"),
        encoding="utf-8",
    )

    # Register a content-addressed frozen dependency JAR artifact under run_dir/artifacts/<sha256>.jar
    tmp_jar = tmp_path / "vendor-lib.jar"
    jar_sha = _make_jar(tmp_jar, {
        "com/vendor/lib/UnsafeExec.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x3d",
        "com/vendor/lib/UnrelatedUtil.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x3d",
    })
    frozen_jar = run_dir / "artifacts" / f"{jar_sha}.jar"
    frozen_jar.parent.mkdir(parents=True, exist_ok=True)
    frozen_jar.write_bytes(tmp_jar.read_bytes())

    decompiled_src = (
        "package com.vendor.lib;\n"
        "public class UnsafeExec {\n"
        "    public static void run(String cmd) throws Exception {\n"
        '        Runtime.getRuntime().exec(new String[]{"sh", "-c", cmd});\n'
        "    }\n"
        "}\n"
    )
    unrelated_src = (
        "package com.vendor.lib;\n"
        "public class UnrelatedUtil {\n"
        "    public static String version() { return \"1.0\"; }\n"
        "}\n"
    )

    class _StubDecompiler(DecompilerAdapter):
        def _engine(self, requested: str | None = None) -> str:
            return "vineflower"

        def _engine_version(self, engine: str) -> str:
            return "stub-1.0"

        def _run(self, engine: str, classes: dict[str, bytes]) -> dict[str, bytes]:
            out: dict[str, bytes] = {}
            for cls_path in classes:
                java_path = cls_path.removesuffix(".class") + ".java"
                if cls_path.endswith("UnsafeExec.class"):
                    out[java_path] = decompiled_src.encode("utf-8")
                else:
                    out[java_path] = unrelated_src.encode("utf-8")
            return out

    with BlackboardStore(run_dir / "run.db") as store:
        store.init_schema()
        store.create_project(Project(id="p1", repo_identity="test/p0-1", created_at="2026-12-02T00:00:00Z"))
        skills = discover_skills(SKILLS_DIR, enabled=["cmd-injection"])
        lock = freeze_skills_snapshot(list(skills.values()), run_dir / "skills")
        store.create_run(AuditRun(id="run_001", project_id="p1", skills_lock=lock))
        store.upsert_artifacts([Artifact(
            id="art-vendor", filename="vendor-lib.jar", sha256=jar_sha, role="dependency", in_scope=True,
        )])
        build_index(store, "run_001", src_root)

        # Register app file & an analyze unit targeting AppController#run
        store.upsert_files([SnapshotFile(
            path="src/main/java/demo/AppController.java",
            origin="source",
            blob_oid_or_sha256=hashlib.sha256(app_java.read_bytes()).hexdigest(),
            in_scope=True,
        )])
        entry_sym = next(s.id for s in store.list_symbols() if "#run(" in s.id)
        store.upsert_targets([TargetSymbol(
            id="t-app-run", symbol_id=entry_sym, target_kind=UnitMode.entry,
            protocol_or_category="http_spring", path_or_pattern="/run", source="index", enabled=True,
        )])
        unit = AuditUnit(
            id="U-cmd-decompiled", unit_mode=UnitMode.entry, target_id="t-app-run",
            skill_id="cmd-injection", applicable=True, prefilter={"entry_symbol": entry_sym},
            status=UnitStatus.in_progress,
        )
        store.upsert_unit(unit)

        broker = ToolBroker(
            RunContext(store, "run_001", src_root, run_dir),
            adapters=[BuiltinIndexAdapter(), _StubDecompiler()],
        )
        # Decompile dependency class through ToolBroker
        inv = broker.invoke("decompile.class", {"fqcn": "com.vendor.lib.UnsafeExec"}, attempt_ref="human")
        assert inv.policy_decision == "allow"
        payload = json.loads(inv.text)
        dec_path = payload["path"]
        assert dec_path.startswith("decompiled/vineflower/")

        # Also decompile an unrelated class via a different task to verify relevance isolation
        other_task = TaskRecord(
            id="T-other", type=TaskType.analyze, unit_id="U-other", dedup_key="other", status=TaskStatus.running,
        )
        store.enqueue_task(other_task)
        from corvus.models import AttemptRecord
        store.insert_attempt(AttemptRecord(task_id="T-other", no=1, agent_role="analyze", model="m", status="running"))
        other_tok = broker.issue_attempt_token("T-other", 1, "analyze")
        inv_unrel = broker.invoke("decompile.class", {"fqcn": "com.vendor.lib.UnrelatedUtil"}, attempt_token=other_tok)
        assert inv_unrel.policy_decision == "allow"
        unrel_path = json.loads(inv_unrel.text)["path"]

        # fs.read_lines must also allow reading registered decompiled paths, while blocking traversal
        read_res = broker.invoke(
            "fs.read_lines", {"path": dec_path, "start_line": 3, "end_line": 4}, attempt_ref="human",
        )
        assert read_res.policy_decision == "allow"
        assert "Runtime.getRuntime().exec" in read_res.text

        bad_traverse = broker.invoke(
            "fs.read_lines", {"path": "decompiled/../../etc/passwd", "start_line": 1, "end_line": 1},
            attempt_ref="human",
        )
        assert bad_traverse.policy_decision == "deny"

        # Verify decompiled code evidence against run_dir + in_scope_paths
        in_scope = {f.path for f in store.list_files() if f.in_scope}
        assert dec_path in in_scope
        quote = '        Runtime.getRuntime().exec(new String[]{"sh", "-c", cmd});'
        vr = verify_evidence(
            src_root,
            store,
            "run_001",
            EvidenceInput(kind="code", path=dec_path, start_line=4, end_line=4, quote=quote, role="sink"),
            unit_id=unit.id,
            in_scope_paths=in_scope,
            run_dir=run_dir,
        )
        assert isinstance(vr, VerifiedEvidence), f"expected VerifiedEvidence, got {vr}"
        assert vr.path == dec_path
        assert vr.relevant is True

        # Unregistered decompiled file or traversal must be rejected
        unreg = run_dir / "decompiled" / "vineflower" / jar_sha / "com" / "vendor" / "lib" / "Sneaky.java"
        unreg.write_text("class Sneaky {}\n", encoding="utf-8")
        rej_unreg = verify_evidence(
            src_root,
            store,
            "run_001",
            EvidenceInput(
                kind="code",
                path=f"decompiled/vineflower/{jar_sha}/com/vendor/lib/Sneaky.java",
                start_line=1, end_line=1, quote="class Sneaky {}",
            ),
            unit_id=unit.id,
            in_scope_paths=in_scope,
            run_dir=run_dir,
        )
        assert isinstance(rej_unreg, Rejection) and rej_unreg.code == "out_of_scope"

        # Unrelated decompiled class (not in closure and not decompiled by this unit) must be relevant=False
        vr_unrel = verify_evidence(
            src_root,
            store,
            "run_001",
            EvidenceInput(kind="code", path=unrel_path, start_line=3, end_line=3,
                          quote='    public static String version() { return "1.0"; }'),
            unit_id=unit.id,
            in_scope_paths=in_scope,
            run_dir=run_dir,
        )
        assert isinstance(vr_unrel, VerifiedEvidence)
        assert vr_unrel.relevant is False

        # Step answer backed by decompiled evidence must satisfy validate_step_answer
        ev_rec = vr.to_evidence_record("ev:dec:1", producer="analyze", attempt_ref="T-1#1")
        store.insert_evidence(ev_rec)
        from corvus.models import StepAnswerRecord
        step_rec = StepAnswerRecord(
            unit_id=unit.id, step_id="locate_exec_sink", answer="UnsafeExec.run executes sh -c",
            evidence_ids=[ev_rec.id],
        )
        step_check = validate_step_answer(
            store, "run_001", skills["cmd-injection"].required_steps[0], step_rec, "cmd-injection",
        )
        assert step_check.satisfied is True

        # Confirm a hypothesis and verify BOTH report (hash_matches_snapshot=True) and TUI render_item
        hyp = HypothesisRecord(
            id="H-dec-1", unit_id=unit.id, path_key="pk-dec", root_key="rk-dec",
            claim="UnsafeExec executes untrusted command via sh -c",
            missing_control="shell_c_concat", score=0.85, status=HypStatus.pending_review,
        )
        store.upsert_hypothesis(hyp)
        store.link_hyp_evidence(HypEvidenceLink(hyp_id=hyp.id, evidence_id=ev_rec.id, stance=Stance.support))
        submit_review(store, "run_001", hyp.id, "confirmed", "verified in decompiled jar", "tester")

        rep = render_json_report(store, "run_001", src_root=src_root, run_dir=run_dir)
        active = rep["findings"]["active"]
        assert len(active) == 1
        ev_view = active[0]["entries"][0]["evidences"][0]
        assert ev_view["path"] == dec_path
        assert ev_view["hash_matches_snapshot"] is True
        assert "Runtime.getRuntime().exec" in ev_view["snippet"]

        md = render_markdown_report(store, "run_001", src_root=src_root, run_dir=run_dir)
        assert dec_path in md

        buf = io.StringIO()
        con = Console(file=buf, width=120, force_terminal=False)
        item = build_review_item(
            store,
            store.get_run("run_001"),
            hyp,
            targets={t.id: t.symbol_id for t in store.list_targets()},
            uses=store.list_summary_uses(),
        )
        render_item(con, store, item, src_root, run_dir=run_dir)
        assert "Runtime.getRuntime().exec" in buf.getvalue()


# ======================================================================== P0-2

def test_p0_2_concurrent_scheduler_respects_topo_deps_and_summary_challenge_barrier(tmp_path: Path):
    """Under concurrency=4: Dao.summarize < Service.summarize < summary_challenge < Entry.analyze, plus cycle safety."""
    run_dir = tmp_path / "run_001"
    src_root = run_dir / "src"
    src_root.mkdir(parents=True)

    chain_file = src_root / "src/main/java/demo/Chain.java"
    chain_file.parent.mkdir(parents=True, exist_ok=True)
    chain_file.write_text(
        dedent("""
            package demo;
            public class Chain {
                public void entry1(String s) { service(s); }
                public void entry2(String s) { service(s); }
                public void service(String s) { dao(s); }
                public void dao(String s) { Runtime.getRuntime().exec(s); }
                public void cycA(String s) { cycB(s); }
                public void cycB(String s) { cycA(s); }
            }
        """).lstrip("\n"),
        encoding="utf-8",
    )

    with BlackboardStore(run_dir / "run.db") as store:
        store.init_schema()
        store.create_project(Project(id="p1", repo_identity="test/p0-2", created_at="2026-12-02T00:00:00Z"))
        skills = discover_skills(SKILLS_DIR, enabled=["cmd-injection"])
        skill = skills["cmd-injection"]
        lock = freeze_skills_snapshot([skill], run_dir / "skills")
        store.create_run(AuditRun(id="run_001", project_id="p1", skills_lock=lock))
        rel_path = "src/main/java/demo/Chain.java"
        store.upsert_files([SnapshotFile(
            path=rel_path, origin="source",
            blob_oid_or_sha256=hashlib.sha256(chain_file.read_bytes()).hexdigest(), in_scope=True,
        )])

        e1 = "java:demo.Chain#entry1(java.lang.String)"
        e2 = "java:demo.Chain#entry2(java.lang.String)"
        svc = "java:demo.Chain#service(java.lang.String)"
        dao = "java:demo.Chain#dao(java.lang.String)"
        ca = "java:demo.Chain#cycA(java.lang.String)"
        cb = "java:demo.Chain#cycB(java.lang.String)"

        store.insert_symbols([
            SymbolRecord(id=e1, kind="method", path=rel_path, start_line=3, end_line=3, signature="entry1"),
            SymbolRecord(id=e2, kind="method", path=rel_path, start_line=4, end_line=4, signature="entry2"),
            SymbolRecord(id=svc, kind="method", path=rel_path, start_line=5, end_line=5, signature="service"),
            SymbolRecord(id=dao, kind="method", path=rel_path, start_line=6, end_line=6, signature="dao"),
            SymbolRecord(id=ca, kind="method", path=rel_path, start_line=7, end_line=7, signature="cycA"),
            SymbolRecord(id=cb, kind="method", path=rel_path, start_line=8, end_line=8, signature="cycB"),
        ])
        store.insert_edges([
            EdgeRecord(src=e1, dst=svc, kind="call", resolved=True),
            EdgeRecord(src=e2, dst=svc, kind="call", resolved=True),
            EdgeRecord(src=svc, dst=dao, kind="call", resolved=True),
            EdgeRecord(src=e1, dst=ca, kind="call", resolved=True),
            EdgeRecord(src=e2, dst=ca, kind="call", resolved=True),
            EdgeRecord(src=ca, dst=cb, kind="call", resolved=True),
            EdgeRecord(src=cb, dst=ca, kind="call", resolved=True),
        ])
        store.upsert_targets([
            TargetSymbol(id="t1", symbol_id=e1, target_kind=UnitMode.entry, protocol_or_category="http", enabled=True),
            TargetSymbol(id="t2", symbol_id=e2, target_kind=UnitMode.entry, protocol_or_category="http", enabled=True),
        ])
        for uid, tid, esym in (("U-1", "t1", e1), ("U-2", "t2", e2)):
            store.upsert_unit(AuditUnit(
                id=uid, unit_mode=UnitMode.entry, target_id=tid, skill_id=skill.id,
                applicable=True, prefilter={"entry_symbol": esym}, status=UnitStatus.pending,
            ))

        sum_tasks = enqueue_hot_summary_tasks(store, "run_001", [skill], hot_threshold=2)
        assert {t.symbol_id for t in sum_tasks} == {dao, svc, ca, cb}

        broker = ToolBroker(RunContext(store, "run_001", src_root, run_dir), adapters=[BuiltinIndexAdapter()])
        tc_search = broker.invoke("fs.grep", {"pattern": "Sanitizer"}, attempt_ref="human")

        timings: dict[str, tuple[float, float]] = {}
        tlock = threading.Lock()

        def _record(label: str, start: float, end: float) -> None:
            with tlock:
                timings[label] = (start, end)

        def summarize_cb(req: AgentRequest) -> dict:
            sym = req.context["symbol_id"]
            st = time.monotonic()
            # Slow down dao & service deliberately so any missing dependency barrier would let callers race ahead!
            if sym == dao:
                time.sleep(0.12)
                line_no, quote = 6, "    public void dao(String s) { Runtime.getRuntime().exec(s); }"
                label = "sum:dao"
            elif sym == svc:
                time.sleep(0.08)
                line_no, quote = 5, "    public void service(String s) { dao(s); }"
                label = "sum:service"
            elif sym == ca:
                time.sleep(0.03)
                line_no, quote = 7, "    public void cycA(String s) { cycB(s); }"
                label = "sum:cycA"
            else:
                time.sleep(0.03)
                line_no, quote = 8, "    public void cycB(String s) { cycA(s); }"
                label = "sum:cycB"
            en = time.monotonic()
            _record(label, st, en)
            return {
                "facts": {"exec": sym == dao},
                "taint_flows": [],
                "evidence": [{"key": "e1", "kind": "code", "path": rel_path, "start_line": line_no, "end_line": line_no, "quote": quote}],
                "uses": [],
            }

        def challenge_cb(req: AgentRequest) -> dict:
            st = time.monotonic()
            time.sleep(0.10)
            en = time.monotonic()
            _record(f"ch:{req.context['target_type']}:{req.context['target_id']}", st, en)
            return {
                "verdict": "not_found",
                "counter_claim": "summary verified",
                "evidence": [],
                "searched": [tc_search.tool_call_id],
            }

        def analyze_cb(req: AgentRequest) -> dict:
            uid = req.context["unit_id"]
            st = time.monotonic()
            line_no = 3 if uid == "U-1" else 4
            quote = (
                "    public void entry1(String s) { service(s); }"
                if uid == "U-1"
                else "    public void entry2(String s) { service(s); }"
            )
            en = time.monotonic()
            _record(f"an:{uid}", st, en)
            return {
                "steps": {
                    "locate_exec_sink": {"answer": "via service/dao", "evidence": ["e1"]},
                    "trace_taint_source": {"answer": "entry param", "evidence": ["e1"]},
                    "check_sanitization": {"answer": "none", "evidence": ["e1"]},
                    "caller_exposure": {"answer": "entry method", "evidence": ["e1"]},
                },
                "conclusion": "verified_safe",
                "evidence": [{"key": "e1", "kind": "code", "path": rel_path, "start_line": line_no, "end_line": line_no, "quote": quote}],
                "hypotheses": [],
                "shared_facts": [],
                "summary_disputes": [],
                "gaps": [],
                "followups": [],
            }

        cfg = default_config()
        cfg.concurrency["agents"] = 4
        cfg.summaries.challenge_threshold = 2  # trigger high-citation summary challenge on dao/service

        mock_primary = MockAgentAdapter({
            "summarize": [summarize_cb] * 4,
            "analyze": [analyze_cb] * 2,
        })
        mock_challenge = MockAgentAdapter({"challenge": [challenge_cb] * 8})

        sched = BlackboardScheduler(
            store, run_dir, cfg, [skill],
            {"default": mock_primary, "challenge": mock_challenge},
            broker,
            summary_handler=make_summary_handler(src_root, challenge_threshold=2),
            challenge_handler=make_challenge_handler(src_root),
        )
        summary = sched.run(accept_plan=True)
        assert summary.tasks_failed == 0
        assert summary.units_complete == 2

        # Strict topological & high-citation summary challenge barrier assertions!
        dao_sum = next(s for s in store.list_summaries() if s.symbol_id == dao)
        svc_sum = next(s for s in store.list_summaries() if s.symbol_id == svc)

        assert timings["sum:dao"][1] <= timings["sum:service"][0], (
            f"Service summarized before Dao finished: {timings}"
        )
        assert f"ch:summary:{dao_sum.id}" in timings
        assert f"ch:summary:{svc_sum.id}" in timings
        assert timings["sum:dao"][1] <= timings[f"ch:summary:{dao_sum.id}"][0]
        assert timings[f"ch:summary:{dao_sum.id}"][1] <= timings["an:U-1"][0]
        assert timings[f"ch:summary:{dao_sum.id}"][1] <= timings["an:U-2"][0]
        assert timings[f"ch:summary:{svc_sum.id}"][1] <= timings["an:U-1"][0]
        assert timings[f"ch:summary:{svc_sum.id}"][1] <= timings["an:U-2"][0]
        assert timings["sum:service"][1] <= timings["an:U-1"][0]
        assert timings["sum:service"][1] <= timings["an:U-2"][0]
        # Mutual recursion cycle cycA <-> cycB completed without deadlock
        assert "sum:cycA" in timings and "sum:cycB" in timings


# ======================================================================== P0-3

def test_p0_3_prompt_prunes_unrelated_summaries_and_shared_facts(tmp_path: Path):
    """Analyze & Summarize prompts only receive summaries/shared-facts relevant to their call closure."""
    run_dir = tmp_path / "run_001"
    src_root = run_dir / "src"
    src_root.mkdir(parents=True)

    app_file = src_root / "src/main/java/demo/App.java"
    app_file.parent.mkdir(parents=True, exist_ok=True)
    app_file.write_text(
        dedent("""
            package demo;
            public class App {
                public void entry(String x) { svc(x); }
                public void svc(String x) { dao(x); }
                public void dao(String x) { Runtime.getRuntime().exec(x); }
                public void other() {}
            }
        """).lstrip("\n"),
        encoding="utf-8",
    )
    rel_path = "src/main/java/demo/App.java"

    with BlackboardStore(run_dir / "run.db") as store:
        store.init_schema()
        store.create_project(Project(id="p1", repo_identity="test/p0-3", created_at="2026-12-02T00:00:00Z"))
        skills = discover_skills(SKILLS_DIR, enabled=["cmd-injection"])
        skill = skills["cmd-injection"]
        lock = freeze_skills_snapshot([skill], run_dir / "skills")
        store.create_run(AuditRun(id="run_001", project_id="p1", skills_lock=lock))
        store.upsert_files([SnapshotFile(
            path=rel_path, origin="source",
            blob_oid_or_sha256=hashlib.sha256(app_file.read_bytes()).hexdigest(), in_scope=True,
        )])

        entry_s = "java:demo.App#entry(java.lang.String)"
        svc_s = "java:demo.App#svc(java.lang.String)"
        dao_s = "java:demo.App#dao(java.lang.String)"
        store.insert_symbols([
            SymbolRecord(id=entry_s, kind="method", path=rel_path, start_line=3, end_line=3, signature="entry"),
            SymbolRecord(id=svc_s, kind="method", path=rel_path, start_line=4, end_line=4, signature="svc"),
            SymbolRecord(id=dao_s, kind="method", path=rel_path, start_line=5, end_line=5, signature="dao"),
        ])
        store.insert_edges([
            EdgeRecord(src=entry_s, dst=svc_s, kind="call", resolved=True),
            EdgeRecord(src=svc_s, dst=dao_s, kind="call", resolved=True),
        ])
        store.upsert_targets([TargetSymbol(
            id="t-entry", symbol_id=entry_s, target_kind=UnitMode.entry, protocol_or_category="http", enabled=True,
        )])
        store.upsert_unit(AuditUnit(
            id="U-main", unit_mode=UnitMode.entry, target_id="t-entry", skill_id=skill.id,
            applicable=True, prefilter={"entry_symbol": entry_s}, status=UnitStatus.pending,
        ))

        # Seed 20 unrelated valid summaries + 2 on-path summaries
        for i in range(1, 21):
            store.upsert_summary(MethodSummary(
                id=f"S-UNREL-{i:02d}", symbol_id=f"java:demo.Other{i}#m()", skill_id=skill.id,
                facts=[{"note": f"unrelated_{i}"}], status="valid",
            ))
        store.upsert_summary(MethodSummary(
            id="S-PATH-DAO", symbol_id=dao_s, skill_id=skill.id,
            facts=[{"note": "on_path_dao"}], status="valid",
        ))
        store.upsert_summary(MethodSummary(
            id="S-PATH-SVC", symbol_id=svc_s, skill_id=skill.id,
            facts=[{"note": "on_path_svc"}], status="valid",
        ))

        # Seed global, on-path, and unrelated SharedFacts
        store.insert_shared_fact(SharedFact(
            id="SF-GLOBAL", scope_symbol_or_path="global", skill_id=skill.id, kind="control",
            fact={"desc": "global_fact"}, status="valid",
        ))
        store.insert_shared_fact(SharedFact(
            id="SF-ONPATH", scope_symbol_or_path=svc_s, skill_id=skill.id, kind="control",
            fact={"desc": "onpath_fact"}, status="valid",
        ))
        store.insert_shared_fact(SharedFact(
            id="SF-UNREL", scope_symbol_or_path="java:demo.CompletelyUnrelated#x()", skill_id=skill.id, kind="control",
            fact={"desc": "unrelated_fact"}, status="valid",
        ))

        # Enqueue a summarize task for svc_s so we also inspect Summarize prompt pruning
        store.enqueue_task(TaskRecord(
            id="T-sum-svc-check", type=TaskType.summarize, symbol_id=svc_s, question=skill.id,
            dedup_key=f"summarize:{skill.id}:{svc_s}", status=TaskStatus.pending, attempts_left=1,
        ))

        broker = ToolBroker(RunContext(store, "run_001", src_root, run_dir), adapters=[BuiltinIndexAdapter()])
        tc = broker.invoke("fs.grep", {"pattern": "Sanitizer"}, attempt_ref="human")
        captured: dict[str, str] = {}

        def sum_cb(req: AgentRequest) -> dict:
            captured["summarize"] = req.user
            return {
                "facts": {"delegates": "dao"},
                "taint_flows": [],
                "evidence": [{"key": "e1", "kind": "code", "path": rel_path, "start_line": 4, "end_line": 4,
                              "quote": "    public void svc(String x) { dao(x); }"}],
                "uses": ["S-PATH-DAO"],
            }

        def an_cb(req: AgentRequest) -> dict:
            captured["analyze"] = req.user
            return {
                "steps": {
                    "locate_exec_sink": {"answer": "dao", "evidence": ["e1"]},
                    "trace_taint_source": {"answer": "entry", "evidence": ["e1"]},
                    "check_sanitization": {"answer": "none", "searched": [tc.tool_call_id]},
                    "caller_exposure": {"answer": "entry", "evidence": ["e1"]},
                },
                "conclusion": "verified_safe",
                "evidence": [{"key": "e1", "kind": "code", "path": rel_path, "start_line": 3, "end_line": 3,
                              "quote": "    public void entry(String x) { svc(x); }"}],
                "hypotheses": [],
                "shared_facts": [],
                "summary_disputes": [],
                "gaps": [],
                "followups": [],
            }

        cfg = default_config()
        cfg.concurrency["agents"] = 1
        adapter = MockAgentAdapter({"summarize": [sum_cb], "analyze": [an_cb]})
        sched = BlackboardScheduler(
            store, run_dir, cfg, [skill], {"default": adapter}, broker,
            summary_handler=make_summary_handler(src_root, challenge_threshold=0),
        )
        sched.run(accept_plan=True)

        # Summarize(svc) prompt has ONLY downstream dao summary, none of the 20 unrelated or self
        assert "S-PATH-DAO" in captured["summarize"]
        assert "S-PATH-SVC" not in captured["summarize"]
        for i in range(1, 21):
            assert f"S-UNREL-{i:02d}" not in captured["summarize"]

        # Analyze(U-main) prompt has ONLY on-path summaries & global/on-path shared facts
        assert "S-PATH-DAO" in captured["analyze"]
        assert "S-PATH-SVC" in captured["analyze"]
        for i in range(1, 21):
            assert f"S-UNREL-{i:02d}" not in captured["analyze"]
        assert "SF-GLOBAL" in captured["analyze"]
        assert "SF-ONPATH" in captured["analyze"]
        assert "SF-UNREL" not in captured["analyze"]


# ======================================================================== P0-4

def test_p0_4_summary_disputes_end_to_end_and_dead_schema_fields_removed(tmp_path: Path):
    """Analyze summary_disputes queues re-evaluation via make_dispute_handler; dead fields rejected."""
    # 1. Dead schema fields are absent from JSON Schema and rejected under extra='forbid'
    assert "candidate_summaries" not in AnalyzeOutput.model_json_schema().get("properties", {})
    assert "refutes_summary_facts" not in ChallengeOutput.model_json_schema().get("properties", {})
    with pytest.raises(ValidationError):
        AnalyzeOutput.model_validate({
            "steps": {}, "conclusion": "incomplete", "candidate_summaries": [],
        })
    with pytest.raises(ValidationError):
        ChallengeOutput.model_validate({
            "verdict": "undetermined", "counter_claim": "x", "refutes_summary_facts": [],
        })

    # 2. End-to-end dispute -> queued dispute task -> invalidate old summary + save new summary
    run_dir = tmp_path / "run_001"
    src_root = run_dir / "src"
    src_root.mkdir(parents=True)
    ops = src_root / "src/main/java/demo/Ops.java"
    ops.parent.mkdir(parents=True, exist_ok=True)
    ops.write_text(
        dedent("""
            package demo;
            public class Ops {
                public void entry(String host) { execShell(host); }
                public void execShell(String cmd) throws Exception {
                    Runtime.getRuntime().exec(new String[]{"sh", "-c", cmd});
                }
            }
        """).lstrip("\n"),
        encoding="utf-8",
    )
    rel_path = "src/main/java/demo/Ops.java"

    with BlackboardStore(run_dir / "run.db") as store:
        store.init_schema()
        store.create_project(Project(id="p1", repo_identity="test/p0-4", created_at="2026-12-02T00:00:00Z"))
        skills = discover_skills(SKILLS_DIR, enabled=["cmd-injection"])
        skill = skills["cmd-injection"]
        lock = freeze_skills_snapshot([skill], run_dir / "skills")
        store.create_run(AuditRun(id="run_001", project_id="p1", skills_lock=lock))
        store.upsert_files([SnapshotFile(
            path=rel_path, origin="source",
            blob_oid_or_sha256=hashlib.sha256(ops.read_bytes()).hexdigest(), in_scope=True,
        )])
        entry_s = "java:demo.Ops#entry(java.lang.String)"
        exec_s = "java:demo.Ops#execShell(java.lang.String)"
        store.insert_symbols([
            SymbolRecord(id=entry_s, kind="method", path=rel_path, start_line=3, end_line=3, signature="entry"),
            SymbolRecord(id=exec_s, kind="method", path=rel_path, start_line=4, end_line=6, signature="execShell"),
        ])
        store.insert_edges([EdgeRecord(src=entry_s, dst=exec_s, kind="call", resolved=True)])
        store.upsert_targets([TargetSymbol(
            id="t-1", symbol_id=entry_s, target_kind=UnitMode.entry, protocol_or_category="http", enabled=True,
        )])
        store.upsert_unit(AuditUnit(
            id="U-ops", unit_mode=UnitMode.entry, target_id="t-1", skill_id=skill.id,
            applicable=True, prefilter={"entry_symbol": entry_s}, status=UnitStatus.pending,
        ))

        # Seed a WRONG initial summary S-001 claiming execShell is sanitized
        from corvus.agents.schemas import SummarizeOutput
        s1 = save_method_summary(
            store, "run_001", exec_s, skill,
            SummarizeOutput(
                facts={"sanitized": True},
                taint_flows=[],
                evidence=[{
                    "key": "e0", "kind": "code", "path": rel_path, "start_line": 4, "end_line": 4,
                    "quote": "    public void execShell(String cmd) throws Exception {",
                }],
            ),
            src_root=src_root, challenge_threshold=0,
        )
        assert s1.id == "S-001"

        broker = ToolBroker(RunContext(store, "run_001", src_root, run_dir), adapters=[BuiltinIndexAdapter()])
        tc = broker.invoke("fs.grep", {"pattern": "Sanitizer"}, attempt_ref="human")

        analyze_calls = 0

        def analyze_cb(req: AgentRequest) -> dict:
            nonlocal analyze_calls
            analyze_calls += 1
            if analyze_calls == 1:
                # First analyze cites S-001 AND disputes it with verified code evidence of sh -c
                return {
                    "steps": {
                        "locate_exec_sink": {"answer": "via S-001", "summaries": ["S-001"]},
                        "trace_taint_source": {"answer": "entry passes host", "evidence": ["e1"]},
                        "check_sanitization": {"answer": "disputing S-001", "evidence": ["e2"]},
                        "caller_exposure": {"answer": "entry method", "evidence": ["e1"]},
                    },
                    "conclusion": "verified_safe",
                    "evidence": [
                        {"key": "e1", "kind": "code", "path": rel_path, "start_line": 3, "end_line": 3,
                         "quote": "    public void entry(String host) { execShell(host); }"},
                        {"key": "e2", "kind": "code", "path": rel_path, "start_line": 5, "end_line": 5,
                         "quote": '        Runtime.getRuntime().exec(new String[]{"sh", "-c", cmd});'},
                    ],
                    "hypotheses": [],
                    "shared_facts": [],
                    "summary_disputes": [
                        {"summary": "S-001", "reason": "uses sh -c without sanitization", "evidence": ["e2"]},
                    ],
                    "gaps": [],
                    "followups": [],
                }
            # Re-analysis after S-001 invalidation sees updated S-002!
            assert "S-002" in req.user
            return {
                "steps": {
                    "locate_exec_sink": {"answer": "confirmed via S-002", "summaries": ["S-002"]},
                    "trace_taint_source": {"answer": "entry passes host", "evidence": ["e1"]},
                    "check_sanitization": {"answer": "no sanitizer", "evidence": ["e1"]},
                    "caller_exposure": {"answer": "entry method", "evidence": ["e1"]},
                },
                "conclusion": "has_hypothesis",
                "evidence": [
                    {"key": "e1", "kind": "code", "path": rel_path, "start_line": 3, "end_line": 3,
                     "quote": "    public void entry(String host) { execShell(host); }"},
                ],
                "hypotheses": [{
                    "chain": [entry_s, exec_s],
                    "sink": exec_s,
                    "missing_control": "shell_c_concat",
                    "claim": "entry reaches sh -c via execShell",
                    "stances": {"e1": "support", "S-002": "support"},
                    "confidence": "high",
                }],
                "shared_facts": [],
                "summary_disputes": [],
                "gaps": [],
                "followups": [],
            }

        def resummarize_cb(req: AgentRequest) -> dict:
            assert req.context.get("disputed_summary_id") == "S-001"
            return {
                "facts": {"sanitized": False, "uses_shell_c": True},
                "taint_flows": [{"from": "cmd", "to": "Runtime#exec", "sanitized": False, "evidence": ["e2"]}],
                "evidence": [{
                    "key": "e2", "kind": "code", "path": rel_path, "start_line": 5, "end_line": 5,
                    "quote": '        Runtime.getRuntime().exec(new String[]{"sh", "-c", cmd});',
                }],
                "uses": [],
            }

        cfg = default_config()
        cfg.concurrency["agents"] = 2
        adapter = MockAgentAdapter({
            "analyze": [analyze_cb, analyze_cb],
            "summarize": [resummarize_cb],
        })
        sched = BlackboardScheduler(
            store, run_dir, cfg, [skill], {"default": adapter}, broker,
            summary_handler=make_summary_handler(src_root, challenge_threshold=0),
            dispute_handler=make_dispute_handler(),
        )
        summary = sched.run(accept_plan=True)
        assert summary.tasks_failed == 0
        assert analyze_calls == 2
        sums = {s.id: s for s in store.list_summaries()}
        assert sums["S-001"].status == "superseded"
        assert "S-002" in sums and sums["S-002"].status == "valid"
        hyps = [h for h in store.list_hypotheses(unit_id="U-ops") if h.status != HypStatus.stale]
        assert len(hyps) == 1


# ======================================================================== P0-5

def test_p0_5_followup_multi_depth_gap_resolution_and_hypothesis_rescore(tmp_path: Path):
    """Followup supports nested depth up to max_followup_depth, auto-resolves old step Gap, and rescores hypotheses."""
    run_dir = tmp_path / "run_001"
    src_root = run_dir / "src"
    src_root.mkdir(parents=True)
    ctrl = src_root / "src/main/java/demo/Ctrl.java"
    ctrl.parent.mkdir(parents=True, exist_ok=True)
    ctrl.write_text(
        dedent("""
            package demo;
            public class Ctrl {
                public void handle(String host) { mid(host); }
                public void mid(String host) { leaf(host); }
                public void leaf(String host) throws Exception {
                    Runtime.getRuntime().exec(new String[]{"sh", "-c", host});
                }
            }
        """).lstrip("\n"),
        encoding="utf-8",
    )
    rel_path = "src/main/java/demo/Ctrl.java"

    with BlackboardStore(run_dir / "run.db") as store:
        store.init_schema()
        store.create_project(Project(id="p1", repo_identity="test/p0-5", created_at="2026-12-02T00:00:00Z"))
        skills = discover_skills(SKILLS_DIR, enabled=["cmd-injection"])
        skill = skills["cmd-injection"]
        assert skill.max_followup_depth == 2
        lock = freeze_skills_snapshot([skill], run_dir / "skills")
        store.create_run(AuditRun(id="run_001", project_id="p1", skills_lock=lock))
        store.upsert_files([SnapshotFile(
            path=rel_path, origin="source",
            blob_oid_or_sha256=hashlib.sha256(ctrl.read_bytes()).hexdigest(), in_scope=True,
        )])
        h_s = "java:demo.Ctrl#handle(java.lang.String)"
        m_s = "java:demo.Ctrl#mid(java.lang.String)"
        l_s = "java:demo.Ctrl#leaf(java.lang.String)"
        store.insert_symbols([
            SymbolRecord(id=h_s, kind="method", path=rel_path, start_line=3, end_line=3, signature="handle"),
            SymbolRecord(id=m_s, kind="method", path=rel_path, start_line=4, end_line=4, signature="mid"),
            SymbolRecord(id=l_s, kind="method", path=rel_path, start_line=5, end_line=7, signature="leaf"),
        ])
        store.insert_edges([
            EdgeRecord(src=h_s, dst=m_s, kind="call", resolved=True),
            EdgeRecord(src=m_s, dst=l_s, kind="call", resolved=True),
        ])
        store.upsert_targets([TargetSymbol(
            id="t-h", symbol_id=h_s, target_kind=UnitMode.entry, protocol_or_category="http", enabled=True,
        )])
        store.upsert_unit(AuditUnit(
            id="U-fu", unit_mode=UnitMode.entry, target_id="t-h", skill_id=skill.id,
            applicable=True, prefilter={"entry_symbol": h_s}, status=UnitStatus.pending,
        ))

        broker = ToolBroker(RunContext(store, "run_001", src_root, run_dir), adapters=[BuiltinIndexAdapter()])
        tc = broker.invoke("fs.grep", {"pattern": "Sanitizer"}, attempt_ref="human")

        score_after_analyze: list[float] = []

        # Analyze: puts temporary gap on `locate_exec_sink`, creates initial hypothesis (with gap penalty),
        # and enqueues depth-1 followup on `mid`.
        an_out = {
            "steps": {
                "locate_exec_sink": {"answer": "need to inspect mid/leaf", "gap": "g_sink"},
                "trace_taint_source": {"answer": "host param flows into mid", "evidence": ["e1"]},
                "check_sanitization": {"answer": "no sanitizer", "evidence": ["e1"]},
                "caller_exposure": {"answer": "public handle", "evidence": ["e1"]},
            },
            "conclusion": "has_hypothesis",
            "evidence": [{
                "key": "e1", "kind": "code", "path": rel_path, "start_line": 3, "end_line": 3,
                "quote": "    public void handle(String host) { mid(host); }",
            }],
            "hypotheses": [{
                "chain": [h_s, m_s, l_s],
                "sink": l_s,
                "missing_control": "shell_c_concat",
                "claim": "handle reaches exec via mid -> leaf",
                "stances": {"e1": "support"},
                "confidence": "medium",
            }],
            "shared_facts": [],
            "summary_disputes": [],
            "gaps": [{"key": "g_sink", "step": "locate_exec_sink", "type": "cross_file", "need": "inspect mid/leaf"}],
            "followups": [{"type": "trace_callee", "target_symbol": m_s, "question": "inspect mid()"}],
        }

        def fu_depth1(req: AgentRequest) -> dict:
            assert req.context["depth"] == 1
            # Capture initial hypothesis score while gap is still open (using thread-local store)
            with BlackboardStore(run_dir / "run.db") as ro_store:
                hyps_now = ro_store.list_hypotheses(unit_id="U-fu")
                assert len(hyps_now) == 1
                score_after_analyze.append(hyps_now[0].score)
            return {
                "steps": {},
                "evidence": [{
                    "key": "f1", "kind": "code", "path": rel_path, "start_line": 4, "end_line": 4,
                    "quote": "    public void mid(String host) { leaf(host); }",
                }],
                "hypotheses": [],
                "gaps": [],
                "followups": [{"type": "trace_callee", "target_symbol": l_s, "question": "inspect leaf()"}],
            }

        def fu_depth2(req: AgentRequest) -> dict:
            assert req.context["depth"] == 2
            return {
                "steps": {
                    "locate_exec_sink": {"answer": "leaf runs Runtime.exec sh -c", "evidence": ["f2"]},
                },
                "evidence": [{
                    "key": "f2", "kind": "code", "path": rel_path, "start_line": 6, "end_line": 6,
                    "quote": '        Runtime.getRuntime().exec(new String[]{"sh", "-c", host});',
                }],
                "hypotheses": [{
                    "chain": [h_s, m_s, l_s],
                    "sink": l_s,
                    "missing_control": "unvalidated_host",
                    "claim": "secondary root key hypothesis discovered in followup",
                    "stances": {"f2": "support"},
                    "confidence": "high",
                }],
                "gaps": [],
                # Depth 3 exceeds max_followup_depth=2 -> must NOT be enqueued!
                "followups": [{"type": "trace_callee", "target_symbol": "java:java.lang.Runtime#exec", "question": "too deep"}],
            }

        cfg = default_config()
        cfg.concurrency["agents"] = 1
        adapter = MockAgentAdapter({
            "analyze": [an_out],
            "followup": [fu_depth1, fu_depth2],
        })
        sched = BlackboardScheduler(store, run_dir, cfg, [skill], {"default": adapter}, broker)
        res = sched.run(accept_plan=True)

        assert res.tasks_failed == 0
        fu_tasks = [t for t in store.list_tasks() if t.type == TaskType.followup]
        assert sorted(t.depth for t in fu_tasks) == [1, 2]  # depth 3 rejected cleanly

        # Old gap on locate_exec_sink must be auto-resolved by followup
        assert store.list_gaps(unit_id="U-fu") == []
        resolutions = store.list_gap_resolutions()
        assert len(resolutions) == 1
        assert next(iter(resolutions.values()))["resolved_by"].startswith("followup:")

        # Unit must reach complete / has_hypothesis (NOT stuck in partial!)
        unit_final = store.get_unit("U-fu")
        assert unit_final.status == UnitStatus.complete
        assert unit_final.conclusion == "has_hypothesis"

        # Existing hypothesis rescored upward (gap penalty cleared + new verified evidence linked)
        hyps_final = store.list_hypotheses(unit_id="U-fu")
        assert len(hyps_final) == 2
        orig_hyp = next(h for h in hyps_final if h.missing_control == "shell_c_concat")
        assert orig_hyp.score > score_after_analyze[0]
        assert len(store.list_hyp_evidence(orig_hyp.id)) >= 2


# ======================================================================== P1-4

def test_p1_4_max_tool_seconds_quota_and_legacy_migration(tmp_path: Path):
    """ToolBroker enforces per_attempt.max_tool_seconds and migrates legacy mcp_attempt_usage tables."""
    run_dir = tmp_path / "run_001"
    src_root = run_dir / "src"
    src_root.mkdir(parents=True)

    class _SlowAdapter:
        name = "slow"
        version = "1.0"

        def doctor(self) -> ToolHealth:
            return ToolHealth(available=True, detail="ok")

        def operations(self) -> list[OperationSpec]:
            from pydantic import BaseModel

            class _Empty(BaseModel):
                pass

            return [OperationSpec("slow.sleep", "sleep briefly", _Empty, cacheable=False)]

        def call(self, run: RunContext, op: str, args: dict) -> ToolOutput:
            time.sleep(0.06)
            return ToolOutput(text="done")

    with BlackboardStore(run_dir / "run.db") as store:
        store.init_schema()
        store.create_project(Project(id="p1", repo_identity="test/p1-4", created_at="2026-12-02T00:00:00Z"))
        store.create_run(AuditRun(id="run_001", project_id="p1"))
        # Simulate a legacy run.db whose mcp_attempt_usage table lacks `duration_ms`
        with store.transaction(immediate=True) as conn:
            conn.execute(
                "CREATE TABLE mcp_attempt_usage ("
                "run_id TEXT NOT NULL, attempt_ref TEXT NOT NULL, calls INTEGER NOT NULL, "
                "PRIMARY KEY (run_id, attempt_ref))"
            )
            conn.execute(
                "CREATE TABLE mcp_attempt_tokens ("
                "digest TEXT PRIMARY KEY, run_id TEXT NOT NULL, task_id TEXT NOT NULL, "
                "attempt_no INTEGER NOT NULL, agent_role TEXT NOT NULL, expires_at REAL NOT NULL)"
            )
            conn.execute(
                "CREATE TABLE mcp_result_cache ("
                "tool TEXT NOT NULL, version TEXT NOT NULL, run_id TEXT NOT NULL, "
                "op TEXT NOT NULL, args_norm TEXT NOT NULL, output_text TEXT NOT NULL, "
                "PRIMARY KEY (tool, version, run_id, op, args_norm))"
            )

        task = TaskRecord(id="T-slow", type=TaskType.analyze, dedup_key="slow", status=TaskStatus.running)
        store.enqueue_task(task)
        from corvus.models import AttemptRecord
        store.insert_attempt(AttemptRecord(task_id="T-slow", no=1, agent_role="analyze", model="m", status="running"))

        broker = ToolBroker(
            RunContext(store, "run_001", src_root, run_dir),
            adapters=[_SlowAdapter()],
            max_calls=10,
            max_tool_seconds=0.05,  # 50ms total budget
        )
        tok = broker.issue_attempt_token("T-slow", 1, "analyze")

        first = broker.invoke("slow.sleep", {}, attempt_token=tok)
        assert first.policy_decision == "allow"
        assert first.duration_ms >= 50

        second = broker.invoke("slow.sleep", {}, attempt_token=tok)
        assert second.policy_decision == "deny"
        assert second.policy_reason == "per_attempt.max_tool_seconds exceeded"


def test_p1_4_budget_max_hours_stops_scheduler(tmp_path: Path):
    """BlackboardScheduler.run() stops dispatching and cancels remaining units when budget.max_hours is exhausted."""
    run_dir = tmp_path / "run_001"
    src_root = run_dir / "src"
    src_root.mkdir(parents=True)
    f = src_root / "src/main/java/demo/A.java"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("package demo;\npublic class A { public void m1() {} public void m2() {} }\n", encoding="utf-8")
    rel = "src/main/java/demo/A.java"

    with BlackboardStore(run_dir / "run.db") as store:
        store.init_schema()
        store.create_project(Project(id="p1", repo_identity="test/hours", created_at="2026-12-02T00:00:00Z"))
        skills = discover_skills(SKILLS_DIR, enabled=["cmd-injection"])
        skill = skills["cmd-injection"]
        lock = freeze_skills_snapshot([skill], run_dir / "skills")
        store.create_run(AuditRun(id="run_001", project_id="p1", skills_lock=lock))
        store.upsert_files([SnapshotFile(
            path=rel, origin="source", blob_oid_or_sha256=hashlib.sha256(f.read_bytes()).hexdigest(), in_scope=True,
        )])
        for idx in (1, 2):
            sym = f"java:demo.A#m{idx}()"
            store.insert_symbols([SymbolRecord(id=sym, kind="method", path=rel, start_line=2, end_line=2, signature=f"m{idx}")])
            store.upsert_targets([TargetSymbol(id=f"t-{idx}", symbol_id=sym, target_kind=UnitMode.entry, enabled=True)])
            store.upsert_unit(AuditUnit(
                id=f"U-{idx}", unit_mode=UnitMode.entry, target_id=f"t-{idx}",
                skill_id=skill.id, applicable=True, prefilter={"entry_symbol": sym}, status=UnitStatus.pending,
            ))

        broker = ToolBroker(RunContext(store, "run_001", src_root, run_dir), adapters=[BuiltinIndexAdapter()])
        tc = broker.invoke("fs.grep", {"pattern": "Sanitizer"}, attempt_ref="human")

        def slow_analyze(req: AgentRequest) -> dict:
            time.sleep(0.08)
            return {
                "steps": {
                    "locate_exec_sink": {"answer": "none", "evidence": ["e1"]},
                    "trace_taint_source": {"answer": "none", "evidence": ["e1"]},
                    "check_sanitization": {"answer": "none", "searched": [tc.tool_call_id]},
                    "caller_exposure": {"answer": "none", "evidence": ["e1"]},
                },
                "conclusion": "verified_safe",
                "evidence": [{"key": "e1", "kind": "code", "path": rel, "start_line": 2, "end_line": 2,
                              "quote": "public class A { public void m1() {} public void m2() {} }"}],
                "hypotheses": [], "shared_facts": [], "summary_disputes": [], "gaps": [], "followups": [],
            }

        cfg = default_config()
        cfg.concurrency["agents"] = 1
        cfg.budget["max_tokens"] = 0
        cfg.budget["max_hours"] = 0.05 / 3600.0  # 50ms total wall-clock budget

        adapter = MockAgentAdapter({"analyze": [slow_analyze, slow_analyze]})
        sched = BlackboardScheduler(store, run_dir, cfg, [skill], {"default": adapter}, broker)
        res = sched.run(accept_plan=True)

        assert res.budget_exhausted is True
        assert res.units_skipped_budget >= 1
        skipped = [u for u in store.list_units() if u.status == UnitStatus.skipped_budget]
        assert any("time budget" in (u.reason or "") for u in skipped)


def test_p1_4_builtin_skills_dir_discovers_all_15_skills():
    skills_path = builtin_skills_dir()
    found = discover_skills(skills_path)
    assert len(found) == 15
    assert "cmd-injection" in found and "jndi-jdbc-injection" in found
