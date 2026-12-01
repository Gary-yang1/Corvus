import sqlite3
import threading
from pathlib import Path

import pytest

import corvus
from corvus import models as m
from corvus.config import CorvusConfig, default_config, load_config, save_config
from corvus.store import APPEND_ONLY_TABLES, BlackboardStore

ROOT = Path(__file__).resolve().parents[1]

EXPECTED_TABLES = {
    "projects", "runs", "artifacts", "files", "symbols", "edges", "targets", "conventions",
    "units", "summaries", "summary_uses", "shared_facts", "tasks", "attempts", "tool_calls", "leads",
    "evidence", "hypotheses", "hyp_evidence", "step_answers", "challenges", "verifications", "reviews",
    "findings", "gaps", "usage_stats", "explore_events",
}

ENTRY = m.java_symbol_id("demo.cards.CardController", "preview", ["java.lang.String"])
SQL = m.mybatis_symbol_id("demo.cards.CardMapper", "selectById")


@pytest.fixture
def store(tmp_path):
    s = BlackboardStore(tmp_path / "run.db")
    s.init_schema()
    yield s
    s.close()


def seed_run_and_unit(store: BlackboardStore) -> None:
    store.create_project(m.Project(id="p1", repo_identity="git@x:demo.git", created_at="2026-11-27T00:00:00Z"))
    store.create_run(m.AuditRun(id="run_001", project_id="p1", commit_oid="abc",
                                skills_lock={"tenant-idor": {"version": "1.2.0", "sha256": "f" * 64}},
                                budget={"max_tokens": 1000}))
    store.upsert_targets([m.TargetSymbol(id="t1", symbol_id=ENTRY, target_kind=m.UnitMode.entry,
                                         protocol_or_category="http", path_or_pattern="GET /cards/{id}")])
    store.upsert_unit(m.AuditUnit(id="u1", unit_mode="entry", target_id="t1", skill_id="tenant-idor",
                                  prefilter={"reason": "reaches table:cards"}, dep_files=["src/A.java"]))


def test_package_and_symbol_ids():
    assert corvus.__version__
    assert ENTRY == "java:demo.cards.CardController#preview(java.lang.String)"
    assert m.java_symbol_id("demo.X") == "java:demo.X"
    assert SQL == "mybatis:demo.cards.CardMapper.selectById"
    assert m.dep_symbol_id("com.alibaba", "fastjson", "1.2.47") == "dep:com.alibaba:fastjson:1.2.47"
    assert m.table_symbol_id("cards") == "table:cards"
    assert m.gap_symbol_id("demo.TenantFilter") == "gap:demo.TenantFilter"
    # built-in skill skeletons are in place for Wave 1
    for skill in ("tenant-idor", "cmd-injection", "deserialization"):
        assert (ROOT / "skills" / skill / "SKILL.md").is_file()


def test_schema_wal_and_pragmas(store, tmp_path):
    tables = {r[0] for r in store.conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert EXPECTED_TABLES <= tables
    assert store.conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert store.conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert store.conn.execute("PRAGMA busy_timeout").fetchone()[0] == 30000
    store.init_schema()  # idempotent
    # foreign keys are enforced: unit pointing at unknown target is rejected
    with pytest.raises(sqlite3.IntegrityError):
        store.upsert_unit(m.AuditUnit(id="ux", unit_mode="sink", target_id="nope", skill_id="cmd-injection"))


def test_core_models_roundtrip(store):
    seed_run_and_unit(store)
    run = store.get_run("run_001")
    assert run.skills_lock["tenant-idor"]["version"] == "1.2.0" and run.status == "initialized"
    store.update_run_status("run_001", m.RunStatus.ready)
    assert store.get_run("run_001").status == "ready"

    store.upsert_files([m.SnapshotFile(path="src/A.java", blob_oid_or_sha256="a" * 64)])
    store.insert_symbols([m.SymbolRecord(id=ENTRY, kind="method", path="src/A.java", start_line=3, end_line=9),
                          m.SymbolRecord(id=SQL, kind="sql", path="src/CardMapper.xml")])
    store.insert_edges([m.EdgeRecord(src=ENTRY, dst=SQL, kind="call")])
    store.upsert_convention(m.Convention(key="tenant.column", value="tenant_id", active_refs=["references/x.md"]))
    store.upsert_convention(m.Convention(key="tenant.column", value="tenant_id", status="confirmed"))
    assert store.list_files()[0].in_scope is True
    assert store.get_symbol(ENTRY).end_line == 9
    assert store.list_edges(dst=SQL)[0].src == ENTRY
    assert [c.status for c in store.list_conventions()] == ["confirmed"]

    unit = store.get_unit("u1")
    assert unit.prefilter == {"reason": "reaches table:cards"} and unit.dep_files == ["src/A.java"]
    store.update_unit_state("u1", m.UnitStatus.complete, m.UnitConclusion.has_hypothesis, "missing tenant filter")
    assert store.list_units(status="complete")[0].conclusion == "has_hypothesis"

    store.upsert_summary(m.MethodSummary(id="s1", symbol_id=SQL, skill_id="tenant-idor",
                                         facts=[{"control": "tenant", "status": m.SummaryControlStatus.absent}]))
    store.add_summary_use(m.SummaryUse(summary_id="s1", unit_id="u1", step_id="check_tenant"))
    store.add_summary_use(m.SummaryUse(summary_id="s1", unit_id="u1", step_id="check_tenant"))  # dedup
    store.update_summary_status("s1", "superseded")
    assert store.list_summaries(symbol_id=SQL)[0].facts[0]["status"] == "absent"
    assert store.list_summaries(status="superseded") and len(store.list_summary_uses(unit_id="u1")) == 1
    store.insert_shared_fact(m.SharedFact(id="f1", scope_symbol_or_path="java:demo.TenantFilter",
                                          skill_id="tenant-idor", kind="filter_scope", fact={"covers": ["/cards/**"]}))
    assert store.list_shared_facts()[0].fact == {"covers": ["/cards/**"]}

    store.insert_tool_call(m.ToolCallRecord(id="tc1", tool="index", op="q.filters", args_norm="{}"))
    store.insert_evidence(m.EvidenceRecord(id="e1", kind="code", path="src/A.java", start_line=3, end_line=4,
                                           sha256="b" * 64, quote="return mapper.selectById(id);",
                                           role="查询条件", status="verified", relocated=True, relevant=True))
    store.insert_evidence(m.EvidenceRecord(id="e2", kind="tool", tool_call_id="tc1", item="0"))
    ev = store.list_evidence(["e1"])[0]
    assert ev.relocated is True and ev.kind == "code"

    store.upsert_hypothesis(m.HypothesisRecord(id="h1", unit_id="u1", path_key="pk", root_key="rk",
                                               claim="cross-tenant read", score=0.4))
    store.link_hyp_evidence(m.HypEvidenceLink(hyp_id="h1", evidence_id="e1", stance=m.Stance.support))
    store.update_hypothesis("h1", status=m.HypStatus.pending_review, score=0.8)
    assert store.list_hypotheses(status="pending_review")[0].score == 0.8
    assert store.list_hyp_evidence("h1")[0].stance == "support"

    store.upsert_step_answer(m.StepAnswerRecord(unit_id="u1", step_id="check_tenant", answer="absent",
                                                evidence_ids=["e1"], summary_ids=["s1"]))
    store.upsert_step_answer(m.StepAnswerRecord(unit_id="u1", step_id="locate_entry", answer="ok", evidence_ids=["e1"]))
    assert store.list_step_answers("u1")[0].evidence_ids == ["e1"]
    assert store.revoke_step_answers("u1", ["check_tenant"]) == 1
    assert [a.step_id for a in store.list_step_answers("u1")] == ["locate_entry"]
    assert store.list_step_answers("u1", include_revoked=True)[0].revoked is True

    store.insert_challenge(m.ChallengeRecord(id="c1", target_type="hypothesis", target_id="h1",
                                             verdict=m.ChallengeVerdict.not_found, searched_tool_calls=["tc1"]))
    store.insert_verification(m.VerificationRecord(id="v1", hyp_id="h1", verdict="unverified"))
    store.insert_gap(m.GapRecord(id="g1", unit_id="u1", step_id="check_tenant", type="external_config",
                                 need="Nacos tenant config"))
    store.insert_lead(m.LeadRecord(id="l1", tool_call_id="tc1", kind="entry", symbols=[ENTRY]))
    assert store.list_challenges("h1")[0].searched_tool_calls == ["tc1"]
    assert store.list_verifications("h1")[0].verdict == "unverified"
    assert store.list_gaps(unit_id="u1")[0].need == "Nacos tenant config"
    assert store.list_leads()[0].symbols == [ENTRY]

    assert store.current_revision("run_001") == 0
    r1 = store.insert_review(m.ReviewRecord(hyp_id="h1", reviewer="alice", verdict="inconclusive"))
    r2 = store.insert_review(m.ReviewRecord(hyp_id="h1", reviewer="alice", verdict="confirmed",
                                            evidence_ids=["e1"], prev_review_id=r1))
    assert store.current_revision("run_001") == r2 > r1
    assert [r.verdict for r in store.list_reviews("h1")] == ["inconclusive", "confirmed"]

    store.upsert_finding(m.FindingRecord(id="F-001", root_key="rk", skill_id="tenant-idor", severity="high",
                                         title="IDOR", first_seen_run="run_001"))
    store.upsert_finding(m.FindingRecord(id="F-001", root_key="rk", skill_id="tenant-idor", severity="high",
                                         title="IDOR on cards", first_seen_run="run_001"))
    assert [f.title for f in store.list_findings()] == ["IDOR on cards"]

    store.upsert_usage_stat(m.UsageStat(skill_id="tenant-idor", task_type="analyze", model="mock",
                                        tokens_p50=100, tokens_p90=300, samples=4))
    assert store.list_usage_stats()[0].tokens_p90 == 300

    eid = store.insert_explore_event(m.ExploreEvent(run_id="run_001", seq=1, stage="analyze", event_type="node_born",
                                                    agent_role="analyze", src_symbol=ENTRY, dst_symbol=SQL,
                                                    state="exploring", detail={"note": "x"},
                                                    created_at="2026-11-27T00:00:01Z"))
    events = store.list_explore_events("run_001")
    assert events[0].id == eid and events[0].detail == {"note": "x"}
    assert store.list_explore_events("run_001", after_id=eid) == []


def test_append_only_tables_reject_update_and_delete(store):
    seed_run_and_unit(store)
    store.enqueue_task(m.TaskRecord(id="T1", type="analyze", unit_id="u1", dedup_key="analyze:u1"))
    store.insert_attempt(m.AttemptRecord(task_id="T1", no=1, agent_role="analyze"))
    store.insert_tool_call(m.ToolCallRecord(id="tc1", tool="index", op="q.callers"))
    store.insert_evidence(m.EvidenceRecord(id="e1", kind="code", path="a", quote="x"))
    store.upsert_hypothesis(m.HypothesisRecord(id="h1", unit_id="u1", path_key="p", root_key="r", claim="c"))
    store.insert_review(m.ReviewRecord(hyp_id="h1", reviewer="bob", verdict="dismissed"))
    store.insert_explore_event(m.ExploreEvent(run_id="run_001", seq=1, stage="analyze", event_type="pruned",
                                              agent_role="analyze", created_at="t"))
    for table in APPEND_ONLY_TABLES:
        assert not hasattr(store, f"update_{table}") and not hasattr(store, f"delete_{table}")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            store.conn.execute(f"UPDATE {table} SET rowid=rowid")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            store.conn.execute(f"DELETE FROM {table}")
    assert len(store.list_evidence()) == 1 and len(store.list_reviews()) == 1


def test_transaction_rolls_back(store):
    seed_run_and_unit(store)
    with pytest.raises(RuntimeError):
        with store.transaction():
            store.insert_gap(m.GapRecord(id="g1", unit_id="u1", type="missing_artifact"))
            raise RuntimeError("boom")
    assert store.list_gaps() == []


def test_enqueue_dedup_and_concurrent_claim(tmp_path):
    db = tmp_path / "run.db"
    with BlackboardStore(db) as s:
        s.init_schema()
        assert s.enqueue_task(m.TaskRecord(id="T0", type="recon", dedup_key="recon"))
        assert not s.enqueue_task(m.TaskRecord(id="T0b", type="recon", dedup_key="recon"))
        for i in range(1, 41):
            s.enqueue_task(m.TaskRecord(id=f"T{i}", type="analyze", unit_id=f"u{i}", dedup_key=f"analyze:u{i}"))
        # type filter respects FIFO and only returns matching types
        assert s.claim_next_task(types=["recon"]).id == "T0"
        assert s.claim_next_task(types=["recon"]) is None

    claimed: list[str] = []
    lock = threading.Lock()

    def worker():
        with BlackboardStore(db) as s:
            while (task := s.claim_next_task()) is not None:
                assert task.status == "running"
                with lock:
                    claimed.append(task.id)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sorted(claimed) == sorted(f"T{i}" for i in range(1, 41))
    assert len(claimed) == len(set(claimed))
    with BlackboardStore(db) as s:
        assert s.list_tasks(status="pending") == []
        s.update_task_status("T1", m.TaskStatus.pending, attempts_left=1)
        assert s.get_task("T1").attempts_left == 1


def test_config_roundtrip_and_plaintext_credentials(tmp_path):
    cfg = default_config(repo="/repo", commit="abc123", skills=["tenant-idor@1.2.0", "cmd-injection"])
    cfg.tools["arthas"] = {"credential_ref": "keychain:corvus/arthas"}
    cfg.conventions["tenant.column"] = "tenant_id"
    path = tmp_path / "corvus.yaml"
    save_config(cfg, path)
    loaded = load_config(path)
    assert loaded == cfg
    assert loaded.skills.enabled == ["tenant-idor@1.2.0", "cmd-injection"]
    assert loaded.agents["challenge"].adapter == "mock"
    assert loaded.prefilter.closure_depth == 12

    # extra sections (e.g. v1.x environments) are preserved
    path.write_text(
        "source: {repo: ., commit: x}\n"
        "environments:\n  - {name: staging, login: {ref: 'env:STAGING_PW'}}\n", encoding="utf-8")
    assert load_config(path).model_extra["environments"][0]["name"] == "staging"

    for bad in (
        "tools:\n  arthas: {credential_ref: hunter2}\n",
        "agents:\n  recon: {adapter: claude, key_ref: sk-live-123}\n",
        "environments:\n  - {name: staging, login: {ref: 'P@ssw0rd'}}\n",
    ):
        path.write_text(bad, encoding="utf-8")
        with pytest.raises(ValueError, match="plaintext credential"):
            load_config(path)


def test_jdk_config_profiles_macos_bundle_and_precedence(tmp_path, monkeypatch):
    from corvus.config import JdkConfig, apply_jdk_choice, jdk_env, resolve_jdk

    monkeypatch.delenv("CORVUS_JAVA_HOME", raising=False)
    monkeypatch.delenv("JAVA_HOME", raising=False)

    jdk8_bundle = tmp_path / "temurin-8.jdk"
    (jdk8_bundle / "Contents" / "Home" / "bin").mkdir(parents=True)
    jdk17 = tmp_path / "jdk-17"
    (jdk17 / "bin").mkdir(parents=True)

    cfg = default_config(repo="/repo")
    cfg.jdk = JdkConfig(active="8", profiles={"8": str(jdk8_bundle), "17": str(jdk17)})
    path = tmp_path / "corvus.yaml"
    save_config(cfg, path)
    loaded = load_config(path)

    # Active profile unwraps macOS .jdk bundle to Contents/Home
    r8 = resolve_jdk(loaded)
    assert r8.home == jdk8_bundle / "Contents" / "Home"
    assert r8.java == str(jdk8_bundle / "Contents" / "Home" / "bin" / "java")
    assert r8.javap == str(jdk8_bundle / "Contents" / "Home" / "bin" / "javap")
    assert r8.version == "8"

    # Per-tool jdk override (e.g. target app on JDK 8, decompiler on JDK 17)
    r_tool = resolve_jdk(loaded, tool_cfg={"jdk": "17"})
    assert r_tool.home == jdk17
    assert r_tool.java == str(jdk17 / "bin" / "java")
    assert "profile:17" in r_tool.source

    # Env fallback when config.jdk is unset
    monkeypatch.setenv("CORVUS_JAVA_HOME", str(jdk17))
    r_env = resolve_jdk(default_config())
    assert r_env.home == jdk17 and r_env.source == "env:CORVUS_JAVA_HOME"

    # apply_jdk_choice switches between named profile and raw path
    apply_jdk_choice(loaded, "17")
    assert loaded.jdk.active == "17" and loaded.jdk.home is None
    apply_jdk_choice(loaded, str(jdk8_bundle))
    assert loaded.jdk.home == str(jdk8_bundle / "Contents" / "Home") and loaded.jdk.active is None

    # jdk_env sets JAVA_HOME and prepends bin to PATH
    env = jdk_env(jdk17)
    assert env is not None and env["JAVA_HOME"] == str(jdk17)
    assert env["PATH"].startswith(str(jdk17 / "bin"))

    # Unknown active profile fails clearly
    with pytest.raises(ValueError, match="unknown jdk profile"):
        resolve_jdk(CorvusConfig(jdk=JdkConfig(active="25")))

    leaky = CorvusConfig()
    leaky.tools["tabby"] = {"key_ref": "plain-secret"}
    with pytest.raises(ValueError, match="plaintext credential"):
        save_config(leaky, tmp_path / "leaky.yaml")
