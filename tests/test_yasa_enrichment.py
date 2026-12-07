"""Tests for Y08: additive-only YASA call-graph enrichment (ADR-007) and query wiring."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3

from corvus import models as m
from corvus.config import default_config, save_config
from corvus.indexer.query import (
    YasaEnrichmentReport,
    build_index,
    enrich_unresolved_edges_from_yasa,
    q_callees,
    q_callers,
)
from corvus.prefilter import generate_and_prefilter_units
from corvus.skills import discover_skills
from corvus.snapshot import freeze_source_snapshot
from corvus.store import BlackboardStore
from corvus.tools.protocol import ToolHealth, ToolOutput
from corvus.tools.yasa_mcp import yasa_root_dir, yasa_workspace_dir

ROOT = Path(__file__).resolve().parents[1]
SKILLS_DIR = ROOT / "skills"


def _init_ready_yasa_cache(run_dir: Path, *, with_codegraph_db: bool = True) -> Path:
    """Create a minimal valid `<run_dir>/.yasa/` cache layout matching `yasamcp 1.2.0`."""
    root = yasa_root_dir(run_dir)
    ws = yasa_workspace_dir(run_dir)
    cache = ws / ".yasa" / "yasamcp"
    cg_dir = cache / ".codegraph"
    cg_dir.mkdir(parents=True, exist_ok=True)
    (root / "state.json").write_text(
        json.dumps(
            {
                "status": "ready",
                "prepared_at": "2026-12-06T00:00:00+00:00",
                "files_count": 3,
                "decompiled_count": 0,
                "fingerprint": "fp-test",
                "yasa_version": "1.2.0",
                "detail": "YASA cache prepared",
            }
        ),
        encoding="utf-8",
    )
    db_path = cg_dir / "codegraph.db"
    if with_codegraph_db:
        conn = sqlite3.connect(db_path)
        conn.executescript(
            """
            CREATE TABLE nodes (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                name TEXT NOT NULL,
                qualified_name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                language TEXT NOT NULL,
                start_line INTEGER NOT NULL,
                end_line INTEGER NOT NULL
            );
            CREATE TABLE edges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                target TEXT NOT NULL,
                kind TEXT NOT NULL,
                line INTEGER
            );
            """
        )
        conn.commit()
        conn.close()
    return db_path


def _seed_codegraph_edge(
    db_path: Path,
    src_node: tuple[str, str, str, str, int, int],
    dst_node: tuple[str, str, str, str, int, int],
    *,
    kind: str = "calls",
    line: int | None = None,
) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "INSERT OR REPLACE INTO nodes (id, kind, name, qualified_name, file_path, language, start_line, end_line) "
            "VALUES (?, 'method', ?, ?, ?, 'java', ?, ?)",
            src_node,
        )
        conn.execute(
            "INSERT OR REPLACE INTO nodes (id, kind, name, qualified_name, file_path, language, start_line, end_line) "
            "VALUES (?, 'method', ?, ?, ?, 'java', ?, ?)",
            dst_node,
        )
        conn.execute(
            "INSERT INTO edges (source, target, kind, line) VALUES (?, ?, ?, ?)",
            (src_node[0], dst_node[0], kind, line),
        )
        conn.commit()
    finally:
        conn.close()


def _create_chained_project(tmp_path: Path):
    """Build a small Java project where chained `factory.getRunner().exec(cmd)` is unresolved in JavaIndex."""
    repo = tmp_path / "repo"
    pkg = repo / "src/main/java/demo"
    pkg.mkdir(parents=True)

    (pkg / "RunnerFactory.java").write_text(
        "package demo;\n"
        "public class RunnerFactory {\n"
        "    public Object getRunner() { return new ShellRunner(); }\n"
        "}\n",
        encoding="utf-8",
    )
    (pkg / "ShellRunner.java").write_text(
        "package demo;\n"
        "import java.io.IOException;\n"
        "public class ShellRunner {\n"
        "    public void exec(String cmd) throws IOException {\n"
        "        new ProcessBuilder(\"sh\", \"-c\", cmd).start();\n"
        "    }\n"
        "    public void exec(String cmd, int timeout) throws IOException {\n"
        "        new ProcessBuilder(\"sh\", \"-c\", cmd).start();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (pkg / "OpsController.java").write_text(
        "package demo;\n"
        "import org.springframework.web.bind.annotation.GetMapping;\n"
        "import org.springframework.web.bind.annotation.RestController;\n"
        "@RestController\n"
        "public class OpsController {\n"
        "    private final RunnerFactory factory = new RunnerFactory();\n"
        "    @GetMapping(\"/ops/run\")\n"
        "    public String run(String host) throws Exception {\n"
        "        ((ShellRunner) factory.getRunner()).exec(\"ping \" + host);\n"
        "        return \"ok\";\n"
        "    }\n"
        "    public void alreadyResolved() {\n"
        "        factory.getRunner();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    # Use an untyped chained call so JavaIndex emits a resolved=0 edge for `exec`
    (pkg / "ChainedController.java").write_text(
        "package demo;\n"
        "import org.springframework.web.bind.annotation.GetMapping;\n"
        "import org.springframework.web.bind.annotation.RestController;\n"
        "@RestController\n"
        "public class ChainedController {\n"
        "    private final RunnerFactory factory = new RunnerFactory();\n"
        "    @GetMapping(\"/ops/chain\")\n"
        "    public String chain(String host) throws Exception {\n"
        "        factory.getRunner().exec(\"ping \" + host);\n"
        "        return \"ok\";\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    run_dir = tmp_path / "run_001"
    src_root = run_dir / "src"
    manifest, files = freeze_source_snapshot(repo, src_root)
    store = BlackboardStore(run_dir / "run.db")
    store.init_schema()
    store.create_project(m.Project(id="p1", repo_identity="demo/chained", created_at="2026-12-06T00:00:00Z"))
    store.create_run(m.AuditRun(id="run_001", project_id="p1", manifest_sha256=manifest))
    store.upsert_files(files)
    cfg = default_config(repo=str(repo), skills=["cmd-injection"])
    save_config(cfg, run_dir / "corvus.yaml")
    return store, run_dir, src_root


def test_codegraph_db_additive_enrichment_expands_closure_and_disambiguates_overloads(tmp_path: Path):
    store, run_dir, src_root = _create_chained_project(tmp_path)
    try:
        # 1) Baseline without YASA: `ChainedController#chain` has unresolved call to `exec`, cannot reach ShellRunner
        baseline = build_index(store, "run_001", src_root, run_dir=run_dir)
        chain_sym = "java:demo.ChainedController#chain(java.lang.String)"
        exec_1arg = "java:demo.ShellRunner#exec(java.lang.String)"
        exec_2arg = "java:demo.ShellRunner#exec(java.lang.String,int)"

        before_edges = store.list_edges()
        before_unresolved = [e for e in before_edges if e.src == chain_sym and not e.resolved]
        assert any("#exec(" in e.dst for e in before_unresolved)
        assert not any(e.dst == exec_1arg for e in q_callees(store, chain_sym))

        # 2) Stage YASA `.codegraph/codegraph.db` linking ChainedController::chain -> ShellRunner::exec (line 4)
        #    Also include an edge for `alreadyResolved` (which has NO resolved=0 edges -> must be ignored)
        db_path = _init_ready_yasa_cache(run_dir)
        _seed_codegraph_edge(
            db_path,
            ("m:chain", "chain", "demo::ChainedController::chain", "src/src/main/java/demo/ChainedController.java", 8, 11),
            ("m:exec1", "exec", "demo::ShellRunner::exec", "src/src/main/java/demo/ShellRunner.java", 4, 6),
            line=9,
        )
        _seed_codegraph_edge(
            db_path,
            ("m:already", "alreadyResolved", "demo::OpsController::alreadyResolved", "src/src/main/java/demo/OpsController.java", 12, 14),
            ("m:exec1", "exec", "demo::ShellRunner::exec", "src/src/main/java/demo/ShellRunner.java", 4, 6),
            line=13,
        )

        # 3) Explicit enrichment + verify ADR-007 additive-only invariants
        report = enrich_unresolved_edges_from_yasa(store, "run_001", run_dir)
        assert isinstance(report, YasaEnrichmentReport)
        assert report.cache_ready is True
        assert report.source == "codegraph_db"
        assert report.added_edges == 1
        assert report.added_edge_keys == ((chain_sym, exec_1arg, "call"),)

        # Overload safety: 2-arg exec was NOT added
        after_edges = store.list_edges()
        assert not any(e.src == chain_sym and e.dst == exec_2arg for e in after_edges)

        # Unresolved-edge targeting: `alreadyResolved` had no resolved=0 edges, so nothing was added for it
        assert not any(
            e.src == "java:demo.OpsController#alreadyResolved()" and e.dst == exec_1arg
            for e in after_edges
        )

        # ADR-007: every original edge (including unresolved resolved=0 rows) is preserved verbatim
        before_map = {(e.src, e.dst, e.kind): e.resolved for e in before_edges}
        after_map = {(e.src, e.dst, e.kind): e.resolved for e in after_edges}
        for key, was_resolved in before_map.items():
            assert key in after_map, f"ADR-007 violation: existing edge {key} was deleted"
            assert after_map[key] == was_resolved, f"ADR-007 violation: edge {key} resolved mutated"

        # Query & prefilter reachability now connect `ChainedController#chain` -> `ShellRunner#exec`
        assert any(e.dst == exec_1arg and e.resolved for e in q_callees(store, chain_sym))
        assert any(e.src == chain_sym and e.resolved for e in q_callers(store, exec_1arg))

        skills = list(discover_skills(SKILLS_DIR, enabled=["cmd-injection"]).values())
        units = generate_and_prefilter_units(store, "run_001", skills, src_root=src_root)
        # Backward slice from ShellRunner#exec sink now discovers ChainedController#chain!
        assert any(
            u.applicable and chain_sym in (u.prefilter.get("entries") or [])
            for u in units
        )

        # 4) Idempotency: re-running enrichment adds 0 duplicates
        report2 = enrich_unresolved_edges_from_yasa(store, "run_001", run_dir)
        assert report2.added_edges == 0
        assert report2.skipped_existing == 1

        # 5) Re-running `build_index` auto-enriches when enrich_yasa=True and skips when enrich_yasa=False
        enriched_summary = build_index(store, "run_001", src_root, run_dir=run_dir, enrich_yasa=True)
        assert enriched_summary.edges >= baseline.edges
        no_yasa_summary = build_index(store, "run_001", src_root, run_dir=run_dir, enrich_yasa=False)
        assert no_yasa_summary.edges == baseline.edges
    finally:
        store.close()


def test_adr_007_empty_corrupt_and_disabled_yasa_preserve_all_edges(tmp_path: Path):
    store, run_dir, src_root = _create_chained_project(tmp_path)
    try:
        build_index(store, "run_001", src_root, run_dir=run_dir)
        baseline_edges = sorted((e.src, e.dst, e.kind, e.resolved) for e in store.list_edges())

        # Case A: empty codegraph.db (0 edges in YASA) -> zero deletions, zero mutations
        db_path = _init_ready_yasa_cache(run_dir)
        rep_empty = enrich_unresolved_edges_from_yasa(store, "run_001", run_dir)
        assert rep_empty.added_edges == 0
        assert sorted((e.src, e.dst, e.kind, e.resolved) for e in store.list_edges()) == baseline_edges

        # Case B: corrupt codegraph.db -> warning logged, never raises, edges untouched
        db_path.write_text("not a sqlite database", encoding="utf-8")
        rep_corrupt = enrich_unresolved_edges_from_yasa(store, "run_001", run_dir)
        assert rep_corrupt.added_edges == 0
        assert rep_corrupt.warnings
        assert sorted((e.src, e.dst, e.kind, e.resolved) for e in store.list_edges()) == baseline_edges

        # Case C: yasa.mode = "off" in corvus.yaml -> skipped cleanly
        cfg = default_config(repo=str(tmp_path / "repo"), skills=["cmd-injection"])
        cfg.yasa.mode = "off"
        save_config(cfg, run_dir / "corvus.yaml")
        rep_off = enrich_unresolved_edges_from_yasa(store, "run_001", run_dir)
        assert rep_off.cache_ready is False
        assert rep_off.source == "none"
        assert rep_off.added_edges == 0
    finally:
        store.close()


def test_mcp_fallback_enriches_unresolved_caller_and_handles_decompiled_paths(tmp_path: Path):
    store, run_dir, src_root = _create_chained_project(tmp_path)
    try:
        build_index(store, "run_001", src_root, run_dir=run_dir)
        # Register a decompiled method symbol too and an unresolved call to it
        chain_sym = "java:demo.ChainedController#chain(java.lang.String)"
        exec_1arg = "java:demo.ShellRunner#exec(java.lang.String)"
        decompiled_sym = "java:com.acme.ext.ExtBridge#forward(java.lang.String)"
        store.insert_symbols([
            m.SymbolRecord(
                id=decompiled_sym,
                kind="method",
                path="decompiled/acme/ExtBridge.java",
                start_line=10,
                end_line=15,
                signature="void forward(String)",
            )
        ])
        store.insert_edges([
            m.EdgeRecord(
                src=chain_sym,
                dst="java:bridgeProxy#forward(java.lang.String)",
                kind="call",
                resolved=False,
            )
        ])

        # Stage ready YASA cache WITHOUT codegraph.db so MCP fallback runs
        _init_ready_yasa_cache(run_dir, with_codegraph_db=False)

        class FakeYasaAdapter:
            def __init__(self):
                self.calls: list[tuple[str, dict]] = []

            def doctor(self) -> ToolHealth:
                return ToolHealth(True, "yasamcp 1.2.0")

            def call(self, run, op: str, args: dict) -> ToolOutput:
                self.calls.append((op, dict(args)))
                if args.get("target") == "chain":
                    # Exact yasamcp 1.2.0 get_call_graph shape (paths already cleaned by YasaMcpAdapter)
                    return ToolOutput.from_json({
                        "results": [{
                            "caller": {
                                "file_path": "src/main/java/demo/ChainedController.java",
                                "function_fqn": "demo.ChainedController.chain",
                                "line": 8,
                            },
                            "callees": [
                                {
                                    "function_fqn": "demo.ShellRunner.exec",
                                    "location": {
                                        "file_path": "src/main/java/demo/ShellRunner.java",
                                        "start_line": 4,
                                        "end_line": 6,
                                    },
                                },
                                {
                                    "function_fqn": "com.acme.ext.ExtBridge.forward",
                                    "location": {
                                        "file_path": "decompiled/acme/ExtBridge.java",
                                        "start_line": 10,
                                        "end_line": 15,
                                    },
                                },
                            ],
                        }],
                        "total_count": 1,
                        "truncated": False,
                    })
                return ToolOutput.from_json({"results": [], "total_count": 0, "truncated": False})

        fake_adapter = FakeYasaAdapter()
        report = enrich_unresolved_edges_from_yasa(store, "run_001", run_dir, adapter=fake_adapter)
        assert report.source == "mcp"
        assert report.mcp_queries >= 1
        assert report.added_edges == 2
        assert (chain_sym, exec_1arg, "call") in report.added_edge_keys
        assert (chain_sym, decompiled_sym, "call") in report.added_edge_keys
        assert any(op == "yasa.call_graph" and args.get("target") == "chain" for op, args in fake_adapter.calls)

        # Verify MCP error is non-fatal
        class FailingAdapter:
            def doctor(self) -> ToolHealth:
                return ToolHealth(True, "yasamcp 1.2.0")

            def call(self, run, op: str, args: dict) -> ToolOutput:
                raise RuntimeError("simulated stdio disconnect")

        store.insert_edges([
            m.EdgeRecord(
                src="java:demo.OpsController#run(java.lang.String)",
                dst="java:unknownProxy#mystery(java.lang.String)",
                kind="call",
                resolved=False,
            )
        ])
        rep_err = enrich_unresolved_edges_from_yasa(store, "run_001", run_dir, adapter=FailingAdapter())
        assert rep_err.warnings
    finally:
        store.close()


def test_polymorphic_interface_enrichment_adds_dispatch_edge_and_build_index_wires_it(tmp_path: Path):
    repo = tmp_path / "poly_repo"
    pkg = repo / "src/main/java/demo"
    pkg.mkdir(parents=True)
    (pkg / "Executor.java").write_text(
        "package demo;\npublic interface Executor { void run(String cmd); }\n",
        encoding="utf-8",
    )
    (pkg / "ShellExecutor.java").write_text(
        "package demo;\n"
        "public class ShellExecutor {\n"
        "    public void run(String cmd) throws Exception {\n"
        "        new ProcessBuilder(\"sh\", \"-c\", cmd).start();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (pkg / "Entry.java").write_text(
        "package demo;\n"
        "public class Entry {\n"
        "    private Executor exec;\n"
        "    public void handle(String cmd) { exec.run(cmd); }\n"
        "}\n",
        encoding="utf-8",
    )
    run_dir = tmp_path / "run_poly"
    src_root = run_dir / "src"
    manifest, files = freeze_source_snapshot(repo, src_root)
    with BlackboardStore(run_dir / "run.db") as store:
        store.init_schema()
        store.create_project(m.Project(id="p1", repo_identity="demo/poly", created_at="2026-12-06T00:00:00Z"))
        store.create_run(m.AuditRun(id="run_poly", project_id="p1", manifest_sha256=manifest))
        store.upsert_files(files)
        save_config(default_config(repo=str(repo), skills=["cmd-injection"]), run_dir / "corvus.yaml")

        # Seed ready YASA codegraph.db BEFORE build_index so build_index auto-enriches on the fly
        db_path = _init_ready_yasa_cache(run_dir)
        _seed_codegraph_edge(
            db_path,
            ("m:handle", "handle", "demo::Entry::handle", "src/src/main/java/demo/Entry.java", 4, 4),
            ("m:shell_run", "run", "demo::ShellExecutor::run", "src/src/main/java/demo/ShellExecutor.java", 3, 5),
            line=4,
        )

        # Inject an unresolved edge referencing the declared interface `demo.Executor`
        base = build_index(store, "run_poly", src_root, run_dir=run_dir, enrich_yasa=False)
        handle_sym = "java:demo.Entry#handle(java.lang.String)"
        iface_run = "java:demo.Executor#run(java.lang.String)"
        shell_run = "java:demo.ShellExecutor#run(java.lang.String)"
        store.insert_edges([
            m.EdgeRecord(src=handle_sym, dst=iface_run, kind="call", resolved=False),
        ])

        report = enrich_unresolved_edges_from_yasa(store, "run_poly", run_dir)
        assert report.added_edges == 1
        assert report.added_edge_keys == ((handle_sym, shell_run, "dispatch"),)
        # Existing unresolved edge stays unresolved (ADR-007)
        matching = [e for e in store.list_edges(src=handle_sym) if e.dst == iface_run and e.kind == "call"]
        assert matching and matching[0].resolved is False
        assert base.symbols > 0

