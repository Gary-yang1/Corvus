"""Tests for Y06: recon YASA cache auto-refresh and multi-role prompt gating."""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path
from shutil import copytree
import stat
import sys
import zipfile

import pytest

from corvus import models as m
from corvus.agents.base import AgentRequest
from corvus.agents.mock_adapter import MockAgentAdapter
from corvus.agents.prompts import INJECTION_RULE, YASA_TOOL_RULE
from corvus.agents.schemas import SummaryDispute
from corvus.challenge import (
    build_summary_challenge_prompt,
    make_challenge_handler,
    run_challenge_for_hypothesis,
    run_challenge_for_summary,
    run_ranker,
)
from corvus.config import CorvusConfig, default_config, save_config
from corvus.indexer.query import build_index
from corvus.mcp_broker import ToolBroker
from corvus.prefilter import generate_and_prefilter_units
from corvus.scheduler import BlackboardScheduler
from corvus.skills import discover_skills, render_skill_lock
from corvus.snapshot import freeze_source_snapshot
from corvus.store import BlackboardStore
from corvus.summaries import (
    handle_summary_dispute,
    make_summary_handler,
    save_method_summary,
)
from corvus.tools.builtin_index import BuiltinIndexAdapter
from corvus.tools.protocol import RunContext
from corvus.tools.yasa_mcp import (
    YasaMcpAdapter,
    yasa_cache_ready,
    yasa_cache_status,
    yasa_workspace_dir,
)

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DIR = ROOT / "examples" / "sample"
SKILLS_DIR = ROOT / "skills"

QUERIES_PATH = "src/main/java/demo/cards/CardQueries.java"
MAPPER_XML_PATH = "src/main/resources/demo/cards/CardMapper.xml"
SHELL_PATH = "src/main/java/demo/ops/ShellRunner.java"

_FAKE_YASAMCP = r'''
import json
import os
from pathlib import Path
import sys

home = Path(os.environ["YASA_MCP_HOME"])
trace = home / "trace.jsonl"
workspace = Path.cwd()

def log(event, **details):
    with trace.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({"event": event, **details}) + "\n")

args = sys.argv[1:]
if args == ["--version"]:
    print("yasamcp 1.2.3")
    sys.exit(0)

if args[:1] == ["init"]:
    decompiled = sorted(
        p.relative_to(workspace).as_posix()
        for p in (workspace / "decompiled").rglob("*.java")
    ) if (workspace / "decompiled").is_dir() else []
    log("init", workspace=str(workspace), decompiled=decompiled)
    if (home / "fail-init").exists():
        print(f"synthetic init failure in {workspace}", file=sys.stderr)
        sys.exit(3)
    cache = workspace / ".yasa/yasamcp"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "yasa.db").write_text("fake-yasa-index", encoding="utf-8")
    sys.exit(0)

print(f"unexpected args: {args}", file=sys.stderr)
sys.exit(2)
'''


class RecordingMockAdapter(MockAgentAdapter):
    """MockAgentAdapter subclass that records every AgentRequest it receives."""

    def __init__(self, script=None):
        super().__init__(script=script)
        self.requests: list[AgentRequest] = []

    def run(self, request: AgentRequest):
        self.requests.append(request)
        return super().run(request)


def _install_fake_yasamcp(tmp_path: Path) -> tuple[Path, Path]:
    home = tmp_path / ".yasamcp"
    cli_dir = home / "yasamcp-cli"
    tools_dir = home / "tools"
    cli_dir.mkdir(parents=True, exist_ok=True)
    tools_dir.mkdir(parents=True, exist_ok=True)
    binary = cli_dir / "yasamcp"
    binary.write_text(f"#!{sys.executable}\n{_FAKE_YASAMCP}", encoding="utf-8")
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return home, binary


def _read_trace(home: Path) -> list[dict]:
    trace = home / "trace.jsonl"
    if not trace.is_file():
        return []
    return [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines() if line.strip()]


def _zip_bytes(entries: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content.encode("utf-8") if isinstance(content, str) else content)
    return buf.getvalue()


def _install_m2_dep(
    m2_repo: Path,
    group_id: str,
    artifact_id: str,
    version: str,
    java_sources: dict[str, str],
    *,
    pom_xml: str | None = None,
) -> None:
    artifact_dir = m2_repo / Path(*group_id.split(".")) / artifact_id / version
    artifact_dir.mkdir(parents=True, exist_ok=True)
    jar_entries: dict[str, str | bytes] = {
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
    }
    for java_rel in java_sources:
        cls_rel = java_rel[:-5] + ".class" if java_rel.endswith(".java") else java_rel
        jar_entries[cls_rel] = b"\xca\xfe\xba\xbe"
    if pom_xml is not None:
        jar_entries[f"META-INF/maven/{group_id}/{artifact_id}/pom.xml"] = pom_xml
        (artifact_dir / f"{artifact_id}-{version}.pom").write_text(pom_xml, encoding="utf-8")
    (artifact_dir / f"{artifact_id}-{version}.jar").write_bytes(_zip_bytes(jar_entries))
    (artifact_dir / f"{artifact_id}-{version}-sources.jar").write_bytes(_zip_bytes(java_sources))


def _make_thin_shell_run(
    tmp_path: Path,
    *,
    deps_xml: str,
    yasa_home: Path | None = None,
    yasa_bin: Path | None = None,
    yasa_mode: str = "auto",
    m2_repo: Path | None = None,
):
    repo_dir = tmp_path / "repo"
    (repo_dir / "src/main/java/demo").mkdir(parents=True)
    (repo_dir / "src/main/java/demo/App.java").write_text(
        "package demo;\npublic class App { public static void main(String[] args) {} }\n",
        encoding="utf-8",
    )
    (repo_dir / "pom.xml").write_text(
        f"""<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>demo</groupId>
  <artifactId>thin-app</artifactId>
  <version>1.0.0</version>
  <dependencies>
{deps_xml}
  </dependencies>
</project>
""",
        encoding="utf-8",
    )

    run_dir = tmp_path / "run_001"
    src_root = run_dir / "src"
    manifest, snap_files = freeze_source_snapshot(repo_dir, src_root)

    skills_map = discover_skills(SKILLS_DIR, enabled=["sql-injection"])
    skills = list(skills_map.values())

    store = BlackboardStore(run_dir / "run.db")
    store.init_schema()
    store.create_project(m.Project(id="p1", repo_identity="demo/thin", created_at="2026-12-06T00:00:00Z"))
    store.create_run(m.AuditRun(
        id="run_001",
        project_id="p1",
        commit_oid="abc123",
        manifest_sha256=manifest,
        skills_lock=render_skill_lock(skills),
    ))
    store.upsert_files(snap_files)
    build_index(store, "run_001", src_root, run_dir=run_dir)
    generate_and_prefilter_units(store, "run_001", skills, src_root=src_root)

    cfg = default_config(repo=str(repo_dir), skills=list(skills_map))
    cfg.yasa.mode = yasa_mode
    if yasa_home is not None:
        cfg.yasa.home = str(yasa_home)
    if yasa_bin is not None:
        cfg.yasa.bin = str(yasa_bin)
    if m2_repo is not None:
        cfg.maven.local_repo = str(m2_repo)
        cfg.maven.mode = "local_only"
    save_config(cfg, run_dir / "corvus.yaml")

    ctx = RunContext(store, "run_001", src_root, run_dir)
    broker = ToolBroker(ctx, adapters=[BuiltinIndexAdapter()])
    return store, run_dir, src_root, cfg, skills, broker


def _setup_sample_run(tmp_path: Path, skill_ids: list[str] | None = None, *, yasa_mode: str = "auto"):
    run_dir = tmp_path / "run_sample"
    src_root = run_dir / "src"
    manifest, snap_files = freeze_source_snapshot(SAMPLE_DIR, src_root)
    skills_map = discover_skills(SKILLS_DIR, enabled=skill_ids or ["tenant-idor", "cmd-injection"])
    skills = list(skills_map.values())

    store = BlackboardStore(run_dir / "run.db")
    store.init_schema()
    store.create_project(m.Project(id="p1", repo_identity="demo/sample", created_at="2026-12-06T00:00:00Z"))
    store.create_run(m.AuditRun(
        id="run_sample",
        project_id="p1",
        commit_oid="abc123",
        manifest_sha256=manifest,
        skills_lock=render_skill_lock(skills),
    ))
    store.upsert_files(snap_files)
    build_index(store, "run_sample", src_root, run_dir=run_dir)
    generate_and_prefilter_units(store, "run_sample", skills, src_root=src_root)

    cfg = default_config(repo=str(SAMPLE_DIR), skills=list(skills_map))
    cfg.yasa.mode = yasa_mode
    cfg.concurrency["agents"] = 1
    save_config(cfg, run_dir / "corvus.yaml")

    ctx = RunContext(store, "run_sample", src_root, run_dir)
    broker = ToolBroker(ctx, adapters=[BuiltinIndexAdapter()])
    return store, run_dir, src_root, cfg, skills_map, broker


def _prepare_fake_yasa(run_dir: Path, src_root: Path, store: BlackboardStore, run_id: str, cfg: CorvusConfig, tmp_path: Path) -> Path:
    home, binary = _install_fake_yasamcp(tmp_path)
    cfg.yasa.home = str(home)
    cfg.yasa.bin = str(binary)
    save_config(cfg, run_dir / "corvus.yaml")
    adapter = YasaMcpAdapter.from_config(cfg)
    try:
        adapter.prepare(RunContext(store, run_id, src_root, run_dir))
    finally:
        adapter.close()
    assert yasa_cache_ready(run_dir)
    return home


# ---------------------------------------------------------------- 1. Recon Phase 2 & Phase 3 YASA auto-refresh


def test_recon_phase2_materialization_refreshes_yasa_cache(tmp_path: Path):
    home, binary = _install_fake_yasamcp(tmp_path)
    m2_repo = tmp_path / "m2"
    _install_m2_dep(
        m2_repo,
        "com.acme",
        "acme-biz-core",
        "1.0.0",
        {
            "com/acme/biz/BizController.java": (
                "package com.acme.biz;\n"
                "import org.springframework.web.bind.annotation.GetMapping;\n"
                "import org.springframework.web.bind.annotation.RestController;\n"
                "@RestController\n"
                "public class BizController {\n"
                "    @GetMapping(\"/biz\")\n"
                "    public String run(String q) { return q; }\n"
                "}\n"
            ),
        },
    )
    deps_xml = (
        "    <dependency>\n"
        "      <groupId>com.acme</groupId>\n"
        "      <artifactId>acme-biz-core</artifactId>\n"
        "      <version>1.0.0</version>\n"
        "    </dependency>"
    )
    store, run_dir, src_root, cfg, skills, broker = _make_thin_shell_run(
        tmp_path,
        deps_xml=deps_xml,
        yasa_home=home,
        yasa_bin=binary,
        m2_repo=m2_repo,
    )
    try:
        # Prepare initial YASA cache before recon (src only -> 0 decompiled files)
        init_adapter = YasaMcpAdapter.from_config(cfg)
        init_adapter.prepare(RunContext(store, "run_001", src_root, run_dir))
        init_adapter.close()
        before = yasa_cache_status(run_dir)
        assert before["status"] == "ready"
        assert before["decompiled_count"] == 0

        rec = RecordingMockAdapter(script={
            "recon": [{
                "conventions": [],
                "active_references": {},
                "extra_targets": [],
                "missing_dependency_jars": [{
                    "group_id": "com.acme",
                    "artifact_id": "acme-biz-core",
                    "version": "1.0.0",
                    "reason": "closed business module",
                }],
                "evidence": [],
            }],
        })
        sched = BlackboardScheduler(store, run_dir, cfg, skills, {"recon": rec, "default": rec}, broker)
        progress: list[str] = []
        sched.run_recon(audit_coverage=False, maven_mode="local_only", on_progress=progress.append)

        assert sched.last_recon_summary is not None
        assert "com.acme:acme-biz-core:1.0.0" in sched.last_recon_summary.materialized_jars

        after = yasa_cache_status(run_dir)
        assert after["status"] == "ready"
        assert after["decompiled_count"] == 1
        assert after["fingerprint"] != before["fingerprint"]

        staged_decompiled = list((yasa_workspace_dir(run_dir) / "decompiled").rglob("BizController.java"))
        assert len(staged_decompiled) == 1

        trace = _read_trace(home)
        assert len(trace) == 2  # initial prepare + Phase 2 auto-refresh
        assert any("BizController.java" in p for p in trace[-1]["decompiled"])
        assert any("YASA 缓存已刷新" in msg for msg in progress)

        # Phase 1 prompt received YASA_TOOL_RULE because initial cache was already ready
        assert len(rec.requests) == 1
        assert YASA_TOOL_RULE in rec.requests[0].system
    finally:
        store.close()


def test_recon_phase3_materialization_refreshes_yasa_cache(tmp_path: Path):
    home, binary = _install_fake_yasamcp(tmp_path)
    m2_repo = tmp_path / "m2"
    starter_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme</groupId>
  <artifactId>acme-starter</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>com.acme</groupId>
      <artifactId>acme-engine</artifactId>
      <version>1.0.0</version>
    </dependency>
  </dependencies>
</project>
"""
    _install_m2_dep(
        m2_repo,
        "com.acme",
        "acme-starter",
        "1.0.0",
        {"com/acme/starter/StarterAutoConfig.java": "package com.acme.starter;\npublic class StarterAutoConfig {}\n"},
        pom_xml=starter_pom,
    )
    _install_m2_dep(
        m2_repo,
        "com.acme",
        "acme-engine",
        "1.0.0",
        {"com/acme/engine/SqlExecutor.java": "package com.acme.engine;\npublic class SqlExecutor { public void exec(String s) {} }\n"},
    )
    deps_xml = (
        "    <dependency>\n"
        "      <groupId>com.acme</groupId>\n"
        "      <artifactId>acme-starter</artifactId>\n"
        "      <version>1.0.0</version>\n"
        "    </dependency>"
    )
    store, run_dir, src_root, cfg, skills, broker = _make_thin_shell_run(
        tmp_path,
        deps_xml=deps_xml,
        yasa_home=home,
        yasa_bin=binary,
        m2_repo=m2_repo,
    )
    try:
        # Note: YASA is NOT prepared before Phase 1 -> Phase 1 has NO YASA rule,
        # Phase 2 materializes acme-starter and auto-prepares YASA -> Phase 3 HAS YASA rule
        # and then materializes acme-engine, triggering a second YASA refresh!
        rec = RecordingMockAdapter(script={
            "recon": [{
                "conventions": [],
                "active_references": {},
                "extra_targets": [],
                "missing_dependency_jars": [{
                    "group_id": "com.acme",
                    "artifact_id": "acme-starter",
                    "version": "1.0.0",
                    "reason": "starter shell",
                }],
                "evidence": [],
            }],
            "recon_audit": [{
                "extra_targets": [],
                "missing_dependency_jars": [{
                    "group_id": "com.acme",
                    "artifact_id": "acme-engine",
                    "version": "1.0.0",
                    "reason": "transitive business engine",
                }],
                "evidence": [],
            }],
        })
        sched = BlackboardScheduler(store, run_dir, cfg, skills, {"recon": rec, "default": rec}, broker)
        sched.run_recon(audit_coverage=True, maven_mode="local_only")

        assert sched.last_recon_summary is not None
        assert sched.last_recon_summary.audit_executed is True
        assert "com.acme:acme-starter:1.0.0" in sched.last_recon_summary.materialized_jars
        assert "com.acme:acme-engine:1.0.0" in sched.last_recon_summary.materialized_jars

        status = yasa_cache_status(run_dir)
        assert status["status"] == "ready"
        assert status["decompiled_count"] == 2

        trace = _read_trace(home)
        assert len(trace) == 2  # Phase 2 refresh + Phase 3 refresh
        assert any("StarterAutoConfig.java" in p for p in trace[0]["decompiled"])
        assert any("SqlExecutor.java" in p for p in trace[1]["decompiled"])

        # Phase 1 ran before cache was ready; Phase 3 ran AFTER Phase 2 made cache ready
        by_role = {r.role: r for r in rec.requests}
        assert YASA_TOOL_RULE not in by_role["recon"].system
        assert "yasa." not in by_role["recon"].system
        assert YASA_TOOL_RULE in by_role["recon_audit"].system
    finally:
        store.close()


def test_recon_yasa_refresh_failure_warns_without_blocking(tmp_path: Path, caplog: pytest.LogCaptureFixture):
    home, binary = _install_fake_yasamcp(tmp_path)
    (home / "fail-init").write_text("boom", encoding="utf-8")
    m2_repo = tmp_path / "m2"
    _install_m2_dep(
        m2_repo,
        "com.acme",
        "acme-biz-core",
        "1.0.0",
        {"com/acme/biz/Core.java": "package com.acme.biz;\npublic class Core {}\n"},
    )
    deps_xml = (
        "    <dependency>\n"
        "      <groupId>com.acme</groupId>\n"
        "      <artifactId>acme-biz-core</artifactId>\n"
        "      <version>1.0.0</version>\n"
        "    </dependency>"
    )
    store, run_dir, src_root, cfg, skills, broker = _make_thin_shell_run(
        tmp_path,
        deps_xml=deps_xml,
        yasa_home=home,
        yasa_bin=binary,
        m2_repo=m2_repo,
    )
    try:
        rec = RecordingMockAdapter(script={
            "recon": [{
                "conventions": [],
                "active_references": {},
                "extra_targets": [],
                "missing_dependency_jars": [{
                    "group_id": "com.acme",
                    "artifact_id": "acme-biz-core",
                    "version": "1.0.0",
                    "reason": "closed module",
                }],
                "evidence": [],
            }],
        })
        sched = BlackboardScheduler(store, run_dir, cfg, skills, {"recon": rec, "default": rec}, broker)
        progress: list[str] = []
        with caplog.at_level(logging.WARNING, logger="corvus.scheduler"):
            out = sched.run_recon(audit_coverage=False, maven_mode="local_only", on_progress=progress.append)

        assert out is not None
        assert sched.last_recon_summary is not None
        assert "com.acme:acme-biz-core:1.0.0" in sched.last_recon_summary.materialized_jars
        assert any("YASA cache refresh failed" in record.message for record in caplog.records)
        assert any("YASA 缓存刷新失败" in msg for msg in progress)
        assert not yasa_cache_ready(run_dir)
    finally:
        store.close()


def test_recon_skips_yasa_refresh_when_off_or_unavailable(tmp_path: Path):
    home, binary = _install_fake_yasamcp(tmp_path)
    m2_repo = tmp_path / "m2"
    _install_m2_dep(
        m2_repo,
        "com.acme",
        "acme-biz-core",
        "1.0.0",
        {"com/acme/biz/Core.java": "package com.acme.biz;\npublic class Core {}\n"},
    )
    deps_xml = (
        "    <dependency>\n"
        "      <groupId>com.acme</groupId>\n"
        "      <artifactId>acme-biz-core</artifactId>\n"
        "      <version>1.0.0</version>\n"
        "    </dependency>"
    )
    # Case A: mode="off"
    store_off, run_off, _, cfg_off, skills_off, broker_off = _make_thin_shell_run(
        tmp_path / "off",
        deps_xml=deps_xml,
        yasa_home=home,
        yasa_bin=binary,
        yasa_mode="off",
        m2_repo=m2_repo,
    )
    try:
        rec = RecordingMockAdapter(script={
            "recon": [{
                "conventions": [],
                "active_references": {},
                "extra_targets": [],
                "missing_dependency_jars": [{
                    "group_id": "com.acme",
                    "artifact_id": "acme-biz-core",
                    "version": "1.0.0",
                    "reason": "closed module",
                }],
                "evidence": [],
            }],
        })
        sched = BlackboardScheduler(store_off, run_off, cfg_off, skills_off, {"recon": rec, "default": rec}, broker_off)
        sched.run_recon(audit_coverage=False, maven_mode="local_only")
        assert _read_trace(home) == []
        assert not yasa_cache_ready(run_off)
    finally:
        store_off.close()

    # Case B: missing binary
    store_na, run_na, _, cfg_na, skills_na, broker_na = _make_thin_shell_run(
        tmp_path / "na",
        deps_xml=deps_xml,
        yasa_home=tmp_path / "empty-home",
        yasa_bin=tmp_path / "missing-yasamcp",
        yasa_mode="auto",
        m2_repo=m2_repo,
    )
    try:
        rec = RecordingMockAdapter(script={
            "recon": [{
                "conventions": [],
                "active_references": {},
                "extra_targets": [],
                "missing_dependency_jars": [{
                    "group_id": "com.acme",
                    "artifact_id": "acme-biz-core",
                    "version": "1.0.0",
                    "reason": "closed module",
                }],
                "evidence": [],
            }],
        })
        sched = BlackboardScheduler(store_na, run_na, cfg_na, skills_na, {"recon": rec, "default": rec}, broker_na)
        sched.run_recon(audit_coverage=False, maven_mode="local_only")
        assert not yasa_cache_ready(run_na)
    finally:
        store_na.close()


# ---------------------------------------------------------------- 2. Full-role Prompt Gating (ready vs not-ready vs off)


def _run_all_roles_and_collect_prompts(
    tmp_path: Path,
    *,
    prepare_yasa: bool,
    yasa_mode: str = "auto",
) -> dict[str, str]:
    """Execute recon, summarize, summary_dispute, analyze, followup, challenge(hyp/summary), rank and return system prompts."""
    store, run_dir, src_root, cfg, skills_map, broker = _setup_sample_run(
        tmp_path,
        skill_ids=["tenant-idor"],
        yasa_mode=yasa_mode,
    )
    skill = skills_map["tenant-idor"]
    collected: dict[str, str] = {}
    try:
        if prepare_yasa:
            # Always prepare with auto mode first so cache exists on disk, then switch to requested mode
            cfg.yasa.mode = "auto"
            _prepare_fake_yasa(run_dir, src_root, store, "run_sample", cfg, tmp_path / "yasa_env")
            cfg.yasa.mode = yasa_mode
            save_config(cfg, run_dir / "corvus.yaml")

        # Confirm conventions so scheduler.run() passes gate
        store.upsert_convention(m.Convention(key="tenant.identity_source", value="MemberContext#tenantId", status="confirmed"))
        store.upsert_convention(m.Convention(key="tenant.column", value="tenant_id", status="confirmed"))

        # 1) Recon prompt
        recon_rec = RecordingMockAdapter(script={
            "recon": [{"conventions": [], "active_references": {}, "extra_targets": [], "evidence": []}],
        })
        sched_recon = BlackboardScheduler(
            store, run_dir, cfg, skills_map, {"recon": recon_rec, "default": recon_rec}, broker,
        )
        sched_recon.run_recon(audit_coverage=False)
        collected["recon"] = recon_rec.requests[0].system

        # Pick an applicable unit and a real method symbol for summarize/analyze/followup/challenge
        units = [u for u in store.list_units() if u.applicable and u.skill_id == "tenant-idor"]
        assert units
        unit = units[0]
        target = next(t for t in store.list_targets() if t.id == unit.target_id)
        hot_sym = target.symbol_id

        # Issue a real tool call for negative-proof step satisfaction
        ev_quote = (
            "    String previewTitle(MemberContext member, String cardCode) {\n"
            "        return cards.previewTitle(cardCode);\n"
            "    }"
        )
        mapper_quote = (
            '    <select id="previewTitle" resultType="string">\n'
            "        SELECT title FROM training_card\n"
            "        WHERE card_code = #{code}\n"
            "    </select>"
        )
        tc_inv = broker.invoke("q.filters", {}, attempt_ref="human")
        tc_id = tc_inv.tool_call_id

        # 2) Summarize (normal via make_summary_handler)
        sum_rec = RecordingMockAdapter(script={
            "summarize": [{
                "facts": {"enforces_tenant_filter": False},
                "taint_flows": [],
                "evidence": [{
                    "key": "e1",
                    "kind": "code",
                    "path": QUERIES_PATH,
                    "start_line": 18,
                    "end_line": 20,
                    "quote": ev_quote,
                    "role": "摘要源码",
                    "observation": "calls previewTitle without tenantId",
                }],
            }],
        })
        sum_handler = make_summary_handler(src_root)
        sum_task = m.TaskRecord(
            id="T-sum-test",
            type=m.TaskType.summarize,
            symbol_id=hot_sym,
            question="tenant-idor",
            dedup_key=f"summarize:tenant-idor:{hot_sym}",
            status=m.TaskStatus.running,
        )
        store.enqueue_task(sum_task)
        sum_handler(
            store=store,
            run_id="run_sample",
            task=sum_task,
            attempt_no=1,
            logical_attempt_no=1,
            attempt_token="",
            broker=broker,
            adapter=sum_rec,
            skills=skills_map,
            events=sched_recon.events,
        )
        collected["summarize"] = sum_rec.requests[0].system

        # 3) Summarize dispute re-evaluation (via handle_summary_dispute)
        saved_summary = store.list_summaries(skill_id="tenant-idor")[0]
        dispute_ev = m.EvidenceRecord(
            id="ev:dispute:1",
            kind="code",
            path=QUERIES_PATH,
            start_line=18,
            end_line=20,
            quote=ev_quote,
            sha256="dummy",
            role="异议依据",
            observation="dispute check",
            producer="analyze",
            status="verified",
        )
        store.insert_evidence(dispute_ev)
        dispute_rec = RecordingMockAdapter(script={
            "summarize": [{
                "facts": {"enforces_tenant_filter": False},
                "taint_flows": [],
                "evidence": [],
            }],
        })
        handle_summary_dispute(
            store,
            "run_sample",
            SummaryDispute(summary=saved_summary.id, reason="verify filter", evidence=[dispute_ev.id]),
            skill,
            dispute_rec,
            src_root=src_root,
            broker=broker,
        )
        collected["summarize_dispute"] = dispute_rec.requests[0].system

        # 4) Analyze + Followup + Hypothesis Challenge via BlackboardScheduler
        # Keep only one unit pending so scheduling is minimal and deterministic
        for other in units[1:]:
            store.update_unit_state(other.id, m.UnitStatus.not_applicable, reason="test trim")

        an_rec = RecordingMockAdapter(script={
            "analyze": [{
                "steps": {
                    "resolve_sink": {"answer": "calls mapper", "evidence": ["e1", "e2"]},
                    "tenant_in_query": {"answer": "no tenant_id", "evidence": ["e2"]},
                    "global_filter": {"answer": "no global filter", "searched": [tc_id]},
                    "caller_restriction": {"answer": "uses MemberContext", "conventions": ["tenant.identity_source"]},
                },
                "conclusion": "has_hypothesis",
                "evidence": [
                    {
                        "key": "e1",
                        "kind": "code",
                        "path": QUERIES_PATH,
                        "start_line": 18,
                        "end_line": 20,
                        "quote": ev_quote,
                        "role": "入口传参",
                        "observation": "drops tenantId",
                    },
                    {
                        "key": "e2",
                        "kind": "code",
                        "path": MAPPER_XML_PATH,
                        "start_line": 3,
                        "end_line": 6,
                        "quote": mapper_quote,
                        "role": "查询条件",
                        "observation": "no tenant_id",
                    },
                ],
                "hypotheses": [{
                    "chain": [hot_sym, "mybatis:demo.cards.CardMapper.previewTitle"],
                    "sink": "mybatis:demo.cards.CardMapper.previewTitle",
                    "missing_control": "tenant_condition",
                    "claim": "missing tenant_id predicate",
                    "stances": {"e1": "support", "e2": "support"},
                    "confidence": "high",
                }],
                "followups": [{
                    "type": "call_chain",
                    "target_symbol": hot_sym,
                    "question": "confirm caller constraint",
                }],
            }],
        })
        fu_rec = RecordingMockAdapter(script={
            "followup": [{
                "steps": {
                    "caller_restriction": {"answer": "verified", "conventions": ["tenant.identity_source"]},
                },
                "evidence": [],
                "hypotheses": [],
                "followups": [],
                "gaps": [],
            }],
        })
        ch_rec = RecordingMockAdapter(script={
            "challenge": [{
                "verdict": "not_found",
                "counter_claim": "no counter-evidence found",
                "evidence": [],
                "searched": [tc_id],
            }],
        })
        sched = BlackboardScheduler(
            store,
            run_dir,
            cfg,
            skills_map,
            {"analyze": an_rec, "followup": fu_rec, "challenge": ch_rec, "default": an_rec},
            broker,
            challenge_handler=make_challenge_handler(src_root),
        )
        sched.run(accept_plan=True)

        assert an_rec.requests
        assert fu_rec.requests
        assert ch_rec.requests
        collected["analyze"] = an_rec.requests[0].system
        collected["followup"] = fu_rec.requests[0].system
        collected["challenge_hypothesis"] = ch_rec.requests[0].system

        # 5) Direct run_challenge_for_hypothesis without broker (fallback to store.db_path.parent)
        hyp = store.list_hypotheses()[0]
        ch_nobroker = RecordingMockAdapter(script={
            "challenge": [{
                "verdict": "not_found",
                "counter_claim": "none",
                "evidence": [],
                "searched": [tc_id],
            }],
        })
        run_challenge_for_hypothesis(
            store, "run_sample", hyp.id, skill, [], ch_nobroker, broker=None, src_root=src_root,
        )
        collected["challenge_hypothesis_nobroker"] = ch_nobroker.requests[0].system

        # 6) Summary challenge (via run_challenge_for_summary)
        ch_sum = RecordingMockAdapter(script={
            "challenge": [{
                "verdict": "not_found",
                "counter_claim": "summary holds",
                "evidence": [],
                "searched": [tc_id],
            }],
        })
        run_challenge_for_summary(
            store, "run_sample", saved_summary.id, skill, [], ch_sum, broker=broker, src_root=src_root,
        )
        collected["challenge_summary"] = ch_sum.requests[0].system

        # 7) Ranker (must NEVER receive YASA_TOOL_RULE even when YASA is ready)
        rank_rec = RecordingMockAdapter(script={
            "rank": [{"score": 2, "reason": "touches mapper"}],
        })
        run_ranker(store, "run_sample", [unit], rank_rec, skills=skills_map, src_root=src_root)
        collected["rank"] = rank_rec.requests[0].system

        return collected
    finally:
        store.close()


def test_all_roles_include_yasa_rule_only_when_ready(tmp_path: Path):
    tool_roles = (
        "recon",
        "summarize",
        "summarize_dispute",
        "analyze",
        "followup",
        "challenge_hypothesis",
        "challenge_hypothesis_nobroker",
        "challenge_summary",
    )

    # State 1: YASA NOT prepared -> NO role gets YASA guidance
    not_ready = _run_all_roles_and_collect_prompts(tmp_path / "not_ready", prepare_yasa=False, yasa_mode="auto")
    for role, system in not_ready.items():
        assert YASA_TOOL_RULE not in system, f"{role} should not include YASA_TOOL_RULE when not prepared"
        assert "yasa." not in system, f"{role} should not mention yasa.* when not prepared"

    # State 2: YASA READY and mode="auto" -> all tool-using roles get YASA guidance, ranker never does
    ready = _run_all_roles_and_collect_prompts(tmp_path / "ready", prepare_yasa=True, yasa_mode="auto")
    for role in tool_roles:
        assert YASA_TOOL_RULE in ready[role], f"{role} must include YASA_TOOL_RULE when YASA is ready"
        assert "yasa.call_graph" in ready[role]
    assert YASA_TOOL_RULE not in ready["rank"]
    assert "yasa." not in ready["rank"]

    # State 3: YASA cache exists on disk BUT mode="off" -> NO role gets YASA guidance
    disabled = _run_all_roles_and_collect_prompts(tmp_path / "disabled", prepare_yasa=True, yasa_mode="off")
    for role, system in disabled.items():
        assert YASA_TOOL_RULE not in system, f"{role} must not include YASA_TOOL_RULE when yasa.mode=off"
        assert "yasa." not in system, f"{role} must not mention yasa.* when yasa.mode=off"


def test_build_summary_challenge_prompt_yasa_gating():
    skill = discover_skills(SKILLS_DIR, enabled=["tenant-idor"])["tenant-idor"]
    summary = m.MethodSummary(
        id="S-001",
        symbol_id="java:demo.cards.CardQueries#previewTitle(demo.cards.MemberContext,java.lang.String)",
        skill_id="tenant-idor",
        facts=[{"enforces_tenant_filter": False}],
        taint_flows=[],
        evidence_ids=[],
        validity_key="v1",
        status="valid",
    )

    off = build_summary_challenge_prompt(skill, [], summary, [])
    on = build_summary_challenge_prompt(skill, [], summary, [], yasa_enabled=True)

    assert YASA_TOOL_RULE not in off.system
    assert "yasa." not in off.system
    assert YASA_TOOL_RULE in on.system
    assert f"{YASA_TOOL_RULE}\n{INJECTION_RULE}" in on.system
    # Blind challenge user content stays identical (modulo random untrusted-data boundary token)
    assert "待挑战方法摘要 S-001" in on.user
    assert "待挑战方法摘要 S-001" in off.user
