"""Tests for Maven/Gradle config, safe 3-tier dependency resolution, transitive sub-module
materialization, unified src+decompiled indexing, and Recon Phase 1–3 E2E flows.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import stat
import sys
import zipfile

import pytest
from typer.testing import CliRunner

from corvus.agents import MockAgentAdapter
from corvus.cli import app
from corvus.config import (
    CorvusConfig,
    MavenConfig,
    apply_maven_choice,
    detect_maven_version,
    load_config,
    resolve_maven,
    save_config,
)
from corvus.deps_fetcher import (
    DependencyJarRequest,
    _extract_mvn_error,
    extract_build_repositories,
    load_materialized_deps,
    materialize_dependency_jars,
    resolve_or_fetch_jar,
    validate_dependency_requests,
)
from corvus.discovery import analyze_coverage_anomalies
from corvus.indexer.query import build_index, q_deps, q_entries, q_sinks
from corvus.mcp_broker import ToolBroker, default_adapters
from corvus.models import AuditRun, Project, RunStatus, UnitStatus
from corvus.prefilter import generate_and_prefilter_units
from corvus.scheduler import BlackboardScheduler
from corvus.skills import builtin_skills_dir, discover_skills
from corvus.snapshot import freeze_source_snapshot
from corvus.store import BlackboardStore
from corvus.tools import DecompilerAdapter, RunContext
from corvus.validator import EvidenceInput, VerifiedEvidence, verify_evidence

runner = CliRunner()
BUILTIN_SKILLS = builtin_skills_dir()

# Fake `java` binary supporting Vineflower (`<in> <out>`), skipping classes prefixed with `//ENCRYPTED\n`.
FAKE_DECOMPILER_JAVA = r"""#!__PYTHON__
import sys, zipfile
from pathlib import Path

args = sys.argv[1:]
if "-version" in args or "--version" in args:
    print('openjdk version "17.0.11"', file=sys.stderr)
    sys.exit(0)

rest = args[args.index("-jar") + 1:]
src_jar = Path(rest[1])
out_dir = Path(rest[2])
out_dir.mkdir(parents=True, exist_ok=True)

with zipfile.ZipFile(src_jar) as jar:
    for name in sorted(jar.namelist()):
        if not name.endswith(".class"):
            continue
        simple = name[:-6].rsplit("/", 1)[-1]
        if "$" in simple:
            continue
        raw = jar.read(name)
        if raw.startswith(b"//ENCRYPTED\n"):
            continue
        java_rel = name[:-6] + ".java"
        if raw.startswith(b"//JAVA\n"):
            data = raw[len(b"//JAVA\n"):]
        else:
            pkg, _, cls = name[:-6].rpartition("/")
            pkg_line = f"package {pkg.replace('/', '.')};\n\n" if pkg else ""
            data = f"{pkg_line}public class {cls} {{}}\n".encode("utf-8")
        target = out_dir / java_rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
"""


def _zip_bytes(entries: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content.encode("utf-8") if isinstance(content, str) else content)
    return buf.getvalue()


def _fake_class(java_source: str) -> bytes:
    return b"//JAVA\n" + java_source.encode("utf-8")


def _make_fake_jdk(tmp_path: Path) -> Path:
    jdk_home = tmp_path / "fake-jdk"
    bin_dir = jdk_home / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    java = bin_dir / "java"
    java.write_text(FAKE_DECOMPILER_JAVA.replace("__PYTHON__", sys.executable), encoding="utf-8")
    java.chmod(0o755)
    javap = bin_dir / "javap"
    javap.write_text("#!/bin/sh\necho 'javap 17'\n", encoding="utf-8")
    javap.chmod(0o755)
    return jdk_home


def _make_engine_jar(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_zip_bytes({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"}))
    return path


def _make_fake_mvn(tmp_path: Path, version: str = "3.9.6") -> Path:
    mvn_home = tmp_path / f"apache-maven-{version}"
    mvn_bin = mvn_home / "bin" / "mvn"
    mvn_bin.parent.mkdir(parents=True, exist_ok=True)
    mvn_bin.write_text(
        f"#!/bin/sh\necho 'Apache Maven {version} (fake)'\n",
        encoding="utf-8",
    )
    mvn_bin.chmod(0o755)
    return mvn_home


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def _setup_run(
    tmp_path: Path,
    repo_files: dict[str, str],
    skill_ids: list[str],
    *,
    jdk_home: Path | None = None,
    vineflower_jar: Path | None = None,
    maven_cfg: MavenConfig | None = None,
):
    repo = tmp_path / "repo"
    _write_files(repo, repo_files)
    run_dir = tmp_path / "ws" / "run_001"
    run_dir.mkdir(parents=True)
    src_root = run_dir / "src"

    cfg = CorvusConfig()
    if jdk_home is not None:
        cfg.jdk.home = str(jdk_home)
    if vineflower_jar is not None:
        cfg.tools["decompiler"] = {"engines": ["vineflower"], "vineflower_jar": str(vineflower_jar)}
    if maven_cfg is not None:
        cfg.maven = maven_cfg
    save_config(cfg, run_dir / "corvus.yaml")

    manifest, snap_files = freeze_source_snapshot(
        repo,
        src_root,
        include=cfg.source.scope.get("include"),
        exclude=cfg.source.scope.get("exclude"),
    )
    store = BlackboardStore(run_dir / "run.db")
    store.init_schema()
    store.create_project(Project(id="P-test", repo_identity=str(repo), created_at="2026-01-01T00:00:00Z"))
    store.create_run(AuditRun(
        id="run_001",
        project_id="P-test",
        commit_oid="HEAD",
        manifest_sha256=manifest,
        skills_lock={},
        status=RunStatus.initialized,
    ))
    store.upsert_files(snap_files)
    build_index(store, "run_001", src_root, run_dir=run_dir)
    all_skills = discover_skills(BUILTIN_SKILLS)
    skills = {sid: all_skills[sid] for sid in skill_ids}
    generate_and_prefilter_units(store, "run_001", list(skills.values()), src_root=src_root)
    return store, run_dir, src_root, cfg, skills


# ---------------------------------------------------------------- 1. Maven config & CLI

def test_maven_config_and_cli_profiles(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("CORVUS_MVN", raising=False)
    monkeypatch.delenv("MAVEN_HOME", raising=False)
    monkeypatch.delenv("M2_HOME", raising=False)

    mvn_38 = _make_fake_mvn(tmp_path, "3.8.8")
    mvn_39 = _make_fake_mvn(tmp_path, "3.9.6")
    settings_xml = tmp_path / "corp-settings.xml"
    settings_xml.write_text("<settings/>", encoding="utf-8")
    repo = tmp_path / "sample-repo"
    _write_files(repo, {"src/main/java/demo/App.java": "package demo; public class App {}\n"})

    # 1) Template config inheritance via `corvus init -c template.yaml`
    template_cfg = tmp_path / "template.yaml"
    template_cfg.write_text(
        f"maven:\n  bin: {mvn_38 / 'bin' / 'mvn'}\n  settings: {settings_xml}\n  mode: local_only\n",
        encoding="utf-8",
    )
    ws = tmp_path / "ws"
    res = runner.invoke(
        app,
        ["init", str(repo), "--skills", "sql-injection", "-c", str(template_cfg), "-w", str(ws)],
    )
    assert res.exit_code == 0, res.output
    assert "3.8.8" in res.output and "mode=local_only" in res.output

    run_dir = ws / (ws / "current").read_text(encoding="utf-8").strip()
    saved = load_config(run_dir / "corvus.yaml")
    resolved = resolve_maven(saved)
    assert resolved.bin == str(mvn_38 / "bin" / "mvn")
    assert resolved.settings == settings_xml
    assert resolved.mode == "local_only"
    assert detect_maven_version(resolved.bin) == "3.8.8"

    # 2) `corvus tools mvn` profile registration + switch + mode update
    res_mvn = runner.invoke(
        app,
        [
            "tools", "mvn",
            "--add-profile", f"m38={mvn_38}",
            "--add-profile", f"m39={mvn_39}",
            "--mode", "download",
            "m39",
            "-w", str(ws),
        ],
    )
    assert res_mvn.exit_code == 0, res_mvn.output
    assert "3.9.6" in res_mvn.output and "config.maven.profiles[m39]" in res_mvn.output

    # 3) `corvus tools doctor` displays maven row
    res_doc = runner.invoke(app, ["tools", "doctor", "-w", str(ws)])
    assert res_doc.exit_code == 0, res_doc.output
    assert "maven" in res_doc.output and "3.9.6" in res_doc.output and "mode=download" in res_doc.output

    # 4) Validation errors on bad profile / bad mode
    bad_cfg = CorvusConfig(maven=MavenConfig(active="nonexistent"))
    with pytest.raises(ValueError, match="unknown maven profile"):
        resolve_maven(bad_cfg)
    bad_mode = CorvusConfig(maven=MavenConfig(mode="bogus"))
    with pytest.raises(ValueError, match="invalid maven.mode"):
        resolve_maven(bad_mode)

    # apply_maven_choice switches to named profile
    c2 = CorvusConfig(maven=MavenConfig(profiles={"corp": str(mvn_39)}))
    apply_maven_choice(c2, "corp")
    assert c2.maven.active == "corp" and resolve_maven(c2).bin == str(mvn_39 / "bin" / "mvn")


# ---------------------------------------------------------------- 2. Gradle catalog & repo extraction

def test_gradle_properties_catalog_and_repo_extraction(tmp_path: Path):
    store, run_dir, src_root, cfg, _ = _setup_run(
        tmp_path,
        {
            "gradle.properties": "jimuVersion=1.9.4\nbizVer=2.3.0\n",
            "settings.gradle.kts": """\
dependencyResolutionManagement {
    repositories {
        google()
        maven { url = uri("https://maven.jeecg.org/nexus/content/repositories/jeecg") }
        maven { url = uri("file:///etc/passwd") }
        maven { url = uri("https://evil.example/repo;rm -rf /") }
    }
}
""",
            "build.gradle.kts": """\
val coreVersion = "4.1.0"
dependencies {
    implementation("org.jeecgframework.jimureport:jimureport-starter:${jimuVersion}")
    implementation("com.acme.biz:biz-engine:$coreVersion")
    implementation("com.acme.biz:biz-sdk:$bizVer")
}
""",
            "gradle/libs.versions.toml": """\
[versions]
chatbi = "1.2.0"

[libraries]
chatbi-starter = { group = "org.jeecgframework.jimureport", name = "jimuchatbi-spring-boot4-starter", version.ref = "chatbi" }
audit-core = { module = "com.acme.audit:audit-core", version = "3.5.1" }
""",
            "pom.xml": """\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <repositories>
    <repository>
      <id>jeecg</id>
      <url>https://maven.jeecg.org/nexus/content/repositories/jeecg</url>
    </repository>
    <repository>
      <id>aliyun</id>
      <url>https://maven.aliyun.com/repository/public</url>
    </repository>
  </repositories>
</project>
""",
        },
        ["sql-injection"],
    )
    try:
        deps = {d.signature for d in q_deps(store)}
        assert "org.jeecgframework.jimureport:jimureport-starter:1.9.4" in deps
        assert "com.acme.biz:biz-engine:4.1.0" in deps
        assert "com.acme.biz:biz-sdk:2.3.0" in deps
        assert "org.jeecgframework.jimureport:jimuchatbi-spring-boot4-starter:1.2.0" in deps
        assert "com.acme.audit:audit-core:3.5.1" in deps

        repos = extract_build_repositories([src_root])
        urls = [u for _, u in repos]
        assert "https://maven.jeecg.org/nexus/content/repositories/jeecg" in urls
        assert "https://maven.aliyun.com/repository/public" in urls
        assert "https://dl.google.com/dl/android/maven2" in urls
        assert not any("file://" in u for u in urls)
        assert not any(";rm" in u for u in urls)
        # Deduplicated across settings.gradle.kts and pom.xml
        assert urls.count("https://maven.jeecg.org/nexus/content/repositories/jeecg") == 1
    finally:
        store.close()


# ---------------------------------------------------------------- 3. Guardrails

def test_validate_dependency_requests_guardrails(tmp_path: Path):
    store, _, _, _, _ = _setup_run(
        tmp_path,
        {
            "pom.xml": """\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
      <version>3.2.0</version>
    </dependency>
    <dependency>
      <groupId>org.acme.bi</groupId>
      <artifactId>chat2bi-starter</artifactId>
      <version>1.2.0</version>
    </dependency>
    <dependency>
      <groupId>org.acme.bi</groupId>
      <artifactId>report-core</artifactId>
      <version>2.0.0</version>
    </dependency>
    <dependency>
      <groupId>org.acme.bi</groupId>
      <artifactId>extra-mod</artifactId>
      <version>3.0.0</version>
    </dependency>
  </dependencies>
</project>
""",
        },
        ["sql-injection"],
    )
    try:
        reqs = [
            # Generic framework -> blocked
            DependencyJarRequest(group_id="org.springframework.boot", artifact_id="spring-boot-starter-web", version="3.2.0"),
            # Undeclared -> blocked
            DependencyJarRequest(group_id="org.evil", artifact_id="not-in-pom", version="1.0.0"),
            # Shell metachar injection -> blocked
            DependencyJarRequest(group_id="org.acme.bi", artifact_id="chat2bi;whoami", version="1.0"),
            # Already materialized -> silently skipped
            DependencyJarRequest(group_id="org.acme.bi", artifact_id="extra-mod", version="3.0.0"),
            # Missing version -> auto-filled from indexed dep
            DependencyJarRequest(group_id="org.acme.bi", artifact_id="chat2bi-starter", version=""),
            # Exceeds max_auto_jars=2 (1 already materialized + 1 new = 2 cap)
            DependencyJarRequest(group_id="org.acme.bi", artifact_id="report-core", version="2.0.0"),
        ]
        valid, rejected = validate_dependency_requests(
            reqs,
            store,
            already_materialized=[{"group_id": "org.acme.bi", "artifact_id": "extra-mod", "version": "3.0.0"}],
            max_auto_jars=2,
        )
        assert len(valid) == 1
        assert valid[0].coord == "org.acme.bi:chat2bi-starter:1.2.0"
        assert any("generic framework" in r for r in rejected)
        assert any("not declared" in r for r in rejected)
        assert any("invalid dependency coordinate" in r for r in rejected)
        assert any("max_auto_jars cap" in r for r in rejected)
    finally:
        store.close()


# ---------------------------------------------------------------- 4. 3-tier resolution & isolated mvn

def test_three_tier_resolution_and_isolated_mvn(tmp_path: Path):
    m2_repo = tmp_path / "m2"
    gradle_cache = tmp_path / "gradle" / "files-2.1"
    settings_xml = tmp_path / "settings.xml"
    settings_xml.write_text("<settings/>", encoding="utf-8")

    # Populate Tier 1 (~/.m2)
    m2_dir = m2_repo / "org" / "acme" / "m2-mod" / "1.0.0"
    m2_dir.mkdir(parents=True)
    m2_jar = m2_dir / "m2-mod-1.0.0.jar"
    m2_pom = m2_dir / "m2-mod-1.0.0.pom"
    m2_jar.write_bytes(_zip_bytes({"org/acme/A.class": _fake_class("package org.acme; public class A {}")}))
    m2_pom.write_text("<project/>", encoding="utf-8")

    # Populate Tier 2 (~/.gradle/caches/modules-2/files-2.1)
    gr_jar_dir = gradle_cache / "org.acme" / "gr-mod" / "2.0.0" / "abc123hash"
    gr_pom_dir = gradle_cache / "org.acme" / "gr-mod" / "2.0.0" / "def456hash"
    gr_jar_dir.mkdir(parents=True)
    gr_pom_dir.mkdir(parents=True)
    gr_jar = gr_jar_dir / "gr-mod-2.0.0.jar"
    gr_pom = gr_pom_dir / "gr-mod-2.0.0.pom"
    gr_jar.write_bytes(_zip_bytes({"org/acme/B.class": _fake_class("package org.acme; public class B {}")}))
    gr_pom.write_text("<project/>", encoding="utf-8")

    # Fake mvn for Tier 3 verifying isolated empty CWD (NO pom.xml) & safe flags
    invocations_log = tmp_path / "mvn_invocations.json"
    fake_mvn = tmp_path / "fake-mvn"
    fake_mvn.write_text(
        f"""#!{sys.executable}
import json, os, sys, zipfile
from pathlib import Path

args = sys.argv[1:]
cwd = Path.cwd()
cwd_entries = [p.name for p in cwd.iterdir()]

local_repo = None
artifact = None
for a in args:
    if a.startswith("-Dmaven.repo.local="):
        local_repo = Path(a.split("=", 1)[1])
    elif a.startswith("-Dartifact="):
        artifact = a.split("=", 1)[1]

Path({str(invocations_log)!r}).write_text(json.dumps({{
    "cwd": str(cwd),
    "cwd_entries": cwd_entries,
    "args": args,
}}), encoding="utf-8")

g, art, v = artifact.split(":")[:3]
target_dir = local_repo.joinpath(*g.split(".")) / art / v
target_dir.mkdir(parents=True, exist_ok=True)
jar_path = target_dir / f"{{art}}-{{v}}.jar"
with zipfile.ZipFile(jar_path, "w") as zf:
    zf.writestr("org/acme/C.class", b"//JAVA\\npackage org.acme; public class C {{}}")
(target_dir / f"{{art}}-{{v}}.pom").write_text("<project/>", encoding="utf-8")
""",
        encoding="utf-8",
    )
    fake_mvn.chmod(0o755)

    cfg = CorvusConfig(maven=MavenConfig(
        bin=str(fake_mvn),
        settings=str(settings_xml),
        local_repo=str(m2_repo),
        gradle_cache=str(gradle_cache),
        mode="download",
    ))
    rm = resolve_maven(cfg)

    # Tier 1 hit (zero mvn invocation)
    p1, pom1, src1 = resolve_or_fetch_jar(rm, None, "org.acme", "m2-mod", "1.0.0", [])
    assert src1 == "m2_cache" and p1 == m2_jar and pom1 == m2_pom
    assert not invocations_log.exists()

    # Tier 2 hit (zero mvn invocation)
    p2, pom2, src2 = resolve_or_fetch_jar(rm, None, "org.acme", "gr-mod", "2.0.0", [])
    assert src2 == "gradle_cache" and p2 == gr_jar and pom2 == gr_pom
    assert not invocations_log.exists()

    # local_only rejects missing artifact without running mvn
    rm_local = resolve_maven(CorvusConfig(maven=MavenConfig(
        bin=str(fake_mvn), local_repo=str(m2_repo), gradle_cache=str(gradle_cache), mode="local_only",
    )))
    with pytest.raises(RuntimeError, match="local_repo"):
        resolve_or_fetch_jar(rm_local, None, "org.acme", "remote-mod", "3.0.0", [])
    assert not invocations_log.exists()

    # disabled rejects even Tier 1 cached artifacts
    rm_disabled = resolve_maven(CorvusConfig(maven=MavenConfig(
        bin=str(fake_mvn), local_repo=str(m2_repo), gradle_cache=str(gradle_cache), mode="disabled",
    )))
    with pytest.raises(RuntimeError, match="disabled"):
        resolve_or_fetch_jar(rm_disabled, None, "org.acme", "m2-mod", "1.0.0", [])

    # Tier 3 downloads via isolated empty-dir mvn dependency:get
    p3, pom3, src3 = resolve_or_fetch_jar(
        rm,
        None,
        "org.acme",
        "remote-mod",
        "3.0.0",
        [("jeecg", "https://maven.jeecg.org/nexus/content/repositories/jeecg")],
    )
    assert src3 == "mvn_download" and p3.is_file() and pom3 is not None and pom3.is_file()
    inv = json.loads(invocations_log.read_text(encoding="utf-8"))
    assert inv["cwd_entries"] == []  # Strictly empty temp dir — zero target pom.xml!
    assert "-B" in inv["args"] and "-N" in inv["args"]
    assert "-Dtransitive=false" in inv["args"]
    assert "-Dartifact=org.acme:remote-mod:3.0.0" in inv["args"]
    assert "-s" in inv["args"] and str(settings_xml) in inv["args"]
    assert any("jeecg::default::https://maven.jeecg.org/nexus/content/repositories/jeecg" in a for a in inv["args"])


# ---------------------------------------------------------------- 5. JimuReport-like thin-repo E2E

def test_thin_repo_recon_materializes_chat2bi_sqli_and_verifies_evidence(tmp_path: Path):
    jdk_home = _make_fake_jdk(tmp_path)
    vf_jar = _make_engine_jar(tmp_path / "tools" / "vineflower-1.10.1.jar")
    m2_repo = tmp_path / "m2"

    # Build closed-source obfuscated Chat2BI starter JAR (mimicking jimuchatbi-spring-boot4-starter)
    chat2bi_controller = """\
package org.jeecg.modules.chat2bi.controller;

import org.jeecg.modules.chat2bi.meta.a.c;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class Chat2biTableController {
    private c metaService;

    @GetMapping("/chat2bi/table/preview")
    public String preview(@RequestParam String tableName) throws Exception {
        return metaService.a(tableName);
    }
}
"""
    chat2bi_meta = """\
package org.jeecg.modules.chat2bi.meta.a;

import java.sql.Connection;
import java.sql.Statement;

public class c {
    private Connection conn;

    public String a(String tableName) throws Exception {
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM " + tableName);
        return "ok";
    }
}
"""
    jar_dir = m2_repo / "org" / "jeecgframework" / "jimureport" / "jimuchatbi-spring-boot4-starter" / "1.2.0"
    jar_dir.mkdir(parents=True)
    (jar_dir / "jimuchatbi-spring-boot4-starter-1.2.0.jar").write_bytes(_zip_bytes({
        "org/jeecg/modules/chat2bi/controller/Chat2biTableController.class": _fake_class(chat2bi_controller),
        "org/jeecg/modules/chat2bi/meta/a/c.class": _fake_class(chat2bi_meta),
    }))
    (jar_dir / "jimuchatbi-spring-boot4-starter-1.2.0.pom").write_text(
        "<project><groupId>org.jeecgframework.jimureport</groupId><artifactId>jimuchatbi-spring-boot4-starter</artifactId><version>1.2.0</version></project>",
        encoding="utf-8",
    )

    store, run_dir, src_root, cfg, skills = _setup_run(
        tmp_path,
        {
            "pom.xml": """\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>com.jeecg.jimureport</groupId>
  <artifactId>jimureport-example</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.jeecgframework.jimureport</groupId>
      <artifactId>jimuchatbi-spring-boot4-starter</artifactId>
      <version>1.2.0</version>
    </dependency>
  </dependencies>
</project>
""",
            "src/main/java/com/jeecg/App.java": "package com.jeecg; public class App {}\n",
        },
        ["sql-injection"],
        jdk_home=jdk_home,
        vineflower_jar=vf_jar,
        maven_cfg=MavenConfig(local_repo=str(m2_repo), mode="local_only"),
    )
    try:
        # Before Recon: 0 retained SQLi units, 0 Chat2BI entries
        assert not [u for u in store.list_units(skill_id="sql-injection") if u.applicable]
        assert not any("Chat2biTableController" in e.symbol_id for e in q_entries(store))

        mock = MockAgentAdapter()
        mock.add("recon", {
            "conventions": [],
            "active_references": {},
            "discovery_rules": {"frameworks": ["spring-boot", "jimuchatbi"]},
            "extra_targets": [],
            "missing_dependency_jars": [
                {
                    "group_id": "org.jeecgframework.jimureport",
                    "artifact_id": "jimuchatbi-spring-boot4-starter",
                    "version": "1.2.0",
                    "reason": "thin example repo delegates Chat2BI endpoints to closed-source starter",
                }
            ],
            "evidence": [],
        })

        broker = ToolBroker(
            RunContext(store, "run_001", src_root, run_dir),
            adapters=default_adapters(cfg, store=store),
        )
        sched = BlackboardScheduler(store, run_dir, cfg, skills, {"default": mock}, broker, run_id="run_001")
        sched.run_recon(audit_coverage=False)

        # Verify Recon summary & materialized_deps.json
        assert sched.last_recon_summary is not None
        assert sched.last_recon_summary.reindexed is True
        assert sched.last_recon_summary.materialized_jars == [
            "org.jeecgframework.jimureport:jimuchatbi-spring-boot4-starter:1.2.0"
        ]
        assert not sched.last_recon_summary.dependency_gaps

        # Verify src/ remains completely clean (no decompiled files leaked into src/)
        assert not any(src_root.rglob("Chat2biTableController.java"))

        # Verify Chat2biTableController#preview -> meta.a.c#a -> Statement#executeQuery is indexed & retained!
        entries = q_entries(store)
        sinks = q_sinks(store)
        assert any("Chat2biTableController#preview" in e.symbol_id for e in entries)
        assert any(
            "Statement#executeQuery" in s.symbol_id
            and "meta.a.c#a" in (s.caller_symbol or "")
            for s in sinks
        )

        retained_units = [
            u for u in store.list_units(skill_id="sql-injection")
            if u.applicable and u.status != UnitStatus.not_applicable
        ]
        assert len(retained_units) >= 1
        sqli_unit = next(u for u in retained_units if "meta.a.c#a" in (u.target_id or "") or "meta.a.c#a" in json.dumps(u.prefilter))
        assert any(p.startswith("decompiled/vineflower/") for p in sqli_unit.dep_files)

        # Verify fs.grep across `.` and `decompiled` finds the sink in decompiled/
        grep_all = broker.invoke("fs.grep", {"pattern": "executeQuery"}, attempt_ref="human")
        assert grep_all.policy_decision == "allow"
        grep_all_items = json.loads(grep_all.text)
        assert any(
            m["path"].startswith("decompiled/vineflower/") and m["path"].endswith("meta/a/c.java")
            for m in grep_all_items
        )

        grep_dec = broker.invoke("fs.grep", {"pattern": "executeQuery", "path": "decompiled"}, attempt_ref="human")
        assert grep_dec.policy_decision == "allow"
        grep_dec_items = json.loads(grep_dec.text)
        assert len(grep_dec_items) == 1
        sink_path = grep_dec_items[0]["path"]
        sink_line = grep_dec_items[0]["line"]

        # Verify fs.read_lines and validator verify_evidence accept the decompiled file as relevant!
        read_res = broker.invoke(
            "fs.read_lines",
            {"path": sink_path, "start_line": sink_line, "end_line": sink_line},
            attempt_ref="human",
        )
        assert read_res.policy_decision == "allow"
        quote_text = json.loads(read_res.text)["lines"][0]["text"]

        vr = verify_evidence(
            src_root,
            store,
            "run_001",
            EvidenceInput(key="e1", kind="code", path=sink_path, start_line=sink_line, end_line=sink_line, quote=quote_text),
            unit_id=sqli_unit.id,
            in_scope_paths={f.path for f in store.list_files() if f.in_scope},
            run_dir=run_dir,
        )
        assert isinstance(vr, VerifiedEvidence), f"expected verified evidence, got {vr}"
        assert vr.relevant is True
        assert vr.path == sink_path
    finally:
        store.close()


# ---------------------------------------------------------------- 6. Gradle project E2E via Gradle cache

def test_gradle_thin_repo_recon_uses_gradle_cache(tmp_path: Path):
    jdk_home = _make_fake_jdk(tmp_path)
    vf_jar = _make_engine_jar(tmp_path / "tools" / "vineflower-1.10.1.jar")
    gradle_cache = tmp_path / "gradle-cache" / "files-2.1"

    pay_ctrl = """\
package org.acme.pay;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PayExecController {
    @PostMapping("/pay/diag")
    public String diag(@RequestParam String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "ok";
    }
}
"""
    gr_dir = gradle_cache / "org.acme.pay" / "pay-engine" / "2.1.0" / "deadbeef"
    gr_dir.mkdir(parents=True)
    (gr_dir / "pay-engine-2.1.0.jar").write_bytes(_zip_bytes({
        "org/acme/pay/PayExecController.class": _fake_class(pay_ctrl),
    }))

    store, run_dir, src_root, cfg, skills = _setup_run(
        tmp_path,
        {
            "gradle/libs.versions.toml": """\
[versions]
pay = "2.1.0"

[libraries]
pay-engine = { group = "org.acme.pay", name = "pay-engine", version.ref = "pay" }
""",
            "build.gradle.kts": "dependencies { implementation(libs.pay.engine) }\n",
            "src/main/java/org/acme/App.java": "package org.acme; public class App {}\n",
        },
        ["cmd-injection"],
        jdk_home=jdk_home,
        vineflower_jar=vf_jar,
        maven_cfg=MavenConfig(local_repo=str(tmp_path / "empty-m2"), gradle_cache=str(gradle_cache), mode="local_only"),
    )
    try:
        mock = MockAgentAdapter()
        mock.add("recon", {
            "conventions": [],
            "active_references": {},
            "discovery_rules": {},
            "extra_targets": [],
            "missing_dependency_jars": [
                {"group_id": "org.acme.pay", "artifact_id": "pay-engine", "version": "", "reason": "gradle thin repo"}
            ],
            "evidence": [],
        })
        broker = ToolBroker(RunContext(store, "run_001", src_root, run_dir), adapters=default_adapters(cfg, store=store))
        sched = BlackboardScheduler(store, run_dir, cfg, skills, {"default": mock}, broker, run_id="run_001")
        sched.run_recon(audit_coverage=False)

        assert sched.last_recon_summary is not None
        assert sched.last_recon_summary.materialized_jar_details[0]["source"] == "gradle_cache"
        retained = [u for u in store.list_units(skill_id="cmd-injection") if u.applicable and u.status != UnitStatus.not_applicable]
        assert len(retained) == 1
        assert any("PayExecController#diag" in e.symbol_id for e in q_entries(store))
    finally:
        store.close()


# ---------------------------------------------------------------- 7. Transitive 2-hop sub-module E2E

def test_transitive_shell_starter_phase3_materializes_core_submodule(tmp_path: Path):
    jdk_home = _make_fake_jdk(tmp_path)
    vf_jar = _make_engine_jar(tmp_path / "tools" / "vineflower-1.10.1.jar")
    m2_repo = tmp_path / "m2"

    # Hop 1: Empty shell/umbrella starter (0 own classes, adjacent .pom declares erp-core:3.0.0)
    starter_dir = m2_repo / "org" / "acme" / "erp" / "erp-spring-boot-starter" / "3.0.0"
    starter_dir.mkdir(parents=True)
    (starter_dir / "erp-spring-boot-starter-3.0.0.jar").write_bytes(_zip_bytes({
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
    }))
    (starter_dir / "erp-spring-boot-starter-3.0.0.pom").write_text(
        """\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>org.acme.erp</groupId>
  <artifactId>erp-spring-boot-starter</artifactId>
  <version>3.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.acme.erp</groupId>
      <artifactId>erp-core</artifactId>
      <version>3.0.0</version>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter</artifactId>
      <version>3.2.0</version>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )

    # Hop 2: Real implementation module `erp-core` containing vulnerable controller
    erp_ctrl = """\
package org.acme.erp.core;

import java.sql.Connection;
import java.sql.Statement;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ErpReportController {
    private Connection conn;

    @GetMapping("/erp/report")
    public String query(@RequestParam String filter) throws Exception {
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM orders WHERE " + filter);
        return "ok";
    }
}
"""
    core_dir = m2_repo / "org" / "acme" / "erp" / "erp-core" / "3.0.0"
    core_dir.mkdir(parents=True)
    (core_dir / "erp-core-3.0.0.jar").write_bytes(_zip_bytes({
        "org/acme/erp/core/ErpReportController.class": _fake_class(erp_ctrl),
    }))
    (core_dir / "erp-core-3.0.0.pom").write_text(
        "<project><groupId>org.acme.erp</groupId><artifactId>erp-core</artifactId><version>3.0.0</version></project>",
        encoding="utf-8",
    )

    store, run_dir, src_root, cfg, skills = _setup_run(
        tmp_path,
        {
            "pom.xml": """\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>org.acme.erp</groupId>
      <artifactId>erp-spring-boot-starter</artifactId>
      <version>3.0.0</version>
    </dependency>
  </dependencies>
</project>
""",
            "src/main/java/org/acme/App.java": "package org.acme; public class App {}\n",
        },
        ["sql-injection"],
        jdk_home=jdk_home,
        vineflower_jar=vf_jar,
        maven_cfg=MavenConfig(local_repo=str(m2_repo), mode="local_only"),
    )
    try:
        captured_audit_reports: list[str] = []
        mock = MockAgentAdapter()
        mock.add("recon", {
            "conventions": [],
            "active_references": {},
            "discovery_rules": {},
            "extra_targets": [],
            "missing_dependency_jars": [
                {
                    "group_id": "org.acme.erp",
                    "artifact_id": "erp-spring-boot-starter",
                    "version": "3.0.0",
                    "reason": "top-level business starter",
                }
            ],
            "evidence": [],
        })

        def _phase3_handler(req):
            captured_audit_reports.append(req.context["coverage_report"])
            return {
                "extra_targets": [],
                "extra_rules": {},
                "missing_dependency_jars": [
                    {
                        "group_id": "org.acme.erp",
                        "artifact_id": "erp-core",
                        "version": "3.0.0",
                        "reason": "starter is an empty shell delegating to erp-core",
                    }
                ],
                "coverage_notes": ["Materializing transitive core module org.acme.erp:erp-core:3.0.0"],
                "evidence": [],
            }

        mock.add("recon_audit", _phase3_handler)

        broker = ToolBroker(RunContext(store, "run_001", src_root, run_dir), adapters=default_adapters(cfg, store=store))
        sched = BlackboardScheduler(store, run_dir, cfg, skills, {"default": mock}, broker, run_id="run_001")
        sched.run_recon(audit_coverage=True)

        assert sched.last_recon_summary is not None
        assert sched.last_recon_summary.audit_executed is True
        assert len(captured_audit_reports) == 1
        # Phase 3 coverage report MUST flag the shell starter & list non-generic erp-core (not org.springframework.boot)
        report = captured_audit_reports[0]
        assert "空壳" in report and "erp-spring-boot-starter:3.0.0" in report
        assert "org.acme.erp:erp-core:3.0.0" in report
        assert "org.springframework.boot" not in report.split("### 5.")[1]

        # Both hop-1 and hop-2 JARs are materialized and recorded
        assert sched.last_recon_summary.materialized_jars == [
            "org.acme.erp:erp-spring-boot-starter:3.0.0",
            "org.acme.erp:erp-core:3.0.0",
        ]
        assert len(load_materialized_deps(run_dir)) == 2

        # ErpReportController#query SQLi is discovered and retained!
        assert any("ErpReportController#query" in e.symbol_id for e in q_entries(store))
        retained = [u for u in store.list_units(skill_id="sql-injection") if u.applicable and u.status != UnitStatus.not_applicable]
        assert len(retained) >= 1
    finally:
        store.close()


# ---------------------------------------------------------------- 8. Failure gaps & encrypted classes

def test_failure_gaps_and_encrypted_classes_never_silent(tmp_path: Path):
    jdk_home = _make_fake_jdk(tmp_path)
    vf_jar = _make_engine_jar(tmp_path / "tools" / "vineflower-1.10.1.jar")
    m2_repo = tmp_path / "m2"

    # JAR containing 1 normal class + 1 encrypted/undecompilable class
    enc_dir = m2_repo / "org" / "acme" / "shielded" / "1.0.0"
    enc_dir.mkdir(parents=True)
    (enc_dir / "shielded-1.0.0.jar").write_bytes(_zip_bytes({
        "org/acme/Ok.class": _fake_class("package org.acme; public class Ok {}"),
        "org/acme/SecretCore.class": b"//ENCRYPTED\nencrypted-bytecode",
    }))

    store, run_dir, src_root, cfg, skills = _setup_run(
        tmp_path,
        {
            "pom.xml": """\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>org.acme</groupId>
      <artifactId>shielded</artifactId>
      <version>1.0.0</version>
    </dependency>
    <dependency>
      <groupId>org.acme</groupId>
      <artifactId>unreachable-private</artifactId>
      <version>9.9.9</version>
    </dependency>
  </dependencies>
</project>
""",
            "src/main/java/org/acme/App.java": "package org.acme; public class App {}\n",
        },
        ["sql-injection"],
        jdk_home=jdk_home,
        vineflower_jar=vf_jar,
        maven_cfg=MavenConfig(local_repo=str(m2_repo), mode="local_only"),
    )
    try:
        # 1) Unreachable JAR creates explicit `missing_artifact` Gap; encrypted class logged in `failed_classes`
        rep = materialize_dependency_jars(
            store,
            "run_001",
            run_dir,
            src_root,
            cfg,
            [
                DependencyJarRequest(group_id="org.acme", artifact_id="shielded", version="1.0.0"),
                DependencyJarRequest(group_id="org.acme", artifact_id="unreachable-private", version="9.9.9"),
            ],
        )
        assert len(rep.materialized) == 1
        assert rep.materialized[0].failed_classes == ["org.acme.SecretCore"]
        assert len(rep.gaps_created) == 1
        gaps = store.list_gaps()
        assert any(g.type == "missing_artifact" and "unreachable-private:9.9.9" in g.need for g in gaps)

        # Coverage anomaly report MUST expose encrypted/failed classes in Section 6
        anomalies = analyze_coverage_anomalies(store, skills, run_dir=run_dir)
        assert anomalies.failed_decompile_classes
        assert "org.acme.SecretCore" in anomalies.report_text

        # 2) Disabled mode skips caches and records explicit `missing_artifact` Gap
        rep_disabled = materialize_dependency_jars(
            store,
            "run_001",
            run_dir,
            src_root,
            cfg,
            [DependencyJarRequest(group_id="org.acme", artifact_id="unreachable-private", version="9.9.9")],
            mode_override="disabled",
        )
        assert not rep_disabled.materialized
        assert len(rep_disabled.gaps_created) == 1
        assert any("disabled" in f for f in rep_disabled.failed)

        # 3) Re-recording identical failing dependency (e.g. Phase 2 -> Phase 3) MUST NOT crash with UNIQUE constraint
        rep_repeat = materialize_dependency_jars(
            store,
            "run_001",
            run_dir,
            src_root,
            cfg,
            [DependencyJarRequest(group_id="org.acme", artifact_id="unreachable-private", version="9.9.9")],
            mode_override="disabled",
        )
        assert not rep_repeat.materialized
        assert ("org.acme", "unreachable-private") in rep_repeat.failed_coords

        # 4) skip_coords skips coords that already failed earlier in the same recon run
        rep_skipped = materialize_dependency_jars(
            store,
            "run_001",
            run_dir,
            src_root,
            cfg,
            [DependencyJarRequest(group_id="org.acme", artifact_id="unreachable-private", version="9.9.9")],
            mode_override="disabled",
            skip_coords=rep_repeat.failed_coords,
        )
        assert not rep_skipped.failed and not rep_skipped.gaps_created

        # 5) Maven error extractor strips `-e/-X/[Help 1]` boilerplate and preserves real root cause
        sample_mvn_out = """\
[INFO] Scanning for projects...
[ERROR] Failed to execute goal org.apache.maven.plugins:maven-dependency-plugin:3.7.0:get (default-cli) on project standalone-pom: Couldn't download artifact: org.jeecgframework.jimureport:jimureport-nosql-starter3:jar:2.5.0 was not found in https://maven.jeecg.org/nexus/content/repositories/jeecg
[ERROR]
[ERROR] To see the full stack trace of the errors, re-run Maven with the -e switch.
[ERROR] Re-run Maven using the -X switch to enable full debug logging.
[ERROR]
[ERROR] For more information about the errors and possible solutions, please read the following articles:
[ERROR] [Help 1] http://cwiki.apache.org/confluence/display/MAVEN/MojoExecutionException
"""
        extracted = _extract_mvn_error(sample_mvn_out, "")
        assert "jimureport-nosql-starter3:jar:2.5.0 was not found" in extracted
        assert "re-run Maven with the -e" not in extracted
    finally:
        store.close()


# ---------------------------------------------------------------- 9. Source mode `corvus init --artifact` & thin-repo tip

def test_init_source_mode_with_artifact_decompiles_and_indexes(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("CORVUS_VINEFLOWER_JAR", raising=False)
    monkeypatch.delenv("CORVUS_CFR_JAR", raising=False)

    jdk_home = _make_fake_jdk(tmp_path)
    vf_jar = _make_engine_jar(tmp_path / "tools" / "vineflower-1.10.1.jar")
    repo = tmp_path / "thin-repo"
    _write_files(repo, {
        "pom.xml": """\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>org.acme.bi</groupId>
      <artifactId>chat2bi-starter</artifactId>
      <version>1.2.0</version>
    </dependency>
  </dependencies>
</project>
""",
        "src/main/java/org/acme/App.java": "package org.acme; public class App {}\n",
    })

    # 1) Without --artifact: thin-repo yellow tip printed
    ws_tip = tmp_path / "ws-tip"
    res_tip = runner.invoke(
        app,
        ["init", str(repo), "--skills", "cmd-injection", "-w", str(ws_tip)],
    )
    assert res_tip.exit_code == 0, res_tip.output
    assert "thin wrapper repo detected" in res_tip.output and "chat2bi-starter" in res_tip.output

    # 2) With --artifact + --decompiler: JAR is decompiled into decompiled/ and unified-indexed!
    dep_jar = tmp_path / "chat2bi-starter-1.2.0.jar"
    dep_jar.write_bytes(_zip_bytes({
        "org/acme/bi/ExecController.class": _fake_class("""\
package org.acme.bi;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
@RestController
public class ExecController {
    @GetMapping("/bi/run")
    public String run(@RequestParam String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
        return "ok";
    }
}
"""),
    }))
    ws_art = tmp_path / "ws-art"
    res_art = runner.invoke(
        app,
        [
            "init", str(repo),
            "--artifact", str(dep_jar),
            "--decompiler", str(vf_jar),
            "--jdk", str(jdk_home),
            "--skills", "cmd-injection",
            "-w", str(ws_art),
        ],
    )
    assert res_art.exit_code == 0, res_art.output
    assert "1 class file(s) decompiled" in res_art.output
    assert "1 retained" in res_art.output

    run_dir = ws_art / (ws_art / "current").read_text(encoding="utf-8").strip()
    with BlackboardStore(run_dir / "run.db") as store:
        assert any("ExecController#run" in e.symbol_id for e in q_entries(store))
        assert any(f.origin == "decompiled" and f.path.endswith("ExecController.java") for f in store.list_files())

    # 3) CLI `corvus recon --maven-mode invalid` fails cleanly; `--no-fetch-deps` runs cleanly
    res_bad = runner.invoke(app, ["recon", "--maven-mode", "bogus", "-w", str(ws_art)])
    assert res_bad.exit_code != 0 and "invalid --maven-mode" in res_bad.output
    res_ok = runner.invoke(app, ["recon", "--no-fetch-deps", "--no-audit", "-w", str(ws_art)])
    assert res_ok.exit_code == 0, res_ok.output


# ---------------------------------------------------------------- 10. Auto-decompiler JDK matching & SHA-256

def _make_versioned_fake_jdk(tmp_path: Path, name: str, java_ver: str) -> Path:
    jdk_home = tmp_path / name
    bin_dir = jdk_home / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = FAKE_DECOMPILER_JAVA.replace("__PYTHON__", sys.executable).replace(
        'openjdk version "17.0.11"',
        f'openjdk version "{java_ver}"',
    )
    java = bin_dir / "java"
    java.write_text(script, encoding="utf-8")
    java.chmod(0o755)
    javap = bin_dir / "javap"
    javap.write_text("#!/bin/sh\necho 'javap'\n", encoding="utf-8")
    javap.chmod(0o755)
    return jdk_home


def test_auto_decompiler_jdk_selection_and_sha256_verification(tmp_path: Path, monkeypatch):
    import hashlib
    from corvus.config import parse_java_major_version
    from corvus.tools import decompiler as dec_mod

    assert parse_java_major_version("1.8.0_472") == 8
    assert parse_java_major_version("17.0.11") == 17
    assert parse_java_major_version("21.0.2") == 21

    monkeypatch.delenv("CORVUS_VINEFLOWER_JAR", raising=False)
    monkeypatch.delenv("CORVUS_CFR_JAR", raising=False)

    tools_dir = tmp_path / "corvus-tools"
    monkeypatch.setenv("CORVUS_TOOLS_DIR", str(tools_dir))

    vf_bytes = _zip_bytes({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nName: vineflower\n"})
    cfr_bytes = _zip_bytes({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nName: cfr\n"})
    vf_sha = hashlib.sha256(vf_bytes).hexdigest()
    cfr_sha = hashlib.sha256(cfr_bytes).hexdigest()

    fake_specs = {
        "vineflower": {
            **dec_mod.DECOMPILER_SPECS["vineflower"],
            "sha256": vf_sha,
            "urls": ("https://mock.local/vineflower-1.10.1.jar",),
        },
        "cfr": {
            **dec_mod.DECOMPILER_SPECS["cfr"],
            "sha256": cfr_sha,
            "urls": ("https://mock.local/cfr-0.152.jar",),
        },
    }
    monkeypatch.setattr(dec_mod, "DECOMPILER_SPECS", fake_specs)

    # 1) SHA-256 mismatch MUST be rejected
    class _BadResp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return b"tampered-bytes"

    monkeypatch.setattr(dec_mod.urllib.request, "urlopen", lambda req, timeout=60: _BadResp())
    jdk8 = _make_versioned_fake_jdk(tmp_path, "jdk8", "1.8.0_472")
    monkeypatch.setattr(dec_mod, "find_jdk_min_major", lambda min_major=17: None)

    cfg_bad = CorvusConfig(maven=MavenConfig(local_repo=str(tmp_path / "m2"), gradle_cache=str(tmp_path / "gr")))
    cfg_bad.jdk.home = str(jdk8)
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        dec_mod.ensure_decompiler_ready(cfg_bad, allow_download=True)

    # 2) Valid mocked downloads: JDK 8 (no local JDK 17+) auto-selects CFR 0.152
    downloads: list[str] = []

    class _GoodResp:
        def __init__(self, data: bytes):
            self._data = data
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return self._data

    def _fake_urlopen(req, timeout=60):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        downloads.append(url)
        if "cfr" in url:
            return _GoodResp(cfr_bytes)
        return _GoodResp(vf_bytes)

    monkeypatch.setattr(dec_mod.urllib.request, "urlopen", _fake_urlopen)

    cfg8 = CorvusConfig(maven=MavenConfig(local_repo=str(tmp_path / "m2"), gradle_cache=str(tmp_path / "gr")))
    cfg8.jdk.home = str(jdk8)
    ad8, note8 = dec_mod.ensure_decompiler_ready(cfg8, allow_download=True)
    assert ad8._default_engine() == "cfr"
    assert note8 is not None and "cfr" in note8 and "auto_download" in note8
    assert (tools_dir / "cfr-0.152.jar").is_file()
    assert cfg8.tools["decompiler"]["cfr_jar"] == str((tools_dir / "cfr-0.152.jar").resolve())

    # 3) On a fresh cache with JDK 17, auto-selects Vineflower 1.10.1
    tools_dir_17 = tmp_path / "corvus-tools-17"
    monkeypatch.setenv("CORVUS_TOOLS_DIR", str(tools_dir_17))
    jdk17 = _make_versioned_fake_jdk(tmp_path, "jdk17", "17.0.11")
    cfg17 = CorvusConfig(maven=MavenConfig(local_repo=str(tmp_path / "m2"), gradle_cache=str(tmp_path / "gr")))
    cfg17.jdk.home = str(jdk17)
    ad17, note17 = dec_mod.ensure_decompiler_ready(cfg17, allow_download=True)
    assert ad17._default_engine() == "vineflower"
    assert note17 is not None and "vineflower" in note17
    assert (tools_dir_17 / "vineflower-1.10.1.jar").is_file()

    # 4) Second call hits tools_cache with ZERO extra HTTP downloads
    dl_before = len(downloads)
    cfg17_again = CorvusConfig(maven=MavenConfig(local_repo=str(tmp_path / "m2"), gradle_cache=str(tmp_path / "gr")))
    cfg17_again.jdk.home = str(jdk17)
    ad17_cached, _ = dec_mod.ensure_decompiler_ready(cfg17_again, allow_download=True)
    assert ad17_cached._default_engine() == "vineflower"
    assert len(downloads) == dl_before

    # 5) Default JDK 8 (not pinned) + local JDK 17 discoverable -> auto-picks Vineflower + pairs local JDK 17!
    tools_dir_pair = tmp_path / "corvus-tools-pair"
    monkeypatch.setenv("CORVUS_TOOLS_DIR", str(tools_dir_pair))
    monkeypatch.setattr(dec_mod, "find_jdk_min_major", lambda min_major=17: (jdk17, 17))
    monkeypatch.setattr(dec_mod, "detect_jdk_version", lambda *a, **kw: "1.8.0_472")
    cfg_pair = CorvusConfig(maven=MavenConfig(local_repo=str(tmp_path / "m2"), gradle_cache=str(tmp_path / "gr")))
    ad_pair, note_pair = dec_mod.ensure_decompiler_ready(cfg_pair, allow_download=True)
    assert ad_pair._default_engine() == "vineflower"
    assert cfg_pair.tools["decompiler"]["jdk"] == str(jdk17)
    assert note_pair is not None and "vineflower" in note_pair


# ---------------------------------------------------------------- 11. -sources.jar preferred over decompiler

def test_sources_jar_preferred_over_decompiler(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("CORVUS_VINEFLOWER_JAR", raising=False)
    monkeypatch.delenv("CORVUS_CFR_JAR", raising=False)
    monkeypatch.setenv("CORVUS_TOOLS_DIR", str(tmp_path / "empty-tools"))

    m2_repo = tmp_path / "m2"
    jar_dir = m2_repo / "org" / "acme" / "oss" / "oss-web-starter" / "1.0.0"
    jar_dir.mkdir(parents=True)

    # Binary JAR has `.class` + resource, while `-sources.jar` has real `.java` source!
    (jar_dir / "oss-web-starter-1.0.0.jar").write_bytes(_zip_bytes({
        "org/acme/oss/ReportController.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x3d",
        "application-oss.yml": "oss:\n  enabled: true\n",
    }))
    (jar_dir / "oss-web-starter-1.0.0-sources.jar").write_bytes(_zip_bytes({
        "org/acme/oss/ReportController.java": """\
package org.acme.oss;

import java.sql.Connection;
import java.sql.Statement;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ReportController {
    private Connection conn;

    @GetMapping("/oss/query")
    public String query(@RequestParam String q) throws Exception {
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM items WHERE name = '" + q + "'");
        return "ok";
    }
}
""",
    }))
    (jar_dir / "oss-web-starter-1.0.0.pom").write_text(
        "<project><groupId>org.acme.oss</groupId><artifactId>oss-web-starter</artifactId><version>1.0.0</version></project>",
        encoding="utf-8",
    )

    # NO decompiler configured and mode=local_only -> MUST succeed purely from `-sources.jar`!
    store, run_dir, src_root, cfg, skills = _setup_run(
        tmp_path,
        {
            "pom.xml": """\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>org.acme.oss</groupId>
      <artifactId>oss-web-starter</artifactId>
      <version>1.0.0</version>
    </dependency>
  </dependencies>
</project>
""",
            "src/main/java/org/acme/App.java": "package org.acme; public class App {}\n",
        },
        ["sql-injection"],
        maven_cfg=MavenConfig(local_repo=str(m2_repo), gradle_cache=str(tmp_path / "empty-gr"), mode="local_only"),
    )
    try:
        mock = MockAgentAdapter()
        mock.add("recon", {
            "conventions": [],
            "active_references": {},
            "discovery_rules": {},
            "extra_targets": [],
            "missing_dependency_jars": [
                {"group_id": "org.acme.oss", "artifact_id": "oss-web-starter", "version": "1.0.0", "reason": "oss starter"}
            ],
            "evidence": [],
        })
        broker = ToolBroker(RunContext(store, "run_001", src_root, run_dir), adapters=default_adapters(cfg, store=store))
        sched = BlackboardScheduler(store, run_dir, cfg, skills, {"default": mock}, broker, run_id="run_001")
        sched.run_recon(audit_coverage=False)

        assert sched.last_recon_summary is not None
        assert not sched.last_recon_summary.dependency_gaps
        assert sched.last_recon_summary.materialized_jar_details[0]["source"] == "m2_sources"
        assert any("ReportController#query" in e.symbol_id for e in q_entries(store))
        retained = [u for u in store.list_units(skill_id="sql-injection") if u.applicable and u.status != UnitStatus.not_applicable]
        assert len(retained) >= 1
    finally:
        store.close()


# ---------------------------------------------------------------- 12. Zero-flag `corvus init` auto-provisioning

def test_init_auto_provisions_decompiler_without_flags(tmp_path: Path, monkeypatch):
    import hashlib
    from corvus.tools import decompiler as dec_mod

    monkeypatch.delenv("CORVUS_VINEFLOWER_JAR", raising=False)
    monkeypatch.delenv("CORVUS_CFR_JAR", raising=False)
    tools_dir = tmp_path / "auto-tools"
    monkeypatch.setenv("CORVUS_TOOLS_DIR", str(tools_dir))

    jdk17 = _make_versioned_fake_jdk(tmp_path, "jdk17", "17.0.11")
    vf_bytes = _zip_bytes({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"})
    fake_specs = {
        **dec_mod.DECOMPILER_SPECS,
        "vineflower": {
            **dec_mod.DECOMPILER_SPECS["vineflower"],
            "sha256": hashlib.sha256(vf_bytes).hexdigest(),
            "urls": ("https://mock.local/vineflower-1.10.1.jar",),
        },
    }
    monkeypatch.setattr(dec_mod, "DECOMPILER_SPECS", fake_specs)

    class _Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return vf_bytes

    monkeypatch.setattr(dec_mod.urllib.request, "urlopen", lambda req, timeout=60: _Resp())

    # Thin wrapper repo initialized with ZERO `--decompiler` flag -> auto-provisions & saves to corvus.yaml!
    repo = tmp_path / "thin-auto"
    _write_files(repo, {
        "pom.xml": """\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>org.acme.bi</groupId>
      <artifactId>chat2bi-starter</artifactId>
      <version>1.2.0</version>
    </dependency>
  </dependencies>
</project>
""",
        "src/main/java/org/acme/App.java": "package org.acme; public class App {}\n",
    })
    ws = tmp_path / "ws-auto"
    res = runner.invoke(
        app,
        ["init", str(repo), "--jdk", str(jdk17), "--skills", "sql-injection", "-w", str(ws)],
    )
    assert res.exit_code == 0, res.output
    assert "auto-provisioned vineflower" in res.output
    run_dir = ws / (ws / "current").read_text(encoding="utf-8").strip()
    saved_cfg = load_config(run_dir / "corvus.yaml")
    assert saved_cfg.tools["decompiler"]["vineflower_jar"] == str((tools_dir / "vineflower-1.10.1.jar").resolve())

