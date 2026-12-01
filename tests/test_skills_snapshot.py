import hashlib
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from corvus.skills import discover_skills, parse_skill_file, render_skill_lock
from corvus.snapshot import freeze_skills_snapshot, freeze_source_snapshot, path_matches

ROOT = Path(__file__).resolve().parents[1]
BUILTIN = ROOT / "skills"
SAMPLE = ROOT / "examples" / "sample"

EXPECTED = {
    "tenant-idor": ("entry", ["resolve_sink", "tenant_in_query", "global_filter", "caller_restriction"],
                    ["references/mybatis-plus-tenant.md"]),
    "cmd-injection": ("sink", ["locate_exec_sink", "trace_taint_source", "check_sanitization", "caller_exposure"],
                      []),
    "deserialization": ("sink", ["locate_deser_sink", "trace_payload_source", "check_type_whitelist",
                                 "verify_dep_and_gadget"],
                        ["references/fastjson-autotype.md", "references/jdk-readobject.md"]),
    "sql-injection": ("sink", ["locate_sql_sink", "trace_taint_source", "check_parameterization_or_whitelist",
                               "caller_exposure"],
                      ["references/mybatis-sqli.md"]),
    "path-traversal-file": ("sink", ["locate_file_sink", "trace_path_source", "check_path_confinement",
                                     "assess_impact_and_exposure"],
                            []),
    "ssrf": ("sink", ["locate_http_sink", "trace_url_source", "check_ssrf_controls", "response_exposure"],
             []),
    "expression-injection": ("sink", ["locate_eval_sink", "trace_expr_source", "check_sandbox_context",
                                      "caller_exposure"],
                             []),
    "xxe": ("sink", ["locate_xml_parser", "trace_xml_source", "check_xxe_features", "assess_exfil_and_exposure"],
            ["references/java-xml-parsers.md"]),
    "jndi-jdbc-injection": ("sink", ["locate_jndi_or_jdbc_sink", "trace_uri_source",
                                     "check_protocol_and_param_filter", "verify_driver_and_jdk_surface"],
                            ["references/jdbc-rce-drivers.md"]),
    "auth-bypass-bfla": ("entry", ["classify_endpoint_sensitivity", "check_global_auth_enforcement",
                                   "check_function_level_authz", "assess_bypass_impact"],
                         ["references/spring-shiro-jwt-bypass.md"]),
    "spring-config-exposure": ("config", ["locate_exposed_config", "verify_auth_protection",
                                          "check_dangerous_combinations"],
                               []),
    "xss-open-redirect": ("sink", ["locate_response_sink", "trace_untrusted_input",
                                   "check_encoding_or_host_validation", "assess_browser_impact"],
                          []),
    "crypto-secrets": ("sink", ["locate_crypto_or_secret_sink", "verify_secret_or_algorithm_strength",
                                "assess_security_impact"],
                       []),
    "ldap-xpath-nosql-injection": ("sink", ["locate_query_sink", "trace_input_source",
                                            "check_escaping_or_parameterization", "assess_impact_and_exposure"],
                                   []),
    "dependency-cve-reachability": ("config", ["verify_component_version", "check_vulnerable_feature_usage",
                                               "assess_reachability_and_mitigation"],
                                    ["references/high-risk-java-cves.md"]),
}


def is_readonly(path: Path) -> bool:
    return not (path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


@pytest.mark.parametrize("skill_id", sorted(EXPECTED))
def test_builtin_skills_parse_completely(skill_id):
    mode, steps, refs = EXPECTED[skill_id]
    path = BUILTIN / skill_id / "SKILL.md"
    spec = parse_skill_file(path)

    assert spec.id == skill_id and spec.unit_mode == mode
    assert spec.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert spec.raw_markdown == path.read_text(encoding="utf-8")
    assert [s.id for s in spec.required_steps] == steps
    assert all(s.title and s.ask and s.accepts for s in spec.required_steps)
    assert len(spec.graph_columns) == 4 and all(c.title and c.sub for c in spec.graph_columns)
    assert spec.confirm_when and spec.dismiss_when and spec.summary_schema
    assert spec.incremental_global_sensitive
    assert spec.cost_defaults["analyze"]["p90"] >= spec.cost_defaults["analyze"]["p50"] > 0
    assert spec.prefilter.mode in {"forward_reachability", "entry_exposure", "backward_slicing", "global_config"}
    if mode == "sink":
        assert spec.prefilter.sink_patterns
    # role sections: all five present, split on the right heading, no leakage across sections
    assert set(spec.sections) == {"recon", "analyze", "summarize", "challenge", "verify"}
    assert all(spec.sections.values())
    for step_id in steps:
        assert spec.sections["analyze"].count(f"`{step_id}`") >= 1
    assert "##" not in spec.sections["recon"] and "对抗" not in spec.sections["analyze"]
    assert sorted(spec.references) == refs
    for rel, ref in spec.references.items():
        data = (BUILTIN / skill_id / rel).read_bytes()
        assert ref.sha256 == hashlib.sha256(data).hexdigest() and ref.title and ref.content


def test_tenant_idor_frontmatter_details():
    spec = parse_skill_file(BUILTIN / "tenant-idor" / "SKILL.md")
    assert spec.requires_conventions == ["tenant.identity_source", "tenant.column"]
    assert spec.prefilter.model_extra["closure_depth"] == 12
    assert "GetMapping" in spec.prefilter.entry_annotations
    step = {s.id: s for s in spec.required_steps}["global_filter"]
    assert "negative_index_proof" in step.accepts
    assert spec.summary_schema["tenant_value_source"].startswith("enum[")
    assert spec.max_followup_depth == 2


def write_skill(dir_: Path, skill_id: str, version: str, body: str = "") -> Path:
    path = dir_ / skill_id / "SKILL.md"
    path.parent.mkdir(parents=True)
    path.write_text(
        f"---\nid: {skill_id}\nversion: {version}\ntitle: T\nunit_mode: config\n"
        "required_steps:\n  - {id: s1, title: S1, accepts: [config]}\n---\n" + body,
        encoding="utf-8")
    return path


def test_section_split_cn_en_and_invalid_skills(tmp_path):
    body = ("# Title\n\n## Recon guide (recon)\nR1\n### sub\nR2\n\n## 必答（Analyze）\nA1\n"
            "## Unrelated\nX\n## 动态验证方案 (Verify)\nV1\n")
    spec = parse_skill_file(write_skill(tmp_path, "x", "1.0.0", body))
    assert spec.sections["recon"] == "R1\n### sub\nR2"
    assert spec.sections["analyze"] == "A1"
    assert spec.sections["verify"] == "V1"
    assert spec.sections["summarize"] == "" and spec.sections["challenge"] == ""
    assert spec.references == {}

    bad = tmp_path / "bad" / "SKILL.md"
    bad.parent.mkdir()
    bad.write_text("no frontmatter\n", encoding="utf-8")
    with pytest.raises(ValueError, match="frontmatter"):
        parse_skill_file(bad)
    bad.write_text("---\nid: b\nversion: 1\ntitle: t\nunit_mode: sideways\nrequired_steps: []\n---\n")
    with pytest.raises(ValueError):
        parse_skill_file(bad)
    bad.write_text("---\nid: b\nversion: '1'\ntitle: t\nunit_mode: sink\nrequired_steps:\n"
                   "  - {id: a, title: A}\n  - {id: a, title: B}\n---\n")
    with pytest.raises(ValueError, match="unique"):
        parse_skill_file(bad)


def test_discover_override_version_match_and_lock(tmp_path):
    custom = tmp_path / "custom"
    write_skill(custom, "cmd-injection", "9.0.0")
    write_skill(custom, "my-check", "0.1.0")

    all_skills = discover_skills(BUILTIN, custom)
    assert set(all_skills) == set(EXPECTED) | {"my-check"}
    assert all_skills["cmd-injection"].version == "9.0.0"           # custom overrides builtin
    assert all_skills["tenant-idor"].version == "1.2.0"

    picked = discover_skills(BUILTIN, None, enabled=["tenant-idor@1.2.0", "deserialization"])
    assert list(picked) == ["tenant-idor", "deserialization"]
    with pytest.raises(ValueError, match="version"):
        discover_skills(BUILTIN, enabled=["tenant-idor@2.0.0"])
    with pytest.raises(KeyError):
        discover_skills(BUILTIN, enabled=["xss"])

    lock = render_skill_lock(list(picked.values()))
    assert list(lock) == ["deserialization", "tenant-idor"]
    assert lock["tenant-idor"]["version"] == "1.2.0"
    assert lock["tenant-idor"]["sha256"] == picked["tenant-idor"].sha256
    assert set(lock["deserialization"]["references"]) == {"references/fastjson-autotype.md",
                                                          "references/jdk-readobject.md"}


def test_glob_matching():
    from corvus.config import SourceConfig

    assert path_matches("src/main/java/A.java", ["src/main/**"])
    assert path_matches("application.yml", ["**/application*.yml"])
    assert path_matches("a/b/application-dev.yml", ["**/application*.yml"])
    assert path_matches("pom.xml", ["pom.xml"]) and not path_matches("sub/pom.xml", ["pom.xml"])
    assert not path_matches("src/test/A.java", ["src/main/**"])

    # Default multi-module Maven/Gradle scope matches root + nested modules while excluding nested tests
    scope = SourceConfig().scope
    for rel in ("pom.xml", "core/pom.xml", "src/main/java/A.java", "core/src/main/java/B.java", "app/build.gradle.kts"):
        assert path_matches(rel, scope["include"]) and not path_matches(rel, scope["exclude"])
    for rel in ("src/test/java/T.java", "core/src/test/java/T.java", "core/target/generated/X.java"):
        assert path_matches(rel, scope["exclude"])


def test_copy_snapshot_readonly_deterministic_and_filtered(tmp_path):
    include = ["src/main/**", "pom.xml"]
    exclude = ["**/.DS_Store"]
    m1, files = freeze_source_snapshot(SAMPLE, tmp_path / "run1" / "src", include=include, exclude=exclude)
    m2, files2 = freeze_source_snapshot(SAMPLE, tmp_path / "run2" / "src", include=include, exclude=exclude)
    assert m1 == m2 and files == files2 and len(m1) == 64

    paths = {f.path for f in files}
    assert "pom.xml" in paths and "src/main/java/demo/ops/ShellRunner.java" in paths
    assert "src/main/resources/demo/cards/CardMapper.xml" in paths
    assert "review-scope.md" not in paths and not any("skills/" in p or ".DS_Store" in p for p in paths)
    for f in files:
        snap = tmp_path / "run1" / "src" / f.path
        assert is_readonly(snap)
        assert f.blob_oid_or_sha256 == hashlib.sha256((SAMPLE / f.path).read_bytes()).hexdigest()
    with pytest.raises(PermissionError):
        (tmp_path / "run1" / "src" / "pom.xml").write_text("tampered")
    with pytest.raises(FileExistsError):                      # snapshots are never re-frozen in place
        freeze_source_snapshot(SAMPLE, tmp_path / "run1" / "src")

    # content change -> different manifest
    repo = tmp_path / "repo"
    shutil.copytree(SAMPLE / "src", repo / "src")
    (repo / "src" / "main" / "java" / "demo" / "ops" / "ShellRunner.java").write_text("// changed\n")
    m3, _ = freeze_source_snapshot(repo, tmp_path / "run3" / "src", include=include, exclude=exclude)
    assert m3 != m1


def test_copy_snapshot_skips_symlinks(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.java").write_text("class A {}\n")
    secret = tmp_path / "secret.txt"
    secret.write_text("outside")
    (repo / "src" / "leak.txt").symlink_to(secret)
    (repo / "linked_dir").symlink_to(tmp_path, target_is_directory=True)
    _, files = freeze_source_snapshot(repo, tmp_path / "snap")
    assert [f.path for f in files] == ["src/A.java"]


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


def test_git_snapshot_ignores_dirty_worktree(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "t@example.com")
    git(repo, "config", "user.name", "t")
    (repo / "src").mkdir()
    (repo / "src" / "A.java").write_text("class A { int v = 1; }\n")
    (repo / "pom.xml").write_text("<project/>\n")
    (repo / "pom-link.xml").symlink_to("pom.xml")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "c1")
    first = git(repo, "rev-parse", "HEAD").strip()
    (repo / "src" / "A.java").write_text("class A { int v = 2; }\n")
    git(repo, "commit", "-qam", "c2")
    # dirty, uncommitted changes must not leak into the snapshot
    (repo / "src" / "A.java").write_text("class A { int v = 3; }\n")
    (repo / "src" / "Untracked.java").write_text("class U {}\n")

    _, head_files = freeze_source_snapshot(repo, tmp_path / "head")
    assert [f.path for f in head_files] == ["pom.xml", "src/A.java"]           # symlink skipped
    assert (tmp_path / "head" / "src" / "A.java").read_text() == "class A { int v = 2; }\n"
    assert is_readonly(tmp_path / "head" / "src" / "A.java")

    m_old, _ = freeze_source_snapshot(repo, tmp_path / "old", commit=first, include=["src/**"])
    assert (tmp_path / "old" / "src" / "A.java").read_text() == "class A { int v = 1; }\n"
    assert not (tmp_path / "old" / "pom.xml").exists()
    m_old2, _ = freeze_source_snapshot(repo, tmp_path / "old2", commit=first, include=["src/**"])
    assert m_old == m_old2


def test_freeze_skills_snapshot(tmp_path):
    skills = discover_skills(BUILTIN, enabled=["tenant-idor", "deserialization"])
    lock = freeze_skills_snapshot(list(skills.values()), tmp_path / "skills")
    for skill_id, spec in skills.items():
        assert lock[skill_id]["sha256"] == spec.sha256
        snap_md = tmp_path / "skills" / skill_id / "SKILL.md"
        assert snap_md.read_bytes() == (BUILTIN / skill_id / "SKILL.md").read_bytes()
        assert is_readonly(snap_md)
        assert lock[skill_id]["skill_path"] == str(snap_md.resolve())
        for rel in spec.references:
            assert is_readonly(tmp_path / "skills" / skill_id / rel)
    assert not (tmp_path / "skills" / "cmd-injection").exists()
    with pytest.raises(FileExistsError):
        freeze_skills_snapshot(list(skills.values()), tmp_path / "skills")
