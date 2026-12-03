"""Safe Maven/Gradle dependency JAR resolution, freezing, and decompilation for thin/starter repos.

Security invariants:
- NEVER execute target `pom.xml`, `build.gradle`, `build.gradle.kts`, or target bytecode.
- Extract coordinates and repository URLs strictly via static XML/regex/TOML parsing.
- Prefer read-only local cache lookup (`~/.m2/repository` and `~/.gradle/caches/modules-2/files-2.1`).
- When downloading missing artifacts (`maven.mode == 'download'`), invoke `mvn dependency:get`
  with `-Dtransitive=false` inside an EMPTY temp directory so zero target POM plugins ever run.
- Record explicit `missing_artifact` Gaps whenever a requested business dependency cannot be
  fetched or decompiled so blind spots are never silently hidden.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tempfile
from typing import Any
import urllib.error
import urllib.request
import zipfile

from lxml import etree
from pydantic import BaseModel, ConfigDict, Field

from . import __version__
from .artifacts import (
    MAX_RESOURCE_BYTES,
    _RESOURCE_EXTENSIONS,
    _class_path,
    _class_roots,
    frozen_artifact_path,
    register_artifact,
    sha256_file,
)
from .config import CorvusConfig, ResolvedMaven, jdk_env, resolve_jdk, resolve_maven
from .indexer.mybatis_index import xml_parser
from .indexer.query import q_deps
from .models import Artifact, GapRecord, SnapshotFile
from .store import BlackboardStore
from .tools.decompiler import DECOMPILED_DIR, DecompilerAdapter, ensure_decompiler_ready

MATERIALIZED_DEPS_FILENAME = "materialized_deps.json"

_COORD_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_REPO_ID_RE = re.compile(r"[^A-Za-z0-9._-]")
_SAFE_REPO_URL_RE = re.compile(r"^https?://[^\s,;\"'`$|<>\\]+$", re.I)

# Gradle `maven { url = uri("https://...") }`, `maven { url "https://..." }`, `maven("https://...")`
_GRADLE_MAVEN_URL_RE = re.compile(
    r"""(?:url\s*(?:=|\s)\s*(?:uri\s*\(\s*)?|maven\s*\(\s*)(?P<q>['"])(?P<url>https?://[^'"\s]+)(?P=q)""",
    re.I,
)

_PROPERTY_REF = re.compile(r"\$\{([^}]+)\}")

# Well-known generic infrastructure/runtime frameworks that should never be auto-decompiled
# during recon (prevents index explosion while keeping all custom/business/internal starters).
_GENERIC_FRAMEWORK_GROUP_PREFIXES = (
    "org.springframework",
    "com.fasterxml.jackson",
    "org.slf4j",
    "ch.qos.logback",
    "org.apache.logging",
    "org.apache.tomcat",
    "io.netty",
    "io.undertow",
    "org.eclipse.jetty",
    "junit",
    "org.junit",
    "org.mockito",
    "org.hamcrest",
    "org.assertj",
    "org.projectlombok",
    "com.google.guava",
    "jakarta.servlet",
    "jakarta.validation",
    "jakarta.annotation",
    "jakarta.xml",
    "javax.servlet",
    "javax.validation",
    "javax.annotation",
    "org.jetbrains.kotlin",
    "org.scala-lang",
    "io.micrometer",
    "org.yaml",
    "org.antlr",
    "org.ow2.asm",
    "net.bytebuddy",
    "org.javassist",
    "org.apache.httpcomponents",
    "org.apache.maven",
    "org.glassfish",
    "com.sun.xml",
    "com.zaxxer",
    "com.h2database",
    "com.mysql",
    "mysql",
    "org.postgresql",
    "org.mariadb",
    "org.xerial",
)


class DependencyJarRequest(BaseModel):
    """Structured request emitted by Recon / Recon Audit for a missing closed-source business JAR."""

    model_config = ConfigDict(extra="forbid", use_enum_values=True)

    group_id: str
    artifact_id: str
    version: str = ""
    reason: str = ""

    @property
    def coord(self) -> str:
        return f"{self.group_id}:{self.artifact_id}:{self.version}" if self.version else f"{self.group_id}:{self.artifact_id}"


@dataclass
class MaterializedJarInfo:
    group_id: str
    artifact_id: str
    version: str
    source: str                 # "m2_cache" | "gradle_cache" | "mvn_download" | "manual_artifact"
    artifact_id_db: str
    artifact_sha256: str
    decompiled_root: str        # relative to run_dir, e.g. decompiled/vineflower/<sha>
    total_outer_classes: int = 0
    decompiled_java_files: int = 0
    resource_files: int = 0
    failed_classes: list[str] = field(default_factory=list)
    transitive_deps: list[dict[str, str]] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "artifact_id": self.artifact_id,
            "version": self.version,
            "source": self.source,
            "artifact_id_db": self.artifact_id_db,
            "artifact_sha256": self.artifact_sha256,
            "decompiled_root": self.decompiled_root,
            "total_outer_classes": self.total_outer_classes,
            "decompiled_java_files": self.decompiled_java_files,
            "resource_files": self.resource_files,
            "failed_classes": list(self.failed_classes),
            "transitive_deps": list(self.transitive_deps),
            "reason": self.reason,
        }


@dataclass
class MaterializeReport:
    materialized: list[MaterializedJarInfo] = field(default_factory=list)
    rejected: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    failed_coords: set[tuple[str, str]] = field(default_factory=set)
    gaps_created: list[str] = field(default_factory=list)


def is_generic_framework_group(group_id: str) -> bool:
    g = group_id.strip().lower()
    return any(g == prefix or g.startswith(f"{prefix}.") for prefix in _GENERIC_FRAMEWORK_GROUP_PREFIXES)


def _make_readonly(path: Path) -> None:
    mode = path.stat().st_mode
    path.chmod(mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def _write_readonly_file(target: Path, data: bytes) -> bool:
    """Atomically persist `data` as read-only; returns True if newly written."""
    if target.exists():
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    staged = target.with_name(target.name + ".part")
    staged.write_bytes(data)
    os.replace(staged, target)
    _make_readonly(target)
    return True


def _short_hash(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]


# ---------------------------------------------------------------- static POM / Gradle metadata

def parse_pom_dependencies(pom_bytes: bytes) -> list[dict[str, str]]:
    """Safely parse non-test `<dependencies>` from a Maven POM XML using lxml (no network/DTD)."""
    try:
        root = etree.fromstring(pom_bytes, parser=xml_parser())
    except etree.XMLSyntaxError:
        return []
    if root is None:
        return []
    namespace = etree.QName(root).namespace
    ns = {"": namespace} if namespace else {}

    def value(node: etree._Element, key: str) -> str:
        return node.findtext(key, default="", namespaces=ns).strip()

    properties = {
        etree.QName(node).localname: (node.text or "").strip()
        for node in root.findall("properties/*", namespaces=ns)
        if isinstance(node.tag, str)
    }
    for key in ("groupId", "artifactId", "version"):
        coord = value(root, key) or value(root, f"parent/{key}")
        properties[f"project.{key}"] = properties[f"pom.{key}"] = coord
        parent = value(root, f"parent/{key}")
        properties[f"project.parent.{key}"] = properties[f"parent.{key}"] = parent

    def expand(text: str, seen: frozenset[str] = frozenset()) -> str:
        return _PROPERTY_REF.sub(
            lambda m: expand(properties[m[1]], seen | {m[1]})
            if m[1] in properties and m[1] not in seen else m[0],
            text,
        )

    managed: dict[tuple[str, str], str] = {}
    for node in root.findall("dependencyManagement/dependencies/dependency", namespaces=ns):
        g, a, v = (expand(value(node, k)) for k in ("groupId", "artifactId", "version"))
        if g and a and v:
            managed[(g, a)] = v

    out: list[dict[str, str]] = []
    seen_coords: set[tuple[str, str, str]] = set()
    for node in root.findall("dependencies/dependency", namespaces=ns):
        scope = expand(value(node, "scope")).lower()
        if scope == "test":
            continue
        g, a, v = (expand(value(node, k)) for k in ("groupId", "artifactId", "version"))
        if not g or not a:
            continue
        v = v or managed.get((g, a), "")
        key = (g, a, v)
        if key not in seen_coords:
            seen_coords.add(key)
            out.append({"group_id": g, "artifact_id": a, "version": v, "scope": scope or "compile"})
    return out


def extract_build_repositories(roots: Sequence[Path]) -> list[tuple[str, str]]:
    """Statically extract safe `http(s)://` Maven repository URLs from pom.xml and Gradle scripts."""
    repos: list[tuple[str, str]] = []
    seen_urls: set[str] = set()

    def _add(repo_id: str, url: str) -> None:
        clean_url = url.strip().rstrip("/")
        if not clean_url or not _SAFE_REPO_URL_RE.match(clean_url):
            return
        if clean_url in seen_urls:
            return
        seen_urls.add(clean_url)
        clean_id = _REPO_ID_RE.sub("-", repo_id.strip()) or f"repo-{len(repos) + 1}"
        repos.append((clean_id, clean_url))

    for root in roots:
        if not root or not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            if path.name == "pom.xml":
                try:
                    tree_root = etree.parse(str(path), parser=xml_parser()).getroot()
                except etree.XMLSyntaxError:
                    continue
                if tree_root is None:
                    continue
                ns_uri = etree.QName(tree_root).namespace
                ns = {"": ns_uri} if ns_uri else {}
                for node in (
                    tree_root.findall("repositories/repository", namespaces=ns)
                    + tree_root.findall("profiles/profile/repositories/repository", namespaces=ns)
                ):
                    rid = node.findtext("id", default="", namespaces=ns).strip()
                    rurl = node.findtext("url", default="", namespaces=ns).strip()
                    if rurl:
                        _add(rid or f"pom-{len(repos) + 1}", rurl)
            elif path.name in {"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"}:
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for m in _GRADLE_MAVEN_URL_RE.finditer(text):
                    _add(f"gradle-{len(repos) + 1}", m.group("url"))
                if re.search(r"\bgoogle\s*\(\s*\)", text):
                    _add("google", "https://dl.google.com/dl/android/maven2")
    return repos


# ---------------------------------------------------------------- manifest persistence

def load_materialized_deps(run_dir: Path) -> list[dict[str, Any]]:
    path = Path(run_dir) / MATERIALIZED_DEPS_FILENAME
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def save_materialized_deps(run_dir: Path, records: list[dict[str, Any]]) -> Path:
    path = Path(run_dir) / MATERIALIZED_DEPS_FILENAME
    path.write_text(json.dumps(records, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------- guardrails & validation

def validate_dependency_requests(
    requests: Sequence[DependencyJarRequest],
    store: BlackboardStore,
    *,
    already_materialized: Sequence[dict[str, Any]] = (),
    max_auto_jars: int = 5,
) -> tuple[list[DependencyJarRequest], list[str]]:
    """Validate Agent dependency JAR requests against indexed coordinates & anti-explosion caps."""
    indexed_by_ga: dict[tuple[str, str], list[str]] = {}
    for sym in q_deps(store):
        g = str(sym.details.get("group_id") or "").strip()
        a = str(sym.details.get("artifact_id") or "").strip()
        v = str(sym.details.get("version") or "").strip()
        if g and a:
            indexed_by_ga.setdefault((g, a), [])
            if v and v not in indexed_by_ga[(g, a)]:
                indexed_by_ga[(g, a)].append(v)

    done_keys = {
        (str(r.get("group_id", "")), str(r.get("artifact_id", "")), str(r.get("version", "")))
        for r in already_materialized
    }
    done_ga = {(g, a) for g, a, _ in done_keys}
    remaining_budget = max(0, max_auto_jars - len(already_materialized))

    valid: list[DependencyJarRequest] = []
    rejected: list[str] = []
    seen_batch: set[tuple[str, str]] = set()

    for req in requests:
        g = req.group_id.strip()
        a = req.artifact_id.strip()
        v = req.version.strip()

        if not g or not a or not _COORD_TOKEN_RE.match(g) or not _COORD_TOKEN_RE.match(a):
            rejected.append(f"invalid dependency coordinate '{g}:{a}:{v}'")
            continue
        if (g, a) in seen_batch:
            continue
        seen_batch.add((g, a))

        if (g, a) in done_ga:
            continue

        if is_generic_framework_group(g):
            rejected.append(f"generic framework group blocked: {g}:{a}")
            continue

        if (g, a) not in indexed_by_ga:
            rejected.append(f"coordinate {g}:{a} not declared in indexed pom.xml / Gradle / materialized POMs")
            continue

        indexed_versions = [ver for ver in indexed_by_ga[(g, a)] if ver and "${" not in ver and "$" not in ver]
        if not v or "${" in v or "$" in v:
            if indexed_versions:
                v = indexed_versions[0]
            else:
                rejected.append(f"coordinate {g}:{a} has no concrete resolved version")
                continue
        elif not _COORD_TOKEN_RE.match(v):
            rejected.append(f"invalid version token in {g}:{a}:{v}")
            continue

        if len(valid) >= remaining_budget:
            rejected.append(f"max_auto_jars cap ({max_auto_jars}) reached; skipped {g}:{a}:{v}")
            continue

        valid.append(DependencyJarRequest(group_id=g, artifact_id=a, version=v, reason=req.reason))

    return valid, rejected


# ---------------------------------------------------------------- 3-tier safe JAR resolution

def _find_in_m2(local_repo: Path, group_id: str, artifact_id: str, version: str) -> tuple[Path, Path | None] | None:
    try:
        base = local_repo.joinpath(*group_id.split(".")) / artifact_id / version
        jar = base / f"{artifact_id}-{version}.jar"
        if jar.is_file() and zipfile.is_zipfile(jar):
            pom = base / f"{artifact_id}-{version}.pom"
            return jar, (pom if pom.is_file() else None)
    except OSError:
        return None
    return None


def _find_in_gradle_cache(
    gradle_cache: Path, group_id: str, artifact_id: str, version: str,
) -> tuple[Path, Path | None] | None:
    try:
        base = gradle_cache / group_id / artifact_id / version
        if not base.is_dir():
            return None
        jar: Path | None = None
        pom: Path | None = None
        for cand in sorted(base.glob(f"*/{artifact_id}-{version}.jar")):
            if cand.is_file() and zipfile.is_zipfile(cand):
                jar = cand
                break
        if jar is None:
            return None
        for cand in sorted(base.glob(f"*/{artifact_id}-{version}.pom")):
            if cand.is_file():
                pom = cand
                break
        return jar, pom
    except OSError:
        return None


_MVN_BOILERPLATE_PREFIXES = (
    "[ERROR] To see the full stack trace",
    "[ERROR] Re-run Maven using",
    "[ERROR] For more information about the errors",
    "[ERROR] [Help ",
    "To see the full stack trace",
    "Re-run Maven using",
    "For more information about the errors",
    "[Help ",
)


def _extract_mvn_error(stdout: str, stderr: str) -> str:
    """Extract substantive Maven error lines while stripping the standard `-e/-X/[Help 1]` boilerplate footer."""
    raw_lines = [ln.strip() for ln in (stdout + "\n" + stderr).splitlines() if ln.strip()]
    substantive = [
        ln for ln in raw_lines
        if ln not in ("[ERROR]", "[WARNING]", "[INFO]")
        and not ln.startswith(_MVN_BOILERPLATE_PREFIXES)
        and not ln.startswith("-> [Help ")
    ]
    error_lines = [
        ln for ln in substantive
        if ln.startswith("[ERROR]") or "Could not " in ln or "Failed to " in ln or "Exception" in ln
    ]
    chosen = error_lines[-4:] if error_lines else substantive[-6:]
    return " | ".join(chosen)[:500] or "unknown Maven error"


def _fetch_via_isolated_mvn(
    resolved_maven: ResolvedMaven,
    java_home: Path | None,
    group_id: str,
    artifact_id: str,
    version: str,
    repositories: Sequence[tuple[str, str]],
    *,
    timeout_s: float = 180.0,
) -> tuple[Path, Path | None]:
    mvn_exec = resolved_maven.bin if Path(resolved_maven.bin).is_file() else shutil.which(resolved_maven.bin)
    if not mvn_exec:
        raise RuntimeError(
            f"Maven executable not found ({resolved_maven.bin!r}); configure via `corvus tools mvn` or pass `--artifact`"
        )
    local_repo = resolved_maven.local_repo
    local_repo.mkdir(parents=True, exist_ok=True)

    remote_entries = [f"{rid}::default::{url}" for rid, url in repositories]
    if not any("repo.maven.apache.org" in url for _, url in repositories):
        remote_entries.append("central::default::https://repo.maven.apache.org/maven2")

    cmd = [
        mvn_exec,
        "-B",
        "-N",
    ]
    if resolved_maven.settings:
        try:
            if resolved_maven.settings.is_file():
                cmd.extend(["-s", str(resolved_maven.settings)])
        except OSError:
            pass
    cmd.extend([
        f"-Dmaven.repo.local={local_repo}",
        "org.apache.maven.plugins:maven-dependency-plugin:get",
        "-Dtransitive=false",
        f"-Dartifact={group_id}:{artifact_id}:{version}",
        f"-DremoteRepositories={','.join(remote_entries)}",
    ])

    with tempfile.TemporaryDirectory(prefix="corvus-mvn-get-") as empty_dir:
        try:
            proc = subprocess.run(
                cmd,
                cwd=empty_dir,
                env=jdk_env(java_home),
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"mvn dependency:get timed out after {int(timeout_s)}s for {group_id}:{artifact_id}:{version}") from exc
        except OSError as exc:
            raise RuntimeError(f"failed to start Maven ({mvn_exec}): {exc}") from exc

    if proc.returncode != 0:
        detail = _extract_mvn_error(proc.stdout or "", proc.stderr or "")
        raise RuntimeError(f"mvn dependency:get exited {proc.returncode}: {detail}")

    found = _find_in_m2(local_repo, group_id, artifact_id, version)
    if found is None:
        raise RuntimeError(
            f"mvn dependency:get succeeded but JAR not found in {local_repo} for {group_id}:{artifact_id}:{version}"
        )
    return found


def resolve_or_fetch_jar(
    resolved_maven: ResolvedMaven,
    java_home: Path | None,
    group_id: str,
    artifact_id: str,
    version: str,
    repositories: Sequence[tuple[str, str]],
) -> tuple[Path, Path | None, str]:
    """Locate a JAR via Tier 1 (`~/.m2`) -> Tier 2 (Gradle cache) -> Tier 3 (isolated `mvn dependency:get`)."""
    if resolved_maven.mode == "disabled":
        raise RuntimeError("maven.mode is 'disabled' (automatic dependency materialization disabled)")
    if found := _find_in_m2(resolved_maven.local_repo, group_id, artifact_id, version):
        return found[0], found[1], "m2_cache"
    if found := _find_in_gradle_cache(resolved_maven.gradle_cache, group_id, artifact_id, version):
        return found[0], found[1], "gradle_cache"
    if resolved_maven.mode == "local_only":
        raise RuntimeError(
            f"JAR not found in local_repo ({resolved_maven.local_repo}) or gradle_cache ({resolved_maven.gradle_cache}); "
            "set maven.mode=download or pass --maven-mode download to download"
        )
    jar, pom = _fetch_via_isolated_mvn(
        resolved_maven, java_home, group_id, artifact_id, version, repositories,
    )
    return jar, pom, "mvn_download"


# ---------------------------------------------------------------- decompile & extract into run_dir/decompiled

def decompile_artifact_into_run(
    store: BlackboardStore,
    run_dir: Path,
    artifact: Artifact,
    decompiler_adapter: DecompilerAdapter,
    *,
    adjacent_pom: Path | None = None,
    engine: str | None = None,
    group_id: str = "",
    artifact_id: str = "",
    version: str = "",
    source: str = "manual_artifact",
    reason: str = "",
) -> MaterializedJarInfo:
    """Decompile all classes and extract XML/YAML/properties/POM resources of a frozen JAR into `run_dir/decompiled/`."""
    frozen = frozen_artifact_path(run_dir / "artifacts", artifact)
    classes: dict[str, bytes] = {}
    resources: dict[str, bytes] = {}
    embedded_pom_bytes: list[bytes] = []

    with zipfile.ZipFile(frozen) as archive:
        names = archive.namelist()
        roots = _class_roots(names)
        for info in sorted(archive.infolist(), key=lambda i: i.filename):
            if info.is_dir():
                continue
            name = info.filename
            parts = PurePosixPath(name).parts
            if any(part in ("", ".", "..", "/") for part in parts) or name.startswith("/"):
                continue
            cls_rel = _class_path(name, roots)
            if cls_rel is not None:
                classes[cls_rel] = archive.read(info)
                continue
            p = PurePosixPath(name)
            if p.suffix.lower() in _RESOURCE_EXTENSIONS or p.name == "pom.xml":
                if info.file_size > MAX_RESOURCE_BYTES:
                    continue
                data = archive.read(info)
                resources[PurePosixPath(*parts).as_posix()] = data
                if p.name == "pom.xml":
                    embedded_pom_bytes.append(data)

    outer_classes = sorted({
        c[:-6] for c in classes
        if "$" not in c[:-6].rsplit("/", 1)[-1]
    })

    selected_engine = "none"
    engine_version: str | None = None
    java_outputs: dict[str, bytes] = {}
    if classes:
        selected_engine, engine_version, java_outputs = decompiler_adapter.decompile_classes(
            classes, engine=engine,
        )
    else:
        try:
            selected_engine = decompiler_adapter._engine(engine)
            engine_version = decompiler_adapter._engine_version(selected_engine)
        except ValueError:
            selected_engine = "resources"
            engine_version = None

    rel_root = f"{DECOMPILED_DIR}/{selected_engine}/{artifact.sha256}"
    out_root = (run_dir / rel_root).resolve()
    out_root.mkdir(parents=True, exist_ok=True)

    class_shas = {cpath: hashlib.sha256(data).hexdigest() for cpath, data in classes.items()}
    manifest_rows: list[SnapshotFile] = []

    decompiled_outers: set[str] = set()
    for java_rel, raw in sorted(java_outputs.items()):
        parts = PurePosixPath(java_rel).parts
        if any(part in ("", ".", "..", "/") for part in parts) or java_rel.startswith("/"):
            continue
        norm_rel = PurePosixPath(*parts).as_posix()
        target = (out_root / norm_rel).resolve()
        if not target.is_relative_to(out_root):
            continue
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            raw = raw.decode("utf-8", errors="replace").encode("utf-8")
        _write_readonly_file(target, raw)
        actual_bytes = target.read_bytes()
        stem_path = norm_rel[:-5] if norm_rel.endswith(".java") else norm_rel
        decompiled_outers.add(stem_path)
        manifest_rows.append(SnapshotFile(
            path=f"{rel_root}/{norm_rel}",
            origin="decompiled",
            blob_oid_or_sha256=hashlib.sha256(actual_bytes).hexdigest(),
            artifact_id=artifact.id,
            engine=selected_engine,
            engine_version=engine_version,
            class_sha256=class_shas.get(f"{stem_path}.class"),
            in_scope=artifact.in_scope,
        ))

    resource_count = 0
    for res_rel, raw in sorted(resources.items()):
        target = (out_root / res_rel).resolve()
        if not target.is_relative_to(out_root):
            continue
        _write_readonly_file(target, raw)
        actual_bytes = target.read_bytes()
        resource_count += 1
        manifest_rows.append(SnapshotFile(
            path=f"{rel_root}/{res_rel}",
            origin="decompiled",
            blob_oid_or_sha256=hashlib.sha256(actual_bytes).hexdigest(),
            artifact_id=artifact.id,
            engine=selected_engine,
            engine_version=engine_version,
            in_scope=artifact.in_scope,
        ))

    # Extract transitive POM dependencies from embedded POMs and/or adjacent local-repo .pom
    transitive_deps: list[dict[str, str]] = []
    seen_td: set[tuple[str, str, str]] = set()
    for pom_data in embedded_pom_bytes:
        for dep in parse_pom_dependencies(pom_data):
            key = (dep["group_id"], dep["artifact_id"], dep["version"])
            if key not in seen_td:
                seen_td.add(key)
                transitive_deps.append(dep)

    if adjacent_pom is not None and adjacent_pom.is_file():
        pom_data = adjacent_pom.read_bytes()
        for dep in parse_pom_dependencies(pom_data):
            key = (dep["group_id"], dep["artifact_id"], dep["version"])
            if key not in seen_td:
                seen_td.add(key)
                transitive_deps.append(dep)
        if not embedded_pom_bytes:
            dep_pom_rel = "META-INF/corvus-dep/pom.xml"
            dep_pom_target = (out_root / dep_pom_rel).resolve()
            _write_readonly_file(dep_pom_target, pom_data)
            actual = dep_pom_target.read_bytes()
            resource_count += 1
            manifest_rows.append(SnapshotFile(
                path=f"{rel_root}/{dep_pom_rel}",
                origin="decompiled",
                blob_oid_or_sha256=hashlib.sha256(actual).hexdigest(),
                artifact_id=artifact.id,
                engine=selected_engine,
                engine_version=engine_version,
                in_scope=artifact.in_scope,
            ))

    if manifest_rows:
        store.upsert_files(manifest_rows)

    failed_classes = [c.replace("/", ".") for c in outer_classes if c not in decompiled_outers]
    return MaterializedJarInfo(
        group_id=group_id,
        artifact_id=artifact_id,
        version=version,
        source=source,
        artifact_id_db=artifact.id,
        artifact_sha256=artifact.sha256,
        decompiled_root=rel_root,
        total_outer_classes=len(outer_classes),
        decompiled_java_files=len(java_outputs),
        resource_files=resource_count,
        failed_classes=failed_classes[:50],
        transitive_deps=transitive_deps,
        reason=reason,
    )


def _find_sources_in_m2(local_repo: Path, group_id: str, artifact_id: str, version: str) -> Path | None:
    try:
        jar = local_repo.joinpath(*group_id.split(".")) / artifact_id / version / f"{artifact_id}-{version}-sources.jar"
        if jar.is_file() and zipfile.is_zipfile(jar):
            return jar
    except OSError:
        return None
    return None


def _find_sources_in_gradle_cache(
    gradle_cache: Path, group_id: str, artifact_id: str, version: str,
) -> Path | None:
    try:
        base = gradle_cache / group_id / artifact_id / version
        if not base.is_dir():
            return None
        for cand in sorted(base.glob(f"*/{artifact_id}-{version}-sources.jar")):
            if cand.is_file() and zipfile.is_zipfile(cand):
                return cand
    except OSError:
        return None
    return None


def _jar_has_java_sources(jar_path: Path) -> bool:
    try:
        with zipfile.ZipFile(jar_path) as zf:
            return any(n.endswith(".java") and not n.endswith("/") for n in zf.namelist())
    except (OSError, zipfile.BadZipFile):
        return False


def _try_fetch_sources_via_http(
    local_repo: Path,
    group_id: str,
    artifact_id: str,
    version: str,
    repositories: Sequence[tuple[str, str]],
    *,
    timeout_s: float = 8.0,
) -> Path | None:
    """Fast, non-fatal HTTP probe for `<artifact>-<version>-sources.jar` (avoids decompilation for OSS jars)."""
    rel_url = f"{'/'.join(group_id.split('.'))}/{artifact_id}/{version}/{artifact_id}-{version}-sources.jar"
    repo_urls = [url.rstrip("/") for _, url in repositories]
    if not any("repo.maven.apache.org" in u or "repo1.maven.org" in u for u in repo_urls):
        repo_urls.append("https://repo1.maven.org/maven2")

    dest = local_repo.joinpath(*group_id.split(".")) / artifact_id / version / f"{artifact_id}-{version}-sources.jar"
    for base_url in repo_urls:
        url = f"{base_url}/{rel_url}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": f"corvus/{__version__}"})
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                if getattr(resp, "status", 200) != 200:
                    continue
                data = resp.read()
        except (urllib.error.URLError, TimeoutError, OSError):
            continue
        if not data:
            continue
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            staged = dest.with_name(f"{dest.name}.{os.getpid()}.part")
            staged.write_bytes(data)
            if zipfile.is_zipfile(staged) and _jar_has_java_sources(staged):
                os.replace(staged, dest)
                return dest
            staged.unlink(missing_ok=True)
        except OSError:
            continue
    return None


def resolve_or_fetch_sources_jar(
    resolved_maven: ResolvedMaven,
    group_id: str,
    artifact_id: str,
    version: str,
    repositories: Sequence[tuple[str, str]],
) -> tuple[Path, str] | None:
    """Best-effort lookup for a matching `-sources.jar` (local caches first, fast HTTP in `download` mode)."""
    if resolved_maven.mode == "disabled":
        return None
    if found := _find_sources_in_m2(resolved_maven.local_repo, group_id, artifact_id, version):
        if _jar_has_java_sources(found):
            return found, "m2_sources"
    if found := _find_sources_in_gradle_cache(resolved_maven.gradle_cache, group_id, artifact_id, version):
        if _jar_has_java_sources(found):
            return found, "gradle_sources"
    if resolved_maven.mode == "download":
        if found := _try_fetch_sources_via_http(
            resolved_maven.local_repo, group_id, artifact_id, version, repositories,
        ):
            return found, "http_sources"
    return None


def extract_sources_jar_into_run(
    store: BlackboardStore,
    run_dir: Path,
    artifact: Artifact,
    sources_jar: Path,
    *,
    adjacent_pom: Path | None = None,
    group_id: str = "",
    artifact_id: str = "",
    version: str = "",
    source: str = "m2_sources",
    reason: str = "",
) -> MaterializedJarInfo:
    """Extract real `.java` files from `-sources.jar` plus XML/YAML/POM resources from the binary JAR."""
    frozen = frozen_artifact_path(run_dir / "artifacts", artifact)
    resources: dict[str, bytes] = {}
    embedded_pom_bytes: list[bytes] = []
    outer_classes: list[str] = []

    with zipfile.ZipFile(frozen) as archive:
        names = archive.namelist()
        roots = _class_roots(names)
        cls_set: set[str] = set()
        for info in sorted(archive.infolist(), key=lambda i: i.filename):
            if info.is_dir():
                continue
            name = info.filename
            parts = PurePosixPath(name).parts
            if any(part in ("", ".", "..", "/") for part in parts) or name.startswith("/"):
                continue
            cls_rel = _class_path(name, roots)
            if cls_rel is not None:
                cls_set.add(cls_rel)
                continue
            p = PurePosixPath(name)
            if p.suffix.lower() in _RESOURCE_EXTENSIONS or p.name == "pom.xml":
                if info.file_size > MAX_RESOURCE_BYTES:
                    continue
                data = archive.read(info)
                resources[PurePosixPath(*parts).as_posix()] = data
                if p.name == "pom.xml":
                    embedded_pom_bytes.append(data)
        outer_classes = sorted({c[:-6] for c in cls_set if "$" not in c[:-6].rsplit("/", 1)[-1]})

    rel_root = f"{DECOMPILED_DIR}/sources/{artifact.sha256}"
    out_root = (run_dir / rel_root).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    manifest_rows: list[SnapshotFile] = []

    java_count = 0
    with zipfile.ZipFile(sources_jar) as src_zip:
        for info in sorted(src_zip.infolist(), key=lambda i: i.filename):
            if info.is_dir() or not info.filename.endswith(".java"):
                continue
            parts = PurePosixPath(info.filename).parts
            if any(part in ("", ".", "..", "/") for part in parts) or info.filename.startswith("/"):
                continue
            norm_rel = PurePosixPath(*parts).as_posix()
            target = (out_root / norm_rel).resolve()
            if not target.is_relative_to(out_root):
                continue
            raw = src_zip.read(info)
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError:
                raw = raw.decode("utf-8", errors="replace").encode("utf-8")
            _write_readonly_file(target, raw)
            actual = target.read_bytes()
            java_count += 1
            manifest_rows.append(SnapshotFile(
                path=f"{rel_root}/{norm_rel}",
                origin="decompiled",
                blob_oid_or_sha256=hashlib.sha256(actual).hexdigest(),
                artifact_id=artifact.id,
                engine="sources",
                engine_version=version or None,
                in_scope=artifact.in_scope,
            ))

    resource_count = 0
    for res_rel, raw in sorted(resources.items()):
        target = (out_root / res_rel).resolve()
        if not target.is_relative_to(out_root):
            continue
        _write_readonly_file(target, raw)
        actual = target.read_bytes()
        resource_count += 1
        manifest_rows.append(SnapshotFile(
            path=f"{rel_root}/{res_rel}",
            origin="decompiled",
            blob_oid_or_sha256=hashlib.sha256(actual).hexdigest(),
            artifact_id=artifact.id,
            engine="sources",
            engine_version=version or None,
            in_scope=artifact.in_scope,
        ))

    transitive_deps: list[dict[str, str]] = []
    seen_td: set[tuple[str, str, str]] = set()
    for pom_data in embedded_pom_bytes:
        for dep in parse_pom_dependencies(pom_data):
            key = (dep["group_id"], dep["artifact_id"], dep["version"])
            if key not in seen_td:
                seen_td.add(key)
                transitive_deps.append(dep)

    if adjacent_pom is not None and adjacent_pom.is_file():
        pom_data = adjacent_pom.read_bytes()
        for dep in parse_pom_dependencies(pom_data):
            key = (dep["group_id"], dep["artifact_id"], dep["version"])
            if key not in seen_td:
                seen_td.add(key)
                transitive_deps.append(dep)
        if not embedded_pom_bytes:
            dep_pom_rel = "META-INF/corvus-dep/pom.xml"
            dep_pom_target = (out_root / dep_pom_rel).resolve()
            _write_readonly_file(dep_pom_target, pom_data)
            actual = dep_pom_target.read_bytes()
            resource_count += 1
            manifest_rows.append(SnapshotFile(
                path=f"{rel_root}/{dep_pom_rel}",
                origin="decompiled",
                blob_oid_or_sha256=hashlib.sha256(actual).hexdigest(),
                artifact_id=artifact.id,
                engine="sources",
                engine_version=version or None,
                in_scope=artifact.in_scope,
            ))

    if manifest_rows:
        store.upsert_files(manifest_rows)

    return MaterializedJarInfo(
        group_id=group_id,
        artifact_id=artifact_id,
        version=version,
        source=source,
        artifact_id_db=artifact.id,
        artifact_sha256=artifact.sha256,
        decompiled_root=rel_root,
        total_outer_classes=len(outer_classes) or java_count,
        decompiled_java_files=java_count,
        resource_files=resource_count,
        failed_classes=[],
        transitive_deps=transitive_deps,
        reason=reason,
    )


# ---------------------------------------------------------------- top-level Recon phase orchestrator

def materialize_dependency_jars(
    store: BlackboardStore,
    run_id: str,
    run_dir: Path,
    src_root: Path,
    config: CorvusConfig,
    requests: Sequence[DependencyJarRequest],
    *,
    mode_override: str | None = None,
    decompiler_adapter: DecompilerAdapter | None = None,
    skip_coords: set[tuple[str, str]] | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> MaterializeReport:
    """Validate, locate/fetch, freeze, and extract (`-sources.jar`) or decompile missing business JARs.

    Auto-provisions a JDK-compatible decompiler (Vineflower on JDK 17+, CFR on JDK 8+) on demand when
    no `-sources.jar` is available and `maven.mode == 'download'`.
    Never fails silently: any requested business JAR that cannot be located, downloaded, or
    decompiled records an explicit `missing_artifact` Gap on the blackboard.
    """
    report = MaterializeReport()
    if not requests:
        return report

    def _emit(msg: str) -> None:
        if on_progress is not None:
            try:
                on_progress(msg)
            except Exception:
                pass

    resolved_jdk = resolve_jdk(config)
    resolved_maven = resolve_maven(config)
    effective_mode = (mode_override or resolved_maven.mode).strip().lower()
    if effective_mode != resolved_maven.mode:
        resolved_maven = ResolvedMaven(
            bin=resolved_maven.bin,
            home=resolved_maven.home,
            settings=resolved_maven.settings,
            local_repo=resolved_maven.local_repo,
            gradle_cache=resolved_maven.gradle_cache,
            mode=effective_mode,
            max_auto_jars=resolved_maven.max_auto_jars,
            source=f"{resolved_maven.source} (override:{effective_mode})",
        )

    existing_records = load_materialized_deps(run_dir)
    skip_ga = set(skip_coords or ())
    filtered_requests = [
        req for req in requests
        if (req.group_id.strip(), req.artifact_id.strip()) not in skip_ga
    ]
    valid_reqs, rejected = validate_dependency_requests(
        filtered_requests,
        store,
        already_materialized=existing_records,
        max_auto_jars=resolved_maven.max_auto_jars,
    )
    report.rejected.extend(rejected)
    if not valid_reqs:
        return report

    decompiled_dir = run_dir / DECOMPILED_DIR
    repo_roots = [src_root] + ([decompiled_dir] if decompiled_dir.is_dir() else [])
    repositories = extract_build_repositories(repo_roots)

    def _record_gap(req: DependencyJarRequest, reason: str) -> None:
        gid = f"G-dep-{_short_hash(req.group_id, req.artifact_id, req.version, reason)}"
        need = f"未能物化业务依赖 {req.coord}（{reason}）；该依赖内的闭源业务逻辑可能存在未覆盖盲区"
        store.insert_gap(GapRecord(id=gid, type="missing_artifact", need=need))
        report.gaps_created.append(gid)
        report.failed.append(f"{req.coord}: {reason}")
        report.failed_coords.add((req.group_id, req.artifact_id))

    # Lazy on-demand decompiler readiness (only provisioned if a JAR actually lacks `-sources.jar` and has `.class` files)
    adapter: DecompilerAdapter | None = decompiler_adapter
    decompiler_checked = False
    decompiler_err: str | None = None

    def _ensure_adapter() -> tuple[DecompilerAdapter | None, str | None]:
        nonlocal adapter, decompiler_checked, decompiler_err
        if decompiler_checked:
            return adapter, decompiler_err
        decompiler_checked = True
        if adapter is not None:
            try:
                adapter._engine(None)
                return adapter, None
            except ValueError as exc:
                decompiler_err = str(exc)
                return None, decompiler_err
        try:
            ready_adapter, note = ensure_decompiler_ready(
                config,
                allow_download=(resolved_maven.mode == "download"),
                run_dir=run_dir,
                on_progress=on_progress,
            )
            if note:
                _emit(note)
            adapter = ready_adapter
            return adapter, None
        except Exception as exc:
            decompiler_err = str(exc)
            return None, decompiler_err

    def _jar_has_classes(jar_file: Path) -> bool:
        try:
            with zipfile.ZipFile(jar_file) as zf:
                names = zf.namelist()
                roots = _class_roots(names)
                return any(_class_path(n, roots) is not None for n in names)
        except (OSError, zipfile.BadZipFile):
            return True

    for idx, req in enumerate(valid_reqs, 1):
        _emit(f"物化依赖 ({idx}/{len(valid_reqs)}) · {req.artifact_id}:{req.version}...")
        try:
            jar_path, pom_path, fetch_src = resolve_or_fetch_jar(
                resolved_maven,
                resolved_jdk.home,
                req.group_id,
                req.artifact_id,
                req.version,
                repositories,
            )
        except Exception as exc:
            _record_gap(req, str(exc))
            continue

        art = register_artifact(
            store,
            run_id,
            jar_path,
            run_dir / "artifacts",
            role="dependency",
            in_scope=True,
            src_root=None,
            javap=resolved_jdk.javap,
        )

        # 1. Prefer real `-sources.jar` (zero decompilation needed when published or cached)
        src_hit = resolve_or_fetch_sources_jar(
            resolved_maven,
            req.group_id,
            req.artifact_id,
            req.version,
            repositories,
        )
        if src_hit is not None:
            src_jar, src_label = src_hit
            _emit(f"提取源码包 ({idx}/{len(valid_reqs)}) · {req.artifact_id}:{req.version} ({src_label})...")
            try:
                info = extract_sources_jar_into_run(
                    store,
                    run_dir,
                    art,
                    src_jar,
                    adjacent_pom=pom_path,
                    group_id=req.group_id,
                    artifact_id=req.artifact_id,
                    version=req.version,
                    source=src_label,
                    reason=req.reason,
                )
                report.materialized.append(info)
                existing_records.append(info.to_dict())
                continue
            except Exception:
                pass

        # 2. Otherwise decompile `.class` bytecode (auto-provisioning Vineflower/CFR on demand if needed)
        frozen_path = frozen_artifact_path(run_dir / "artifacts", art)
        has_classes = _jar_has_classes(frozen_path)
        ready_adapter = adapter or DecompilerAdapter.from_config(config)
        if has_classes:
            ensured, err = _ensure_adapter()
            if err is not None or ensured is None:
                _record_gap(
                    req,
                    f"已获取 JAR ({fetch_src}) 但缺少反编译器（{err}）——"
                    "请配置 --decompiler 或 CORVUS_VINEFLOWER_JAR / CORVUS_CFR_JAR",
                )
                continue
            ready_adapter = ensured

        _emit(f"反编译依赖 ({idx}/{len(valid_reqs)}) · {req.artifact_id}:{req.version} ({fetch_src})...")
        try:
            info = decompile_artifact_into_run(
                store,
                run_dir,
                art,
                ready_adapter,
                adjacent_pom=pom_path,
                group_id=req.group_id,
                artifact_id=req.artifact_id,
                version=req.version,
                source=fetch_src,
                reason=req.reason,
            )
        except Exception as exc:
            _record_gap(req, f"反编译失败: {exc}")
            continue

        report.materialized.append(info)
        existing_records.append(info.to_dict())

    if report.materialized:
        save_materialized_deps(run_dir, existing_records)

    return report
