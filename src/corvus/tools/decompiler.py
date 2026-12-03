"""Decompiler tool adapter: Vineflower or CFR for sources, javap for bytecode (docs/tools-static.md §4).

The application artifact is decompiled as a whole by `prepare`; dependency classes are
decompiled one outer class at a time on first use. Every result is a read-only file under
`<run_dir>/decompiled/<engine>/<artifact_sha256>/`, registered in the `files` manifest, so the
same engine always yields the same lines and hashes. Returned paths are relative to the run
directory. Nothing is downloaded: without a configured engine `doctor()` reports unavailable
and only `decompile.find` (class names) and `javap` keep working.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
import fnmatch
import hashlib
import io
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

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .. import __version__
from ..artifacts import ClassEntry, frozen_artifact_path, index_classes, read_class, sha256_file
from ..config import (
    detect_jdk_version,
    find_jdk_min_major,
    jdk_env,
    normalize_jdk_home,
    parse_java_major_version,
    resolve_jdk,
    resolve_maven,
    save_config,
)
from ..models import SnapshotFile
from .protocol import OperationSpec, PrepareResult, RunContext, ToolHealth, ToolOutput

SOURCE_ENGINES = ("vineflower", "cfr")               # default first, fallback second
ENGINE_SUFFIX = {"vineflower": ".java", "cfr": ".java", "javap": ".javap"}
DECOMPILED_DIR = "decompiled"

# Pinned official decompiler artifacts with Maven Central SHA-256 digests for safe auto-provisioning.
DECOMPILER_SPECS: dict[str, dict[str, Any]] = {
    "vineflower": {
        "group_id": "org.vineflower",
        "artifact_id": "vineflower",
        "version": "1.10.1",
        "filename": "vineflower-1.10.1.jar",
        "sha256": "b9b208e50793b64657a6b6292067526613f549de7405f9243624b02f4276e409",
        "min_java": 17,
        "urls": (
            "https://repo1.maven.org/maven2/org/vineflower/vineflower/1.10.1/vineflower-1.10.1.jar",
            "https://maven.aliyun.com/repository/public/org/vineflower/vineflower/1.10.1/vineflower-1.10.1.jar",
        ),
    },
    "cfr": {
        "group_id": "org.benf",
        "artifact_id": "cfr",
        "version": "0.152",
        "filename": "cfr-0.152.jar",
        "sha256": "f686e8f3ded377d7bc87d216a90e9e9512df4156e75b06c655a16648ae8765b2",
        "min_java": 8,
        "urls": (
            "https://repo1.maven.org/maven2/org/benf/cfr/0.152/cfr-0.152.jar",
            "https://maven.aliyun.com/repository/public/org/benf/cfr/0.152/cfr-0.152.jar",
        ),
    },
}


def corvus_tools_dir() -> Path:
    """Return the local Corvus tool cache directory (`$CORVUS_TOOLS_DIR` or `~/.corvus/tools`)."""
    raw = os.environ.get("CORVUS_TOOLS_DIR")
    if raw and raw.strip():
        return Path(raw.strip()).expanduser()
    return Path.home() / ".corvus" / "tools"


def discover_cached_decompiler(engine: str) -> Path | None:
    """Look up an already-cached decompiler JAR in `corvus_tools_dir()` without any network I/O."""
    spec = DECOMPILER_SPECS.get(engine)
    if spec is None:
        return None
    tools_dir = corvus_tools_dir()
    try:
        if not tools_dir.is_dir():
            return None
        pinned = tools_dir / spec["filename"]
        if pinned.is_file() and zipfile.is_zipfile(pinned):
            return pinned
        for cand in sorted(tools_dir.glob(f"{engine}*.jar"), reverse=True):
            if cand.is_file() and zipfile.is_zipfile(cand):
                return cand
    except OSError:
        return None
    return None


def _verify_and_stage_decompiler_jar(data: bytes, target: Path, expected_sha256: str) -> Path:
    actual_sha = hashlib.sha256(data).hexdigest().lower()
    if actual_sha != expected_sha256.lower():
        raise RuntimeError(
            f"SHA-256 mismatch for {target.name}: expected {expected_sha256[:16]}..., got {actual_sha[:16]}..."
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    staged = target.with_name(f"{target.name}.{os.getpid()}.part")
    try:
        staged.write_bytes(data)
        if not zipfile.is_zipfile(staged):
            raise RuntimeError(f"downloaded {target.name} is not a valid ZIP/JAR archive")
        os.replace(staged, target)
    except Exception:
        staged.unlink(missing_ok=True)
        raise
    return target


def _provision_decompiler_jar(
    engine: str,
    config,
    *,
    allow_download: bool = True,
    on_progress: Callable[[str], None] | None = None,
) -> tuple[Path, str]:
    """Locate or safely download a pinned decompiler JAR into `corvus_tools_dir()`.

    Resolution order:
      1. `corvus_tools_dir()` (`~/.corvus/tools/`)
      2. Local Maven (`~/.m2/repository`) / Gradle cache (`~/.gradle/caches/modules-2/files-2.1`)
      3. Direct HTTPS download from Maven Central / Aliyun mirror with strict SHA-256 verification
    """
    spec = DECOMPILER_SPECS[engine]
    if cached := discover_cached_decompiler(engine):
        return cached, "tools_cache"

    target = corvus_tools_dir() / spec["filename"]
    resolved_maven = resolve_maven(config)
    g_parts = spec["group_id"].split(".")
    a_id = spec["artifact_id"]
    ver = spec["version"]

    # Check local Maven ~/.m2 and Gradle caches first (zero network)
    local_candidates: list[tuple[Path, str]] = [
        (resolved_maven.local_repo.joinpath(*g_parts) / a_id / ver / f"{a_id}-{ver}.jar", "m2_cache"),
    ]
    try:
        gr_base = resolved_maven.gradle_cache / spec["group_id"] / a_id / ver
        if gr_base.is_dir():
            for cand in sorted(gr_base.glob(f"*/{a_id}-{ver}.jar")):
                local_candidates.append((cand, "gradle_cache"))
    except OSError:
        pass

    for cand_path, src_label in local_candidates:
        try:
            if cand_path.is_file() and zipfile.is_zipfile(cand_path):
                data = cand_path.read_bytes()
                if hashlib.sha256(data).hexdigest().lower() == spec["sha256"].lower():
                    try:
                        _verify_and_stage_decompiler_jar(data, target, spec["sha256"])
                        return target, src_label
                    except OSError:
                        return cand_path, src_label
        except OSError:
            continue

    if not allow_download:
        raise RuntimeError(
            f"decompiler {engine} ({spec['filename']}) not cached in {corvus_tools_dir()} "
            f"and automatic download is disabled"
        )

    if on_progress is not None:
        try:
            on_progress(f"自动获取反编译器 {engine} {ver}...")
        except Exception:
            pass

    errors: list[str] = []
    for url in spec["urls"]:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": f"corvus/{__version__}"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
            staged = _verify_and_stage_decompiler_jar(data, target, spec["sha256"])
            return staged, "auto_download"
        except (urllib.error.URLError, TimeoutError, OSError, RuntimeError) as exc:
            errors.append(f"{url}: {exc}")

    raise RuntimeError(f"failed to auto-download {engine} {ver}: {'; '.join(errors)[:300]}")


def ensure_decompiler_ready(
    config,
    *,
    preferred_engine: str | None = None,
    allow_download: bool = True,
    run_dir: Path | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> tuple["DecompilerAdapter", str | None]:
    """Ensure a JDK-compatible Java decompiler engine is ready on demand (zero CLI flags required).

    - Respects explicit `--decompiler` / `corvus.yaml` / `CORVUS_*_JAR` / `~/.corvus/tools/` caches first.
    - Auto-selects Vineflower (1.10.1) when JDK 17+ is active or locally discoverable (without overriding
      an explicitly pinned JDK); otherwise auto-selects CFR (0.152) which runs natively on JDK 8+.
    - Downloads pinned JARs into `~/.corvus/tools/` with strict SHA-256 verification when `allow_download=True`.
    - Persists the resolved `tools.decompiler` block onto `config` (and `run_dir/corvus.yaml` when present).
    """
    adapter = DecompilerAdapter.from_config(config)
    decompiler_cfg = dict(config.tools.get("decompiler", {}))
    explicit_jdk = bool(
        decompiler_cfg.get("jdk")
        or decompiler_cfg.get("java_home")
        or config.jdk.home
        or config.jdk.active
    )

    resolved_jdk = resolve_jdk(config, tool_cfg=decompiler_cfg)
    java_exec = resolved_jdk.java if Path(resolved_jdk.java).is_file() else shutil.which(resolved_jdk.java)
    java_ver_str = detect_jdk_version(java_exec, home=resolved_jdk.home) if java_exec else None
    java_major = parse_java_major_version(java_ver_str)

    # Check if an already-configured/cached engine is ready AND compatible with active JDK
    ready_engine: str | None = None
    try:
        cand = adapter._engine(preferred_engine)
        min_java = DECOMPILER_SPECS.get(cand, {}).get("min_java", 8)
        # If the user explicitly configured this jar, honor it; if it came from cache and JDK < min_java, re-evaluate.
        explicitly_set = bool(
            decompiler_cfg.get(f"{cand}_jar") or os.environ.get(f"CORVUS_{cand.upper()}_JAR")
        )
        if explicitly_set or java_major is None or java_major >= min_java:
            ready_engine = cand
    except ValueError:
        ready_engine = None

    if ready_engine is not None:
        # Ensure persisted in config so downstream commands see the cached jar too
        jar_path = adapter.engines.get(ready_engine)
        if jar_path is not None and not decompiler_cfg.get(f"{ready_engine}_jar"):
            decompiler_cfg[f"{ready_engine}_jar"] = str(jar_path.resolve())
            decompiler_cfg.setdefault(
                "engines", [ready_engine] + [e for e in SOURCE_ENGINES if e != ready_engine]
            )
            config.tools["decompiler"] = decompiler_cfg
            if run_dir is not None and (Path(run_dir) / "corvus.yaml").is_file():
                save_config(config, Path(run_dir) / "corvus.yaml")
        return adapter, None

    # Need to select a JDK-compatible engine and provision it on demand
    if java_exec is None and explicit_jdk:
        raise ValueError(f"no java executable found for configured JDK ({resolved_jdk.java})")

    chosen_jdk_home: Path | None = None
    if preferred_engine is not None:
        chosen = preferred_engine
        if chosen == "vineflower" and (java_major is None or java_major < 17) and not explicit_jdk:
            if jdk17 := find_jdk_min_major(17):
                chosen_jdk_home = jdk17[0]
    else:
        if java_major is not None and java_major >= 17:
            chosen = "vineflower"
        elif not explicit_jdk and (jdk17 := find_jdk_min_major(17)):
            chosen = "vineflower"
            chosen_jdk_home = jdk17[0]
        else:
            chosen = "cfr"

    jar_path, prov_source = _provision_decompiler_jar(
        chosen, config, allow_download=allow_download, on_progress=on_progress,
    )
    decompiler_cfg["engines"] = [chosen] + [e for e in SOURCE_ENGINES if e != chosen]
    decompiler_cfg[f"{chosen}_jar"] = str(jar_path.resolve())
    if chosen_jdk_home is not None:
        decompiler_cfg["jdk"] = str(chosen_jdk_home)
    config.tools["decompiler"] = decompiler_cfg

    if run_dir is not None and (Path(run_dir) / "corvus.yaml").is_file():
        save_config(config, Path(run_dir) / "corvus.yaml")

    new_adapter = DecompilerAdapter.from_config(config)
    # Final verification that java + chosen engine are ready
    new_adapter._engine(chosen)
    note = f"auto-provisioned {chosen} ({prov_source}: {jar_path.name})"
    if chosen_jdk_home is not None:
        note += f" using local JDK {chosen_jdk_home}"
    return new_adapter, note


def infer_decompiler_engine(jar_path: Path | str) -> str:
    """Infer decompiler engine name ('cfr' or 'vineflower') from a jar filename."""
    name = Path(jar_path).name.lower()
    if "cfr" in name:
        return "cfr"
    return "vineflower"
_JAVAP_OPTIONS = ("-J-Duser.language=en", "-J-Dfile.encoding=UTF-8")   # stable messages and charset
_HEADER = re.compile(r"^  \S.*\(.*\);$")            # method declaration in a javap listing


# ---------------------------------------------------------------- operations

class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class _Class(_Args):
    fqcn: str = Field(min_length=1, max_length=512)
    engine: str | None = None
    start_line: int = Field(default=1, ge=1)
    end_line: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def ordered_range(self):
        if self.end_line is not None and self.end_line < self.start_line:
            raise ValueError("end_line must be at least start_line")
        return self


class _Find(_Args):
    pattern: str = Field(min_length=1, max_length=200)
    limit: int = Field(default=100, ge=1, le=1000)


class _Bytecode(_Args):
    fqcn: str = Field(min_length=1, max_length=512)
    method: str | None = Field(default=None, min_length=1, max_length=128)


# None of these is cacheable by the broker: a result tells whether it was just decompiled
# (`cached`) and `find` searches whatever is decompiled so far, so both change with the
# decompiled directory. The files themselves are the durable cache.
OPERATIONS = (
    OperationSpec(
        "decompile.class",
        "Decompile one class from a registered binary JAR/WAR/CLASS artifact (NOT project source files; "
        "for snapshot source files use `q.symbol` and `fs.read_lines`) and read lines of the read-only result. "
        "`path` is relative to the run directory; pass start_line / end_line to read a range.",
        _Class, cacheable=False),
    OperationSpec(
        "decompile.find",
        "Search a substring (or a `*` / `?` pattern) in the class names of every registered artifact, "
        "nested jars included, and in the already decompiled sources. Case-sensitive.",
        _Find, cacheable=False),
    OperationSpec(
        "decompile.bytecode",
        "Disassemble one class with `javap -c -p`; with `method`, only that method's instructions.",
        _Bytecode, cacheable=False),
)


def _check_fqcn(fqcn: str) -> str:
    """A binary class name (`com.acme.Foo`, `com.acme.Foo$Bar`); never a path."""
    if any(not part or re.search(r"[/\\\s]", part) for part in fqcn.split(".")):
        raise ValueError(f"invalid class name: {fqcn!r}")
    return fqcn


def _pick(entries: list[ClassEntry]) -> ClassEntry:
    """One class file for a name that several artifacts may contain: in-scope and application first."""
    return min(entries, key=lambda e: (not e.artifact.in_scope, e.artifact.role != "app", e.container, e.entry))


def _output_path(entry: ClassEntry, engine: str) -> str:
    """Run-relative path of a class's decompiled file; a class from a nested jar is filed under that jar."""
    base = PurePosixPath(entry.container)
    source = entry.outer.replace(".", "/") + ENGINE_SUFFIX[engine]
    return f"{DECOMPILED_DIR}/{engine}/{entry.artifact.sha256}/{(base / source).as_posix()}"


def _lines(path: Path, start_line: int, end_line: int | None) -> list[dict]:
    text = path.read_text(encoding="utf-8").splitlines()
    end = len(text) if end_line is None else min(end_line, len(text))
    return [{"line": number, "text": text[number - 1]} for number in range(start_line, end + 1)]


def _method_lines(lines: list[str], method: str, fqcn: str) -> list[int]:
    """Line numbers (1-based) of one method's block in a `javap -c -p` listing.

    javap separates methods with a blank line and ends the class with `}`.
    """
    wanted = "<init>" if method == fqcn.rsplit(".", 1)[-1] else method
    numbers: list[int] = []
    inside = False
    for number, line in enumerate(lines, 1):
        if _HEADER.match(line):
            name = line.strip()[:-1].split("(", 1)[0].rsplit(None, 1)[-1]
            inside = ("<init>" if name == fqcn else name) == wanted
        elif inside and line in ("", "}"):
            inside = False
        if inside:
            numbers.append(number)
    return numbers


def _sources(root: Path, pattern: str) -> list[dict]:
    """Lines of the decompiled files under `root` that contain `pattern` (paths relative to the run directory)."""
    hits = []
    if root.is_dir():
        for file in sorted(root.rglob("*")):
            if file.is_symlink() or not file.is_file() or file.suffix not in (".java", ".javap"):
                continue
            relative = f"{DECOMPILED_DIR}/{file.relative_to(root).as_posix()}"
            hits += [
                {"path": relative, "line": number, "text": text, "kind": "bytecode" if file.suffix == ".javap" else "source"}
                for number, text in enumerate(file.read_text(encoding="utf-8").splitlines(), 1)
                if pattern in text
            ]
    return hits


def _make_readonly(path: Path) -> None:
    path.chmod(stat.S_IMODE(path.stat().st_mode) & ~0o222)


class DecompilerAdapter:
    name = "decompiler"
    version = __version__

    def __init__(
        self, engines: dict[str, Path | str] | None = None, *, default_engine: str | None = None,
        java: str = "java", javap: str = "javap", java_home: Path | str | None = None, timeout_s: float = 600.0,
    ):
        """`engines` maps `vineflower` / `cfr` to its jar; no jar means that engine is unavailable."""
        if set(engines or {}) - set(SOURCE_ENGINES):
            raise ValueError(f"unknown engine(s): {sorted(set(engines) - set(SOURCE_ENGINES))}")
        self.engines = {name: Path(jar) for name, jar in (engines or {}).items()}
        self.default_engine = default_engine
        self.java_home = normalize_jdk_home(java_home) if java_home is not None else None
        suffix = ".exe" if os.name == "nt" else ""
        self.java = str(self.java_home / "bin" / f"java{suffix}") if self.java_home and java == "java" else java
        self.javap = str(self.java_home / "bin" / f"javap{suffix}") if self.java_home and javap == "javap" else javap
        self.timeout_s = timeout_s
        self._index: tuple[tuple, dict, dict] | None = None
        self._versions: dict[str, str] = {}

    @classmethod
    def from_config(cls, config) -> "DecompilerAdapter":
        """From `corvus.yaml`: `jdk.*` and `tools.decompiler.{engines, <engine>_jar, jdk, java_home, java, javap}`.

        Jar lookup order per engine:
          1. `corvus.yaml` `tools.decompiler.<engine>_jar`
          2. Environment variable `CORVUS_<ENGINE>_JAR`
          3. Local cache directory (`$CORVUS_TOOLS_DIR` or `~/.corvus/tools/`)
        """
        decompiler = config.tools.get("decompiler", {})
        explicit = "engines" in decompiler and decompiler.get("engines") is not None
        names = list(decompiler["engines"]) if explicit else list(SOURCE_ENGINES)
        engines: dict[str, Path | str] = {}
        for name in names:
            jar = (
                decompiler.get(f"{name}_jar")
                or os.environ.get(f"CORVUS_{name.upper()}_JAR")
                or discover_cached_decompiler(name)
            )
            if jar:
                engines[name] = jar
        resolved = resolve_jdk(config, tool_cfg=decompiler)
        if explicit and names:
            default_engine = names[0]
        else:
            default_engine = next((n for n in names if n in engines), None)
            # When engines are auto-discovered and active Java < 17, prefer CFR over Vineflower
            if default_engine == "vineflower" and "cfr" in engines:
                java_exec = resolved.java if Path(resolved.java).is_file() else shutil.which(resolved.java)
                ver = detect_jdk_version(java_exec, home=resolved.home) if java_exec else None
                major = parse_java_major_version(ver)
                if major is not None and major < 17:
                    default_engine = "cfr"
        return cls(
            engines,
            default_engine=default_engine,
            java=resolved.java,
            javap=resolved.javap,
            java_home=resolved.home,
        )

    # ------------------------------------------------------------ ToolAdapter

    def doctor(self) -> ToolHealth:
        java = shutil.which(self.java)
        version = detect_jdk_version(java, home=self.java_home) if java else None
        java_desc = f"{java} ({version})" if (java and version) else (java or "not found")
        parts, ready = [], []
        if self.java_home is not None:
            parts.append(f"jdk: {self.java_home}")
        parts.append(f"java: {java_desc}")
        for name in SOURCE_ENGINES:
            jar = self.engines.get(name)
            if jar is None:
                parts.append(f"{name}: jar not configured")
            elif not jar.is_file():
                parts.append(f"{name}: jar not found at {jar}")
            elif java is None:
                parts.append(f"{name}: needs java")
            else:
                parts.append(f"{name}: ready")
                ready.append(name)
        parts.append(f"javap: {shutil.which(self.javap) or 'not found'}")
        return ToolHealth(available=bool(ready), detail="; ".join(parts))

    def operations(self) -> list[OperationSpec]:
        return list(OPERATIONS)

    def prepare(self, run: RunContext) -> PrepareResult:
        """Decompile every application artifact as a whole; already decompiled classes are kept."""
        engine = self._default_engine()
        apps = [a for a in run.store.list_artifacts() if a.role == "app"]
        if not apps:
            return PrepareResult(0, "no application artifact registered")
        if engine is None:
            return PrepareResult(0, f"skipped, no decompiler engine ready ({self.doctor().detail})")
        _, _, groups = self._entries(run)
        present = {record.path for record in run.store.list_files()}
        written = 0
        for artifact in apps:
            own = groups.get((artifact.id, ""), [])
            missing = {e.outer for e in own if "$" not in e.fqcn and _output_path(e, engine) not in present}
            if missing:
                classes = self._load(run, artifact, own, missing)
                written += self._write(run, artifact, "", engine, self._run(engine, classes), classes)
        return PrepareResult(written, f"{engine}: {written} file(s) decompiled for {len(apps)} application artifact(s)")

    def call(self, run: RunContext, op: str, args: dict[str, Any]) -> ToolOutput:
        if op == "decompile.class":
            return self._class(run, **args)
        if op == "decompile.bytecode":
            return self._bytecode(run, **args)
        return self._find(run, **args)

    # ------------------------------------------------------------ operations

    def _class(self, run: RunContext, fqcn: str, engine: str | None, start_line: int, end_line: int | None):
        entry = self._entry(run, fqcn)
        engine = self._engine(engine)
        record, cached = self._ensure(run, entry, engine)
        return ToolOutput.from_json({
            "fqcn": entry.fqcn, "path": record.path, "engine": engine,
            "engine_version": record.engine_version, "artifact": entry.artifact.id,
            "artifact_sha256": entry.artifact.sha256, "container": entry.container,
            "class_entry": entry.entry, "class_sha256": record.class_sha256,
            "sha256": record.blob_oid_or_sha256, "cached": cached,
            "lines": _lines(run.run_dir / record.path, start_line, end_line),
        })

    def _bytecode(self, run: RunContext, fqcn: str, method: str | None):
        entry = self._entry(run, fqcn)
        self._engine("javap")
        record, cached = self._ensure(run, entry, "javap")
        text = (run.run_dir / record.path).read_text(encoding="utf-8").splitlines()
        numbers = _method_lines(text, method, entry.outer) if method else list(range(1, len(text) + 1))
        if not numbers:
            raise ValueError(f"method not found in {entry.outer}: {method}")
        return ToolOutput.from_json({
            "fqcn": entry.fqcn, "path": record.path, "engine": "javap",
            "engine_version": record.engine_version, "artifact": entry.artifact.id,
            "artifact_sha256": entry.artifact.sha256, "container": entry.container,
            "class_entry": entry.entry, "class_sha256": record.class_sha256,
            "sha256": record.blob_oid_or_sha256, "cached": cached, "method": method,
            "lines": [{"line": number, "text": text[number - 1]} for number in numbers],
        })

    def _find(self, run: RunContext, pattern: str, limit: int):
        artifacts = run.store.list_artifacts()
        _, index, _ = self._entries(run)
        classes = [
            {"fqcn": fqcn, "artifact": e.artifact.id, "artifact_sha256": e.artifact.sha256,
             "role": e.artifact.role, "in_scope": e.artifact.in_scope, "container": e.container, "entry": e.entry}
            for fqcn, entries in sorted(index.items()) if pattern in fqcn or fnmatch.fnmatchcase(fqcn, pattern)
            for e in entries
        ]
        sources = _sources(run.run_dir / DECOMPILED_DIR, pattern)
        counts = Counter(e.artifact.id for entries in index.values() for e in entries)
        return ToolOutput.from_json({
            "pattern": pattern,
            "classes": classes[:limit], "classes_total": len(classes),
            "sources": sources[:limit], "sources_total": len(sources),
            "truncated": len(classes) > limit or len(sources) > limit,
            # what a negative result covers: the reviewer must be able to see which jars were searched
            "artifacts": [
                {"id": a.id, "sha256": a.sha256, "role": a.role, "in_scope": a.in_scope, "classes": counts[a.id]}
                for a in artifacts],
        })

    # ------------------------------------------------------------ engines

    def _ready(self, name: str) -> bool:
        return (name in SOURCE_ENGINES and name in self.engines and self.engines[name].is_file()
                and shutil.which(self.java) is not None)

    def _default_engine(self) -> str | None:
        order = dict.fromkeys([self.default_engine, *SOURCE_ENGINES])
        return next((name for name in order if name and self._ready(name)), None)

    def _engine(self, requested: str | None) -> str:
        if requested is not None and requested not in ENGINE_SUFFIX:
            raise ValueError(f"unknown decompiler engine: {requested} (expected one of {sorted(ENGINE_SUFFIX)})")
        engine = requested or self._default_engine()
        if engine is None:
            raise ValueError(f"no decompiler engine ready ({self.doctor().detail})")
        if engine == "javap":
            if shutil.which(self.javap) is None:
                raise ValueError(f"javap not found: {self.javap}")
        elif not self._ready(engine):
            raise ValueError(f"decompiler engine is not ready: {engine} ({self.doctor().detail})")
        return engine

    def _engine_version(self, engine: str) -> str:
        """Identity of the engine build: the jar's SHA-256, or javap's own version string."""
        if engine not in self._versions:
            if engine == "javap":
                result = self._execute([shutil.which(self.javap), *_JAVAP_OPTIONS, "-version"], engine)
                listing = (result.stdout + result.stderr).decode("utf-8", "replace").strip()
                self._versions[engine] = listing.splitlines()[0]
            else:
                self._versions[engine] = sha256_file(self.engines[engine])
        return self._versions[engine]

    def _execute(self, command: list[str], engine: str) -> subprocess.CompletedProcess:
        try:
            result = subprocess.run(command, capture_output=True, timeout=self.timeout_s, env=jdk_env(self.java_home))
        except subprocess.TimeoutExpired as error:
            raise ValueError(f"{engine} timed out after {int(self.timeout_s)}s") from error
        except OSError as error:
            raise ValueError(f"{engine} could not be started: {error}") from error
        if result.returncode != 0:
            tail = result.stderr.decode("utf-8", "replace").strip()[-400:]
            raise ValueError(f"{engine} exited with status {result.returncode}: {tail}")
        return result

    def decompile_classes(
        self, classes: dict[str, bytes], *, engine: str | None = None,
    ) -> tuple[str, str, dict[str, bytes]]:
        """Decompile a batch of `{class_path: bytes}` to `{rel_java_path: bytes}`.

        Returns `(engine, engine_version, outputs)`. Raises `ValueError` when no source
        decompiler engine (`vineflower` / `cfr`) is ready or `engine` is not a source engine.
        """
        if engine is not None and engine not in SOURCE_ENGINES:
            raise ValueError(f"expected a source decompiler engine ({', '.join(SOURCE_ENGINES)}), got {engine!r}")
        selected = self._engine(engine)
        if selected not in SOURCE_ENGINES:
            raise ValueError(f"expected a source decompiler engine ({', '.join(SOURCE_ENGINES)}), got {selected!r}")
        outputs = self._run(selected, classes) if classes else {}
        return selected, self._engine_version(selected), outputs

    def _run(self, engine: str, classes: dict[str, bytes]) -> dict[str, bytes]:
        """Decompile `{class path: bytes}`; return `{class path without .class, plus suffix: bytes}`."""
        if engine == "javap":
            return {
                path[:-6] + ".javap": self._javap(data, path).encode("utf-8")
                for path, data in sorted(classes.items()) if "$" not in path[:-6].rsplit("/", 1)[-1]
            }
        staged = io.BytesIO()
        with zipfile.ZipFile(staged, "w") as jar:            # feed the engine only these classes
            for path, data in sorted(classes.items()):
                jar.writestr(path, data)
        with tempfile.TemporaryDirectory() as tmp:
            source, out = Path(tmp) / "classes.jar", Path(tmp) / "out"
            out.mkdir(parents=True, exist_ok=True)
            source.write_bytes(staged.getvalue())
            command = [self.java, "-Dfile.encoding=UTF-8", "-jar", str(self.engines[engine]), str(source)]
            command += ["--outputdir", str(out)] if engine == "cfr" else [str(out)]
            self._execute(command, engine)
            outputs = {
                file.relative_to(out).as_posix(): file.read_bytes()
                for file in sorted(out.rglob("*.java")) if file.is_file()
            }
            if not outputs:
                # Fernflower / Vineflower legacy-saving mode writes `<out>/classes.jar` instead of loose files.
                for archive_file in sorted(out.iterdir()):
                    if archive_file.is_file() and archive_file.suffix.lower() in (".jar", ".zip"):
                        with zipfile.ZipFile(archive_file) as result_jar:
                            for info in sorted(result_jar.infolist(), key=lambda i: i.filename):
                                if info.is_dir() or not info.filename.endswith(".java"):
                                    continue
                                parts = PurePosixPath(info.filename).parts
                                if any(part in ("", ".", "..", "/") for part in parts) or info.filename.startswith("/"):
                                    continue
                                outputs[PurePosixPath(*parts).as_posix()] = result_jar.read(info)
            return outputs

    def _javap(self, data: bytes, path: str) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / path                        # `path` is a validated class path
            target.parent.mkdir(parents=True)
            target.write_bytes(data)
            listing = self._execute([shutil.which(self.javap), *_JAVAP_OPTIONS, "-c", "-p", str(target)], "javap")
            return listing.stdout.decode("utf-8", "replace")

    # ------------------------------------------------------------ decompiled cache

    def _entries(self, run: RunContext) -> tuple[tuple, dict[str, list[ClassEntry]], dict]:
        """The class index, rebuilt only when the set of registered artifacts changes."""
        artifacts = run.store.list_artifacts()
        key = tuple((a.id, a.sha256) for a in artifacts)
        if self._index is None or self._index[0] != key:
            index = index_classes(run.run_dir / "artifacts", artifacts)
            groups: dict[tuple[str, str], list[ClassEntry]] = {}
            for entries in index.values():
                for entry in entries:
                    groups.setdefault((entry.artifact.id, entry.container), []).append(entry)
            self._index = (key, index, groups)
        return self._index

    def _entry(self, run: RunContext, fqcn: str) -> ClassEntry:
        entries = self._entries(run)[1].get(_check_fqcn(fqcn))
        if not entries:
            raise ValueError(
                f"class not found in the registered artifacts: {fqcn} "
                "(for snapshot source files, use q.symbol and fs.read_lines)"
            )
        return _pick(entries)

    def _load(self, run: RunContext, artifact, entries: list[ClassEntry], outers: set[str]) -> dict[str, bytes]:
        """`{class path: bytes}` of the wanted top-level classes together with their inner classes."""
        frozen = frozen_artifact_path(run.run_dir / "artifacts", artifact)
        with zipfile.ZipFile(frozen) as archive:
            return {e.path: read_class(archive, e) for e in entries if e.outer in outers}

    def _ensure(self, run: RunContext, entry: ClassEntry, engine: str) -> tuple[SnapshotFile, bool]:
        """Manifest record of a class's decompiled file and whether it was already there."""
        relative = _output_path(entry, engine)
        target = run.run_dir / relative
        record = next((f for f in run.store.list_files() if f.path == relative), None)
        if record is not None and target.is_file():
            return record, True
        if target.exists():
            raise ValueError(f"decompiled file is not in the snapshot manifest: {relative}")
        artifact = entry.artifact
        classes = self._load(run, artifact, self._entries(run)[2][(artifact.id, entry.container)], {entry.outer})
        self._write(run, artifact, entry.container, engine, self._run(engine, classes), classes)
        record = next((f for f in run.store.list_files() if f.path == relative), None)
        if record is None:
            raise ValueError(f"{engine} produced no output for {entry.outer}")
        return record, False

    def _write(
        self, run: RunContext, artifact, container: str, engine: str,
        outputs: dict[str, bytes], classes: dict[str, bytes],
    ) -> int:
        """Persist decompiler output as read-only files and register it; returns files newly written.

        `outputs` is keyed by class path; a class that came out of a nested jar is filed under that jar.
        """
        root = (run.run_dir / DECOMPILED_DIR / engine / artifact.sha256).resolve()
        class_shas = {path: hashlib.sha256(data).hexdigest() for path, data in classes.items()}
        rows, written = [], 0
        for output, data in sorted(outputs.items()):       # `output` is the class path with the source suffix
            rel = f"{container}/{output}" if container else output
            target = (root / rel).resolve()
            if not target.is_relative_to(root):
                raise ValueError(f"{engine} wrote outside the decompiled directory: {rel}")
            if target.exists():                 # frozen by an earlier run: keep the first bytes ever written
                data = target.read_bytes()
            else:
                try:
                    data.decode("utf-8")
                except UnicodeDecodeError as error:
                    raise ValueError(f"{engine} wrote non-UTF-8 output for {rel}") from error
                target.parent.mkdir(parents=True, exist_ok=True)
                staged = target.with_name(target.name + ".part")
                staged.write_bytes(data)
                os.replace(staged, target)
                _make_readonly(target)
                written += 1
            rows.append(SnapshotFile(
                path=f"{DECOMPILED_DIR}/{engine}/{artifact.sha256}/{rel}", origin="decompiled",
                blob_oid_or_sha256=hashlib.sha256(data).hexdigest(), artifact_id=artifact.id,
                engine=engine, engine_version=self._engine_version(engine),
                class_sha256=class_shas.get(output.rsplit(".", 1)[0] + ".class"), in_scope=artifact.in_scope,
            ))
        run.store.upsert_files(rows)
        return written
