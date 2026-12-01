"""JAR/WAR artifact registration and source-vs-artifact consistency sampling.

corvus never builds the audited project (ADR-003): the user supplies the jar that matches
the audited commit and corvus only inspects it. Everything here uses the standard library
`zipfile`; no build tool runs. Artifacts are frozen content-addressed under
`<run_dir>/artifacts/` (docs/data-model.md §3) and read-only afterwards.
"""

from __future__ import annotations

import fnmatch
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import random
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Any
from xml.sax.saxutils import escape as _xml_escape
import zipfile

import tree_sitter_java
from tree_sitter import Language, Parser

from .models import Artifact, SnapshotFile, dep_symbol_id
from .snapshot import manifest_sha256
from .store import BlackboardStore

# Where a Spring Boot jar / a WAR keeps the application's own classes; a plain jar uses its root.
CLASSPATH_ROOTS = ("BOOT-INF/classes/", "WEB-INF/classes/")
ARCHIVE_SUFFIXES = (".jar", ".war")
# A nested jar is the largest entry a sane artifact holds; anything bigger is treated as a zip bomb.
MAX_ENTRY_BYTES = 256 * 1024 * 1024
# Text configuration/XML/web resource entries larger than 2 MiB are skipped during archive extraction.
MAX_RESOURCE_BYTES = 2 * 1024 * 1024
JAVAP_TIMEOUT_S = 60.0

_RESOURCE_EXTENSIONS = frozenset({
    ".xml", ".yml", ".yaml", ".properties", ".conf", ".cfg", ".ini",
    ".sql", ".graphql", ".graphqls", ".factories", ".imports",
})
_WEB_EXTENSIONS = frozenset({
    ".xml", ".yml", ".yaml", ".properties", ".jsp", ".jspx", ".tld",
})
_MAVEN_DESCRIPTOR = re.compile(
    r"^(?:BOOT-INF/classes/|WEB-INF/classes/)?(META-INF/maven/[^/]+/[^/]+/pom\.(?:xml|properties))$"
)

_POM_PROPERTIES = re.compile(
    r"(?:BOOT-INF/classes/|WEB-INF/classes/)?META-INF/maven/([^/]+)/([^/]+)/pom\.properties")
_PROPERTY = re.compile(r"((?:\\.|[^\s:=\\])+)\s*[:=]\s*(.*)")
_FILE_NAME = re.compile(r"^(?P<artifact>.+?)-(?P<version>\d[0-9A-Za-z._-]*)$")
_METHOD_HEADER = re.compile(r"^  \S.*\(.*\);$")
_METHOD_FLAGS = re.compile(r"^    flags: \((0x[0-9a-f]+)\)")
_LINE_NUMBER = re.compile(r"^\s+line (\d+): \d+$")
_SOURCE_FILE = re.compile(r'^SourceFile: "(.*)"$')
_TYPES = {"class_declaration", "interface_declaration", "enum_declaration", "record_declaration"}
_METHODS = {"method_declaration", "constructor_declaration", "compact_constructor_declaration"}
_OBJECT_METHODS = {"toString", "hashCode", "equals"}   # what the compiler generates for every record
_JAVA = Language(tree_sitter_java.language())


# ---------------------------------------------------------------- archive helpers

def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _make_readonly(path: Path) -> None:
    path.chmod(stat.S_IMODE(path.stat().st_mode) & ~0o222)


def _read(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    if info.file_size > MAX_ENTRY_BYTES:
        raise ValueError(f"zip entry {info.filename} is too large to inspect ({info.file_size} bytes)")
    return archive.read(info)


def _text(data: bytes) -> str:
    # coordinates are ASCII; a stray non-UTF-8 byte in a pom.properties must not abort the scan
    return data.decode("utf-8", errors="replace")


def _class_roots(names: list[str]) -> tuple[str, ...]:
    """Where an archive keeps its own classes: the Boot/WAR class root, or the zip root of a plain jar.

    A fat jar also has `.class` entries at its zip root (the Spring Boot loader); with a class
    root present those are not the application's own classes.
    """
    roots = tuple(root for root in CLASSPATH_ROOTS if any(name.startswith(root) for name in names))
    return roots or ("",)


def _class_path(entry: str, roots: tuple[str, ...]) -> str | None:
    """Class-path relative name of a zip entry (`com/acme/Foo.class`), or None if it is no class of `roots`."""
    path = next((entry[len(root):] for root in roots if entry.startswith(root)), None)
    if path is None or not path.endswith(".class") or path.startswith("META-INF/"):
        return None
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return path


def _properties(text: str) -> dict[str, str]:
    values = {}
    for line in text.splitlines():
        match = _PROPERTY.match(line.strip())
        if match:
            values[match.group(1)] = match.group(2).strip()
    return values


def _manifest(text: str) -> dict[str, str]:
    """Attributes of a manifest's main section: `Key: value`, continuation lines start with a space."""
    headers: dict[str, str] = {}
    key = ""
    for line in text.splitlines():
        if not line.strip():
            break                                    # per-entry sections follow the main one
        if line.startswith(" ") and key:
            headers[key] += line[1:]
        else:
            key, _, value = line.partition(":")
            headers[key] = value.strip()
    return headers


# ---------------------------------------------------------------- embedded coordinates

def _coordinate(group: str, artifact: str, version: str, source: str, path: str = "") -> dict:
    if version.startswith("${"):                     # an unexpanded build placeholder is not a version
        version = ""
    return {
        "group_id": group, "artifact_id": artifact, "version": version,
        "symbol": dep_symbol_id(group, artifact, version) if version else f"dep:{group}:{artifact}",
        "source": source,                             # pom.properties | manifest | filename
        "path": path,                                 # nested jar the coordinate came from; "" for the artifact itself
    }


def _pom_coordinates(archive: zipfile.ZipFile, path: str) -> list[dict]:
    """Coordinates declared by `META-INF/maven/*/*/pom.properties` (a shaded jar can carry several)."""
    coordinates = []
    for info in sorted(archive.infolist(), key=lambda info: info.filename):
        if _POM_PROPERTIES.fullmatch(info.filename):
            properties = _properties(_text(_read(archive, info)))
            artifact = properties.get("artifactId", "").strip()
            if artifact:
                coordinates.append(_coordinate(
                    properties.get("groupId", "").strip(), artifact,
                    properties.get("version", "").strip(), "pom.properties", path))
    return coordinates


def _manifest_coordinate(archive: zipfile.ZipFile, path: str) -> dict | None:
    if "META-INF/MANIFEST.MF" not in archive.namelist():
        return None
    headers = _manifest(_text(_read(archive, archive.getinfo("META-INF/MANIFEST.MF"))))
    version = (headers.get("Implementation-Version") or headers.get("Bundle-Version") or "").strip()
    title = headers.get("Implementation-Title", "").strip()
    if title:
        return _coordinate(headers.get("Implementation-Vendor-Id", "").strip(), title, version, "manifest", path)
    symbolic = headers.get("Bundle-SymbolicName", "").split(";", 1)[0].strip()
    if symbolic and version:
        return _coordinate("", symbolic, version, "manifest", path)
    return None


def _file_name_coordinate(entry: str) -> dict:
    """Last resort: the conventional `<artifactId>-<version>.jar` file name."""
    stem = PurePosixPath(entry).name[:-4]
    match = _FILE_NAME.match(stem)
    artifact, version = (match.group("artifact"), match.group("version")) if match else (stem, "")
    return _coordinate("", artifact, version, "filename", entry)


# ---------------------------------------------------------------- class index

@dataclass(frozen=True)
class ClassEntry:
    """One `.class` file of a registered artifact."""

    artifact: Artifact
    container: str      # nested jar entry inside the artifact; "" for the artifact's own classes
    entry: str          # `.class` entry inside `container`
    path: str           # class path relative to the class-path root, e.g. `com/acme/Foo.class`

    @property
    def fqcn(self) -> str:
        return self.path[:-6].replace("/", ".")

    @property
    def outer(self) -> str:
        """Enclosing top-level class: decompilers emit inner classes into the outer source file."""
        return self.fqcn.split("$", 1)[0]


@dataclass(frozen=True)
class ArtifactScan:
    dependencies: list[dict]
    classes: list[ClassEntry]


def scan_artifact(archive: zipfile.ZipFile, artifact: Artifact) -> ArtifactScan:
    """Everything a jar embeds, without running any build.

    - dependencies: the artifact's own coordinate(s) and one per nested jar
      (`BOOT-INF/lib`, `WEB-INF/lib`, ...), each taken from its `pom.properties`, else its
      `MANIFEST.MF`, else its file name;
    - classes: every `.class` entry of the artifact and of its nested jars.
    """
    infos = sorted(archive.infolist(), key=lambda info: info.filename)
    roots = _class_roots([info.filename for info in infos])
    own = _pom_coordinates(archive, "") or [c for c in (_manifest_coordinate(archive, ""),) if c]
    classes = [ClassEntry(artifact, "", info.filename, path) for info in infos
               if (path := _class_path(info.filename, roots)) is not None]
    dependencies = {(c["symbol"], c["path"]): c for c in own}

    for info in infos:
        if not info.filename.lower().endswith(".jar"):
            continue
        try:
            nested = zipfile.ZipFile(io.BytesIO(_read(archive, info)))
        except zipfile.BadZipFile:                    # a ".jar" entry that is not a zip
            coordinate = _file_name_coordinate(info.filename)
        else:
            with nested:
                members = sorted(nested.infolist(), key=lambda member: member.filename)
                classes += [ClassEntry(artifact, info.filename, member.filename, path) for member in members
                            if (path := _class_path(member.filename, ("",))) is not None]
                coordinate = (_pom_coordinates(nested, info.filename)[:1]
                              or [c for c in (_manifest_coordinate(nested, info.filename),) if c]
                              or [_file_name_coordinate(info.filename)])[0]
        dependencies.setdefault((coordinate["symbol"], coordinate["path"]), coordinate)

    ordered = sorted(dependencies.values(),
                     key=lambda c: (c["path"], c["group_id"], c["artifact_id"], c["version"]))
    return ArtifactScan(dependencies=ordered, classes=classes)


def frozen_artifact_path(artifacts_dir: Path | str, artifact: Artifact) -> Path:
    """The content-addressed copy of a registered artifact, named by its SHA-256."""
    suffix = PurePosixPath(artifact.filename).suffix.lower()
    path = Path(artifacts_dir) / f"{artifact.sha256}{suffix if suffix in ARCHIVE_SUFFIXES else '.jar'}"
    if not path.is_file():
        raise FileNotFoundError(f"artifact {artifact.id} is not frozen under {artifacts_dir}: {path.name}")
    return path


def index_classes(artifacts_dir: Path | str, artifacts: list[Artifact]) -> dict[str, list[ClassEntry]]:
    """Class name -> entries across the registered artifacts (the class-to-artifact index).

    Derived from the frozen jars each time it is needed: the frozen `artifacts` table has no
    column for it, and a derived index can never drift from the artifacts.
    """
    index: dict[str, list[ClassEntry]] = {}
    for artifact in artifacts:
        with zipfile.ZipFile(frozen_artifact_path(artifacts_dir, artifact)) as archive:
            for entry in scan_artifact(archive, artifact).classes:
                index.setdefault(entry.fqcn, []).append(entry)
    return index


def read_class(archive: zipfile.ZipFile, entry: ClassEntry) -> bytes:
    """The exact class bytes an index entry points to (opens the nested jar when needed)."""
    if not entry.container:
        return _read(archive, archive.getinfo(entry.entry))
    with zipfile.ZipFile(io.BytesIO(_read(archive, archive.getinfo(entry.container)))) as nested:
        return _read(nested, nested.getinfo(entry.entry))


# ---------------------------------------------------------------- registration

def register_artifact(
    store: BlackboardStore,
    run_id: str,
    jar_path: Path | str,
    artifacts_dir: Path | str,
    role: str = "app",
    in_scope: bool = True,
    *,
    src_root: Path | str | None = None,
    javap: str | None = "javap",
) -> Artifact:
    """Freeze a user-supplied JAR/WAR by SHA-256 and record what it embeds.

    One content hash is one artifact: the file is copied to `<artifacts_dir>/<sha256>.jar`
    (its own `.war` suffix is kept) and made read-only, and embedded dependency coordinates
    go to `Artifact.dependencies`. Registering the same bytes again keeps the id and file
    name of the first registration and applies the new role and scope. With `src_root` the
    consistency sample is taken and stored on the artifact in the same step.
    """
    store.get_run(run_id)
    source = Path(jar_path)
    digest = sha256_file(source)
    previous = next((a for a in store.list_artifacts() if a.sha256 == digest), None)
    stem = re.sub(r"[^A-Za-z0-9._-]", "_", source.stem)[:40].strip("._") or "artifact"
    artifact = Artifact(
        id=previous.id if previous else f"{stem}-{digest[:12]}",
        filename=previous.filename if previous else source.name, sha256=digest,
        role=role, in_scope=in_scope,
    )
    with zipfile.ZipFile(source) as archive:         # rejects a non-zip before anything is frozen
        artifact.dependencies = scan_artifact(archive, artifact).dependencies
    if previous is not None:
        artifact.consistency = previous.consistency

    suffix = source.suffix.lower()
    frozen = Path(artifacts_dir) / f"{digest}{suffix if suffix in ARCHIVE_SUFFIXES else '.jar'}"
    frozen.parent.mkdir(parents=True, exist_ok=True)
    if frozen.exists():
        if sha256_file(frozen) != digest:
            raise ValueError(f"frozen artifact is corrupt: {frozen.name} does not match its content")
    else:
        staged = frozen.with_name(frozen.name + ".part")
        shutil.copyfile(source, staged)
        os.replace(staged, frozen)                   # a half-written artifact never bears a final name
    _make_readonly(frozen)

    if src_root is not None:
        artifact.consistency = check_source_artifact_consistency(src_root, frozen, javap=javap)
    store.upsert_artifacts([artifact])
    return artifact


# ---------------------------------------------------------------- consistency check

def _javap_listing(tool: str, data: bytes, fqcn: str) -> str | None:
    """`javap -p -v` of one class file; None when javap cannot read it."""
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / f"{fqcn.replace('.', '/')}.class"      # built from a validated class path
        target.parent.mkdir(parents=True)
        target.write_bytes(data)
        try:
            run = subprocess.run(
                [tool, "-J-Duser.language=en", "-J-Dfile.encoding=UTF-8", "-p", "-v", str(target)],
                capture_output=True, timeout=JAVAP_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return None
    return run.stdout.decode("utf-8", errors="replace") if run.returncode == 0 else None


def _parse_listing(listing: str, fqcn: str) -> dict:
    """Declared methods (without synthetic/bridge ones), highest source line and SourceFile of a listing."""
    methods: set[str] = set()
    max_line, source_file, current = 0, "", None
    for line in listing.splitlines():
        if _METHOD_HEADER.match(line):
            name = line.strip()[:-1].split("(", 1)[0].rsplit(None, 1)[-1]
            current = "<init>" if name == fqcn else name
        elif current is not None and _METHOD_FLAGS.match(line):
            if "ACC_SYNTHETIC" not in line and "ACC_BRIDGE" not in line:
                methods.add(current)
            current = None
        elif match := _LINE_NUMBER.match(line):
            max_line = max(max_line, int(match.group(1)))
        elif match := _SOURCE_FILE.match(line):
            source_file = match.group(1)
    return {"methods": methods, "max_line": max_line, "source_file": source_file}


def _source_methods(data: bytes, simple: str) -> tuple[set[str], set[str]] | None:
    """Methods the top-level type `simple` declares, and the ones the compiler adds to that kind of
    type without a synthetic flag: an enum's `values` / `valueOf`, a record's accessors and its
    `toString` / `hashCode` / `equals`. None when the type is not found in the source."""
    for node in Parser(_JAVA).parse(data).root_node.children:
        name = node.child_by_field_name("name") if node.type in _TYPES else None
        if name is None or name.text.decode() != simple:
            continue
        body = node.child_by_field_name("body")
        # an enum keeps its methods in a nested `enum_body_declarations` node
        members = [m for child in body.children for m in (child.children if child.type == "enum_body_declarations" else [child])]
        declared = {
            "<init>" if m.type != "method_declaration" else m.child_by_field_name("name").text.decode()
            for m in members if m.type in _METHODS
        }
        if node.type == "enum_declaration":
            return declared, {"values", "valueOf"}
        if node.type == "record_declaration":
            accessors = set()
            for parameter in node.child_by_field_name("parameters").children:
                if parameter.type == "formal_parameter":
                    accessors.add(parameter.child_by_field_name("name").text.decode())
                elif parameter.type == "spread_parameter":
                    declarator = next(c for c in parameter.children if c.type == "variable_declarator")
                    accessors.add(declarator.child_by_field_name("name").text.decode())
            return declared, accessors | _OBJECT_METHODS
        return declared, set()
    return None


def check_source_artifact_consistency(
    src_root: Path | str,
    jar_path: Path | str,
    sample_size: int = 10,
    *,
    javap: str | None = "javap",
) -> dict:
    """Sample classes of the artifact that have a source file and compare them (ADR-003).

    Always checks that the class sits in the package its source declares. When `javap` is
    found, also compares the `SourceFile` attribute, the reach of the `LineNumberTable` and
    the declared method names against the source. The sample is seeded by the artifact hash,
    so the same jar over the same sources always yields the same report:
    `{checked, matched, mismatch_ratio, details}` plus `javap` and `sampled_from`.
    """
    if sample_size < 1:
        raise ValueError("sample_size must be at least 1")
    root = Path(src_root).resolve()
    sources: dict[str, list[str]] = {}
    for path in sorted(root.rglob("*.java")):
        if path.is_symlink():                         # the snapshot builder omits symlinks
            continue
        relative = path.relative_to(root).as_posix()
        sources.setdefault(relative.rsplit("/", 1)[-1], []).append(relative)

    digest = sha256_file(jar_path)
    with zipfile.ZipFile(jar_path) as archive:
        infos = sorted(archive.infolist(), key=lambda info: info.filename)
        roots = _class_roots([info.filename for info in infos])
        population = []
        for info in infos:
            path = _class_path(info.filename, roots)
            simple = path[:-6].rsplit("/", 1)[-1] if path else ""
            if path and "$" not in simple and simple not in ("module-info", "package-info"):
                # `<any source root>/<package>/<Simple>.java`: where the source root sits is the project's choice
                expected = path[:-6] + ".java"
                population += [(path[:-6].replace("/", "."), info, source)
                               for source in sources.get(simple + ".java", [])
                               if source == expected or source.endswith("/" + expected)]
        rng = random.Random(int(digest[:16], 16))
        sample = sorted(rng.sample(population, min(sample_size, len(population))), key=lambda item: (item[0], item[2]))

        tool = shutil.which(javap) if javap else None
        details = []
        for fqcn, info, source in sample:
            text = (root / source).read_text(encoding="utf-8", errors="replace")
            line_count = len(text.splitlines())
            detail = {"class": fqcn, "source": source, "status": "matched", "reasons": []}
            details.append(detail)
            if tool is None:
                continue
            listing = _javap_listing(tool, _read(archive, info), fqcn)
            if listing is None:
                detail["status"], detail["reasons"] = "mismatch", ["javap could not read the class file"]
                continue
            parsed = _parse_listing(listing, fqcn)
            file_name = PurePosixPath(source).name
            detail.update(max_line=parsed["max_line"], source_lines=line_count)
            if parsed["source_file"] and parsed["source_file"] != file_name:
                detail["reasons"].append(
                    f"SourceFile attribute is {parsed['source_file']!r}, the source file is {file_name!r}")
            if parsed["max_line"] > line_count:
                detail["reasons"].append(
                    f"LineNumberTable reaches line {parsed['max_line']}, the source has {line_count} lines")
            # methods are only compared when the top-level type is found in its source
            if (declared := _source_methods(text.encode("utf-8"), fqcn.rsplit(".", 1)[-1])) is not None:
                declared_methods, compiler_added = declared
                if "<init>" not in declared_methods:      # a default / enum / canonical constructor
                    compiler_added = compiler_added | {"<init>"}
                extra = sorted((parsed["methods"] - compiler_added) - declared_methods)
                if extra:
                    detail["reasons"].append(f"methods in the artifact but not in the source: {', '.join(extra)}")
                missing = sorted(declared_methods - parsed["methods"])
                if missing:
                    detail["reasons"].append(f"methods in the source but not in the artifact: {', '.join(missing)}")
            if detail["reasons"]:
                detail["status"] = "mismatch"

    matched = sum(detail["status"] == "matched" for detail in details)
    return {
        "checked": len(details),
        "matched": matched,
        "mismatch_ratio": round(1 - matched / len(details), 4) if details else 0.0,
        "details": details,
        "javap": tool is not None,
        "sampled_from": len(population),
    }


# ---------------------------------------------------------------- archive-as-snapshot

@dataclass(frozen=True)
class ArchiveSnapshotStats:
    """Summary of what was extracted and decompiled from a standalone JAR/WAR."""

    layout: str                     # spring-boot-jar | war | plain-jar
    engine: str                     # vineflower | cfr | ""
    engine_version: str
    own_classes: int
    decompiled_files: int
    included_lib_jars: int
    resource_files: int
    dependency_count: int
    skipped_classes: int


def detect_archive_layout(names: list[str], filename: str = "") -> str:
    """Classify an archive as 'spring-boot-jar', 'war', or 'plain-jar'."""
    if any(name.startswith("BOOT-INF/classes/") for name in names):
        return "spring-boot-jar"
    if any(name.startswith("WEB-INF/") for name in names) or filename.lower().endswith(".war"):
        return "war"
    return "plain-jar"


def _safe_rel_path(raw: str) -> str | None:
    cleaned = raw.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned or cleaned.startswith("/") or ":" in cleaned.split("/", 1)[0]:
        return None
    parts = cleaned.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return "/".join(parts)


def _normalize_package_prefixes(packages: list[str] | None) -> list[str]:
    result: list[str] = []
    for raw in packages or []:
        cleaned = raw.strip().replace("/", ".")
        while cleaned.endswith((".*", ".")):
            cleaned = cleaned[:-2] if cleaned.endswith(".*") else cleaned[:-1]
        if cleaned and cleaned not in result:
            result.append(cleaned)
    return result


def _matches_packages(outer_fqcn: str, prefixes: list[str]) -> bool:
    if not prefixes:
        return True
    return any(
        outer_fqcn == prefix or outer_fqcn.startswith(prefix + ".") or outer_fqcn.startswith(prefix + "$")
        for prefix in prefixes
    )


def _matches_lib_globs(container: str, patterns: list[str]) -> bool:
    name = PurePosixPath(container).name
    return any(fnmatch.fnmatchcase(name, pat) or fnmatch.fnmatchcase(container, pat) for pat in patterns)


def _top_packages(entries: list[ClassEntry], limit: int = 8) -> list[str]:
    counts: dict[str, int] = {}
    for entry in entries:
        if "$" in entry.fqcn:
            continue
        pkg = entry.outer.rpartition(".")[0]
        if not pkg:
            continue
        short = ".".join(pkg.split(".")[:2])
        counts[short] = counts.get(short, 0) + 1
    return [pkg for pkg, _ in sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:limit]]


def _resource_target_path(entry_name: str, roots: tuple[str, ...], layout: str) -> str | None:
    safe = _safe_rel_path(entry_name)
    if safe is None:
        return None
    if safe == "META-INF/MANIFEST.MF":
        return "META-INF/MANIFEST.MF"
    if match := _MAVEN_DESCRIPTOR.fullmatch(safe):
        return match.group(1)
    if safe == "META-INF/spring.factories" or (safe.startswith("META-INF/spring/") and safe.endswith(".imports")):
        return safe
    for root in roots:
        if root and safe.startswith(root):
            sub = safe[len(root):]
            if not sub or sub.endswith((".class", ".java")):
                return None
            if sub == "META-INF/MANIFEST.MF":
                return "src/main/resources/META-INF/MANIFEST.MF"
            if PurePosixPath(sub).suffix.lower() in _RESOURCE_EXTENSIONS:
                return f"src/main/resources/{sub}"
            return None
        if not root:
            if safe.startswith(("META-INF/", "BOOT-INF/", "WEB-INF/")) or safe.endswith((".class", ".java")):
                break
            if PurePosixPath(safe).suffix.lower() in _RESOURCE_EXTENSIONS:
                return f"src/main/resources/{safe}"
    if safe.startswith("WEB-INF/") and not safe.startswith(("WEB-INF/classes/", "WEB-INF/lib/")):
        if PurePosixPath(safe).suffix.lower() in _WEB_EXTENSIONS:
            return f"src/main/webapp/{safe}"
    if layout == "war" and not safe.startswith(("META-INF/", "WEB-INF/", "BOOT-INF/")):
        if PurePosixPath(safe).suffix.lower() in {".jsp", ".jspx"}:
            return f"src/main/webapp/{safe}"
    return None


def _embedded_java_target_path(entry_name: str, roots: tuple[str, ...]) -> str | None:
    safe = _safe_rel_path(entry_name)
    if safe is None or not safe.endswith(".java"):
        return None
    for root in roots:
        if root and safe.startswith(root):
            sub = safe[len(root):]
            if sub and not sub.startswith("META-INF/"):
                return f"src/main/java/{sub}"
        elif not root and not safe.startswith(("META-INF/", "BOOT-INF/", "WEB-INF/")):
            return f"src/main/java/{safe}"
    return None


def _xml_comment_safe(text: str) -> str:
    return text.replace("--", "- -")


def _render_archive_pom(
    artifact: Artifact | None,
    dependencies: list[dict[str, Any]],
    extra_dependencies: list[dict[str, Any]] | None = None,
) -> tuple[bytes | None, int]:
    """Build a synthetic `pom.xml` capturing embedded library coordinates from the archive.

    This ensures `index_config_dependencies`, `q.deps`, prefilter `dep_files`, and evidence
    verification see the exact resolved runtime versions bundled in `BOOT-INF/lib`,
    `WEB-INF/lib`, shaded `pom.properties`, and extra `--artifact` jars.
    """
    own_coords = [d for d in dependencies if not d.get("path")]
    nested_coords = [d for d in dependencies if d.get("path")]
    all_dep_entries: list[dict[str, Any]] = list(nested_coords)
    # Shaded / uber JARs embed multiple `META-INF/maven/*/*/pom.properties` at root (`path == ""`).
    if len(own_coords) > 1:
        all_dep_entries.extend(own_coords)
    if extra_dependencies:
        all_dep_entries.extend(extra_dependencies)

    dedup: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in all_dep_entries:
        art_id = str(item.get("artifact_id") or "").strip()
        if not art_id:
            continue
        group_id = str(item.get("group_id") or "").strip() or "unknown"
        version = str(item.get("version") or "").strip()
        key = (group_id, art_id, version)
        if key not in dedup:
            dedup[key] = {
                "group_id": group_id,
                "artifact_id": art_id,
                "version": version,
                "path": str(item.get("path") or ""),
                "source": str(item.get("source") or ""),
            }
    if not dedup:
        return None, 0

    proj_group = (own_coords[0].get("group_id") if own_coords else "") or "archive.app"
    proj_art = (own_coords[0].get("artifact_id") if own_coords else "") or (
        Path(artifact.filename).stem if artifact else "archive"
    )
    proj_ver = (own_coords[0].get("version") if own_coords else "") or "0.0.0"

    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!-- Generated by corvus from frozen archive embedded library coordinates -->',
        '<project xmlns="http://maven.apache.org/POM/4.0.0">',
        "  <modelVersion>4.0.0</modelVersion>",
        f"  <groupId>{_xml_escape(proj_group)}</groupId>",
        f"  <artifactId>{_xml_escape(proj_art)}</artifactId>",
        f"  <version>{_xml_escape(proj_ver)}</version>",
        "  <dependencies>",
    ]
    for key in sorted(dedup):
        entry = dedup[key]
        origin_parts = [p for p in (entry["path"], f"source: {entry['source']}" if entry["source"] else "") if p]
        if origin_parts:
            lines.append(f"    <!-- {_xml_comment_safe(' · '.join(origin_parts))} -->")
        lines.append("    <dependency>")
        lines.append(f"      <groupId>{_xml_escape(entry['group_id'])}</groupId>")
        lines.append(f"      <artifactId>{_xml_escape(entry['artifact_id'])}</artifactId>")
        if entry["version"]:
            lines.append(f"      <version>{_xml_escape(entry['version'])}</version>")
        lines.append("    </dependency>")
    lines.append("  </dependencies>")
    lines.append("</project>")
    return ("\n".join(lines) + "\n").encode("utf-8"), len(dedup)


def freeze_archive_snapshot(
    archive_path: Path | str,
    dst_src_dir: Path | str,
    decompiler: Any,
    *,
    artifact: Artifact | None = None,
    engine: str | None = None,
    packages: list[str] | None = None,
    include_libs: list[str] | None = None,
    extra_dependencies: list[dict[str, Any]] | None = None,
) -> tuple[str, list[SnapshotFile], ArchiveSnapshotStats]:
    """Decompile a standalone JAR/WAR and extract its configs into a read-only source snapshot.

    Supports plain JARs, Spring Boot executable fat JARs (`BOOT-INF/classes` + `BOOT-INF/lib`),
    and Java EE WARs (`WEB-INF/classes` + `WEB-INF/web.xml` + `WEB-INF/lib`). Business classes
    are decompiled into `src/main/java/`; XML/YAML/properties/web.xml/Maven descriptors go into
    `src/main/resources/`, `src/main/webapp/`, and `META-INF/`; embedded dependency coordinates
    are persisted into `META-INF/corvus-archive/pom.xml` so `q.deps` and prefilter see every
    bundled library version.
    """
    source = Path(archive_path)
    dst = Path(dst_src_dir)
    if dst.exists() and any(dst.iterdir()):
        raise FileExistsError(f"snapshot directory is not empty: {dst}")

    pkg_prefixes = _normalize_package_prefixes(packages)
    lib_globs = [pat.strip() for pat in (include_libs or []) if pat and pat.strip()]

    placeholder = artifact or Artifact(
        id="archive", filename=source.name, sha256=sha256_file(source), role="app", in_scope=True,
    )

    with zipfile.ZipFile(source) as archive:
        infos = sorted(archive.infolist(), key=lambda info: info.filename)
        names = [info.filename for info in infos]
        layout = detect_archive_layout(names, source.name)
        roots = _class_roots(names)
        scan = scan_artifact(archive, placeholder)

        own_entries = [e for e in scan.classes if not e.container]
        lib_entries = [e for e in scan.classes if e.container]

        if lib_globs:
            matched_containers = sorted({e.container for e in lib_entries if _matches_lib_globs(e.container, lib_globs)})
            if not matched_containers:
                sample_libs = sorted({PurePosixPath(e.container).name for e in lib_entries})[:10]
                hint = f"; available nested jars: {', '.join(sample_libs)}" if sample_libs else "; archive has no nested jars"
                raise ValueError(f"no nested jars matched --include-lib {lib_globs!r}{hint}")
        else:
            matched_containers = []

        selected_own = [e for e in own_entries if _matches_packages(e.outer, pkg_prefixes)]
        selected_libs = [
            e for e in lib_entries
            if e.container in matched_containers and _matches_packages(e.outer, pkg_prefixes)
        ]

        if pkg_prefixes and not selected_own and not selected_libs:
            pool = own_entries or [e for e in lib_entries if e.container in matched_containers]
            sample_pkgs = _top_packages(pool)
            hint = f"; top packages found: {', '.join(sample_pkgs)}" if sample_pkgs else ""
            raise ValueError(f"no classes matched --package {pkg_prefixes!r}{hint}")

        classes_to_decompile: dict[str, bytes] = {}
        class_sha_by_path: dict[str, str] = {}
        nested_archives: dict[str, zipfile.ZipFile] = {}
        try:
            for entry in selected_own:
                data = _read(archive, archive.getinfo(entry.entry))
                classes_to_decompile[entry.path] = data
                class_sha_by_path[entry.path] = hashlib.sha256(data).hexdigest()

            for entry in selected_libs:
                if entry.path in classes_to_decompile:
                    continue
                nested = nested_archives.get(entry.container)
                if nested is None:
                    nested = zipfile.ZipFile(io.BytesIO(_read(archive, archive.getinfo(entry.container))))
                    nested_archives[entry.container] = nested
                data = _read(nested, nested.getinfo(entry.entry))
                classes_to_decompile[entry.path] = data
                class_sha_by_path[entry.path] = hashlib.sha256(data).hexdigest()

            if classes_to_decompile:
                used_engine, engine_version, decompiled = decompiler.decompile_classes(
                    classes_to_decompile, engine=engine,
                )
            else:
                used_engine = engine or ""
                engine_version = ""
                decompiled = {}

            dst.mkdir(parents=True, exist_ok=True)
            root = dst.resolve()
            written_paths: set[str] = set()
            files: list[SnapshotFile] = []

            def write_snapshot_file(
                rel: str,
                data: bytes,
                *,
                origin: str,
                engine_name: str | None = None,
                engine_ver: str | None = None,
                class_sha: str | None = None,
            ) -> bool:
                if rel in written_paths:
                    return False
                target = (root / PurePosixPath(rel)).resolve()
                if not target.is_relative_to(root):
                    raise ValueError(f"archive path escapes snapshot root: {rel}")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                _make_readonly(target)
                written_paths.add(rel)
                files.append(SnapshotFile(
                    path=rel,
                    origin=origin,
                    blob_oid_or_sha256=hashlib.sha256(data).hexdigest(),
                    artifact_id=artifact.id if artifact is not None else None,
                    engine=engine_name,
                    engine_version=engine_ver,
                    class_sha256=class_sha,
                    in_scope=True,
                ))
                return True

            decompiled_count = 0
            for rel_java, raw_java in sorted(decompiled.items()):
                safe_java = _safe_rel_path(rel_java)
                if safe_java is None or not safe_java.endswith(".java"):
                    continue
                try:
                    raw_java.decode("utf-8")
                    clean_java = raw_java
                except UnicodeDecodeError:
                    clean_java = raw_java.decode("utf-8", errors="replace").encode("utf-8")
                if write_snapshot_file(
                    f"src/main/java/{safe_java}",
                    clean_java,
                    origin="decompiled",
                    engine_name=used_engine,
                    engine_ver=engine_version,
                    class_sha=class_sha_by_path.get(safe_java[:-5] + ".class"),
                ):
                    decompiled_count += 1

            # Preserve any `.java` source files already packaged in the archive when not decompiled.
            for info in infos:
                if info.is_dir() or info.file_size > MAX_RESOURCE_BYTES:
                    continue
                java_rel = _embedded_java_target_path(info.filename, roots)
                if java_rel is None:
                    continue
                data = _read(archive, info)
                if b"\x00" in data:
                    continue
                write_snapshot_file(java_rel, data, origin="source")

            resource_count = 0
            for info in infos:
                if info.is_dir() or info.file_size > MAX_RESOURCE_BYTES:
                    continue
                target_rel = _resource_target_path(info.filename, roots, layout)
                if target_rel is None:
                    continue
                data = _read(archive, info)
                if b"\x00" in data:
                    continue
                if write_snapshot_file(target_rel, data, origin="source"):
                    resource_count += 1

            # Also extract config/MyBatis XML resources from nested jars selected via `--include-lib`.
            for container in matched_containers:
                nested = nested_archives.get(container)
                if nested is None:
                    nested = zipfile.ZipFile(io.BytesIO(_read(archive, archive.getinfo(container))))
                    nested_archives[container] = nested
                for info in sorted(nested.infolist(), key=lambda i: i.filename):
                    if info.is_dir() or info.file_size > MAX_RESOURCE_BYTES:
                        continue
                    safe_sub = _safe_rel_path(info.filename)
                    if safe_sub is None or safe_sub.startswith("META-INF/") or safe_sub.endswith((".class", ".java")):
                        continue
                    if PurePosixPath(safe_sub).suffix.lower() not in _RESOURCE_EXTENSIONS:
                        continue
                    data = _read(nested, info)
                    if b"\x00" in data:
                        continue
                    if write_snapshot_file(f"src/main/resources/{safe_sub}", data, origin="source"):
                        resource_count += 1

            pom_bytes, dep_count = _render_archive_pom(
                artifact, scan.dependencies, extra_dependencies=extra_dependencies,
            )
            if pom_bytes is not None:
                if write_snapshot_file("META-INF/corvus-archive/pom.xml", pom_bytes, origin="source"):
                    resource_count += 1
        finally:
            for nested in nested_archives.values():
                nested.close()

    skipped = len(own_entries) - len(selected_own)
    stats = ArchiveSnapshotStats(
        layout=layout,
        engine=used_engine,
        engine_version=engine_version,
        own_classes=len(own_entries),
        decompiled_files=decompiled_count,
        included_lib_jars=len(matched_containers),
        resource_files=resource_count,
        dependency_count=dep_count,
        skipped_classes=skipped,
    )
    return manifest_sha256(files), files, stats
