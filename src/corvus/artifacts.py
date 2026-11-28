"""JAR/WAR artifact registration and source-vs-artifact consistency sampling.

corvus never builds the audited project (ADR-003): the user supplies the jar that matches
the audited commit and corvus only inspects it. Everything here uses the standard library
`zipfile`; no build tool runs. Artifacts are frozen content-addressed under
`<run_dir>/artifacts/` (docs/data-model.md §3) and read-only afterwards.
"""

from __future__ import annotations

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
import zipfile

import tree_sitter_java
from tree_sitter import Language, Parser

from .models import Artifact, dep_symbol_id
from .store import BlackboardStore

# Where a Spring Boot jar / a WAR keeps the application's own classes; a plain jar uses its root.
CLASSPATH_ROOTS = ("BOOT-INF/classes/", "WEB-INF/classes/")
ARCHIVE_SUFFIXES = (".jar", ".war")
# A nested jar is the largest entry a sane artifact holds; anything bigger is treated as a zip bomb.
MAX_ENTRY_BYTES = 256 * 1024 * 1024
JAVAP_TIMEOUT_S = 60.0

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
