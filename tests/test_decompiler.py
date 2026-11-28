"""Integration tests for T15: artifact registration, the class index, consistency sampling, and the decompiler.

The artifacts are built with `zipfile` in the shape of real ones: a Spring Boot fat jar whose
classes sit under `BOOT-INF/classes/` and whose dependencies are nested jars in `BOOT-INF/lib/`.
Vineflower/CFR are stood in for by a fake `java` command that writes one source file per class
and logs every invocation; `javap` is exercised with the real JDK when one is installed.
"""

from __future__ import annotations

import hashlib
import io
import json
import random
import re
import shutil
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

import pydantic
import pytest

from corvus import models as m
from corvus.artifacts import (
    check_source_artifact_consistency,
    frozen_artifact_path,
    index_classes,
    register_artifact,
    sha256_file,
)
from corvus.config import CorvusConfig
from corvus.mcp_broker import ToolBroker
from corvus.store import BlackboardStore
from corvus.tools import BuiltinIndexAdapter, RunContext
from corvus.tools.decompiler import DecompilerAdapter

RUN = "run_001"

# Stands in for a decompiler: `java -jar <engine.jar> <in.jar> <out>` (Vineflower) or
# `... <in.jar> --outputdir <out>` (CFR). It writes one `.java` per class of the input jar and
# appends a line per invocation to $FAKE_ENGINE_LOG.
FAKE_JAVA = r"""#!{python}
import os, sys, zipfile
from pathlib import Path

args = sys.argv[1:]
if "--version" in args:
    print("fake-java 1.0")
    sys.exit(0)
rest = args[args.index("-jar") + 1:]
engine = Path(rest[0]).stem
if engine == "cfr" and "--outputdir" not in rest:
    sys.stderr.write("without --outputdir the listing goes to stdout, not to files\n")   # like the real CFR
    sys.exit(2)
if "--outputdir" in rest:
    source, out = Path(rest[1]), Path(rest[rest.index("--outputdir") + 1])
else:
    source, out = Path(rest[1]), Path(rest[2])
with open(os.environ["FAKE_ENGINE_LOG"], "a", encoding="utf-8") as log:
    log.write(engine + " " + source.name + "\n")
out.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(source) as jar:
    for name in sorted(jar.namelist()):
        if not name.endswith(".class"):
            continue
        package, _, simple = name[:-6].rpartition("/")
        target = out / (name[:-6] + ".java")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            "// decompiled with " + engine + " from " + name + "\n"
            + "package " + package.replace("/", ".") + ";\n\n"
            + "public class " + simple + " {\n"
            + '    public String hello() {\n        return "tenant";\n    }\n}\n',
            encoding="utf-8")
"""

# Stands in for `javap -p -v`: canned verbose listings keyed by the class file name.
FAKE_JAVAP = r'''#!{python}
import sys
from pathlib import Path

LISTINGS = {
    "App.class": """
  public com.acme.order.App();
    descriptor: ()V
    flags: (0x0001) ACC_PUBLIC
  public static void main(java.lang.String[]);
    descriptor: ([Ljava/lang/String;)V
    flags: (0x0009) ACC_PUBLIC, ACC_STATIC
    Code:
      LineNumberTable:
        line 4: 0
        line 6: 9
}
SourceFile: "Application.java"
""",
    "OrderService.class": """
  public java.lang.String hello();
    descriptor: ()Ljava/lang/String;
    flags: (0x0001) ACC_PUBLIC
    Code:
      LineNumberTable:
        line 99: 0
  public java.lang.String ghost();
    descriptor: ()Ljava/lang/String;
    flags: (0x0001) ACC_PUBLIC
  static int lambda$hello$0();
    flags: (0x1008) ACC_STATIC, ACC_SYNTHETIC
}
SourceFile: "OrderService.java"
""",
    "Point.class": """
  public int x();
    descriptor: ()I
    flags: (0x0001) ACC_PUBLIC
  public int doubled();
    descriptor: ()I
    flags: (0x0001) ACC_PUBLIC
  public java.lang.String toString();
    descriptor: ()Ljava/lang/String;
    flags: (0x0001) ACC_PUBLIC
}
SourceFile: "Point.java"
""",
    "Color.class": """
  public static com.acme.order.Color[] values();
    descriptor: ()[Lcom/acme/order/Color;
    flags: (0x0041) ACC_PUBLIC, ACC_STATIC
  public static com.acme.order.Color valueOf(java.lang.String);
    descriptor: (Ljava/lang/String;)Lcom/acme/order/Color;
    flags: (0x0041) ACC_PUBLIC, ACC_STATIC
  private static com.acme.order.Color[] $values();
    flags: (0x1049) ACC_PRIVATE, ACC_STATIC, ACC_SYNTHETIC
  public java.lang.String label();
    descriptor: ()Ljava/lang/String;
    flags: (0x0001) ACC_PUBLIC
}
SourceFile: "Color.java"
""",
}
sys.stdout.write(LISTINGS[Path(sys.argv[-1]).name])
'''

JAVA_SOURCES = {
    "App": (
        'package com.acme.order;\n\n'
        'public class App {\n'
        '    public static void main(String[] args) {\n'
        '        System.out.println("hi");\n'
        '    }\n'
        '}\n'
    ),
    "Color": (
        'package com.acme.order;\n\n'
        'public enum Color {\n'
        '    RED, GREEN;\n\n'
        '    public String label() {\n'
        '        return name().toLowerCase();\n'
        '    }\n'
        '}\n'
    ),
    "OrderService": (
        'package com.acme.order;\n\n'
        'public class OrderService {\n'
        '    public String hello() {\n'
        '        return "hi";\n'
        '    }\n\n'
        '    public String summary() {\n'
        '        return hello();\n'
        '    }\n'
        '}\n'
    ),
    "Point": 'package com.acme.order;\n\npublic record Point(int x, int y) {\n}\n',
}

# 17 lines; compiled with -g the constructor covers lines 6-8, answer line 11, helper line 15.
CALC_JAVA = """\
package com.acme.probe;

public class Calc {
    private final int base;

    public Calc(int base) {
        this.base = base;
    }

    public int answer(String question) {
        return base + 42;
    }

    static int helper() {
        return 1;
    }
}
"""
COLOR_JAVA = """\
package com.acme.probe;

public enum Color {
    RED, GREEN;

    public String label() {
        return name().toLowerCase();
    }
}
"""
POINT_JAVA = """\
package com.acme.probe;

public record Point(int x, String... tags) {
    public int sum() {
        return x;
    }
}
"""
PROBE_SOURCES = {"Calc": CALC_JAVA, "Color": COLOR_JAVA, "Point": POINT_JAVA}


def zip_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def with_entries(archive_bytes: bytes, extra: dict[str, bytes]) -> bytes:
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
        entries = {info.filename: archive.read(info) for info in archive.infolist()}
    return zip_bytes({**entries, **extra})


def class_bytes(name: str) -> bytes:
    return b"\xca\xfe\xba\xbe stand-in class " + name.encode()       # only the entry name matters to the zip layer


def app_jar() -> bytes:
    return zip_bytes({
        "META-INF/MANIFEST.MF": (
            b"Manifest-Version: 1.0\r\nMain-Class: org.springframework.boot.loader.JarLauncher\r\n"
            b"Start-Class: com.acme.order.App\r\nSpring-Boot-Version: 3.2.0\r\n\r\n"
            b"Name: BOOT-INF/classes/com/acme/order/\r\n\r\n"),
        "META-INF/maven/com.acme/order-service/pom.properties":
            b"#Generated by Maven\ngroupId=com.acme\nartifactId=order-service\nversion=1.4.2\n",
        "META-INF/maven/com.acme/legacy-core/pom.properties":          # a dependency shaded into the jar
            b"groupId=com.acme\nartifactId=legacy-core\nversion=0.9.0\n",
        "BOOT-INF/classes/com/acme/order/App.class": class_bytes("App"),
        "BOOT-INF/classes/com/acme/order/OrderService.class": class_bytes("OrderService"),
        "BOOT-INF/classes/com/acme/order/OrderService$Line.class": class_bytes("Line"),
        "META-INF/versions/17/com/acme/order/App.class": class_bytes("App-17"),     # multi-release override
        "org/springframework/boot/loader/JarLauncher.class": class_bytes("loader"),  # the Boot loader
        "BOOT-INF/lib/acme-tenant-starter-1.4.jar": zip_bytes({
            "META-INF/maven/com.acme/acme-tenant-starter/pom.properties":
                b"groupId=com.acme\nartifactId=acme-tenant-starter\nversion=1.4.0\n",
            "com/acme/tenant/TenantInterceptor.class": class_bytes("TenantInterceptor"),
        }),
        "BOOT-INF/lib/plain-starter-2.0.jar": zip_bytes({
            "META-INF/MANIFEST.MF": (
                b"Manifest-Version: 1.0\nImplementation-Title: plain-starter\nImplementation-Version: 2.0\n\n"),
            "com/acme/plain/PlainFilter.class": class_bytes("PlainFilter"),
        }),
        "BOOT-INF/lib/commons-text-1.11.0.jar": zip_bytes({                   # no coordinates inside at all
            "org/apache/commons/text/WordUtils.class": class_bytes("WordUtils"),
        }),
        "BOOT-INF/lib/rt.jar": b"this entry is not a zip",
    })


def security_jar() -> bytes:
    return zip_bytes({
        "META-INF/maven/com.acme/acme-security/pom.properties":
            b"groupId=com.acme\nartifactId=acme-security\nversion=3.1.0\n",
        "com/acme/security/SecurityGate.class": class_bytes("SecurityGate"),
    })


def write(path: Path, data: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_bytes(data)
    return path


def fake_tool(path: Path, body: str) -> Path:
    script = write(path, body.replace("{python}", sys.executable))
    script.chmod(0o755)
    return script


def compile_probe_classes(tmp_path: Path) -> dict[str, bytes]:
    """Real class files with SourceFile and LineNumberTable attributes: a plain class, an enum and
    a record with a varargs component.

    The only Java ever compiled here is the handful of probe lines above, with plain `javac -g`:
    no mvn/gradle, and never the audited project (ADR-003).
    """
    javac, javap = shutil.which("javac"), shutil.which("javap")
    if not javac or not javap:
        pytest.skip("javac and javap are required for the real-bytecode checks")
    if subprocess.run([javac, "-version"], capture_output=True).returncode != 0 or \
       subprocess.run([javap, "-version"], capture_output=True).returncode != 0:
        pytest.skip("working JDK (javac/javap) is unavailable in this environment")
    package = tmp_path / "probe" / "com" / "acme" / "probe"
    sources = [write(package / f"{name}.java", text) for name, text in PROBE_SOURCES.items()]
    classes = tmp_path / "probe-classes"
    subprocess.run([javac, "-g", "-d", str(classes), *map(str, sources)], check=True, capture_output=True)
    return {name: (classes / "com" / "acme" / "probe" / f"{name}.class").read_bytes() for name in PROBE_SOURCES}


@pytest.fixture
def board(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    store = BlackboardStore(run_dir / "run.db")
    store.init_schema()
    store.create_project(m.Project(id="p1", repo_identity="demo/orders", created_at="2026-11-27T14:00:00Z"))
    store.create_run(m.AuditRun(id=RUN, project_id="p1"))
    yield store, run_dir
    store.close()


def call(broker: ToolBroker, op: str, args: dict) -> dict:
    result = broker.invoke(op, args, attempt_ref="human")
    assert result.error is None, f"{op} {args}: {result.error}"
    return json.loads(result.text)


# ---------------------------------------------------------------- ① registration, hash freeze, coordinates

def test_register_artifact_freezes_the_jar_and_extracts_coordinates(board, tmp_path, monkeypatch):
    store, run_dir = board
    jar = write(tmp_path / "build" / "order-service.jar", app_jar())
    artifact = register_artifact(store, RUN, jar, run_dir / "artifacts")

    digest = hashlib.sha256(app_jar()).hexdigest()
    assert (artifact.id, artifact.sha256, artifact.filename, artifact.role, artifact.in_scope) == (
        f"order-service-{digest[:12]}", digest, "order-service.jar", "app", True)
    frozen = run_dir / "artifacts" / f"{digest}.jar"
    assert frozen_artifact_path(run_dir / "artifacts", artifact) == frozen
    assert frozen.read_bytes() == jar.read_bytes()
    assert frozen.stat().st_mode & 0o222 == 0                            # read-only once frozen
    assert store.list_artifacts() == [artifact]

    # own coordinates first (the shaded one included), then one per nested jar, by decreasing certainty
    assert [(d["symbol"], d["source"], d["path"]) for d in artifact.dependencies] == [
        ("dep:com.acme:legacy-core:0.9.0", "pom.properties", ""),
        ("dep:com.acme:order-service:1.4.2", "pom.properties", ""),
        ("dep:com.acme:acme-tenant-starter:1.4.0", "pom.properties", "BOOT-INF/lib/acme-tenant-starter-1.4.jar"),
        ("dep::commons-text:1.11.0", "filename", "BOOT-INF/lib/commons-text-1.11.0.jar"),
        ("dep::plain-starter:2.0", "manifest", "BOOT-INF/lib/plain-starter-2.0.jar"),
        ("dep::rt", "filename", "BOOT-INF/lib/rt.jar"),                  # not even a zip: only its name is known
    ]
    assert artifact.dependencies[0] == {
        "group_id": "com.acme", "artifact_id": "legacy-core", "version": "0.9.0",
        "symbol": "dep:com.acme:legacy-core:0.9.0", "source": "pom.properties", "path": ""}

    # registering again is a no-op, whichever copy is passed
    assert register_artifact(store, RUN, jar, run_dir / "artifacts") == artifact
    assert register_artifact(store, RUN, frozen, run_dir / "artifacts") == artifact
    assert [p.name for p in (run_dir / "artifacts").iterdir()] == [f"{digest}.jar"]
    # the same bytes under another name is still one artifact: first id and name kept, new role applied
    renamed = register_artifact(store, RUN, write(tmp_path / "lib" / "renamed.jar", app_jar()),
                                run_dir / "artifacts", role="dependency")
    assert (renamed.id, renamed.filename, renamed.role) == (artifact.id, "order-service.jar", "dependency")
    assert len(store.list_artifacts()) == 1

    # a frozen artifact that no longer matches its own name is refused rather than trusted
    frozen.chmod(0o644)
    frozen.write_bytes(frozen.read_bytes() + b"x")
    with pytest.raises(ValueError, match="corrupt"):
        register_artifact(store, RUN, jar, run_dir / "artifacts")

    # something that is not a zip is rejected before anything is frozen; so is an unknown role
    bogus = write(tmp_path / "bogus.jar", b"PK\x03\x04 not a zip")
    with pytest.raises(zipfile.BadZipFile):
        register_artifact(store, RUN, bogus, run_dir / "artifacts")
    assert [p.name for p in (run_dir / "artifacts").iterdir()] == [f"{digest}.jar"]
    with pytest.raises(pydantic.ValidationError):
        register_artifact(store, RUN, jar, run_dir / "artifacts", role="test")

    # a dependency jar keeps its own role and scope
    lib = register_artifact(store, RUN, write(tmp_path / "lib" / "acme-security-3.1.jar", security_jar()),
                            run_dir / "artifacts", role="dependency", in_scope=False)
    assert (lib.role, lib.in_scope) == ("dependency", False)
    assert [d["symbol"] for d in lib.dependencies] == ["dep:com.acme:acme-security:3.1.0"]

    # a zip entry beyond the size limit is refused before anything is read into memory or frozen
    monkeypatch.setattr("corvus.artifacts.MAX_ENTRY_BYTES", 16)
    other = write(tmp_path / "huge.jar", with_entries(app_jar(), {"META-INF/maven/x/y/pom.properties": b"g=\n"}))
    before = {a.id for a in store.list_artifacts()}
    with pytest.raises(ValueError, match="too large"):
        register_artifact(store, RUN, other, tmp_path / "fresh-artifacts")
    assert not (tmp_path / "fresh-artifacts").exists() and {a.id for a in store.list_artifacts()} == before


# ---------------------------------------------------------------- ② class index and decompile.find

def test_find_hits_class_names_in_nested_jars_without_any_engine(board, tmp_path):
    store, run_dir = board
    app = register_artifact(store, RUN, write(tmp_path / "order-service.jar", app_jar()), run_dir / "artifacts")
    lib = register_artifact(store, RUN, write(tmp_path / "acme-security-3.1.jar", security_jar()),
                            run_dir / "artifacts", role="dependency")
    decompiler = DecompilerAdapter()                                    # no Vineflower/CFR configured
    health = decompiler.doctor()
    assert health.available is False
    assert "vineflower: jar not configured" in health.detail and "cfr: jar not configured" in health.detail

    # every class of the artifact and of its nested jars; not the Boot loader nor the multi-release copy
    index = index_classes(run_dir / "artifacts", [app, lib])
    assert sorted(index) == [
        "com.acme.order.App", "com.acme.order.OrderService", "com.acme.order.OrderService$Line",
        "com.acme.plain.PlainFilter", "com.acme.security.SecurityGate", "com.acme.tenant.TenantInterceptor",
        "org.apache.commons.text.WordUtils"]
    tenant = index["com.acme.tenant.TenantInterceptor"][0]
    assert (tenant.artifact.id, tenant.container, tenant.entry, tenant.path) == (
        app.id, "BOOT-INF/lib/acme-tenant-starter-1.4.jar", "com/acme/tenant/TenantInterceptor.class",
        "com/acme/tenant/TenantInterceptor.class")

    run = RunContext(store, RUN, run_dir / "src", run_dir)
    broker = ToolBroker(run, adapters=[BuiltinIndexAdapter(), decompiler])
    names = [spec.name for spec in broker.operations()]
    assert names[-3:] == ["decompile.class", "decompile.find", "decompile.bytecode"]
    assert all(spec.read_only for spec in broker.operations())

    found = broker.invoke("decompile.find", {"pattern": "Tenant"}, attempt_ref="human")
    assert found.error is None and found.policy_decision == "allow"
    assert found.result_sha256 == hashlib.sha256(found.text.encode()).hexdigest()
    payload = json.loads(found.text)
    assert [(c["fqcn"], c["artifact"], c["container"]) for c in payload["classes"]] == [
        ("com.acme.tenant.TenantInterceptor", app.id, "BOOT-INF/lib/acme-tenant-starter-1.4.jar")]
    assert payload["sources"] == [] and payload["truncated"] is False
    # a negative result says what it searched, so "not found" can be judged
    assert [(a["id"], a["role"], a["classes"]) for a in payload["artifacts"]] == [
        (lib.id, "dependency", 1), (app.id, "app", 6)]
    assert [(c.tool, c.op, c.attempt_ref, c.cache_hit) for c in store.list_tool_calls()] == [
        ("decompiler", "decompile.find", "human", False)]

    # case-sensitive substring, or a `*` / `?` pattern, like q.deps
    assert [c["fqcn"] for c in call(broker, "decompile.find", {"pattern": "Order"})["classes"]] == [
        "com.acme.order.OrderService", "com.acme.order.OrderService$Line"]
    assert [c["fqcn"] for c in call(broker, "decompile.find", {"pattern": "com.acme.*.*Filter"})["classes"]] == [
        "com.acme.plain.PlainFilter"]
    limited = call(broker, "decompile.find", {"pattern": "com.acme", "limit": 2})
    assert len(limited["classes"]) == 2 and (limited["classes_total"], limited["truncated"]) == (6, True)
    miss = call(broker, "decompile.find", {"pattern": "Gadget"})
    assert miss["classes"] == [] and [a["id"] for a in miss["artifacts"]] == [lib.id, app.id]

    # nothing is decompiled without an engine, but nothing crashes either
    skipped = decompiler.prepare(run)
    assert (skipped.files, skipped.detail) == (
        0, f"skipped, no decompiler engine ready ({health.detail})")
    blocked = broker.invoke("decompile.class", {"fqcn": "com.acme.tenant.TenantInterceptor"}, attempt_ref="human")
    assert blocked.policy_decision == "allow" and "no decompiler engine ready" in blocked.error
    # arguments the operation does not declare are refused before anything runs
    denied = broker.invoke("decompile.find", {"pattern": "Tenant", "path": "/etc/passwd"}, attempt_ref="human")
    assert denied.policy_decision == "deny" and "invalid tool arguments" in denied.policy_reason


# ---------------------------------------------------------------- ③ read-only output and cache

def test_decompiled_output_is_readonly_and_repeated_queries_hit_the_cache(board, tmp_path, monkeypatch):
    store, run_dir = board
    log = tmp_path / "engine.log"
    monkeypatch.setenv("FAKE_ENGINE_LOG", str(log))
    java = fake_tool(tmp_path / "engines" / "java", FAKE_JAVA)
    engine_jar = write(tmp_path / "engines" / "vineflower.jar", b"fake vineflower build 7")
    app = register_artifact(store, RUN, write(tmp_path / "order-service.jar", app_jar()), run_dir / "artifacts")
    decompiler = DecompilerAdapter({"vineflower": engine_jar}, java=str(java))
    assert decompiler.doctor().available is True
    run = RunContext(store, RUN, run_dir / "src", run_dir)
    broker = ToolBroker(run, adapters=[decompiler])

    # the application artifact is decompiled as a whole, in a single engine run
    prepared = decompiler.prepare(run)
    assert prepared.files == 3 and prepared.detail == "vineflower: 3 file(s) decompiled for 1 application artifact(s)"
    assert log.read_text().splitlines() == ["vineflower classes.jar"]
    root = run_dir / "decompiled" / "vineflower" / app.sha256
    assert sorted(p.relative_to(root).as_posix() for p in root.rglob("*.java")) == [
        "com/acme/order/App.java", "com/acme/order/OrderService$Line.java", "com/acme/order/OrderService.java"]
    app_source = root / "com" / "acme" / "order" / "App.java"
    assert app_source.read_text(encoding="utf-8").startswith(
        "// decompiled with vineflower from com/acme/order/App.class\npackage com.acme.order;\n")
    assert all(p.stat().st_mode & 0o222 == 0 for p in root.rglob("*.java"))    # read-only files ...
    assert root.stat().st_mode & 0o222                                        # ... in a directory that stays writable
    record = next(f for f in store.list_files() if f.path.endswith("/App.java"))
    assert (record.path, record.origin, record.artifact_id, record.engine, record.engine_version) == (
        f"decompiled/vineflower/{app.sha256}/com/acme/order/App.java", "decompiled", app.id, "vineflower",
        sha256_file(engine_jar))
    assert record.class_sha256 == hashlib.sha256(class_bytes("App")).hexdigest()
    assert record.blob_oid_or_sha256 == sha256_file(app_source) and record.in_scope is True
    assert len([f for f in store.list_files() if f.origin == "decompiled"]) == 3

    # preparing again finds every class cached and does not start the engine
    assert decompiler.prepare(run).files == 0
    assert log.read_text().splitlines() == ["vineflower classes.jar"]
    assert call(broker, "decompile.class", {"fqcn": "com.acme.order.App"})["cached"] is True

    # a dependency class inside a nested jar is decompiled on first use, then served from the file
    first = call(broker, "decompile.class", {"fqcn": "com.acme.tenant.TenantInterceptor"})
    assert first["cached"] is False and first["engine_version"] == sha256_file(engine_jar)
    assert first["path"] == (
        f"decompiled/vineflower/{app.sha256}/BOOT-INF/lib/acme-tenant-starter-1.4.jar"
        "/com/acme/tenant/TenantInterceptor.java")
    assert first["class_sha256"] == hashlib.sha256(class_bytes("TenantInterceptor")).hexdigest()
    assert first["lines"][0] == {
        "line": 1, "text": "// decompiled with vineflower from com/acme/tenant/TenantInterceptor.class"}
    assert first["sha256"] == sha256_file(run_dir / first["path"])
    assert (run_dir / first["path"]).stat().st_mode & 0o222 == 0
    second = call(broker, "decompile.class", {"fqcn": "com.acme.tenant.TenantInterceptor"})
    assert second["cached"] is True and second["sha256"] == first["sha256"]
    assert log.read_text().splitlines() == ["vineflower classes.jar"] * 2      # one extra engine run in total

    # an inner class is read from its outer class file; a range returns exactly those lines
    inner = call(broker, "decompile.class", {"fqcn": "com.acme.order.OrderService$Line", "start_line": 4, "end_line": 5})
    assert inner["path"].endswith("/com/acme/order/OrderService.java") and inner["cached"] is True
    assert [line["line"] for line in inner["lines"]] == [4, 5]

    # find now also searches the decompiled sources (line 1 is the engine's header comment with the class path)
    found = call(broker, "decompile.find", {"pattern": "tenant"})
    assert [c["fqcn"] for c in found["classes"]] == ["com.acme.tenant.TenantInterceptor"]
    assert [(s["path"].rsplit("/", 1)[-1], s["line"], s["kind"]) for s in found["sources"]] == [
        ("TenantInterceptor.java", 1, "source"), ("TenantInterceptor.java", 2, "source"),
        ("TenantInterceptor.java", 6, "source"), ("App.java", 6, "source"),
        ("OrderService$Line.java", 6, "source"), ("OrderService.java", 6, "source")]

    # failures come back as tool errors, never as a traceback
    for op, args, message in (
        ("decompile.class", {"fqcn": "com.acme.Missing"}, "class not found"),
        ("decompile.class", {"fqcn": "com/acme/order/App"}, "invalid class name"),   # never a path
        ("decompile.class", {"fqcn": "com.acme..App"}, "invalid class name"),
        ("decompile.class", {"fqcn": "com.acme order.App"}, "invalid class name"),
        ("decompile.class", {"fqcn": "com.acme.order.App", "engine": "cfr"}, "not ready: cfr"),
        ("decompile.class", {"fqcn": "com.acme.order.App", "engine": "procyon"}, "unknown decompiler engine"),
    ):
        failed = broker.invoke(op, args, attempt_ref="human")
        assert failed.policy_decision == "allow" and message in failed.error, (args, failed.error)
    reversed_range = broker.invoke(
        "decompile.class", {"fqcn": "com.acme.order.App", "start_line": 5, "end_line": 2}, attempt_ref="human")
    assert reversed_range.policy_decision == "deny" and "invalid tool arguments" in reversed_range.policy_reason

    # an artifact registered later is picked up without rebuilding anything by hand; and when the
    # same class sits in two different jars, one out of scope and one in scope, the in-scope copy is used
    shadow = register_artifact(store, RUN, write(
        tmp_path / "vendor-copy.jar", with_entries(security_jar(), {"META-INF/shadow.txt": b"vendor copy"})),
        run_dir / "artifacts", role="dependency", in_scope=False)
    lib = register_artifact(store, RUN, write(tmp_path / "acme-security-3.1.jar", security_jar()),
                            run_dir / "artifacts", role="dependency")
    assert lib.id != shadow.id
    assert [(c["fqcn"], c["in_scope"]) for c in call(broker, "decompile.find", {"pattern": "SecurityGate"})["classes"]] == [
        ("com.acme.security.SecurityGate", True), ("com.acme.security.SecurityGate", False)]
    gate = call(broker, "decompile.class", {"fqcn": "com.acme.security.SecurityGate"})
    assert (gate["artifact"], gate["path"]) == (
        lib.id, f"decompiled/vineflower/{lib.sha256}/com/acme/security/SecurityGate.java")
    assert log.read_text().splitlines()[-1] == "vineflower classes.jar"


# ---------------------------------------------------------------- ④ bytecode and consistency with the real JDK

def test_bytecode_disassembles_with_javap_and_can_be_limited_to_one_method(board, tmp_path):
    data = compile_probe_classes(tmp_path)["Calc"]
    store, run_dir = board
    jar = write(tmp_path / "probe.jar", zip_bytes({"com/acme/probe/Calc.class": data}))
    app = register_artifact(store, RUN, jar, run_dir / "artifacts")
    broker = ToolBroker(RunContext(store, RUN, run_dir / "src", run_dir), adapters=[DecompilerAdapter()])

    answer = call(broker, "decompile.bytecode", {"fqcn": "com.acme.probe.Calc", "method": "answer"})
    assert (answer["engine"], answer["cached"], answer["method"]) == ("javap", False, "answer")
    assert re.fullmatch(r"\d+(\.\d+)+", answer["engine_version"])
    assert answer["path"] == f"decompiled/javap/{app.sha256}/com/acme/probe/Calc.javap"
    assert answer["lines"][0]["text"] == "  public int answer(java.lang.String);"
    instructions = [" ".join(line["text"].split()) for line in answer["lines"]]
    assert instructions[-3:] == ["4: bipush 42", "6: iadd", "7: ireturn"]
    assert "1: getfield #7 // Field base:I" in instructions
    # the block keeps the line numbers of the stored listing, so evidence can cite them
    first = answer["lines"][0]["line"]
    assert [line["line"] for line in answer["lines"]] == list(range(first, first + 7))
    listing = run_dir / answer["path"]
    assert listing.stat().st_mode & 0o222 == 0
    assert answer["sha256"] == sha256_file(listing)
    assert answer["class_sha256"] == hashlib.sha256(data).hexdigest()

    whole = call(broker, "decompile.bytecode", {"fqcn": "com.acme.probe.Calc"})
    assert whole["cached"] is True and whole["method"] is None
    assert sum("(" in line["text"] and line["text"].endswith(";") for line in whole["lines"]) == 3
    assert whole["lines"][0]["text"] == 'Compiled from "Calc.java"'
    # a constructor is addressed by the class name, as in the listing
    constructor = call(broker, "decompile.bytecode", {"fqcn": "com.acme.probe.Calc", "method": "Calc"})
    assert constructor["lines"][0]["text"] == "  public com.acme.probe.Calc(int);"
    missing = broker.invoke("decompile.bytecode", {"fqcn": "com.acme.probe.Calc", "method": "nope"}, attempt_ref="human")
    assert "method not found in com.acme.probe.Calc: nope" in missing.error
    # decompile.class(engine="javap") serves the very same file
    same = call(broker, "decompile.class", {"fqcn": "com.acme.probe.Calc", "engine": "javap"})
    assert (same["path"], same["cached"]) == (whole["path"], True)
    record = next(f for f in store.list_files() if f.path == whole["path"])
    assert (record.engine, record.engine_version, record.class_sha256) == (
        "javap", whole["engine_version"], hashlib.sha256(data).hexdigest())
    # the bytecode listing is searchable too
    assert [s["kind"] for s in call(broker, "decompile.find", {"pattern": "bipush"})["sources"]] == ["bytecode"]


def test_consistency_check_samples_classes_that_have_a_source(board, tmp_path):
    store, run_dir = board
    src = run_dir / "src"
    names = ("App", "Color", "OrderService", "Point")
    for name in names:
        write(src / f"src/main/java/com/acme/order/{name}.java", JAVA_SOURCES[name])
    jar = write(tmp_path / "order-service.jar", with_entries(app_jar(), {
        f"BOOT-INF/classes/com/acme/order/{name}.class": class_bytes(name) for name in ("Color", "Point")}))

    # without javap only package path and file name are compared
    baseline = check_source_artifact_consistency(src, jar, javap=None)
    assert (baseline["checked"], baseline["matched"], baseline["mismatch_ratio"]) == (4, 4, 0.0)
    assert (baseline["javap"], baseline["sampled_from"]) == (False, 4)      # the inner class is no candidate
    assert [(d["class"], d["source"], d["status"], d["reasons"]) for d in baseline["details"]] == [
        ("com.acme.order.App", "src/main/java/com/acme/order/App.java", "matched", []),
        ("com.acme.order.Color", "src/main/java/com/acme/order/Color.java", "matched", []),
        ("com.acme.order.OrderService", "src/main/java/com/acme/order/OrderService.java", "matched", []),
        ("com.acme.order.Point", "src/main/java/com/acme/order/Point.java", "matched", [])]
    assert check_source_artifact_consistency(src, jar, javap=None) == baseline       # seeded by the jar hash
    # the seed is the artifact hash: one sample always lands on the same class, whichever call asks
    seed = int(hashlib.sha256(jar.read_bytes()).hexdigest()[:16], 16)
    expected = random.Random(seed).sample([f"com.acme.order.{name}" for name in names], 1)[0]
    draws = [check_source_artifact_consistency(src, jar, sample_size=1, javap=None)["details"][0]["class"]
             for _ in range(12)]
    assert draws == [expected] * 12
    empty = check_source_artifact_consistency(tmp_path / "no-sources", jar, javap=None)   # no Java at all
    assert (empty["checked"], empty["matched"], empty["mismatch_ratio"], empty["sampled_from"]) == (0, 0, 0.0, 0)
    with pytest.raises(ValueError, match="sample_size"):
        check_source_artifact_consistency(src, jar, sample_size=0)

    # with javap the line table, the method set and the SourceFile attribute are compared
    javap = fake_tool(tmp_path / "bin" / "javap", FAKE_JAVAP)
    report = check_source_artifact_consistency(src, jar, javap=str(javap))
    assert (report["checked"], report["matched"], report["mismatch_ratio"], report["javap"]) == (4, 1, 0.75, True)
    app, color, order, point = report["details"]
    assert (app["status"], app["reasons"]) == (
        "mismatch", ["SourceFile attribute is 'Application.java', the source file is 'App.java'"])
    assert (order["class"], order["status"], order["max_line"], order["source_lines"]) == (
        "com.acme.order.OrderService", "mismatch", 99, 11)
    assert order["reasons"] == [
        "LineNumberTable reaches line 99, the source has 11 lines",
        "methods in the artifact but not in the source: ghost",
        "methods in the source but not in the artifact: summary"]
    # what the compiler adds to an enum or a record is not held against the source; anything else is
    assert (color["status"], color["reasons"]) == ("matched", [])
    assert (point["status"], point["reasons"]) == (
        "mismatch", ["methods in the artifact but not in the source: doubled"])
    # the same report is what `init` stores on the artifact
    artifact = register_artifact(store, RUN, jar, run_dir / "artifacts", src_root=src, javap=str(javap))
    assert artifact.consistency == report and store.list_artifacts()[0].consistency == report


def test_consistency_check_against_real_bytecode(board, tmp_path):
    classes = compile_probe_classes(tmp_path)
    store, run_dir = board
    src = tmp_path / "src"
    for name, text in PROBE_SOURCES.items():
        write(src / f"src/main/java/com/acme/probe/{name}.java", text)
    jar = write(tmp_path / "probe.jar", zip_bytes(
        {f"com/acme/probe/{name}.class": data for name, data in classes.items()}))

    def detail(report, name):
        return next(d for d in report["details"] if d["class"] == f"com.acme.probe.{name}")

    # a plain class, an enum and a record with a varargs component all come out consistent
    good = check_source_artifact_consistency(src, jar)
    assert (good["javap"], good["checked"], good["matched"], good["mismatch_ratio"]) == (True, 3, 3, 0.0)
    assert (detail(good, "Calc")["max_line"], detail(good, "Calc")["source_lines"]) == (15, 17)
    artifact = register_artifact(store, RUN, jar, run_dir / "artifacts", src_root=src)
    assert artifact.consistency == good

    # the source moved on after the jar was built: a method disappeared and the file got shorter
    write(src / "src/main/java/com/acme/probe/Calc.java", CALC_JAVA.replace(
        "    public int answer(String question) {\n        return base + 42;\n    }\n\n", ""))
    stale = check_source_artifact_consistency(src, jar)
    assert (stale["matched"], stale["mismatch_ratio"]) == (2, 0.3333)
    assert detail(stale, "Calc")["reasons"] == [
        "LineNumberTable reaches line 15, the source has 13 lines",
        "methods in the artifact but not in the source: answer"]

    # the other direction: the source gained a method the jar does not know yet
    write(src / "src/main/java/com/acme/probe/Calc.java", CALC_JAVA.replace(
        "    static int helper() {", "    int extra() {\n        return 5;\n    }\n\n    static int helper() {"))
    ahead = check_source_artifact_consistency(src, jar)
    assert (ahead["matched"], ahead["mismatch_ratio"]) == (2, 0.3333)
    assert detail(ahead, "Calc")["reasons"] == ["methods in the source but not in the artifact: extra"]

    # only `values` / `valueOf` are the compiler's: a method the enum source really lost is still seen
    write(src / "src/main/java/com/acme/probe/Color.java", "package com.acme.probe;\n\npublic enum Color {\n    RED, GREEN;\n}\n")
    enum = check_source_artifact_consistency(src, jar)
    assert detail(enum, "Color")["reasons"] == [
        "LineNumberTable reaches line 7, the source has 5 lines",
        "methods in the artifact but not in the source: label"]


# ---------------------------------------------------------------- ⑤ doctor and engine configuration

def test_doctor_and_engine_selection_follow_the_configured_jars(board, tmp_path, monkeypatch):
    monkeypatch.delenv("CORVUS_VINEFLOWER_JAR", raising=False)
    monkeypatch.delenv("CORVUS_CFR_JAR", raising=False)
    bare = DecompilerAdapter().doctor()
    assert bare.available is False
    assert "vineflower: jar not configured" in bare.detail and "cfr: jar not configured" in bare.detail
    assert "javap: " in bare.detail
    absent = DecompilerAdapter({"vineflower": tmp_path / "nowhere.jar"}).doctor()
    assert absent.available is False and "vineflower: jar not found" in absent.detail
    with pytest.raises(ValueError, match="unknown engine"):
        DecompilerAdapter({"procyon": tmp_path / "procyon.jar"})

    log = tmp_path / "engine.log"
    monkeypatch.setenv("FAKE_ENGINE_LOG", str(log))
    java = fake_tool(tmp_path / "bin" / "java", FAKE_JAVA)
    cfr_jar = write(tmp_path / "engines" / "cfr.jar", b"fake cfr build 3")
    vineflower_jar = write(tmp_path / "engines" / "vineflower.jar", b"fake vineflower build 9")
    both = DecompilerAdapter({"cfr": cfr_jar, "vineflower": vineflower_jar}, java=str(java))
    assert both.doctor().available is True and "vineflower: ready" in both.doctor().detail
    assert both._default_engine() == "vineflower"                       # the default engine
    assert DecompilerAdapter({"cfr": cfr_jar}, java=str(java), default_engine="cfr")._default_engine() == "cfr"
    assert DecompilerAdapter({"cfr": cfr_jar}, java=str(tmp_path / "no-java"))._default_engine() is None

    # each engine is invoked the way it expects and identified by the hash of its jar
    store, run_dir = board
    app = register_artifact(store, RUN, write(tmp_path / "order-service.jar", app_jar()), run_dir / "artifacts")
    run = RunContext(store, RUN, run_dir / "src", run_dir)
    cfr = DecompilerAdapter({"cfr": cfr_jar, "vineflower": vineflower_jar}, java=str(java), default_engine="cfr")
    assert cfr.prepare(run).files == 3
    assert log.read_text().splitlines() == ["cfr classes.jar"]
    assert (run_dir / "decompiled" / "cfr" / app.sha256 / "com/acme/order/App.java").is_file()
    assert next(f for f in store.list_files() if f.path.startswith("decompiled/cfr/")).engine_version == sha256_file(cfr_jar)
    # the other engine keeps its own directory, so two engines can cross-check one class
    other = call(ToolBroker(run, adapters=[DecompilerAdapter({"vineflower": vineflower_jar}, java=str(java))]),
                 "decompile.class", {"fqcn": "com.acme.order.App", "engine": "vineflower"})
    assert other["path"].startswith(f"decompiled/vineflower/{app.sha256}/") and other["cached"] is False
    assert log.read_text().splitlines() == ["cfr classes.jar", "vineflower classes.jar"]

    # corvus.yaml names the engines; a jar comes from the config or from CORVUS_<ENGINE>_JAR
    configured = DecompilerAdapter.from_config(CorvusConfig(
        tools={"decompiler": {"engines": ["vineflower"], "vineflower_jar": str(vineflower_jar)}}))
    assert configured.engines == {"vineflower": vineflower_jar} and configured.default_engine == "vineflower"

    # Multi-JDK config: target project on jdk8, decompiler overridden to jdk17; JAVA_HOME flows into subprocess
    jdk8_home = tmp_path / "jdk8"
    jdk17_home = tmp_path / "jdk17"
    fake_tool(jdk8_home / "bin" / "java", "#!/bin/sh\necho 'java version \"1.8.0_412\"' >&2\n")
    fake_tool(jdk8_home / "bin" / "javap", FAKE_JAVAP)
    jdk17_java = fake_tool(
        jdk17_home / "bin" / "java",
        "#!/usr/bin/env {python}\n"
        "import os, sys\n"
        "if '-version' in sys.argv:\n"
        "    print('openjdk version \"17.0.11\"', file=sys.stderr)\n"
        "    raise SystemExit(0)\n"
        "from pathlib import Path\n"
        "Path(os.environ['JDK_ENV_CAPTURE']).write_text(os.environ.get('JAVA_HOME', ''), encoding='utf-8')\n"
        "out = Path(sys.argv[-1])\n"
        "p = out / 'com/acme/order/App.java'\n"
        "p.parent.mkdir(parents=True, exist_ok=True)\n"
        "p.write_text('package com.acme.order; class App {}\\n', encoding='utf-8')\n",
    )
    fake_tool(jdk17_home / "bin" / "javap", FAKE_JAVAP)
    cap_file = tmp_path / "java_home.capture"
    monkeypatch.setenv("JDK_ENV_CAPTURE", str(cap_file))

    multi_cfg = CorvusConfig(
        jdk={"active": "8", "profiles": {"8": str(jdk8_home), "17": str(jdk17_home)}},
        tools={"decompiler": {"engines": ["vineflower"], "vineflower_jar": str(vineflower_jar), "jdk": "17"}},
    )
    adapter17 = DecompilerAdapter.from_config(multi_cfg)
    assert adapter17.java == str(jdk17_java) and adapter17.java_home == jdk17_home
    doc17 = adapter17.doctor()
    assert doc17.available is True and "17.0.11" in doc17.detail and str(jdk17_home) in doc17.detail
    fresh_dir = tmp_path / "run_jdk17"
    fresh_dir.mkdir()
    with BlackboardStore(fresh_dir / "run.db") as s2:
        s2.init_schema()
        s2.create_project(m.Project(id="p2", repo_identity="demo/jdk", created_at="2026-11-27T16:00:00Z"))
        s2.create_run(m.AuditRun(id=RUN, project_id="p2"))
        register_artifact(s2, RUN, write(tmp_path / "jdk17-app.jar", app_jar()), fresh_dir / "artifacts")
        assert adapter17.prepare(RunContext(s2, RUN, fresh_dir / "src", fresh_dir)).files == 1
    assert cap_file.read_text(encoding="utf-8") == str(jdk17_home)
    monkeypatch.setenv("CORVUS_CFR_JAR", str(cfr_jar))
    from_env = DecompilerAdapter.from_config(CorvusConfig(tools={"decompiler": {"engines": ["cfr"]}}))
    assert from_env.engines == {"cfr": cfr_jar}
