"""End-to-end tests for direct standalone `.jar` and `.war` auditing via `corvus init`.

Covers:
1. Plain JAR (`com/.../*.class`, `application.yml`, `pom.xml`, `MANIFEST.MF`) through init -> plan -> run -> report.
2. Spring Boot Fat JAR (`BOOT-INF/classes`, `BOOT-INF/lib/*.jar`, MyBatis XML, skipping root Spring Boot loader)
   plus `--include-lib` and on-demand `decompile.class` / `decompile.find` against nested dependency jars.
3. Java EE WAR (`WEB-INF/classes`, `WEB-INF/web.xml`, `WEB-INF/lib/*.jar`, JSPs) with `CORVUS_VINEFLOWER_JAR`
   env-var auto-discovery and `web.xml` servlet/filter config indexing.
4. Shaded JAR `--package` filtering, Fernflower legacy archive output (`out/classes.jar`), incremental JAR-to-JAR
   inheritance, and clean error rollback when decompiler or inputs are invalid.
"""

from __future__ import annotations

import io
import json
import stat
import sys
import zipfile
from pathlib import Path

from typer.testing import CliRunner

from corvus.cli import app
from corvus.config import load_config
from corvus.indexer.query import q_config, q_deps, q_mapper
from corvus.mcp_broker import ToolBroker, default_adapters
from corvus.store import BlackboardStore
from corvus.tools import DecompilerAdapter, RunContext

runner = CliRunner()

# Fake `java` binary that interprets the input class bytes as UTF-8 Java source (when prefixed with
# `//JAVA\n`) or falls back to a minimal stub class. Supports Vineflower (`<in> <out>`),
# CFR (`<in> --outputdir <out>`), and legacy Fernflower (`fernflower.jar` writing `<out>/classes.jar`).
FAKE_DECOMPILER_JAVA = r"""#!{python}
import os, sys, zipfile
from pathlib import Path

args = sys.argv[1:]
if "-version" in args or "--version" in args:
    print('openjdk version "17.0.11"', file=sys.stderr)
    sys.exit(0)

rest = args[args.index("-jar") + 1:]
engine_jar = Path(rest[0]).name.lower()
if "cfr" in engine_jar:
    if "--outputdir" not in rest:
        sys.stderr.write("cfr requires --outputdir\n")
        sys.exit(2)
    src_jar = Path(rest[1])
    out_dir = Path(rest[rest.index("--outputdir") + 1])
else:
    src_jar = Path(rest[1])
    out_dir = Path(rest[2])

out_dir.mkdir(parents=True, exist_ok=True)
legacy_jar = "legacy" in engine_jar

rendered = {}
with zipfile.ZipFile(src_jar) as jar:
    for name in sorted(jar.namelist()):
        if not name.endswith(".class"):
            continue
        simple = name[:-6].rsplit("/", 1)[-1]
        if "$" in simple:
            continue
        raw = jar.read(name)
        java_rel = name[:-6] + ".java"
        if raw.startswith(b"//JAVA\n"):
            rendered[java_rel] = raw[len(b"//JAVA\n"):]
        else:
            pkg, _, cls = name[:-6].rpartition("/")
            pkg_line = f"package {pkg.replace('/', '.')};\n\n" if pkg else ""
            rendered[java_rel] = (
                f"{pkg_line}public class {cls} {{\n    public String id() {{ return \"{cls}\"; }}\n}}\n"
            ).encode("utf-8")

if legacy_jar:
    with zipfile.ZipFile(out_dir / "classes.jar", "w") as out_jar:
        for rel, data in sorted(rendered.items()):
            out_jar.writestr(rel, data)
else:
    for rel, data in sorted(rendered.items()):
        target = out_dir / rel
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


def _make_fake_jdk(root: Path) -> Path:
    jdk_home = root / "fake-jdk17"
    java_bin = jdk_home / "bin" / "java"
    java_bin.parent.mkdir(parents=True, exist_ok=True)
    java_bin.write_text(FAKE_DECOMPILER_JAVA.replace("{python}", sys.executable), encoding="utf-8")
    java_bin.chmod(0o755)
    javap_bin = jdk_home / "bin" / "javap"
    javap_bin.write_text("#!/bin/sh\necho '17.0.11'\n", encoding="utf-8")
    javap_bin.chmod(0o755)
    return jdk_home


def _make_engine_jar(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_zip_bytes({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"}))
    return path


def _invoke(*args: str, env: dict[str, str] | None = None):
    res = runner.invoke(app, list(args), env=env)
    return res


def test_plain_jar_init_plan_run_report(tmp_path, monkeypatch):
    monkeypatch.delenv("CORVUS_VINEFLOWER_JAR", raising=False)
    monkeypatch.delenv("CORVUS_CFR_JAR", raising=False)

    jdk_home = _make_fake_jdk(tmp_path)
    vineflower_jar = _make_engine_jar(tmp_path / "tools" / "vineflower-1.10.1.jar")

    exec_controller = """\
package com.acme.ping;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PingController {
    @GetMapping("/ping")
    public String ping(@RequestParam String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "ok";
    }
}
"""
    pom_xml = """\
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme</groupId>
  <artifactId>ping-app</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.13.4</version>
    </dependency>
  </dependencies>
</project>
"""
    jar_path = tmp_path / "ping-app-1.0.0.jar"
    jar_path.write_bytes(_zip_bytes({
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nImplementation-Title: ping-app\nImplementation-Version: 1.0.0\n",
        "META-INF/maven/com.acme/ping-app/pom.xml": pom_xml,
        "META-INF/maven/com.acme/ping-app/pom.properties": "groupId=com.acme\nartifactId=ping-app\nversion=1.0.0\n",
        "application.yml": "server:\n  port: 8080\nspring:\n  application:\n    name: ping-app\n",
        "com/acme/ping/PingController.class": _fake_class(exec_controller),
        "com/acme/ping/PingController$1.class": b"inner-bytes",
    }))

    ws = tmp_path / "ws"
    res = _invoke(
        "init", str(jar_path),
        "--decompiler", str(vineflower_jar),
        "--jdk", str(jdk_home),
        "--skills", "cmd-injection",
        "-w", str(ws),
    )
    assert res.exit_code == 0, res.output
    assert "plain-jar" in res.output
    assert "vineflower" in res.output

    run_dir = ws / "run_001"
    decompiled_file = run_dir / "src" / "src/main/java/com/acme/ping/PingController.java"
    assert decompiled_file.is_file()
    assert decompiled_file.stat().st_mode & 0o222 == 0  # read-only snapshot invariant
    assert (run_dir / "src" / "src/main/resources/application.yml").is_file()
    assert (run_dir / "src" / "META-INF/maven/com.acme/ping-app/pom.xml").is_file()

    cfg = load_config(run_dir / "corvus.yaml")
    assert cfg.tools["decompiler"]["vineflower_jar"] == str(vineflower_jar.resolve())
    assert cfg.artifacts[0].role == "app"

    with BlackboardStore(run_dir / "run.db") as store:
        run = store.get_run("run_001")
        assert run.manifest_sha256
        assert run.commit_oid.startswith("sha256:")
        files_by_path = {f.path: f for f in store.list_files()}
        rec = files_by_path["src/main/java/com/acme/ping/PingController.java"]
        assert rec.origin == "decompiled"
        assert rec.engine == "vineflower"
        assert rec.artifact_id is not None
        assert rec.class_sha256 is not None
        assert any("jackson-databind:2.13.4" in d.signature for d in q_deps(store))
        assert any(c.signature == "server.port" for c in q_config(store))
        retained = [u for u in store.list_units() if u.applicable]
        assert len(retained) == 1
        assert retained[0].skill_id == "cmd-injection"

    # Full downstream lifecycle must work identically to a source repository.
    assert _invoke("plan", "-w", str(ws)).exit_code == 0
    assert _invoke("conventions", "--confirm-all", "-w", str(ws)).exit_code == 0
    run_res = _invoke("run", "--adapter", "mock", "-w", str(ws))
    assert run_res.exit_code == 0, run_res.output
    rep_res = _invoke("report", "-w", str(ws))
    assert rep_res.exit_code == 0, rep_res.output


def test_spring_boot_fat_jar_skips_loader_indexes_boot_inf_lib_and_include_lib(tmp_path, monkeypatch):
    monkeypatch.delenv("CORVUS_VINEFLOWER_JAR", raising=False)
    monkeypatch.delenv("CORVUS_CFR_JAR", raising=False)

    jdk_home = _make_fake_jdk(tmp_path)
    cfr_jar = _make_engine_jar(tmp_path / "tools" / "cfr-0.152.jar")

    order_controller = """\
package com.acme.shop;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OrderController {
    private OrderMapper orderMapper;

    @GetMapping("/orders")
    public String getOrder(@RequestParam String id) {
        return orderMapper.findById(id);
    }
}
"""
    order_mapper = """\
package com.acme.shop;

public interface OrderMapper {
    String findById(String id);
}
"""
    mapper_xml = """\
<?xml version="1.0" encoding="UTF-8"?>
<mapper namespace="com.acme.shop.OrderMapper">
  <select id="findById" resultType="java.lang.String">
    SELECT * FROM orders WHERE id = #{id}
  </select>
</mapper>
"""
    internal_helper = """\
package com.acme.internal;

public class CommandRunner {
    public void run(String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
    }
}
"""
    fastjson_nested = _zip_bytes({
        "META-INF/maven/com.alibaba/fastjson/pom.properties": "groupId=com.alibaba\nartifactId=fastjson\nversion=1.2.47\n",
        "com/alibaba/fastjson/JSON.class": _fake_class("package com.alibaba.fastjson;\npublic class JSON { public static Object parse(String s) { return null; } }\n"),
    })
    internal_nested = _zip_bytes({
        "META-INF/maven/com.acme/acme-internal/pom.properties": "groupId=com.acme\nartifactId=acme-internal\nversion=2.0.0\n",
        "com/acme/internal/CommandRunner.class": _fake_class(internal_helper),
        "mapper/InternalMapper.xml": '<mapper namespace="com.acme.internal.InternalMapper"><select id="list">SELECT * FROM secret_cfg</select></mapper>',
    })

    fat_jar = tmp_path / "shop-boot.jar"
    fat_jar.write_bytes(_zip_bytes({
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nMain-Class: org.springframework.boot.loader.JarLauncher\n",
        "org/springframework/boot/loader/JarLauncher.class": b"loader-bytecode",
        "BOOT-INF/classes/com/acme/shop/OrderController.class": _fake_class(order_controller),
        "BOOT-INF/classes/com/acme/shop/OrderMapper.class": _fake_class(order_mapper),
        "BOOT-INF/classes/mapper/OrderMapper.xml": mapper_xml,
        "BOOT-INF/classes/application.yml": "server:\n  port: 9090\n",
        "BOOT-INF/lib/fastjson-1.2.47.jar": fastjson_nested,
        "BOOT-INF/lib/acme-internal-2.0.0.jar": internal_nested,
    }))

    ws = tmp_path / "ws_boot"
    # Filename contains 'cfr' -> auto-detects CFR engine without needing --decompiler-engine!
    res = _invoke(
        "init", str(fat_jar),
        "--decompiler", str(cfr_jar),
        "--jdk", str(jdk_home),
        "--skills", "tenant-idor",
        "-w", str(ws),
    )
    assert res.exit_code == 0, res.output
    assert "spring-boot-jar" in res.output
    assert "cfr" in res.output

    run_dir = ws / "run_001"
    # Spring Boot loader at zip root must NOT be decompiled into src/.
    assert not (run_dir / "src" / "src/main/java/org/springframework/boot/loader/JarLauncher.java").exists()
    # App classes, mapper XML, application.yml, and synthetic archive dependency POM exist.
    assert (run_dir / "src" / "src/main/java/com/acme/shop/OrderController.java").is_file()
    assert (run_dir / "src" / "src/main/resources/mapper/OrderMapper.xml").is_file()
    assert (run_dir / "src" / "META-INF/corvus-archive/pom.xml").is_file()
    # Nested lib is NOT decompiled into src/ unless requested via --include-lib.
    assert not (run_dir / "src" / "src/main/java/com/acme/internal/CommandRunner.java").exists()

    cfg = load_config(run_dir / "corvus.yaml")
    with BlackboardStore(run_dir / "run.db") as store:
        deps = [d.signature for d in q_deps(store)]
        assert "com.alibaba:fastjson:1.2.47" in deps
        assert "com.acme:acme-internal:2.0.0" in deps
        assert len(q_mapper(store, "OrderMapper")) == 1

        # On-demand decompiler tools in MCP broker can still inspect nested BOOT-INF/lib classes!
        broker = ToolBroker(
            RunContext(store, "run_001", run_dir / "src", run_dir),
            adapters=default_adapters(cfg, store=store),
        )
        inv_find = broker.invoke("decompile.find", {"pattern": "*fastjson.JSON"}, attempt_ref="human")
        assert inv_find.error is None, inv_find.error
        found = json.loads(inv_find.text)
        assert found["classes_total"] == 1
        assert found["classes"][0]["container"] == "BOOT-INF/lib/fastjson-1.2.47.jar"
        inv_cls = broker.invoke("decompile.class", {"fqcn": "com.alibaba.fastjson.JSON"}, attempt_ref="human")
        assert inv_cls.error is None, inv_cls.error
        decompiled = json.loads(inv_cls.text)
        assert decompiled["engine"] == "cfr"
        assert any("class JSON" in line["text"] for line in decompiled["lines"])

    # Now re-init with `--include-lib acme-internal-*.jar`: internal module classes & resources are included in src/!
    ws_inc = tmp_path / "ws_boot_inc"
    res2 = _invoke(
        "init", str(fat_jar),
        "--decompiler", str(cfr_jar),
        "--include-lib", "acme-internal-*.jar",
        "--jdk", str(jdk_home),
        "--skills", "cmd-injection",
        "-w", str(ws_inc),
    )
    assert res2.exit_code == 0, res2.output
    assert "1 nested lib jar(s) included" in res2.output
    run_inc = ws_inc / "run_001"
    assert (run_inc / "src" / "src/main/java/com/acme/internal/CommandRunner.java").is_file()
    assert (run_inc / "src" / "src/main/resources/mapper/InternalMapper.xml").is_file()


def test_war_archive_with_web_xml_env_var_and_servlets(tmp_path, monkeypatch):
    jdk_home = _make_fake_jdk(tmp_path)
    vineflower_jar = _make_engine_jar(tmp_path / "tools" / "vineflower.jar")
    monkeypatch.setenv("CORVUS_VINEFLOWER_JAR", str(vineflower_jar))
    monkeypatch.delenv("CORVUS_CFR_JAR", raising=False)

    servlet_java = """\
package com.acme.web;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class DiagServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String target = req.getParameter("target");
        new ProcessBuilder("sh", "-c", "ping " + target).start();
    }
}
"""
    web_xml = """\
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="4.0">
  <context-param>
    <param-name>spring.profiles.active</param-name>
    <param-value>prod</param-value>
  </context-param>
  <filter>
    <filter-name>AuthFilter</filter-name>
    <filter-class>com.acme.web.AuthFilter</filter-class>
  </filter>
  <filter-mapping>
    <filter-name>AuthFilter</filter-name>
    <url-pattern>/admin/*</url-pattern>
  </filter-mapping>
  <servlet>
    <servlet-name>DiagServlet</servlet-name>
    <servlet-class>com.acme.web.DiagServlet</servlet-class>
  </servlet>
  <servlet-mapping>
    <servlet-name>DiagServlet</servlet-name>
    <url-pattern>/diag</url-pattern>
  </servlet-mapping>
</web-app>
"""
    cc_nested = _zip_bytes({
        "META-INF/maven/commons-collections/commons-collections/pom.properties":
            "groupId=commons-collections\nartifactId=commons-collections\nversion=3.2.1\n",
        "org/apache/commons/collections/Transformer.class": b"stub",
    })
    war_path = tmp_path / "legacy-portal.war"
    war_path.write_bytes(_zip_bytes({
        "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
        "index.jsp": "<%@ page language='java' %><html>ok</html>\n",
        "WEB-INF/web.xml": web_xml,
        "WEB-INF/jsp/admin.jsp": "<h1>Admin</h1>\n",
        "WEB-INF/classes/com/acme/web/DiagServlet.class": _fake_class(servlet_java),
        "WEB-INF/classes/application.properties": "server.servlet.context-path=/portal\n",
        "WEB-INF/lib/commons-collections-3.2.1.jar": cc_nested,
    }))

    ws = tmp_path / "ws_war"
    # No --decompiler flag: picks up CORVUS_VINEFLOWER_JAR automatically and persists it to corvus.yaml!
    res = _invoke("init", str(war_path), "--jdk", str(jdk_home), "--skills", "cmd-injection", "-w", str(ws))
    assert res.exit_code == 0, res.output
    assert "war" in res.output

    run_dir = ws / "run_001"
    assert (run_dir / "src" / "src/main/java/com/acme/web/DiagServlet.java").is_file()
    assert (run_dir / "src" / "src/main/webapp/WEB-INF/web.xml").is_file()
    assert (run_dir / "src" / "src/main/webapp/index.jsp").is_file()
    assert (run_dir / "src" / "src/main/webapp/WEB-INF/jsp/admin.jsp").is_file()

    cfg = load_config(run_dir / "corvus.yaml")
    assert cfg.tools["decompiler"]["vineflower_jar"] == str(vineflower_jar.resolve())

    with BlackboardStore(run_dir / "run.db") as store:
        cfg_keys = {c.signature: c.details.get("value") for c in q_config(store)}
        assert cfg_keys["servlet.DiagServlet"] == "com.acme.web.DiagServlet"
        assert cfg_keys["servlet-mapping.DiagServlet"] == "/diag"
        assert cfg_keys["filter.AuthFilter"] == "com.acme.web.AuthFilter"
        assert cfg_keys["filter-mapping.AuthFilter"] == "/admin/*"
        assert cfg_keys["context-param.spring.profiles.active"] == "prod"
        assert cfg_keys["server.servlet.context-path"] == "/portal"
        assert any("commons-collections:commons-collections:3.2.1" in d.signature for d in q_deps(store))
        retained = [u for u in store.list_units() if u.applicable]
        assert len(retained) == 1
        assert retained[0].skill_id == "cmd-injection"


def test_package_filter_legacy_output_errors_and_incremental_jar(tmp_path, monkeypatch):
    monkeypatch.delenv("CORVUS_VINEFLOWER_JAR", raising=False)
    monkeypatch.delenv("CORVUS_CFR_JAR", raising=False)
    monkeypatch.setenv("CORVUS_TOOLS_DIR", str(tmp_path / "empty-tools"))

    jdk_home = _make_fake_jdk(tmp_path)
    # "legacy" in engine filename triggers Fernflower-style `<out>/classes.jar` archive output!
    legacy_jar = _make_engine_jar(tmp_path / "tools" / "vineflower-legacy.jar")

    app_v1 = tmp_path / "shaded-v1.jar"
    app_v1.write_bytes(_zip_bytes({
        "com/acme/app/SafeService.class": _fake_class("package com.acme.app;\npublic class SafeService { public String ok() { return \"ok\"; } }\n"),
        "org/vendor/noise/VendorClass.class": _fake_class("package org.vendor.noise;\npublic class VendorClass {}\n"),
    }))

    # 1. Missing decompiler (with auto-download disabled) fails cleanly and leaves no broken run_dir.
    ws_missing = tmp_path / "ws_missing"
    fail_missing = _invoke(
        "init", str(app_v1), "--jdk", str(jdk_home), "--maven-mode", "local_only", "-w", str(ws_missing),
    )
    assert fail_missing.exit_code == 1
    assert "--decompiler" in fail_missing.output and "CORVUS_VINEFLOWER_JAR" in fail_missing.output
    assert not (ws_missing / "run_001").exists()

    # 2. --commit rejected for archive targets.
    fail_commit = _invoke("init", str(app_v1), "--commit", "HEAD", "--decompiler", str(legacy_jar), "-w", str(ws_missing))
    assert fail_commit.exit_code == 1
    assert "--commit" in fail_commit.output

    # 3. Non-zip .jar rejected cleanly.
    bad_jar = tmp_path / "corrupt.jar"
    bad_jar.write_text("not a zip", encoding="utf-8")
    fail_zip = _invoke("init", str(bad_jar), "--decompiler", str(legacy_jar), "-w", str(ws_missing))
    assert fail_zip.exit_code == 1
    assert "valid ZIP" in fail_zip.output

    # 4. --package pointing to nonexistent package fails cleanly with package hint and rolls back run_dir.
    ws_bad_pkg = tmp_path / "ws_bad_pkg"
    fail_pkg = _invoke(
        "init", str(app_v1), "--decompiler", str(legacy_jar), "--jdk", str(jdk_home),
        "--package", "com.missing", "-w", str(ws_bad_pkg),
    )
    assert fail_pkg.exit_code == 1
    assert "com.acme" in fail_pkg.output
    assert not (ws_bad_pkg / "run_001").exists()

    # 5. --package com.acme filters out org.vendor.noise AND legacy Fernflower archive output unpacks cleanly.
    ws_inc = tmp_path / "ws_inc"
    ok1 = _invoke(
        "init", str(app_v1), "--decompiler", str(legacy_jar), "--jdk", str(jdk_home),
        "--package", "com.acme", "--skills", "cmd-injection", "-w", str(ws_inc),
    )
    assert ok1.exit_code == 0, ok1.output
    assert (ws_inc / "run_001" / "src" / "src/main/java/com/acme/app/SafeService.java").is_file()
    assert not (ws_inc / "run_001" / "src" / "src/main/java/org/vendor/noise/VendorClass.java").exists()

    # 6. Incremental JAR-to-JAR audit works after exporting baseline report.
    assert _invoke("report", "-w", str(ws_inc)).exit_code == 0
    app_v2 = tmp_path / "shaded-v2.jar"
    app_v2.write_bytes(_zip_bytes({
        "com/acme/app/SafeService.class": _fake_class("package com.acme.app;\npublic class SafeService { public String ok() { return \"ok\"; } }\n"),
        "com/acme/app/NewController.class": _fake_class(
            "package com.acme.app;\nimport org.springframework.web.bind.annotation.*;\n"
            "@RestController public class NewController { @GetMapping(\"/x\") public void x(@RequestParam String c) throws Exception { Runtime.getRuntime().exec(c); } }\n"
        ),
    }))
    ok2 = _invoke(
        "init", str(app_v2), "--decompiler", str(legacy_jar), "--jdk", str(jdk_home),
        "--package", "com.acme", "--skills", "cmd-injection", "--base", "latest", "-w", str(ws_inc),
    )
    assert ok2.exit_code == 0, ok2.output
    assert "incremental: base run_001" in ok2.output
    assert (ws_inc / "run_002" / "src" / "src/main/java/com/acme/app/NewController.java").is_file()


def test_from_config_auto_discovers_env_vars_without_explicit_engines(tmp_path, monkeypatch):
    jar = _make_engine_jar(tmp_path / "vineflower.jar")
    monkeypatch.setenv("CORVUS_VINEFLOWER_JAR", str(jar))
    monkeypatch.delenv("CORVUS_CFR_JAR", raising=False)

    from corvus.config import CorvusConfig
    adapter = DecompilerAdapter.from_config(CorvusConfig())
    assert adapter.engines == {"vineflower": jar}
    assert adapter.default_engine == "vineflower"

    # Explicit empty engines list still disables auto-discovery.
    disabled = DecompilerAdapter.from_config(CorvusConfig(tools={"decompiler": {"engines": []}}))
    assert disabled.engines == {}


def test_war_without_own_classes_extra_artifact_and_resilient_config_parsing(tmp_path, monkeypatch):
    monkeypatch.delenv("CORVUS_VINEFLOWER_JAR", raising=False)
    monkeypatch.delenv("CORVUS_CFR_JAR", raising=False)

    jdk_home = _make_fake_jdk(tmp_path)
    vineflower_jar = _make_engine_jar(tmp_path / "tools" / "vineflower.jar")

    # 1. WAR with 0 classes in WEB-INF/classes/ (business classes live in WEB-INF/lib/acme-web.jar)
    acme_web_jar = _zip_bytes({
        "META-INF/maven/com.acme/acme-web/pom.properties": "groupId=com.acme\nartifactId=acme-web\nversion=1.0.0\n",
        "com/acme/web/ShellController.class": _fake_class(
            "package com.acme.web;\nimport org.springframework.web.bind.annotation.*;\n"
            "@RestController public class ShellController {\n"
            "  @GetMapping(\"/run\") public void run(@RequestParam String c) throws Exception { Runtime.getRuntime().exec(c); }\n"
            "}\n"
        ),
    })
    thin_war = tmp_path / "thin-app.war"
    thin_war.write_bytes(_zip_bytes({
        "WEB-INF/web.xml": "<web-app version='4.0'><display-name>thin</display-name></web-app>\n",
        "WEB-INF/lib/acme-web-1.0.0.jar": acme_web_jar,
    }))

    ws_thin = tmp_path / "ws_thin"
    # Even without --decompiler, a WAR with 0 own classes and no --include-lib warns cleanly instead of crashing.
    res_thin = _invoke("init", str(thin_war), "--jdk", str(jdk_home), "--skills", "cmd-injection", "-w", str(ws_thin))
    assert res_thin.exit_code == 0, res_thin.output
    assert "--include-lib" in res_thin.output

    # Bad --include-lib glob fails cleanly with list of available nested jars and rolls back run_dir.
    ws_bad_lib = tmp_path / "ws_bad_lib"
    res_bad = _invoke(
        "init", str(thin_war), "--decompiler", str(vineflower_jar), "--jdk", str(jdk_home),
        "--include-lib", "nope-*.jar", "-w", str(ws_bad_lib),
    )
    assert res_bad.exit_code == 1
    assert "acme-web-1.0.0.jar" in res_bad.output
    assert not (ws_bad_lib / "run_001").exists()

    # 2. Extra `-a` dependency jar + Maven-filtered invalid YAML (`@profile@`) + non-UTF-8 `.properties`
    extra_dep = tmp_path / "commons-collections-3.2.1.jar"
    extra_dep.write_bytes(_zip_bytes({
        "META-INF/maven/commons-collections/commons-collections/pom.properties":
            "groupId=commons-collections\nartifactId=commons-collections\nversion=3.2.1\n",
        "org/apache/commons/collections/InvokerTransformer.class": b"stub",
    }))
    messy_jar = tmp_path / "messy-app.jar"
    messy_jar.write_bytes(_zip_bytes({
        "com/acme/Messy.class": _fake_class("package com.acme;\npublic class Messy {}\n"),
        "application.yml": "spring:\n  profiles:\n    active: @spring.profiles.active@\n",
        "application-legacy.properties": b"# \xb2\xe2\xca\xd4\napp.name=legacy\n",
    }))

    ws_messy = tmp_path / "ws_messy"
    res_messy = _invoke(
        "init", str(messy_jar),
        "-a", str(extra_dep),
        "--decompiler", str(vineflower_jar),
        "--jdk", str(jdk_home),
        "--skills", "deserialization",
        "-w", str(ws_messy),
    )
    assert res_messy.exit_code == 0, res_messy.output
    run_dir = ws_messy / "run_001"
    with BlackboardStore(run_dir / "run.db") as store:
        arts = store.list_artifacts()
        assert len(arts) == 2
        assert {a.role for a in arts} == {"app", "dependency"}
        assert any("commons-collections:commons-collections:3.2.1" in d.signature for d in q_deps(store))
        assert any(c.signature == "app.name" for c in q_config(store))
        cfg = load_config(run_dir / "corvus.yaml")
        broker = ToolBroker(
            RunContext(store, "run_001", run_dir / "src", run_dir),
            adapters=default_adapters(cfg, store=store),
        )
        inv = broker.invoke("decompile.find", {"pattern": "*InvokerTransformer"}, attempt_ref="human")
        assert inv.error is None, inv.error
        assert json.loads(inv.text)["classes_total"] == 1

