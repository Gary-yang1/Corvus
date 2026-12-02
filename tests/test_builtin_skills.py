"""End-to-end indexing and prefiltering tests for all 12 new built-in skills + expanded deserialization."""

from __future__ import annotations

from pathlib import Path
from textwrap import dedent

from corvus import models as m
from corvus.indexer.query import build_index, q_sinks
from corvus.prefilter import generate_and_prefilter_units
from corvus.skills import discover_skills
from corvus.store import BlackboardStore

ROOT = Path(__file__).resolve().parents[1]
SKILLS_DIR = ROOT / "skills"


def _run_prefilter(tmp_path: Path, files: dict[str, str], skill_ids: list[str]) -> tuple[list[m.AuditUnit], list[m.TargetSymbol]]:
    src = tmp_path / "src"
    src.mkdir(parents=True, exist_ok=True)
    for rel, body in files.items():
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(dedent(body).lstrip("\n"), encoding="utf-8")
    with BlackboardStore(tmp_path / "run.db") as store:
        store.init_schema()
        store.create_project(m.Project(id="p1", repo_identity="test/skills", created_at="2026-12-01T00:00:00Z"))
        store.create_run(m.AuditRun(id="run_001", project_id="p1"))
        build_index(store, "run_001", src)
        skills = list(discover_skills(SKILLS_DIR, enabled=skill_ids).values())
        units = generate_and_prefilter_units(store, "run_001", skills, closure_depth=12)
        sinks = q_sinks(store)
        return units, sinks


def test_sql_injection_catches_mybatis_jdbc_jpa_mp_and_excludes_constant_prepared_stmt(tmp_path: Path):
    units, _ = _run_prefilter(tmp_path, {
        "src/main/java/demo/UserMapper.java": """
            package demo;
            public interface UserMapper {
                String findSorted(String sort);
            }
        """,
        "src/main/resources/demo/UserMapper.xml": """
            <mapper namespace="demo.UserMapper">
              <select id="findSorted">SELECT * FROM users ORDER BY ${sort}</select>
            </mapper>
        """,
        "src/main/java/demo/SqlController.java": """
            package demo;
            import java.sql.Connection;
            import java.sql.Statement;
            import javax.persistence.EntityManager;
            import com.baomidou.mybatisplus.core.conditions.query.QueryWrapper;
            import org.springframework.jdbc.core.JdbcTemplate;
            import org.springframework.web.bind.annotation.*;

            @RestController
            public class SqlController {
                private UserMapper mapper;
                private JdbcTemplate jdbcTemplate;
                private EntityManager em;

                @GetMapping("/mybatis")
                public String mybatis(@RequestParam String sort) { return mapper.findSorted(sort); }

                @GetMapping("/stmt")
                public void stmt(Connection conn, @RequestParam String name) throws Exception {
                    conn.createStatement().executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
                }

                @GetMapping("/safe-prep")
                public void safePrep(Connection conn) throws Exception {
                    conn.prepareStatement("SELECT * FROM users WHERE id = ?");
                }

                @GetMapping("/unsafe-prep")
                public void unsafePrep(Connection conn, @RequestParam String id) throws Exception {
                    conn.prepareStatement("SELECT * FROM users WHERE id = " + id);
                }

                @GetMapping("/jpa")
                public void jpa(@RequestParam String kw) {
                    em.createNativeQuery("SELECT * FROM users WHERE name = '" + kw + "'");
                }

                @GetMapping("/mp")
                public void mp(@RequestParam String cond) {
                    QueryWrapper<Object> w = new QueryWrapper<>();
                    w.apply("name = '" + cond + "'");
                }

                @GetMapping("/jdbctemplate")
                public void jt(@RequestParam String col) {
                    jdbcTemplate.queryForList("SELECT " + col + " FROM users");
                }
            }
        """,
    }, ["sql-injection"])

    retained = [u for u in units if u.applicable]
    excluded = [u for u in units if not u.applicable]
    retained_entries = {u.prefilter["entry_symbol"] for u in retained}
    assert any("#mybatis(" in e for e in retained_entries)
    assert any("#stmt(" in e for e in retained_entries)
    assert any("#unsafePrep(" in e for e in retained_entries)
    assert any("#jpa(" in e for e in retained_entries)
    assert any("#mp(" in e for e in retained_entries)
    assert any("#jt(" in e for e in retained_entries)
    # Compile-time constant `conn.prepareStatement("SELECT * FROM users WHERE id = ?")` is cleanly excluded!
    assert any("#safePrep(" in u.prefilter["entry_symbol"] for u in excluded)
    assert not any("#safePrep(" in e for e in retained_entries)


def test_path_traversal_ssrf_expression_xxe_jndi_jdbc_skills(tmp_path: Path):
    units, _ = _run_prefilter(tmp_path, {
        "src/main/java/demo/VulnController.java": """
            package demo;
            import java.io.FileInputStream;
            import java.net.URL;
            import java.nio.file.Files;
            import java.nio.file.Path;
            import java.sql.DriverManager;
            import java.util.zip.ZipInputStream;
            import javax.naming.InitialContext;
            import javax.xml.parsers.DocumentBuilderFactory;
            import org.dom4j.DocumentHelper;
            import org.springframework.expression.spel.standard.SpelExpressionParser;
            import org.springframework.web.bind.annotation.*;
            import org.springframework.web.client.RestTemplate;
            import org.springframework.web.multipart.MultipartFile;
            import org.apache.commons.text.StringSubstitutor;

            @RestController
            public class VulnController {
                private RestTemplate restTemplate;

                @GetMapping("/read")
                public byte[] read(@RequestParam String file) throws Exception {
                    return Files.readAllBytes(Path.of("/data", file));
                }

                @PostMapping("/upload")
                public void upload(MultipartFile file, @RequestParam String name) throws Exception {
                    file.transferTo(Path.of("/uploads", name));
                }

                @PostMapping("/unzip")
                public void unzip(ZipInputStream zis) throws Exception {
                    zis.getNextEntry();
                }

                @GetMapping("/fetch")
                public String fetch(@RequestParam String url) throws Exception {
                    new URL(url).openStream();
                    return restTemplate.getForObject(url, String.class);
                }

                @GetMapping("/expr")
                public Object expr(@RequestParam String e) {
                    StringSubstitutor.createInterpolator().replace(e);
                    return new SpelExpressionParser().parseExpression(e).getValue();
                }

                @PostMapping("/xml")
                public void parseXml(@RequestBody String body) throws Exception {
                    DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(body);
                    DocumentHelper.parseText(body);
                }

                @GetMapping("/connect")
                public void connect(@RequestParam String name, @RequestParam String jdbcUrl) throws Exception {
                    new InitialContext().lookup(name);
                    DriverManager.getConnection(jdbcUrl);
                }
            }
        """,
    }, ["path-traversal-file", "ssrf", "expression-injection", "xxe", "jndi-jdbc-injection"])

    by_skill: dict[str, list[m.AuditUnit]] = {}
    for u in units:
        if u.applicable:
            by_skill.setdefault(u.skill_id, []).append(u)

    assert len(by_skill["path-traversal-file"]) == 3
    assert len(by_skill["ssrf"]) == 2
    assert len(by_skill["expression-injection"]) == 2
    assert len(by_skill["xxe"]) == 2
    assert len(by_skill["jndi-jdbc-injection"]) == 2


def test_auth_bypass_spring_config_xss_crypto_ldap_deps_and_expanded_deser(tmp_path: Path):
    units, _ = _run_prefilter(tmp_path, {
        "pom.xml": """
            <project xmlns="http://maven.apache.org/POM/4.0.0">
              <groupId>demo</groupId><artifactId>app</artifactId><version>1.0</version>
              <dependencies>
                <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
                <dependency><groupId>org.apache.shiro</groupId><artifactId>shiro-core</artifactId><version>1.2.4</version></dependency>
                <dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.9</version></dependency>
              </dependencies>
            </project>
        """,
        "src/main/resources/application.yml": """
            management:
              endpoints:
                web:
                  exposure:
                    include: "*"
            spring:
              h2:
                console:
                  enabled: true
              datasource:
                password: "${DB_PASS}"
            jwt:
              secret: "hardcoded-weak-jwt-secret-123"
        """,
        "src/main/java/demo/SecurityConfig.java": """
            package demo;
            import org.springframework.security.web.SecurityFilterChain;
            public class SecurityConfig {
                public SecurityFilterChain chain() { return null; }
            }
        """,
        "src/main/java/demo/InternalHelperService.java": """
            package demo;
            public class InternalHelperService {
                public void helperOnly() {}
            }
        """,
        "src/main/java/demo/AdminController.java": """
            package demo;
            import javax.crypto.Cipher;
            import javax.naming.directory.DirContext;
            import javax.servlet.http.HttpServletResponse;
            import javax.xml.xpath.XPathFactory;
            import com.thoughtworks.xstream.XStream;
            import com.esotericsoftware.kryo.Kryo;
            import io.jsonwebtoken.Jwts;
            import org.bson.Document;
            import org.springframework.web.bind.annotation.*;
            import redis.clients.jedis.Jedis;

            @RestController
            @RequestMapping("/admin")
            public class AdminController {
                @GetMapping("/redirect")
                public void redirect(@RequestParam String next, HttpServletResponse resp) throws Exception {
                    resp.sendRedirect(next);
                }

                @GetMapping("/crypto")
                public String crypto(@RequestParam String sub) throws Exception {
                    Cipher.getInstance("AES/ECB/PKCS5Padding");
                    return Jwts.builder().signWith(null, "secret").toString();
                }

                @GetMapping("/query")
                public void queries(DirContext ctx, Jedis jedis, @RequestParam String q) throws Exception {
                    ctx.search("ou=users", "(uid=" + q + ")", null);
                    XPathFactory.newInstance().newXPath().evaluate("//user[@name='" + q + "']", (Object) null);
                    Document.parse("{user: '" + q + "'}");
                    jedis.eval("return redis.call('get', '" + q + "')");
                }

                @PostMapping("/deser")
                public void deser(@RequestBody String xml, Kryo kryo) {
                    new XStream().fromXML(xml);
                    kryo.readClassAndObject(null);
                }
            }
        """,
    }, [
        "auth-bypass-bfla",
        "spring-config-exposure",
        "xss-open-redirect",
        "crypto-secrets",
        "ldap-xpath-nosql-injection",
        "dependency-cve-reachability",
        "deserialization",
    ])

    by_skill: dict[str, list[m.AuditUnit]] = {}
    for u in units:
        if u.applicable:
            by_skill.setdefault(u.skill_id, []).append(u)

    # auth-bypass-bfla: retains all 4 @RestController web endpoints, skips InternalHelperService (pojo)
    assert len(by_skill["auth-bypass-bfla"]) == 4
    assert all("AdminController" in u.prefilter["entry_symbol"] for u in by_skill["auth-bypass-bfla"])
    assert any("SecurityConfig.java" in p for p in by_skill["auth-bypass-bfla"][0].dep_files)

    # spring-config-exposure: 1 grouped unit for application.yml (not 2 separate units!) + 1 unit for SecurityConfig
    assert len(by_skill["spring-config-exposure"]) == 2
    yml_unit = next(u for u in by_skill["spring-config-exposure"] if "matched_keys" in u.prefilter)
    assert "management.endpoints.web.exposure.include" in yml_unit.prefilter["matched_keys"]
    assert "spring.h2.console.enabled" in yml_unit.prefilter["matched_keys"]

    # xss-open-redirect: sendRedirect retained
    assert len(by_skill["xss-open-redirect"]) == 1

    # crypto-secrets: Cipher + Jwts.signWith + jwt.secret (and NOT ${DB_PASS} placeholder!)
    crypto_patterns = {u.prefilter["sink_pattern"] for u in by_skill["crypto-secrets"]}
    assert "config:hardcoded_secret" in crypto_patterns
    assert "javax.crypto.Cipher#getInstance" in crypto_patterns
    assert "io.jsonwebtoken.JwtBuilder#signWith" in crypto_patterns
    secret_units = [u for u in by_skill["crypto-secrets"] if u.prefilter["sink_pattern"] == "config:hardcoded_secret"]
    assert len(secret_units) == 1
    assert "jwt.secret" in secret_units[0].prefilter["sink_symbol"]

    # ldap-xpath-nosql-injection: DirContext + XPath + Mongo Document.parse + Jedis.eval
    assert len(by_skill["ldap-xpath-nosql-injection"]) == 4

    # dependency-cve-reachability: matches log4j-core + shiro-core, ignores slf4j-api
    dep_targets = {u.prefilter["target_symbol"] for u in by_skill["dependency-cve-reachability"]}
    assert dep_targets == {
        "dep:org.apache.logging.log4j:log4j-core:2.14.1",
        "dep:org.apache.shiro:shiro-core:1.2.4",
    }

    # deserialization (expanded): catches XStream#fromXML + Kryo#readClassAndObject
    deser_patterns = {u.prefilter["sink_pattern"] for u in by_skill["deserialization"]}
    assert {"com.thoughtworks.xstream.XStream#fromXML", "com.esotericsoftware.kryo.Kryo#readClassAndObject"} <= deser_patterns


def test_config_skills_cleanly_prune_when_absent(tmp_path: Path):
    units, _ = _run_prefilter(tmp_path, {
        "pom.xml": """
            <project xmlns="http://maven.apache.org/POM/4.0.0">
              <groupId>demo</groupId><artifactId>clean</artifactId><version>1.0</version>
              <dependencies>
                <dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.9</version></dependency>
              </dependencies>
            </project>
        """,
        "src/main/java/demo/Clean.java": "package demo; public class Clean {}\n",
    }, ["spring-config-exposure", "dependency-cve-reachability"])

    assert len(units) == 2
    assert all(not u.applicable and u.status == m.UnitStatus.not_applicable for u in units)


def test_builtin_skills_query_categories_match_indexers():
    """Ensure every q.sinks / q.filters / q.entries literal in built-in SKILL.md matches known indexer enums."""
    import re
    from corvus.indexer import config_dep_index, java_index

    known_sinks = set(java_index._SINKS.values()) | {"hardcoded_secret", "sqli_dynamic_concat"}
    known_filters = set(config_dep_index._CONTROLS.values())
    known_entries = {
        "http", "http_spring", "http_jaxrs", "servlet", "rpc", "grpc", "dubbo",
        "mq", "scheduled", "websocket", "netty", "graphql", "struts", "struts2",
    }

    pattern = re.compile(r'q\.(sinks|filters|entries)\(\s*["\']([^"\']+)["\']\s*\)')
    checked = 0
    for skill_md in sorted(SKILLS_DIR.glob("*/SKILL.md")):
        text = skill_md.read_text(encoding="utf-8")
        for op, arg in pattern.findall(text):
            checked += 1
            if op == "sinks":
                assert arg in known_sinks, f"{skill_md}: unknown q.sinks({arg!r}) (known: {sorted(known_sinks)})"
            elif op == "filters":
                assert arg in known_filters, f"{skill_md}: unknown q.filters({arg!r})"
            elif op == "entries":
                assert arg in known_entries, f"{skill_md}: unknown q.entries({arg!r})"
    assert checked >= 15
    cmd_text = (SKILLS_DIR / "cmd-injection" / "SKILL.md").read_text(encoding="utf-8")
    assert 'q.sinks("cmd_injection")' in cmd_text
    assert 'q.sinks("EXEC")' not in cmd_text
