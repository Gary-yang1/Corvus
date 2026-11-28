from pathlib import Path
from textwrap import dedent

import pytest

from corvus.indexer.query import (
    build_index,
    q_callees,
    q_callers,
    q_config,
    q_deps,
    q_entries,
    q_filters,
    q_impls,
    q_mapper,
    q_sinks,
    q_symbol,
)
from corvus.models import AuditRun, Project
from corvus.store import BlackboardStore


SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "sample"
START = "java:java.lang.ProcessBuilder#start()"
RUN_SHELL = "java:demo.ops.ShellRunner#runShell(java.lang.String)"
RUN_ARGS = "java:demo.ops.ShellRunner#runArgs(java.lang.String[])"
AGENT_VERSION = "java:demo.ops.NodeDiagnostics#agentVersion()"


@pytest.fixture
def store(tmp_path):
    with BlackboardStore(tmp_path / "run.db") as db:
        db.init_schema()
        db.create_project(Project(id="sample", repo_identity="test-snapshot", created_at="2026-11-27"))
        db.create_run(AuditRun(id="run", project_id="sample"))
        yield db


@pytest.fixture
def sample(store):
    build_index(store, "run", SAMPLE)
    return store


def write_files(root: Path, files: dict[str, str]) -> Path:
    root.mkdir()
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(dedent(content).lstrip("\n"), encoding="utf-8")
    return root


def test_sample_mapper_and_table_paths(sample):
    preview, = q_mapper(sample, "CardMapper.previewTitle")
    member, = q_mapper(sample, "java:demo.cards.CardMapper#memberTitle(java.lang.String,java.lang.String)")
    assert preview.tables == member.tables == ["training_card"]
    assert preview.where_columns == ["card_code"]
    assert member.where_columns == ["card_code", "tenant_id"]
    assert (preview.start_line, preview.end_line) == (3, 6)
    assert preview.bound_parameters == ["code"]
    assert not q_sinks(sample, "sqli_dynamic_concat")

    method = "java:demo.cards.CardMapper#previewTitle(java.lang.String)"
    call_to_mapper, = q_callers(sample, preview.id)
    assert (call_to_mapper.src, call_to_mapper.kind, call_to_mapper.resolved) == (method, "mapper", True)
    table_edge, = q_callees(sample, preview.id)
    assert (table_edge.dst, table_edge.kind) == ("table:training_card", "reads_table")
    archive = q_callees(sample, "CardQueries#archivedTitle")
    assert any("ArchiveCatalog#titleFor" in link.dst and not link.resolved for link in archive)
    assert q_entries(sample, "pojo")


def test_sample_sinks_and_reverse_calls(sample):
    starts = [item for item in q_sinks(sample, "cmd_injection") if item.symbol_id == START]
    sites = {(site.caller_symbol, site.context_symbol): site.all_args_constant for site in starts}
    assert sites == {(RUN_SHELL, None): False, (RUN_ARGS, None): False, (RUN_ARGS, AGENT_VERSION): True}
    derived, = (site for site in starts if site.context_symbol == AGENT_VERSION)
    assert derived.origin_id == next(site.id for site in starts if site.caller_symbol == RUN_ARGS and not site.context_symbol)
    assert {item.path_or_pattern for item in q_sinks(sample, "deserialization")} == {
        "java.io.ObjectInputStream#readObject", "com.alibaba.fastjson.JSON#parseObject",
    }
    assert all(not item.all_args_constant for item in q_sinks(sample, "deserialization"))

    assert {edge.src for edge in q_callers(sample, "ProcessBuilder#start")} == {RUN_SHELL, RUN_ARGS}
    shell_origins = {
        edge.src for edge in q_callers(sample, START, depth=2) if edge.dst == RUN_SHELL and edge.resolved
    }
    assert shell_origins == {
        "java:demo.ops.NodeDiagnostics#pingNode(java.lang.String)",
        "java:demo.ops.NodeDiagnostics#traceNode(java.lang.String)",
    }


def test_sample_maven_versions_and_lines(sample):
    deps = {record.signature: record for record in q_deps(sample)}
    fastjson, = q_deps(sample, "com.alibaba:fastjson:*")
    assert fastjson.id == "dep:com.alibaba:fastjson:1.2.47"
    assert (fastjson.path, fastjson.start_line) == ("pom.xml", 12)
    collections = deps["commons-collections:commons-collections:3.2.1"]
    assert (collections.path, collections.start_line) == ("pom.xml", 17)


def test_java_declarations_type_scopes_and_implementations(store, tmp_path):
    root = write_files(tmp_path / "src", {
        "model/Processor.java": """
            package model;
            public interface Processor { void run(String value); }
        """,
        "model/Base.java": """
            package model;
            public abstract class Base implements Processor {
                public void run(String value) {}
                public void run(int value) {}
            }
        """,
        "model/Impl.java": """
            package model;
            import org.springframework.context.annotation.Primary;
            @Primary
            public class Impl extends Base {
                public void run(String value) {}
            }
            enum Color { RED; public int code() { return 1; } }
        """,
        "app/History.java": """
            package app;
            import model.Impl;
            import model.Processor;
            import jakarta.annotation.Resource;
            class History {
                @Resource(name="primary") private Processor processor;
                public void run(String input) {
                    final Impl impl = new Impl();
                    this.processor.run(input);
                    { Impl processor = impl; processor.run(3); }
                    processor.run("done");
                    outside().handle();
                }
            }
        """,
    })
    build_index(store, "run", root)
    (base, impl) = q_impls(store, "model.Processor")
    assert (base.id, impl.id, impl.annotations) == ("java:model.Base", "java:model.Impl", ["@Primary"])
    assert [record.id for record in q_impls(store, "model.Processor#run")] == [
        "java:model.Base#run(java.lang.String)", "java:model.Impl#run(java.lang.String)",
    ]
    field = q_symbol(store, "app.History.processor")
    assert field.details["type"] == "model.Processor"
    assert field.annotations == ['@Resource(name="primary")']
    assert q_symbol(store, "model.Color").details["declaration_kind"] == "enum"
    run = q_symbol(store, "History#run")
    assert (run.path, run.start_line, run.end_line) == ("app/History.java", 7, 13)
    assert run.signature == "public void run(String input)"
    links = {edge.dst: edge.resolved for edge in q_callees(store, run.id)}
    assert links["java:model.Processor#run(java.lang.String)"]
    assert links["java:model.Base#run(int)"]
    assert links["java:model.Impl#<init>()"]
    assert links["java:outside()#handle()"] is False
    assert {edge.dst for edge in q_callees(store, "model.Processor#run") if edge.kind == "dispatch"} == {
        "java:model.Base#run(java.lang.String)", "java:model.Impl#run(java.lang.String)",
    }


def test_framework_entries_and_global_controls(store, tmp_path):
    root = write_files(tmp_path / "src", {
        "Surfaces.java": """
            package app;
            import jakarta.servlet.Filter;
            import jakarta.servlet.http.HttpServlet;
            import jakarta.ws.rs.*;
            import java.io.ObjectInputFilter;
            import org.apache.ibatis.plugin.Interceptor;
            import org.aspectj.lang.annotation.Aspect;
            import org.springframework.http.converter.HttpMessageConverter;
            import org.springframework.web.bind.annotation.*;
            import org.springframework.web.servlet.HandlerInterceptor;
            import org.springframework.security.web.SecurityFilterChain;
            import org.apache.dubbo.config.annotation.DubboService;
            import org.springframework.scheduling.annotation.Scheduled;
            import org.springframework.kafka.annotation.KafkaListener;
            import org.springframework.amqp.rabbit.annotation.RabbitListener;
            import com.fasterxml.jackson.databind.jsontype.PolymorphicTypeValidator;
            import com.baomidou.mybatisplus.extension.plugins.inner.TenantLineInnerInterceptor;

            @RestController @RequestMapping("/items") class Web {
                @PatchMapping(path="/{id}") void update() {}
            }
            @Path("/jax") class Resource { @GET @Path("list") void list() {} }
            class Server extends HttpServlet { void doGet() {} void doPost() {} }
            abstract class Middle implements Filter {}
            class WebFilter extends Middle { public void doFilter() {} }
            class HttpInterceptor implements HandlerInterceptor { public boolean preHandle() { return true; } }
            class Converter implements HttpMessageConverter<String> { public String read() { return ""; } }
            @DubboService class Remote { public void deliver() {} }
            class Jobs {
                @Scheduled(fixedDelay=1) void refresh() {}
                @KafkaListener(topics="alpha") void fromKafka() {}
                @RabbitListener(queues="beta") void fromRabbit() {}
            }
            @Aspect class Config implements Interceptor {
                TenantLineInnerInterceptor tenant;
                PolymorphicTypeValidator validator;
                SecurityFilterChain chain() { return null; }
                ObjectInputFilter filter() { return null; }
            }
        """,
    })
    build_index(store, "run", root)
    assert {entry.protocol_or_category for entry in q_entries(store)} == {
        "web", "jaxrs", "servlet", "filter", "interceptor", "converter", "rpc", "mq", "scheduled",
    }
    assert [entry.path_or_pattern for entry in q_entries(store, "web")] == ["/items/{id}"]
    assert [entry.path_or_pattern for entry in q_entries(store, "jaxrs")] == ["/jax/list"]
    assert {entry.path_or_pattern for entry in q_entries(store, "mq")} == {"fromKafka", "fromRabbit"}
    assert {entry.protocol_or_category for entry in q_filters(store)} == {
        "filter", "interceptor", "mybatis_interceptor", "tenant_interceptor", "aspect",
        "spring_security", "polymorphic_type_validator", "object_input_filter",
    }
    assert q_filters(store, "aspect")[0].symbol_id == "java:app.Config"


def test_sink_constants_are_call_site_specific(store, tmp_path):
    root = write_files(tmp_path / "src", {
        "CommandQueries.java": """
            package app;
            import static java.lang.Runtime.getRuntime;
            import java.io.ObjectInputStream;
            import org.apache.commons.exec.CommandLine;
            final class CommandQueries {
                void inspect(String input, ObjectInputStream stream) throws Exception {
                    final String stable = "a" + "b";
                    new ProcessBuilder(stable).start(); new ProcessBuilder(input).start();
                    ProcessBuilder isolated = new ProcessBuilder("stable");
                    isolated.start();
                    ProcessBuilder changeable = new ProcessBuilder("stable");
                    changeable.command(input);
                    changeable.start();
                    getRuntime().exec("fixed");
                    stream.readObject();
                    changeable.command();
                    changeable.command("fixed").start();
                    CommandLine.parse(input);
                }
            }
        """,
    })
    build_index(store, "run", root)
    starts = [sink for sink in q_sinks(store, "cmd_injection") if sink.symbol_id == START]
    assert sorted((site.line, site.all_args_constant) for site in starts) == [
        (8, False), (8, True), (10, True), (13, False), (17, True),
    ]
    assert len({site.id for site in starts}) == 5
    setters = [site for site in q_sinks(store) if site.path_or_pattern == "java.lang.ProcessBuilder#command"]
    assert sorted((site.line, site.all_args_constant) for site in setters) == [(12, False), (17, True)]
    commons, = [site for site in q_sinks(store) if site.path_or_pattern == "org.apache.commons.exec.CommandLine#parse"]
    assert not commons.all_args_constant
    runtime, = [sink for sink in q_sinks(store) if sink.path_or_pattern == "java.lang.Runtime#exec"]
    assert runtime.all_args_constant
    stream, = q_sinks(store, "deserialization")
    assert not stream.all_args_constant


def test_mybatis_dynamic_sql_fragments_and_annotations(store, tmp_path):
    root = write_files(tmp_path / "src", {
        "Tables.xml": """
            <!DOCTYPE mapper SYSTEM "urn:mybatis-test-dtd">
            <mapper namespace="app.Tables">
              <sql id="fields">SELECT name FROM ${alias}.card</sql>
              <sql id="where"><where>
                c.tenant_id = #{tenant} AND LOWER(c.code) = #{code}
                <if test="order != null">AND c.sort = ${order}</if>
              </where></sql>
            </mapper>
        """,
        "CardRepo.xml": """
            <mapper namespace="app.CardRepo">
              <select id="rows">
                <include refid="app.Tables.fields"><property name="alias" value="catalog"/></include>
                c <include refid="app.Tables.where"/>
                ORDER BY c.name
              </select>
              <update id="rename">UPDATE second_card SET name = #{name} WHERE code = #{code}</update>
            </mapper>
        """,
        "CardRepo.java": """
            package app;
            import org.apache.ibatis.annotations.Select;
            interface CardRepo {
                String rows(String tenant, String code, String order);
                @Select({
                    "SELECT t.name FROM third_card t",
                    "WHERE t.code = #{code} AND t.name = ${name}"
                })
                String direct(String code, String name);
                @Select({
                    "<script>",
                    "SELECT name FROM fourth_card",
                    "<where>tenant_id = #{tenant} AND name = ${name}</where>",
                    "</script>"
                })
                String script(String tenant, String name);
            }
        """,
    })
    tables = root / "Tables.xml"
    tables.write_text(tables.read_text(encoding="utf-8"), encoding="utf-16")
    build_index(store, "run", root)
    rows, = q_mapper(store, "CardRepo.rows")
    assert (rows.start_line, rows.end_line) == (2, 6)
    assert rows.tables == ["catalog.card"]
    assert rows.where_columns == ["code", "sort", "tenant_id"]
    assert rows.dynamic_parameters == ["order"]
    assert rows.bound_parameters == ["code", "tenant"]
    assert rows.dynamic_lines == [6]
    assert "<include" in rows.raw_sql and "<include" not in rows.sql
    assert q_symbol(store, "mybatis:app.Tables.fields").kind == "sql_fragment"
    assert {edge.dst for edge in q_callees(store, rows.id) if edge.kind == "include"} == {
        "mybatis:app.Tables.fields", "mybatis:app.Tables.where",
    }
    rename, = q_mapper(store, "CardRepo.rename")
    assert [(edge.kind, edge.dst) for edge in q_callees(store, rename.id)] == [
        ("writes_table", "table:second_card"),
    ]
    direct, = q_mapper(store, "CardRepo#direct")
    assert direct.tables == ["third_card"]
    assert direct.dynamic_parameters == ["name"]
    script, = q_mapper(store, "CardRepo#script")
    assert script.tables == ["fourth_card"]
    assert script.where_columns == ["name", "tenant_id"]
    assert {(site.path, site.line) for site in q_sinks(store, "sqli_dynamic_concat")} == {
        ("Tables.xml", 6), ("CardRepo.java", 7), ("CardRepo.java", 13),
    }


def test_config_and_dependency_metadata_survives_rebuild_and_reopen(store, tmp_path):
    root = write_files(tmp_path / "src", {
        "pom.xml": """
            <project xmlns="http://maven.apache.org/POM/4.0.0">
              <groupId>example</groupId>
              <artifactId>test</artifactId>
              <version>2.1</version>
              <properties><lib.version>${project.version}.0</lib.version></properties>
              <dependencies>
                <dependency><groupId>demo</groupId><artifactId>library</artifactId><version>${lib.version}</version></dependency>
              </dependencies>
            </project>
        """,
        "build.gradle": """
            dependencies {
                implementation("demo:library:2.1.0")
                testImplementation 'demo:other:1.0'
            }
        """,
        "application.yml": """
            security:
              enabled: true
              rules:
                - name: alpha
            ---
            security:
              enabled: false
        """,
        "application-test.properties": r"""
            # Comment
            security.enabled : false
            security.rules.authorized\ key = alpha,\
                beta
        """,
    })
    first = build_index(store, "run", root)
    assert (first.files, first.unresolved_edges) == (4, 0)
    assert build_index(store, "run", root) == first
    with BlackboardStore(store.db_path) as reopened:
        enabled = q_config(reopened, "security.enabled")
        assert {record.path: (record.details["value"], record.start_line) for record in enabled} == {
            "application-test.properties": ("false", 2), "application.yml": ("true", 2),
        }
        yaml_setting, = (record for record in enabled if record.path == "application.yml")
        assert [x["line"] for x in yaml_setting.details["occurrences"]] == [2, 7]
        rule, = q_config(reopened, "security.rules[0].name")
        assert rule.start_line == 4
        multiline, = q_config(reopened, "security.rules.authorized key")
        assert (multiline.details["value"], multiline.start_line, multiline.end_line) == ("alpha,beta", 3, 4)
        lib, = q_deps(reopened, "demo:library")
        assert lib.signature == "demo:library:2.1.0"
        assert lib.details["occurrences"] == [{"line": 2, "path": "build.gradle"}, {"line": 7, "path": "pom.xml"}]
        other, = q_deps(reopened, "demo:other")
        assert (other.path, other.start_line) == ("build.gradle", 3)
