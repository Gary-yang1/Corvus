import asyncio
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
import pytest

from corvus.config import CorvusConfig, save_config
from corvus.mcp_broker import ToolBroker, default_adapters
from corvus.models import AttemptRecord, AuditRun, Project, RequiredStep, StepAnswerRecord, TaskRecord
from corvus.store import BlackboardStore
from corvus.tools import (
    RunContext,
    YasaMcpAdapter,
    check_yasa_installation,
    ensure_yasa_ready,
    install_yasa,
    yasa_cache_ready,
    yasa_cache_status,
)
from corvus.validator import NEGATIVE_PROOF_OPS, EvidenceInput, VerifiedEvidence, validate_step_answer, verify_tool_evidence
from corvus.web.server import _RunController


SOURCE = "Example.java"
GRAPH = "yasa.call_graph"
ARGS = {"target": "Example#read"}
YASA_OPERATIONS = {
    f"yasa.{name}" for name in (
        "search_symbol", "class_info", "function", "file_search", "api", "callees", "callers", "call_graph", "imports",
    )
}

_FAKE = r"""
import asyncio
import json
import os
from pathlib import Path
import sys

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

if sys.argv[1:] == ["--version"]:
    print("yasamcp 1.2.3")
    sys.exit(0)

home = Path(os.environ["YASA_MCP_HOME"])
workspace = Path.cwd()
cache = workspace / ".yasa/yasamcp"
generation = home / "generation"
trace = home / "calls.jsonl"

if sys.argv[1] == "init":
    assert sys.argv[2] == str(workspace)
    assert (workspace / "src/Example.java").is_file()
    gen = int(generation.read_text()) + 1 if generation.exists() else 1
    generation.write_text(str(gen))
    cache.mkdir(parents=True)
    (cache / "generation").write_text(str(gen))
    sys.exit(0)

assert sys.argv[1:] == ["server"]
tool = types.Tool(name="get_call_graph", inputSchema={
    "type": "object",
    "properties": {"project_path": {"type": "string"}, "target": {"type": "string"}},
    "required": ["project_path", "target"],
    "additionalProperties": False,
})

async def list_tools(context=None, params=None):
    return types.ListToolsResult(tools=[tool])

async def query(name, args):
    assert name == tool.name
    assert set(args) == {"project_path", "target"} and args["project_path"] == str(workspace)
    with trace.open("a") as stream:
        stream.write(json.dumps({"pid": os.getpid(), "target": args["target"]}) + "\n")
    data = {
        "generation": int((cache / "generation").read_text()),
        "file_path": str(workspace / "src/Example.java"),
        "code": "字" * 22_000,
    }
    return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(data))])

if hasattr(Server, "list_tools"):
    server = Server("fake-yasa")
    @server.list_tools()
    async def list_v1():
        return [tool]
    async def call_v1(req):
        return types.ServerResult(await query(req.params.name, req.params.arguments))
    server.request_handlers[types.CallToolRequest] = call_v1
else:
    async def call_v2(context, params):
        return await query(params.name, params.arguments)
    server = Server("fake-yasa", on_list_tools=list_tools, on_call_tool=call_v2)

async def main():
    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())

asyncio.run(main())
"""


@pytest.fixture
def workspace(tmp_path):
    run_dir = tmp_path / "run"
    source = run_dir / "src"
    source.mkdir(parents=True)
    (source / SOURCE).write_text("class Example { int read() { return 1; } }\n")
    (source / SOURCE).chmod(0o444)
    home = tmp_path / "project" / ".yasamcp"
    binary = home / "yasamcp-cli" / "yasamcp"
    binary.parent.mkdir(parents=True)
    binary.write_text(f"#!{sys.executable}\n{_FAKE}", encoding="utf-8")
    binary.chmod(0o755)
    config = CorvusConfig(yasa={"mode": "auto", "home": str(home), "bin": str(binary)})
    save_config(config, run_dir / "corvus.yaml")
    with BlackboardStore(run_dir / "run.db") as store:
        store.init_schema()
        store.create_project(Project(id="p", repo_identity="sample", created_at="2026-12-06"))
        store.create_run(AuditRun(id="r", project_id="p"))
        yield RunContext(store, "r", source, run_dir), config, home


def _prepare(run, config, *, force=False):
    adapter = YasaMcpAdapter.from_config(config)
    try:
        adapter.prepare(run, force=force)
    finally:
        adapter.close()


def _calls(home):
    trace = home / "calls.jsonl"
    return [json.loads(line) for line in trace.read_text().splitlines()] if trace.is_file() else []


def _issue(broker, task_id="task"):
    store = broker.run.store
    store.enqueue_task(TaskRecord(id=task_id, type="analyze", status="running", dedup_key=task_id))
    store.insert_attempt(AttemptRecord(task_id=task_id, no=1, agent_role="analyze"))
    return broker.issue_attempt_token(task_id, 1, "analyze")


def test_defaults_require_prepared_cache_enabled_mode_and_available_binary(workspace):
    run, config, home = workspace
    assert callable(install_yasa) and callable(check_yasa_installation) and callable(ensure_yasa_ready)
    assert not yasa_cache_ready(run.run_dir)
    with ToolBroker(run) as broker:
        assert not any(spec.name.startswith("yasa.") for spec in broker.operations())
    assert not (run.run_dir / ".yasa").exists()

    _prepare(run, config)
    assert yasa_cache_status(run.run_dir)["status"] == "ready"
    assert {adapter.name for adapter in default_adapters(config, store=run.store)} == {"index"}
    with ToolBroker(run) as broker:
        all_tools = {spec.name: spec for spec in broker.operations()}
        assert {op for op in all_tools if op.startswith("yasa.")} == YASA_OPERATIONS
        assert all(tool.read_only and "project_path" not in tool.input_schema["properties"]
                   for name, tool in all_tools.items() if name in YASA_OPERATIONS)
    assert not _calls(home)

    config.yasa.mode = "off"
    save_config(config, run.run_dir / "corvus.yaml")
    with ToolBroker(run) as broker:
        assert not {spec.name for spec in broker.operations()} & YASA_OPERATIONS
    config.yasa.mode = "auto"
    config.yasa.bin = str(home / "missing")
    assert {adapter.name for adapter in default_adapters(config, store=run.store, run_dir=run.run_dir)} == {"index"}


def test_attempt_token_pagination_cache_and_verified_tool_evidence(workspace):
    run, config, home = workspace
    _prepare(run, config)
    with ToolBroker(run) as broker:
        token = _issue(broker)
        first = broker.invoke(GRAPH, ARGS, attempt_token=token)
        assert first.error is None and not first.cache_hit
        assert first.truncated and len(first.text) == first.next_cursor == 20_000
        assert first.output_path == run.toolcalls_dir / f"{first.result_sha256}.json"
        assert first.result_sha256 == sha256(first.output_path.read_bytes()).hexdigest()
        assert isinstance(verify_tool_evidence(run.store, run.run_id, EvidenceInput(
            kind="tool", tool_call_id=first.tool_call_id, sha256=first.result_sha256,
        )), VerifiedEvidence)

    with ToolBroker(run) as broker:
        second = broker.invoke(GRAPH, ARGS, attempt_token=token)
        page = broker.invoke(GRAPH, ARGS, attempt_token=token, cursor=first.next_cursor)
        assert second.cache_hit and second.text == first.text and second.tool_call_id != first.tool_call_id
        assert page.cache_hit and page.next_cursor is None and page.result_sha256 == first.result_sha256
        payload = json.loads(first.text + page.text)
        assert payload == {"generation": 1, "file_path": SOURCE, "code": "字" * 22_000}
    assert len(_calls(home)) == 1
    records = run.store.list_tool_calls("task#1")
    assert [record.id for record in records] == [first.tool_call_id, second.tool_call_id, page.tool_call_id]
    assert [record.cache_hit for record in records] == [False, True, True]
    assert all(record.tool == "yasa" and record.version == "1.2.3" for record in records)
    assert json.loads(records[-1].args_norm)["cursor"] == 20_000


def test_cache_misses_after_reprepare_and_refuses_stale_workspace(workspace):
    run, config, home = workspace
    _prepare(run, config)
    old = yasa_cache_status(run.run_dir)
    with ToolBroker(run) as broker:
        original = broker.invoke(GRAPH, ARGS, attempt_ref="human")
        _prepare(run, config, force=True)
        updated = yasa_cache_status(run.run_dir)
        assert updated["fingerprint"] == old["fingerprint"]
        assert updated["prepared_at"] != old["prepared_at"]
        fresh = broker.invoke(GRAPH, ARGS, attempt_ref="human")
        assert not fresh.cache_hit and fresh.result_sha256 != original.result_sha256
        assert json.loads(fresh.output_path.read_text())["generation"] == 2

        cache = Path(updated["workspace"]) / ".yasa/yasamcp"
        (cache / "generation").unlink()
        cache.rmdir()
        stale = broker.invoke(GRAPH, ARGS, attempt_ref="human")
        assert "cache is not ready" in stale.error
        assert not stale.cache_hit and not stale.result_sha256
    assert len(_calls(home)) == 2


def test_project_path_denied_even_after_cache_hit_and_negative_proof_stays_disabled(workspace):
    run, config, home = workspace
    _prepare(run, config)
    with ToolBroker(run, allowed_operations={GRAPH}) as broker:
        token = _issue(broker)
        assert [spec.name for spec in broker.operations()] == [GRAPH]
        hit = broker.invoke(GRAPH, ARGS, attempt_token=token)
        denied = broker.invoke(GRAPH, {**ARGS, "project_path": str(run.run_dir)}, attempt_token=token)
        assert denied.policy_decision == "deny" and "project_path" in denied.policy_reason
        assert not denied.cache_hit and not denied.result_sha256
        assert run.store.list_tool_calls("task#1")[-1].id == denied.tool_call_id

        evidence = verify_tool_evidence(run.store, run.run_id, EvidenceInput(kind="tool", tool_call_id=hit.tool_call_id))
        assert evidence.extracted_meta["is_negative_proof"] is False
        assert not any(op.startswith("yasa.") for op in NEGATIVE_PROOF_OPS)
        answer = StepAnswerRecord(unit_id="u", step_id="control", answer="No result", evidence_ids=[hit.tool_call_id])
        step = RequiredStep(id="control", title="Control", accepts=["negative_index_proof"])
        assert not validate_step_answer(run.store, run.run_id, step, answer, "skill").satisfied
        assert validate_step_answer(run.store, run.run_id, step.model_copy(update={"accepts": ["tool"]}), answer, "skill").satisfied
    assert len(_calls(home)) == 1


def test_corvus_stdio_registers_yasa_and_shutdown_reaps_upstream(workspace):
    run, config, home = workspace
    _prepare(run, config)
    with ToolBroker(run) as broker:
        token = _issue(broker)

    async def exchange():
        command = StdioServerParameters(
            command=sys.executable,
            args=["-m", "corvus.mcp_broker"],
            env={
                "CORVUS_RUN_DIR": str(run.run_dir),
                "CORVUS_ATTEMPT_TOKEN": token,
                "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
                "PYTHONDONTWRITEBYTECODE": "1",
            },
        )
        async with stdio_client(command) as (reader, writer), ClientSession(reader, writer) as client:
            await client.initialize()
            tools = {tool.name: tool.model_dump(by_alias=True) for tool in (await client.list_tools()).tools}
            assert tools.keys() >= YASA_OPERATIONS
            assert "project_path" not in tools[GRAPH]["inputSchema"]["properties"]
            response = await client.call_tool(GRAPH, ARGS)
            return json.loads(response.content[0].text)

    result = asyncio.run(asyncio.wait_for(exchange(), timeout=20))
    assert result["policy_decision"] == "allow" and result["next_cursor"] == 20_000
    assert result["output_path"] == f"toolcalls/{result['result_sha256']}.json"
    (record,) = run.store.list_tool_calls("task#1")
    assert record.id == result["tool_call_id"]
    (call,) = _calls(home)
    with pytest.raises(ProcessLookupError):
        os.kill(call["pid"], 0)


def test_workbench_builds_run_local_broker_and_context_reaps_session(workspace):
    run, config, home = workspace
    _prepare(run, config)
    controller = _RunController(run.run_dir, run.run_id)
    scheduler = controller._build_scheduler(run.store, config, "mock", "mock", enable_challenge=False)
    assert {spec.name for spec in scheduler.broker.operations()} >= YASA_OPERATIONS
    with pytest.raises(ValueError, match="simulated exception"):
        with scheduler.broker as broker:
            assert broker.invoke(GRAPH, ARGS, attempt_ref="human").error is None
            raise ValueError("simulated exception")
    scheduler.broker.close()
    (call,) = _calls(home)
    with pytest.raises(ProcessLookupError):
        os.kill(call["pid"], 0)
