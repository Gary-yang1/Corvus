import asyncio
from errno import EXDEV
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys
from time import monotonic

import pytest

from corvus.config import CorvusConfig
from corvus.mcp_broker import ToolBroker
from corvus.models import AuditRun, Project, SnapshotFile
from corvus.store import BlackboardStore
from corvus.tools.protocol import RunContext
from corvus.tools.yasa_mcp import (
    YasaMcpAdapter,
    stage_yasa_workspace,
    yasa_cache_ready,
    yasa_cache_status,
    yasa_root_dir,
    yasa_workspace_dir,
)
from corvus.validator import NEGATIVE_PROOF_OPS


SOURCE = "src/main/java/Example.java"
DECOMPILED = "decompiled/engine/artifact/Library.java"

_FAKE = r'''
import asyncio
import json
import os
from pathlib import Path
import sys

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

home = Path(os.environ["YASA_MCP_HOME"])
tools_dir = Path(os.environ["YASA_MCP_BIN_DIR"])
workspace = Path.cwd()
trace = home / "trace.jsonl"

def log(event, **details):
    with trace.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({"event": event, "pid": os.getpid(), **details}) + "\n")

args = sys.argv[1:]
if args == ["--version"]:
    print("yasamcp 1.2.3")
    sys.exit(0)

if args[:1] == ["init"]:
    assert args[1:] == [str(workspace), "--no-progress", "-b", str(tools_dir)]
    assert workspace.parent.name == ".yasa"
    assert (workspace / "src/src/main/java/Example.java").is_file()
    log("init", workspace=str(workspace), tools=str(tools_dir))
    if (home / "fail-init").exists():
        print(f"failed indexing {workspace}", file=sys.stderr)
        sys.exit(3)
    cache = workspace / ".yasa/yasamcp"
    cache.mkdir(parents=True)
    (cache / "yasa.db").write_text("fake cache")
    sys.exit(0)

assert args == ["server"]
log("server", workspace=str(workspace))
schemas = {
    "search_symbol": ({"search": "array", "top_k": "integer", "kind": "string"}, "search"),
    "get_class_by_name": ({"names": "array", "with_methods": "boolean"}, "names"),
    "get_function": ({"function_names": "array", "file": "string", "include_code": "boolean"}, "function_names"),
    "get_file_by_keyword": ({"pattern": "string", "regex": "boolean", "max_results": "integer"}, "pattern"),
    "get_api_by_name": ({"name": "string"}, "name"),
    "get_function_by_call": ({"callee": "string", "path": "string", "line_number": "integer"}, "callee"),
    "get_reference_by_function": ({"symbol": "string", "file_path": "string", "line": "integer"}, "symbol"),
    "get_call_graph": ({"function_name": "string", "mode": "string", "max_depth": "integer", "max_callees": "integer"}, "function_name"),
    "get_import_by_file": ({"file_paths": "array"}, "file_paths"),
}

catalog = [
    types.Tool(name=name, inputSchema={
        "type": "object",
        "properties": {**{key: {"type": typ} for key, typ in props.items()},
                       "project_path": {"type": "string"}},
        "required": ["project_path", required],
        "additionalProperties": False,
    })
    for name, (props, required) in schemas.items()
]

async def list_tools(ctx=None, params=None):
    log("list")
    return types.ListToolsResult(tools=catalog)

async def call_tool(name, arguments):
    props, required = schemas[name]
    assert set(arguments) <= props.keys() | {"project_path"}
    assert required in arguments and arguments["project_path"] == str(workspace)
    assert (workspace / ".yasa/yasamcp/yasa.db").is_file()
    for key, typ in props.items():
        if key in arguments:
            assert type(arguments[key]) is {"string": str, "array": list, "integer": int, "boolean": bool}[typ]
    log("call", tool=name, args=arguments)
    if arguments.get("search") == ["disconnect-once"] and not (home / "disconnected").exists():
        (home / "disconnected").touch()
        os._exit(2)
    if arguments.get("search") == ["slow"]:
        await asyncio.sleep(5)
    if arguments.get("search") == ["error"]:
        return types.CallToolResult(isError=True, content=[
            types.TextContent(type="text", text=f"query failed at {workspace}/src/src/main/java/Example.java"),
        ])
    payload = {
        "tool": name,
        "project_path": str(workspace),
        "paths": [
            str(workspace / "src/src/main/java/Example.java"),
            str(workspace / "decompiled/engine/artifact/Library.java"),
            str(workspace.parent.parent / "run.db"),
            "src/src/main/java/Example.java",
            (workspace / "src/src/main/java/Example.java").as_uri(),
        ],
        "nested": {"message": f"scan {workspace}/src/src/main/java/Example.java; workspace={workspace}"},
    }
    if name == "get_class_by_name":
        return types.CallToolResult(content=[], structuredContent=payload)
    return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(payload))])

if hasattr(Server, "list_tools"):
    server = Server("fake-yasa")
    @server.list_tools()
    async def tools_v1():
        return (await list_tools()).tools
    async def call_v1(req):
        return types.ServerResult(await call_tool(req.params.name, req.params.arguments))
    server.request_handlers[types.CallToolRequest] = call_v1
else:
    async def call_v2(ctx, params):
        return await call_tool(params.name, params.arguments)
    server = Server("fake-yasa", on_list_tools=list_tools, on_call_tool=call_v2)

async def main():
    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())

asyncio.run(main())
'''


def _readonly_file(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o444)
    return path


@pytest.fixture
def run(tmp_path):
    run_dir = tmp_path / "run with space"
    source = run_dir / "src"
    _readonly_file(source / SOURCE, "class Example {}\n")
    with BlackboardStore(run_dir / "run.db") as store:
        store.init_schema()
        store.create_project(Project(id="p", repo_identity="test", created_at="2026-12-06"))
        store.create_run(AuditRun(id="r", project_id="p"))
        yield RunContext(store, "r", source, run_dir)


@pytest.fixture
def fake(tmp_path, monkeypatch):
    # Preserve a test-only MCP SDK override if running the suite against SDK 1.x.
    if os.environ.get("PYTHONPATH"):
        monkeypatch.setenv("PYTHONPATH", os.pathsep.join(str(Path(path).resolve()) for path in os.environ["PYTHONPATH"].split(os.pathsep)))
    home = tmp_path / "project" / ".yasamcp"
    binary = home / "yasamcp-cli" / "yasamcp"
    binary.parent.mkdir(parents=True)
    binary.write_text(f"#!{sys.executable}\n{_FAKE}", encoding="utf-8")
    binary.chmod(0o755)
    (home / "tools").mkdir()
    return CorvusConfig(yasa={"mode": "on", "bin": str(binary), "home": str(home)}), home


@pytest.fixture
def adapter(fake):
    tool = YasaMcpAdapter.from_config(fake[0])
    try:
        yield tool
    finally:
        tool.close()


def _decompiled(run, relative=DECOMPILED, *, in_scope=True):
    path = _readonly_file(run.run_dir / relative, "class Library {}\n")
    run.store.upsert_files([SnapshotFile(
        path=relative, blob_oid_or_sha256=sha256(path.read_bytes()).hexdigest(),
        origin="decompiled", in_scope=in_scope,
    )])
    return path


def _events(home, event):
    path = home / "trace.jsonl"
    if not path.exists():
        return []
    return [data for line in path.read_text().splitlines() if (data := json.loads(line))["event"] == event]


def test_prepare_stages_isolated_hard_links_and_reuses_fingerprint(run, fake, adapter):
    original = run.src_root / SOURCE
    decompiled = _decompiled(run)
    _decompiled(run, "decompiled/engine/excluded/Ignored.java", in_scope=False)
    link = run.src_root / "external.java"
    link.symlink_to(decompiled)
    assert not yasa_cache_ready(None)
    assert yasa_cache_status(run.run_dir)["status"] == "not_prepared"

    assert adapter.doctor().available and adapter.version == "1.2.3"
    assert adapter.prepare(run).files == 2
    workspace = yasa_workspace_dir(run.run_dir)
    assert workspace == yasa_root_dir(run.run_dir) / "workspace"
    assert os.path.samefile(original, workspace / "src" / SOURCE)
    assert os.path.samefile(decompiled, workspace / DECOMPILED)
    assert not (workspace / "src/external.java").exists()
    assert not (workspace / "decompiled/engine/excluded/Ignored.java").exists()
    assert not (run.src_root / ".yasa").exists()
    assert not (run.run_dir / "decompiled/.yasa").exists()
    status = yasa_cache_status(run.run_dir)
    assert (status["status"], status["files_count"], status["decompiled_count"], status["yasa_version"]) == ("ready", 2, 1, "1.2.3")
    assert stage_yasa_workspace(run) == (workspace.resolve(), status["fingerprint"], 2, 1)
    assert adapter.prepare(run).files == 2
    assert yasa_cache_status(run.run_dir)["prepared_at"] == status["prepared_at"]
    assert len(_events(fake[1], "init")) == 1
    assert not _events(fake[1], "server")


def test_new_decompiled_source_rebuilds_and_force_preserves_readonly_files(run, fake, adapter):
    first = _decompiled(run)
    adapter.prepare(run)
    broker = ToolBroker(run, adapters=[adapter])
    assert broker.invoke("yasa.search_symbol", {"keyword": "Example"}, attempt_ref="human").error is None
    (server,) = _events(fake[1], "server")
    old = yasa_cache_status(run.run_dir)["fingerprint"]
    workspace = yasa_workspace_dir(run.run_dir)
    (workspace / DECOMPILED).parent.chmod(0o555)
    added = "decompiled/engine/artifact/New.java"
    _decompiled(run, added)
    adapter.prepare(run)
    assert (workspace / added).exists()
    assert yasa_cache_status(run.run_dir)["fingerprint"] != old
    with pytest.raises(ProcessLookupError):
        os.kill(server["pid"], 0)
    assert broker.invoke("yasa.search_symbol", {"keyword": "Example"}, attempt_ref="human").error is None
    assert len(_events(fake[1], "server")) == 2
    adapter.prepare(run, force=True)
    assert len(_events(fake[1], "init")) == 3
    assert stat.S_IMODE(first.stat().st_mode) == 0o444
    assert stat.S_IMODE((run.src_root / SOURCE).stat().st_mode) == 0o444
    config, _ = fake
    config.yasa.include_decompiled = False
    with_decompiled_disabled = YasaMcpAdapter.from_config(config)
    assert with_decompiled_disabled.prepare(run).files == 1
    assert not (workspace / "decompiled").exists()


def test_stage_copies_cross_device_and_keeps_snapshot_readonly(run, monkeypatch):
    def cross_device(*args):
        raise OSError(EXDEV, "different filesystem")

    monkeypatch.setattr("corvus.tools.yasa_mcp.os.link", cross_device)
    workspace, _, files, decompiled = stage_yasa_workspace(run)
    copy = workspace / "src" / SOURCE
    original = run.src_root / SOURCE
    assert (files, decompiled) == (1, 0)
    assert copy.read_bytes() == original.read_bytes()
    assert not os.path.samefile(copy, original)
    assert stat.S_IMODE(copy.stat().st_mode) == stat.S_IMODE(original.stat().st_mode) == 0o444


def test_nine_queries_through_broker_map_live_aliases_and_clean_paths(run, fake, adapter):
    _decompiled(run)
    adapter.prepare(run)
    operations = {op.name: op for op in adapter.operations()}
    assert not operations.keys() & NEGATIVE_PROOF_OPS
    assert all(op.read_only and "project_path" not in op.input_schema["properties"] for op in operations.values())
    broker = ToolBroker(run, adapters=[adapter])
    arguments = {
        "search_symbol": {"keyword": "Example", "symbol_type": "class"},
        "class_info": {"class_name": "Example"},
        "function": {"function_name": ["demo.run"], "file_path": SOURCE},
        "file_search": {"keyword": "Example", "use_regex": True},
        "api": {"api_name": ["first", "second"]},
        "callees": {"call_name": "next", "file_path": DECOMPILED, "line": 8},
        "callers": {"function_name": "demo.run", "file_path": SOURCE},
        "call_graph": {"target": "demo.run", "direction": "callers"},
        "imports": {"file_path": [SOURCE, DECOMPILED]},
    }
    for name, args in arguments.items():
        result = broker.invoke(f"yasa.{name}", args, attempt_ref="human")
        assert result.policy_decision == "allow" and result.error is None and result.result_sha256
        assert str(run.run_dir) not in result.text
        value = json.loads(result.text)
        for payload in value if isinstance(value, list) else [value]:
            assert "project_path" not in payload
            assert payload["paths"] == [SOURCE, DECOMPILED, "run.db", SOURCE, SOURCE]
            assert payload["nested"]["message"] == f"scan {SOURCE}; workspace="
    calls = _events(fake[1], "call")
    workspace = str(yasa_workspace_dir(run.run_dir).resolve())
    assert len(calls) == 10 and all(call["args"]["project_path"] == workspace for call in calls)
    args = {call["tool"]: call["args"] for call in calls}
    assert args["search_symbol"]["search"] == ["Example"]
    assert args["get_class_by_name"]["names"] == ["Example"]
    assert args["get_function"]["file"] == f"src/{SOURCE}"
    assert args["get_function_by_call"]["path"] == DECOMPILED
    assert args["get_call_graph"]["mode"] == "callers"
    assert args["get_import_by_file"]["file_paths"] == [f"src/{SOURCE}", DECOMPILED]
    assert [call["args"]["name"] for call in calls if call["tool"] == "get_api_by_name"] == ["first", "second"]
    assert len(run.store.list_tool_calls()) == len(operations) == 9
    assert len(_events(fake[1], "server")) == len(_events(fake[1], "list")) == 1


def test_invalid_project_paths_and_extra_fields_rejected_before_session(run, fake, adapter):
    adapter.prepare(run)
    broker = ToolBroker(run, adapters=[adapter])
    payloads = [
        {"file_path": SOURCE, "project_path": str(run.run_dir)},
        {"file_path": "/etc/hosts"},
        {"file_path": "~/private.java"},
        {"file_path": r"C:\private.java"},
        {"file_path": r"decompiled\..\outside.java"},
        {"file_path": [SOURCE, "../../outside.java"]},
    ]
    for args in payloads:
        result = broker.invoke("yasa.imports", args, attempt_ref="human")
        assert result.policy_decision == "deny" and not result.result_sha256
    with pytest.raises(ValueError, match="project_path"):
        adapter.call(run, "yasa.imports", payloads[0])
    assert not _events(fake[1], "server")
    assert len(run.store.list_tool_calls()) == len(payloads)


def test_stdio_reconnects_once_from_active_event_loop_and_closes(run, fake, adapter):
    adapter.prepare(run)
    broker = ToolBroker(run, adapters=[adapter])

    async def query():
        for keyword in ("first", "disconnect-once", "last"):
            result = broker.invoke("yasa.search_symbol", {"keyword": keyword}, attempt_ref="human")
            assert result.error is None and result.result_sha256

    asyncio.run(query())
    servers = _events(fake[1], "server")
    assert len(servers) == len(_events(fake[1], "list")) == 2
    assert len(_events(fake[1], "call")) == 4
    adapter.close()
    adapter.close()
    for server in servers:
        with pytest.raises(ProcessLookupError):
            os.kill(server["pid"], 0)


def test_invalid_cache_state_and_failed_init_are_recoverable(run, fake, adapter):
    (fake[1] / "fail-init").touch()
    with pytest.raises(RuntimeError, match="exited with code 3") as error:
        adapter.prepare(run)
    assert str(run.run_dir) not in str(error.value)
    assert yasa_cache_status(run.run_dir)["status"] == "failed"
    (fake[1] / "fail-init").unlink()
    adapter.prepare(run)
    assert yasa_cache_ready(run.run_dir)
    cache_db = yasa_workspace_dir(run.run_dir) / ".yasa/yasamcp/yasa.db"
    cache_db.unlink()
    cache_db.parent.rmdir()
    assert yasa_cache_status(run.run_dir)["status"] == "stale"
    assert not yasa_cache_ready(run.run_dir)
    adapter.prepare(run)
    assert yasa_cache_ready(run.run_dir)
    assert len(_events(fake[1], "init")) == 3


def test_upstream_error_and_timeout_are_audited_with_no_host_path(run, fake):
    config, home = fake
    config.yasa.call_timeout_s = 2
    tool = YasaMcpAdapter.from_config(config)
    try:
        tool.prepare(run)
        broker = ToolBroker(run, adapters=[tool])
        failed = broker.invoke("yasa.search_symbol", {"keyword": "error"}, attempt_ref="human")
        assert f"query failed at {SOURCE}" in failed.error
        assert str(run.run_dir) not in failed.error
        started = monotonic()
        timed_out = broker.invoke("yasa.search_symbol", {"keyword": "slow"}, attempt_ref="human")
        assert "timed out" in timed_out.error and monotonic() - started < 4
        assert not timed_out.result_sha256 and not failed.result_sha256
        assert len(_events(home, "server")) == 1
        assert all(not record.result_sha256 for record in run.store.list_tool_calls())
    finally:
        tool.close()


def test_v12_aliases_and_isolated_home_env(run, tmp_path):
    """Verify yasamcp 1.2.0 `function_call` / `max_callees_per_node` aliases and run-local `$HOME`."""
    from corvus.tools.yasa_mcp import yasa_isolated_home_dir

    v12_script = r'''
import asyncio, json, os, sys
from pathlib import Path
from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

yasa_home = Path(os.environ["YASA_MCP_HOME"])
proc_home = Path(os.environ["HOME"])
trace = yasa_home / "v12_trace.jsonl"

def log(event, **details):
    with trace.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"event": event, "home": str(proc_home), **details}) + "\n")

args = sys.argv[1:]
if args == ["--version"]:
    print("yasamcp 1.2.0")
    sys.exit(0)
if args[:1] == ["init"]:
    assert (proc_home / ".yasamcp" / "config.json").is_file()
    log("init")
    cache = Path(args[1]) / ".yasa/yasamcp"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "yasa.db").write_text("ok")
    sys.exit(0)

assert args == ["server"]
assert (proc_home / ".yasamcp" / "config.json").is_file()
log("server")

catalog = [
    types.Tool(name="get_function_by_call", inputSchema={
        "type": "object",
        "properties": {
            "project_path": {"type": "string"},
            "function_call": {"type": "string"},
            "file_path": {"type": "string"},
            "line": {"type": "integer"},
        },
        "required": ["project_path", "function_call"],
        "additionalProperties": False,
    }),
    types.Tool(name="get_call_graph", inputSchema={
        "type": "object",
        "properties": {
            "project_path": {"type": "string"},
            "name": {"type": "string"},
            "depth": {"type": "integer"},
            "max_callees_per_node": {"type": "integer"},
        },
        "required": ["project_path", "name"],
        "additionalProperties": False,
    }),
]

async def list_tools(ctx=None, params=None):
    return types.ListToolsResult(tools=catalog)

async def call_tool(name, arguments):
    log("call", tool=name, args=arguments)
    return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps({"ok": name, "args": arguments}))])

if hasattr(Server, "list_tools"):
    server = Server("fake-v12")
    @server.list_tools()
    async def tools_v1():
        return catalog
    async def call_v1(req):
        return types.ServerResult(await call_tool(req.params.name, req.params.arguments))
    server.request_handlers[types.CallToolRequest] = call_v1
else:
    async def call_v2(ctx, params):
        return await call_tool(params.name, params.arguments)
    server = Server("fake-v12", on_list_tools=list_tools, on_call_tool=call_v2)

async def main():
    async with stdio_server() as (r, w):
        await server.run(r, w, server.create_initialization_options())

asyncio.run(main())
'''
    home = tmp_path / "proj" / ".yasamcp"
    binary = home / "yasamcp-cli" / "yasamcp"
    binary.parent.mkdir(parents=True)
    binary.write_text(f"#!{sys.executable}\n{v12_script}", encoding="utf-8")
    binary.chmod(0o755)
    tools_dir = home / "tools"
    tools_dir.mkdir()
    (home / "config.json").write_text(json.dumps({"binary_path": str(tools_dir.resolve()), "custom": True}), encoding="utf-8")

    cfg = CorvusConfig(yasa={"mode": "on", "bin": str(binary), "home": str(home)})
    tool = YasaMcpAdapter.from_config(cfg)
    try:
        tool.prepare(run)
        broker = ToolBroker(run, adapters=[tool])
        r1 = broker.invoke("yasa.callees", {"call_name": "runShell", "file_path": SOURCE, "line": 1}, attempt_ref="human")
        assert r1.error is None
        r2 = broker.invoke("yasa.call_graph", {"target": "pingNode", "depth": 2, "maxcallees": 15}, attempt_ref="human")
        assert r2.error is None

        expected_home = str(yasa_isolated_home_dir(run.run_dir.resolve()))
        iso_cfg = json.loads((Path(expected_home) / ".yasamcp" / "config.json").read_text(encoding="utf-8"))
        assert iso_cfg["binary_path"] == str(tools_dir.resolve())
        assert iso_cfg["custom"] is True

        events = [json.loads(line) for line in (home / "v12_trace.jsonl").read_text(encoding="utf-8").splitlines()]
        assert all(ev["home"] == expected_home for ev in events)
        calls = {ev["tool"]: ev["args"] for ev in events if ev["event"] == "call"}
        assert calls["get_function_by_call"]["function_call"] == "runShell"
        assert calls["get_call_graph"]["name"] == "pingNode"
        assert calls["get_call_graph"]["max_callees_per_node"] == 15
    finally:
        tool.close()

