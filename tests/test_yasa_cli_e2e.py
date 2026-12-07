"""Y07: CLI E2E tests for `corvus tools yasa`, `corvus tools doctor`, `corvus init --yasa`, and `corvus tool yasa.*`."""

from __future__ import annotations

import json
from pathlib import Path
import stat
import sys

import pytest
from typer.testing import CliRunner
import yaml

from corvus.cli import app
from corvus.models import SnapshotFile
from corvus.store import BlackboardStore
from corvus.tools.yasa_mcp import yasa_cache_ready, yasa_cache_status, yasa_workspace_dir

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "sample"

runner = CliRunner()

_FAKE_YASAMCP_PY = r'''
import asyncio
import json
import os
from pathlib import Path
import sys

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

home = Path(os.environ["YASA_MCP_HOME"])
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
    log("init", workspace=str(workspace))
    if (home / "fail-init").exists():
        print(f"synthetic init error at {workspace}", file=sys.stderr)
        sys.exit(3)
    cache = workspace / ".yasa/yasamcp"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "yasa.db").write_text("fake-yasa-index", encoding="utf-8")
    sys.exit(0)

if args != ["server"]:
    print(f"unexpected args: {args}", file=sys.stderr)
    sys.exit(2)

log("server", workspace=str(workspace))
schemas = {
    "search_symbol": ({"keyword": "string", "limit": "integer", "symbol_type": "string"}, "keyword"),
    "get_class_by_name": ({"class_name": "string", "include_methods": "boolean"}, "class_name"),
    "get_function": ({"function_name": "string", "file_path": "string", "include_body": "boolean"}, "function_name"),
    "get_file_by_keyword": ({"keyword": "string", "use_regex": "boolean", "limit": "integer"}, "keyword"),
    "get_api_by_name": ({"api_name": "string"}, "api_name"),
    "get_function_by_call": ({"call_name": "string", "file_path": "string", "line": "integer"}, "call_name"),
    "get_reference_by_function": ({"function_name": "string", "file_path": "string", "line": "integer"}, "function_name"),
    "get_call_graph": ({"target": "string", "direction": "string", "depth": "integer", "maxcallees": "integer"}, "target"),
    "get_import_by_file": ({"file_path": "string"}, "file_path"),
}

catalog = [
    types.Tool(
        name=name,
        inputSchema={
            "type": "object",
            "properties": {
                **{key: {"type": typ} for key, typ in props.items()},
                "project_path": {"type": "string"},
            },
            "required": ["project_path", required],
            "additionalProperties": False,
        },
    )
    for name, (props, required) in schemas.items()
]

async def list_tools(ctx=None, params=None):
    return types.ListToolsResult(tools=catalog)

async def call_tool(name, arguments):
    assert arguments["project_path"] == str(workspace)
    log("call", tool=name, args=arguments)
    payload = {
        "tool": name,
        "project_path": str(workspace),
        "target": arguments.get("target") or arguments.get("keyword") or "",
        "file": f"{workspace}/src/src/main/java/demo/cards/CardQueries.java",
        "decompiled_sample": f"{workspace}/decompiled/acme/Lib.java",
    }
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(payload, ensure_ascii=False))]
    )

if hasattr(Server, "list_tools"):
    server = Server("fake-yasamcp")

    @server.list_tools()
    async def tools_v1():
        return (await list_tools()).tools

    async def call_v1(req):
        return types.ServerResult(await call_tool(req.params.name, req.params.arguments))

    server.request_handlers[types.CallToolRequest] = call_v1
else:
    async def call_v2(ctx, params):
        return await call_tool(params.name, params.arguments)

    server = Server("fake-yasamcp", on_list_tools=list_tools, on_call_tool=call_v2)

async def serve():
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())

asyncio.run(serve())
'''


def _write_fake_install_script(tmp_path: Path) -> Path:
    """Create a local shell install script mimicking official `install.sh --home <dir> --skip-path`."""
    fake_yasa_src = tmp_path / "fake_yasamcp_impl.py"
    fake_yasa_src.write_text(f"#!{sys.executable}\n{_FAKE_YASAMCP_PY}", encoding="utf-8")

    args_log = tmp_path / "install_args.txt"
    script = tmp_path / "fake_install.sh"
    script.write_text(
        f"""#!/bin/sh
set -e
printf '%s\\n' "$*" >> "{args_log}"
HOME_DIR=""
SKIP_PATH=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --home) HOME_DIR="$2"; shift 2 ;;
    --skip-path) SKIP_PATH=1; shift 1 ;;
    *) shift 1 ;;
  esac
done
[ -n "$HOME_DIR" ] || {{ echo "missing --home" >&2; exit 2; }}
[ "$SKIP_PATH" = "1" ] || {{ echo "missing --skip-path" >&2; exit 2; }}
mkdir -p "$HOME_DIR/yasamcp-cli" "$HOME_DIR/tools/mac-arm64"
cp "{fake_yasa_src}" "$HOME_DIR/yasamcp-cli/yasamcp"
chmod +x "$HOME_DIR/yasamcp-cli/yasamcp"
for bin in yasa codegraph ripgrep scc; do
  printf '#!/bin/sh\\nexit 0\\n' > "$HOME_DIR/tools/mac-arm64/$bin"
  chmod +x "$HOME_DIR/tools/mac-arm64/$bin"
done
printf '{{"binary_path": "~/.yasamcp/tools"}}\\n' > "$HOME_DIR/config.json"
echo "fake install ok"
""",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


def cli(*args: str, code: int = 0, input: str | None = None) -> str:
    result = runner.invoke(app, [str(a) for a in args], input=input)
    assert result.exit_code == code, (
        f"corvus {' '.join(map(str, args))} -> {result.exit_code}\n{result.output}\n{result.exception!r}"
    )
    return result.output


def _run_dir(ws: Path) -> Path:
    return ws / (ws / "current").read_text(encoding="utf-8").strip()


def test_full_yasa_cli_e2e_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    yasa_home = tmp_path / ".yasamcp"
    ws = tmp_path / "ws"
    install_script = _write_fake_install_script(tmp_path)

    # Isolate discovery to tmp_path/.yasamcp and avoid ambient PATH yasamcp
    monkeypatch.setenv("CORVUS_YASA_HOME", str(yasa_home))
    monkeypatch.delenv("CORVUS_YASA_BIN", raising=False)
    monkeypatch.delenv("YASA_MCP_HOME", raising=False)
    monkeypatch.delenv("YASA_MCP_BIN_DIR", raising=False)
    monkeypatch.chdir(tmp_path)

    # 1) Before install: `tools doctor` & `tools yasa` (default -> status) report not installed with install hint
    doc_before = cli("tools", "doctor")
    assert "yasa-mcp" in doc_before
    assert "optional" in doc_before
    assert "corvus tools yasa install" in doc_before

    status_default = cli("tools", "yasa")
    assert "corvus YASA-MCP" in status_default
    assert "not ready" in status_default
    for eng in ("yasa", "codegraph", "ripgrep", "scc"):
        assert eng in status_default

    # 2) Install via `--local-script` into hidden `.yasamcp` dir (verifies --skip-path & config.json normalization)
    inst_out = cli("tools", "yasa", "install", "--local-script", str(install_script), "--home", str(yasa_home))
    assert "installed" in inst_out
    assert "1.2.3" in inst_out
    assert "yasa:✓" in inst_out and "codegraph:✓" in inst_out and "ripgrep:✓" in inst_out and "scc:✓" in inst_out
    cfg_json = json.loads((yasa_home / "config.json").read_text(encoding="utf-8"))
    assert cfg_json["binary_path"] == str((yasa_home / "tools").resolve())
    assert "--skip-path" in (tmp_path / "install_args.txt").read_text(encoding="utf-8")

    # Idempotent re-install without --force
    inst_again = cli("tools", "yasa", "install", "--local-script", str(install_script), "--home", str(yasa_home))
    assert "already installed" in inst_again

    # 3) `corvus tools doctor` now shows healthy yasa-mcp with version & 4/4 engines
    doc_after = cli("tools", "doctor")
    assert "yasa-mcp" in doc_after
    assert "1.2.3" in doc_after
    assert "4/4" in doc_after

    # 4) `corvus init <sample> --yasa --yasa-home <home>` freezes snapshot and prepares isolated `.yasa/`
    init_out = cli(
        "init",
        str(SAMPLE),
        "--skills",
        "tenant-idor",
        "--yasa",
        "--yasa-home",
        str(yasa_home),
        "--workspace",
        str(ws),
    )
    assert "yasa: ready (" in init_out and "files indexed)" in init_out
    rd = _run_dir(ws)
    assert yasa_cache_ready(rd)
    assert not (rd / "src" / ".yasa").exists()
    assert (yasa_workspace_dir(rd) / ".yasa" / "yasamcp" / "yasa.db").is_file()

    saved_cfg = yaml.safe_load((rd / "corvus.yaml").read_text(encoding="utf-8"))
    assert saved_cfg["yasa"]["mode"] == "on"
    assert Path(saved_cfg["yasa"]["home"]).resolve() == yasa_home.resolve()

    # 5) `corvus tool yasa.call_graph` & `yasa.search_symbol` run through ToolBroker + MCP stdio with path cleanup
    cg_out = cli("tool", "yasa.call_graph", "target=CardQueries#previewTitle", "-w", str(ws))
    assert "policy allow" in cg_out
    assert "src/main/java/demo/cards/CardQueries.java" in cg_out
    assert str(rd) not in cg_out
    assert "project_path" not in cg_out

    sym_out = cli("tool", "yasa.search_symbol", "keyword=CardQueries", "-w", str(ws))
    assert "policy allow" in sym_out and "CardQueries" in sym_out

    # Passing forbidden `project_path` is rejected by policy
    denied = cli("tool", "yasa.call_graph", "target=CardQueries", "project_path=/etc", "-w", str(ws), code=1)
    assert "policy deny" in denied

    with BlackboardStore(rd / "run.db") as store:
        calls = store.list_tool_calls(attempt_ref="human")
        allowed_ops = [c.op for c in calls if c.policy_decision == "allow"]
        assert "yasa.call_graph" in allowed_ops
        assert "yasa.search_symbol" in allowed_ops
        assert all(c.result_sha256 for c in calls if c.policy_decision == "allow")

    # 6) `corvus tools yasa status -w <ws>` reports run cache ready & file counts
    st_out = cli("tools", "yasa", "status", "-w", str(ws))
    assert "ready" in st_out
    assert "files_count=" in st_out
    assert "decompiled_count=0" in st_out
    assert rd.name in st_out

    # 7) `corvus tools yasa prepare -w <ws> --force` rebuilds cache
    prep_out = cli("tools", "yasa", "prepare", "-w", str(ws), "--force")
    assert f"YASA cache ready for {rd.name}" in prep_out

    # 8) `corvus tools yasa config` persists changes to corvus.yaml and disables yasa.* exposure when mode=off
    cfg_out = cli("tools", "yasa", "config", "--mode", "off", "--no-auto-install", "-w", str(ws))
    assert "updated YASA config" in cfg_out
    updated_cfg = yaml.safe_load((rd / "corvus.yaml").read_text(encoding="utf-8"))
    assert updated_cfg["yasa"]["mode"] == "off"
    assert updated_cfg["yasa"]["auto_install"] is False

    doc_off = cli("tools", "doctor", "-w", str(ws))
    assert "disabled" in doc_off

    # With mode=off, `yasa.*` is no longer exposed through ToolBroker
    cli("tool", "yasa.search_symbol", "keyword=CardQueries", "-w", str(ws), code=1)

    # Explicit `prepare` on a mode=off workspace flips mode back to auto and re-enables yasa.*
    prep_revive = cli("tools", "yasa", "prepare", "-w", str(ws))
    assert "updated to mode=auto" in prep_revive
    revived_cfg = yaml.safe_load((rd / "corvus.yaml").read_text(encoding="utf-8"))
    assert revived_cfg["yasa"]["mode"] == "auto"

    # 9) `corvus tools yasa uninstall`: respects interactive decline and removes on `--yes`
    cancel_out = cli("tools", "yasa", "uninstall", "--home", str(yasa_home), input="n\n")
    assert "cancelled" in cancel_out
    assert yasa_home.is_dir()

    rm_out = cli("tools", "yasa", "uninstall", "--home", str(yasa_home), "--yes")
    assert "removed YASA-MCP installation" in rm_out
    assert not yasa_home.exists()


def test_init_yasa_modes_and_failure_semantics(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    yasa_home = tmp_path / ".yasamcp"
    install_script = _write_fake_install_script(tmp_path)
    monkeypatch.setenv("CORVUS_YASA_HOME", str(yasa_home))
    monkeypatch.delenv("CORVUS_YASA_BIN", raising=False)
    monkeypatch.chdir(tmp_path)

    cli("tools", "yasa", "install", "--local-script", str(install_script), "--home", str(yasa_home))

    # --no-yasa skips YASA even when installed
    ws_off = tmp_path / "ws_off"
    out_off = cli("init", str(SAMPLE), "--skills", "cmd-injection", "--no-yasa", "-w", str(ws_off))
    assert "yasa: disabled (mode=off)" in out_off
    assert not yasa_cache_ready(_run_dir(ws_off))

    # Combining --no-yasa and --yasa-install is rejected
    cli("init", str(SAMPLE), "--skills", "cmd-injection", "--no-yasa", "--yasa-install", "-w", str(tmp_path / "ws_bad"), code=1)

    # auto mode (default) auto-prepares when installed
    ws_auto = tmp_path / "ws_auto"
    out_auto = cli("init", str(SAMPLE), "--skills", "cmd-injection", "--yasa-home", str(yasa_home), "-w", str(ws_auto))
    assert "yasa: ready (" in out_auto
    assert yasa_cache_ready(_run_dir(ws_auto))

    # Failure handling: auto mode warns without blocking init; explicit --yasa fails and cleans up run_dir
    (yasa_home / "fail-init").write_text("1", encoding="utf-8")

    ws_auto_fail = tmp_path / "ws_auto_fail"
    out_auto_fail = cli(
        "init", str(SAMPLE), "--skills", "cmd-injection", "--yasa-home", str(yasa_home), "-w", str(ws_auto_fail),
    )
    assert "warning:" in out_auto_fail and "YASA auto-prepare failed" in out_auto_fail
    assert (_run_dir(ws_auto_fail) / "run.db").is_file()
    assert not yasa_cache_ready(_run_dir(ws_auto_fail))

    ws_strict_fail = tmp_path / "ws_strict_fail"
    out_strict_fail = cli(
        "init", str(SAMPLE), "--skills", "cmd-injection", "--yasa", "--yasa-home", str(yasa_home),
        "-w", str(ws_strict_fail), code=1,
    )
    assert "YASA-MCP preparation failed" in out_strict_fail
    assert not (ws_strict_fail / "run_001").exists()


def test_prepare_existing_workspace_with_decompiled_and_auto_install(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    yasa_home = tmp_path / ".yasamcp"
    ws = tmp_path / "ws_existing"
    install_script = _write_fake_install_script(tmp_path)

    monkeypatch.setenv("CORVUS_YASA_HOME", str(yasa_home))
    monkeypatch.delenv("CORVUS_YASA_BIN", raising=False)
    monkeypatch.chdir(tmp_path)

    # Start with an existing run initialized before YASA was installed (with --no-yasa)
    cli("init", str(SAMPLE), "--skills", "tenant-idor", "--no-yasa", "-w", str(ws))
    rd = _run_dir(ws)
    assert not yasa_cache_ready(rd)

    # Add an in-scope decompiled file to simulate an existing workspace with decompiled dependencies
    dec_file = rd / "decompiled" / "acme" / "Lib.java"
    dec_file.parent.mkdir(parents=True, exist_ok=True)
    dec_file.write_text("package acme;\npublic class Lib { public void run() {} }\n", encoding="utf-8")
    with BlackboardStore(rd / "run.db") as store:
        store.upsert_files([
            SnapshotFile(
                path="decompiled/acme/Lib.java",
                origin="decompiled",
                blob_oid_or_sha256="abc123",
                in_scope=True,
            )
        ])

    # Route `install_yasa` inside `yasa_install` to our local fake install script (zero network)
    from corvus.tools import yasa_install as yi
    real_install = yi.install_yasa

    def _offline_install(home=None, **kwargs):
        kwargs.setdefault("local_script", install_script)
        return real_install(home=home, **kwargs)

    monkeypatch.setattr(yi, "install_yasa", _offline_install)

    prep_out = cli("tools", "yasa", "prepare", "-w", str(ws), "--auto-install")
    assert "auto-installed yasamcp" in prep_out
    assert "1 decompiled" in prep_out

    status = yasa_cache_status(rd)
    assert status["status"] == "ready"
    assert status["decompiled_count"] == 1
    assert (yasa_workspace_dir(rd) / "decompiled" / "acme" / "Lib.java").is_file()

    # And `corvus tool yasa.search_symbol` immediately works on the prepared workspace
    out = cli("tool", "yasa.search_symbol", "keyword=Lib", "-w", str(ws))
    assert "policy allow" in out
    assert "decompiled/acme/Lib.java" in out
    assert str(rd) not in out
