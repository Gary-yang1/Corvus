"""Run-local indexing and read-only MCP queries for YASA."""

from __future__ import annotations

import asyncio
import atexit
from concurrent.futures import Future
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from errno import EXDEV
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import shutil
import subprocess
from tempfile import NamedTemporaryFile
from threading import Event, RLock, Thread
from time import monotonic
from typing import Annotated, Any, Literal

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from pydantic import AfterValidator, BaseModel, ConfigDict, Field

try:
    from mcp.shared.exceptions import MCPError
except ImportError:  # MCP SDK 1.x
    from mcp.shared.exceptions import McpError as MCPError

from .. import __version__
from ..config import CorvusConfig, ResolvedYasa, detect_yasa_version, resolve_yasa
from .protocol import OperationSpec, PrepareResult, RunContext, ToolHealth, ToolOutput, canonical_json


def yasa_root_dir(run_dir: Path) -> Path:
    return run_dir / ".yasa"


def yasa_workspace_dir(run_dir: Path) -> Path:
    return yasa_root_dir(run_dir) / "workspace"


def yasa_isolated_home_dir(run_dir: Path) -> Path:
    return yasa_root_dir(run_dir) / "home"


def _ensure_isolated_home(run_dir: Path, resolved: ResolvedYasa) -> Path:
    """Prepare a run-local `$HOME` so `yasamcp 1.2.0` reads the project tools without polluting host/repo `$HOME`."""
    root = yasa_root_dir(run_dir.resolve())
    if root.is_symlink():
        raise ValueError("the YASA run directory must not be a symbolic link")
    home_dir = root / "home"
    if home_dir.is_symlink():
        raise ValueError("the YASA isolated home directory must not be a symbolic link")
    dot_yasa = home_dir / ".yasamcp"
    if dot_yasa.is_symlink():
        dot_yasa.unlink()
    dot_yasa.mkdir(parents=True, exist_ok=True)

    tools_abs = str(resolved.tools_dir.resolve())
    cfg_data: dict[str, Any] = {}
    upstream_cfg = resolved.home.resolve() / "config.json"
    if upstream_cfg.is_file():
        try:
            loaded = json.loads(upstream_cfg.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cfg_data = dict(loaded)
        except (OSError, json.JSONDecodeError):
            cfg_data = {}
    cfg_data["binary_path"] = tools_abs
    cfg_target = dot_yasa / "config.json"
    rendered = json.dumps(cfg_data, ensure_ascii=False, indent=2) + "\n"
    try:
        current = cfg_target.read_text(encoding="utf-8") if cfg_target.is_file() else None
    except OSError:
        current = None
    if current != rendered:
        cfg_target.write_text(rendered, encoding="utf-8")

    if resolved.tools_dir.is_dir():
        tools_link = dot_yasa / "tools"
        try:
            if tools_link.is_symlink():
                if tools_link.resolve() != resolved.tools_dir.resolve():
                    tools_link.unlink()
                    tools_link.symlink_to(resolved.tools_dir.resolve(), target_is_directory=True)
            elif not tools_link.exists():
                tools_link.symlink_to(resolved.tools_dir.resolve(), target_is_directory=True)
        except OSError:
            pass
    return home_dir


_CACHE = Path(".yasa/yasamcp")


def _directory_without_links(path: Path) -> bool:
    return path.is_dir() and path.resolve() == path


def yasa_cache_status(run_dir: Path) -> dict[str, Any]:
    root = yasa_root_dir(run_dir.resolve())
    workspace = root / "workspace"
    status = {
        "status": "not_prepared", "prepared_at": None, "files_count": 0, "decompiled_count": 0,
        "fingerprint": None, "yasa_version": None, "workspace": str(workspace), "detail": "",
    }
    state = root / "state.json"
    if root.is_symlink() or workspace.is_symlink() or state.is_symlink():
        return {**status, "status": "stale", "detail": "YASA cache contains a symbolic link"}
    if not state.is_file():
        return status
    try:
        saved = json.loads(state.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return {**status, "status": "stale", "detail": "YASA state.json is unreadable"}
    if not isinstance(saved, dict):
        return {**status, "status": "stale", "detail": "YASA state.json is invalid"}
    status.update({key: saved.get(key, value) for key, value in status.items() if key != "workspace"})
    if status["status"] == "ready" and not _directory_without_links(workspace / _CACHE):
        status.update(status="stale", detail="YASA cache directory is missing or outside the workspace")
    return status


def yasa_cache_ready(run_dir: Path | None) -> bool:
    return run_dir is not None and yasa_cache_status(run_dir)["status"] == "ready"


@contextmanager
def _workspace_lock(run_dir: Path):
    root = yasa_root_dir(run_dir.resolve())
    if root.is_symlink():
        raise ValueError("the YASA run directory must not be a symbolic link")
    root.mkdir(exist_ok=True)
    lock = root / "prepare.lock"
    if lock.is_symlink():
        raise ValueError("the YASA workspace lock must not be a symbolic link")
    with lock.open("a+b") as handle:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def _write_state(run_dir: Path, **values: Any) -> None:
    root = yasa_root_dir(run_dir.resolve())
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=root, delete=False) as handle:
        pending = Path(handle.name)
        try:
            handle.write(canonical_json(values) + "\n")
            handle.close()
            pending.replace(root / "state.json")
        finally:
            pending.unlink(missing_ok=True)


def _relative_path(value: str) -> str:
    portable = value.replace("\\", "/")
    relative = PurePosixPath(portable)
    if (
        not relative.parts or portable.startswith("~") or "\x00" in portable
        or PureWindowsPath(value).anchor or relative.is_absolute() or ".." in relative.parts
    ):
        raise ValueError("file_path must be relative to the source snapshot or decompiled files")
    return relative.as_posix()


@dataclass(frozen=True)
class _WorkspaceInputs:
    files: dict[str, Path]
    fingerprint: str
    decompiled_count: int

    @property
    def counts(self) -> dict[str, int]:
        return {"files_count": len(self.files), "decompiled_count": self.decompiled_count}


def _workspace_inputs(run: RunContext, include_decompiled: bool) -> _WorkspaceInputs:
    run_dir = run.run_dir.resolve()
    source = run_dir / "src"
    if not _directory_without_links(source):
        raise ValueError("the YASA source snapshot must be the run's src directory")
    records = {entry.path: entry for entry in run.store.list_files()}
    files = {}
    digests = {}

    def add(relative: str, path: Path, digest: str = "") -> None:
        files[relative] = path
        if not digest:
            info = path.stat()
            digest = f"{info.st_size}:{info.st_mtime_ns}"
        digests[relative] = digest

    for path in source.rglob("*"):
        if not path.is_symlink() and path.is_file():
            relative = path.relative_to(source).as_posix()
            add(f"src/{relative}", path, records[relative].blob_oid_or_sha256 if relative in records else "")

    native = run_dir / "decompiled"
    count = 0
    if include_decompiled and _directory_without_links(native):
        for key, entry in records.items():
            if entry.origin != "decompiled" or not entry.in_scope or not key.startswith("decompiled/"):
                continue
            try:
                relative = _relative_path(key)
            except ValueError:
                continue
            path = run_dir / relative
            if path.suffix.lower() == ".java" and path.resolve() == path and path.is_file():
                add(relative, path, entry.blob_oid_or_sha256)
                count += 1

    fingerprint = sha256(canonical_json(sorted(digests.items())).encode()).hexdigest()
    return _WorkspaceInputs(files, fingerprint, count)


def _build_workspace(workspace: Path, inputs: _WorkspaceInputs) -> None:
    if workspace.is_symlink():
        workspace.unlink()
    elif workspace.exists():
        # Removing hard links must never change the snapshot inode's mode.
        workspace.chmod(workspace.stat().st_mode | 0o700)
        for current, directories, _ in os.walk(workspace, followlinks=False):
            for name in directories:
                directory = Path(current) / name
                if not directory.is_symlink():
                    directory.chmod(directory.stat().st_mode | 0o700)
        shutil.rmtree(workspace)
    (workspace / "src").mkdir(parents=True)
    for relative, path in inputs.files.items():
        target = workspace / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if not path.stat().st_mode & 0o222:
            try:
                os.link(path, target)
                continue
            except OSError as error:
                if error.errno != EXDEV:
                    raise
        shutil.copy2(path, target)
        target.chmod(target.stat().st_mode & ~0o222)


def stage_yasa_workspace(
    run: RunContext, *, include_decompiled: bool = True,
) -> tuple[Path, str, int, int]:
    """Stage files without launching YASA. Preserve a matching prepared cache."""
    workspace = yasa_workspace_dir(run.run_dir.resolve())
    with _workspace_lock(run.run_dir):
        inputs = _workspace_inputs(run, include_decompiled)
        status = yasa_cache_status(run.run_dir)
        if status["status"] != "ready" or status["fingerprint"] != inputs.fingerprint:
            _write_state(run.run_dir, status="staged", fingerprint=inputs.fingerprint, **inputs.counts)
            _build_workspace(workspace, inputs)
    return workspace, inputs.fingerprint, len(inputs.files), inputs.decompiled_count


class _Arguments(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


_Name = Annotated[str, Field(min_length=1)]
_Names = _Name | Annotated[list[_Name], Field(min_length=1)]
_File = Annotated[str, AfterValidator(_relative_path)]


class _Search(_Arguments):
    keyword: _Name
    limit: int = Field(default=20, ge=1)
    symbol_type: str | None = None


class _Class(_Arguments):
    class_name: _Names
    include_methods: bool = True


class _Function(_Arguments):
    function_name: _Names
    file_path: _File | None = None
    include_body: bool = True


class _FileSearch(_Arguments):
    keyword: _Name
    use_regex: bool = False
    limit: int = Field(default=20, ge=1)


class _Api(_Arguments):
    api_name: _Names


class _Location(_Arguments):
    file_path: _File | None = None
    line: int | None = Field(default=None, ge=1)


class _Callees(_Location):
    call_name: _Name


class _Callers(_Location):
    function_name: _Name


class _CallGraph(_Arguments):
    target: _Name
    direction: Literal["both", "callers", "callees"] = "both"
    depth: int = Field(default=3, ge=1)
    maxcallees: int = Field(default=30, ge=1)


class _Imports(_Arguments):
    file_path: _File | Annotated[list[_File], Field(min_length=1)]


@dataclass(frozen=True)
class _Mapping:
    spec: OperationSpec
    upstream: str
    aliases: dict[str, tuple[str, ...]]


def _operation(name: str, upstream: str, description: str, model: type[_Arguments], **aliases: tuple[str, ...]) -> _Mapping:
    # The run's YASA index may be refreshed without changing the tool version.
    return _Mapping(OperationSpec(f"yasa.{name}", description, model, cacheable=False), upstream, aliases)


_PATH_ALIASES = ("file", "path")
_LINE_ALIASES = ("line_number",)
_MAPPINGS = {
    entry.spec.name: entry for entry in (
        _operation("search_symbol", "search_symbol", "Search the indexed snapshot for symbols.", _Search,
                   keyword=("query", "search", "symbol", "name"), symbol_type=("type", "kind"),
                   limit=("top_k", "max_results")),
        _operation("class_info", "get_class_by_name", "Look up indexed classes and their methods.", _Class,
                   class_name=("class_names", "name", "names", "class_fqn"), include_methods=("with_methods",)),
        _operation("function", "get_function", "Look up indexed function definitions.", _Function,
                   function_name=("function_names", "name", "names", "function_fqn"), file_path=_PATH_ALIASES,
                   include_body=("with_body", "include_code")),
        _operation("file_search", "get_file_by_keyword", "Search text in indexed snapshot files.", _FileSearch,
                   keyword=("query", "pattern"), use_regex=("regex", "is_regex"), limit=("max_results",)),
        _operation("api", "get_api_by_name", "Look up indexed API definitions.", _Api,
                   api_name=("api_names", "name", "names", "path")),
        _operation("callees", "get_function_by_call", "Resolve an indexed call site.", _Callees,
                   call_name=("function_call", "function_name", "callee", "target", "name", "call"), file_path=_PATH_ALIASES, line=_LINE_ALIASES),
        _operation("callers", "get_reference_by_function", "Look up references to an indexed function.", _Callers,
                   function_name=("target", "symbol", "name", "function_fqn"), file_path=_PATH_ALIASES, line=_LINE_ALIASES),
        _operation("call_graph", "get_call_graph", "Read the indexed call graph for a symbol.", _CallGraph,
                   target=("function_name", "symbol", "name", "function_fqn"), direction=("mode",),
                   depth=("max_depth",), maxcallees=("max_callees_per_node", "max_callees", "limit")),
        _operation("imports", "get_import_by_file", "Read import declarations in snapshot files.", _Imports,
                   file_path=("file_paths", "file", "files", "path")),
    )
}


def _workspace_file(workspace: Path, path: str) -> str:
    relative = PurePosixPath(path)
    if relative.parts[0] != "decompiled":
        staged = PurePosixPath("src") / relative
        # Prefer a real snapshot-relative match (e.g. Maven's src/main/...).
        if relative.parts[0] != "src" or (workspace / staged).is_file():
            relative = staged
    tree = workspace / relative.parts[0]
    if not (workspace / relative).resolve().is_relative_to(tree):
        raise ValueError("file_path escapes the YASA workspace")
    return relative.as_posix()


def _schema_types(schema: dict[str, Any]) -> set[str]:
    declared = schema.get("type") or []
    types = {declared} if isinstance(declared, str) else set(declared)
    for child in schema.get("anyOf", []) + schema.get("oneOf", []):
        types.update(_schema_types(child))
    return types


def _upstream_args(
    mapping: _Mapping, args: _Arguments, schema: dict[str, Any], workspace: Path,
) -> list[dict[str, Any]]:
    properties = schema.get("properties", {})
    if "project_path" not in properties:
        raise ValueError(f"YASA {mapping.upstream} does not accept the bound project_path")
    fields = {}
    for key, value in args.model_dump(exclude_none=True).items():
        name = next((alias for alias in (key, *mapping.aliases.get(key, ())) if alias in properties), None)
        if name is None:
            field = type(args).model_fields[key]
            if field.is_required() or value != field.default:
                raise ValueError(f"installed YASA {mapping.upstream} does not support {key}")
            continue
        if key == "file_path":
            value = [_workspace_file(workspace, item) for item in value] if isinstance(value, list) else _workspace_file(workspace, value)
        shapes = _schema_types(properties[name])
        if isinstance(value, list) and "string" in shapes and "array" not in shapes:
            fields[name] = value
        elif isinstance(value, str) and "array" in shapes and "string" not in shapes:
            fields[name] = [[value]]
        else:
            fields[name] = [value]
    if set(schema.get("required", ())) - fields.keys() - {"project_path"}:
        raise ValueError(f"installed YASA {mapping.upstream} requires unsupported arguments")
    return [
        {**dict(zip(fields, values, strict=True)), "project_path": str(workspace)}
        for values in product(*fields.values())
    ]


class _Disconnected(ConnectionError):
    """The upstream stdio connection has ended."""


class _YasaMcpSession:
    """Own both async context managers in one task on a dedicated thread."""

    def __init__(self, command: StdioServerParameters, timeout_s: int):
        self._ready: Future[dict[str, dict[str, Any]]] = Future()
        self._closed = Event()
        self._timeout = timeout_s
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread = Thread(target=self._thread_main, args=(command,), name="yasa-mcp", daemon=True)
        self._thread.start()

    def _thread_main(self, command: StdioServerParameters) -> None:
        try:
            asyncio.run(self._serve(command))
        except asyncio.CancelledError:
            return
        except Exception as error:
            if not self._ready.done():
                self._ready.set_exception(error)
        finally:
            if not self._ready.done():
                self._ready.set_exception(_Disconnected("YASA MCP session stopped"))

    async def _serve(self, command: StdioServerParameters) -> None:
        self._owner = asyncio.current_task()
        self._stop = asyncio.Event()
        self._loop = asyncio.get_running_loop()
        if self._closed.is_set():
            return
        with open(os.devnull, "w") as errlog:
            async with stdio_client(command, errlog=errlog) as (reader, writer):
                async with ClientSession(reader, writer) as client:
                    async with asyncio.timeout(self._timeout):
                        await client.initialize()
                        tools = await client.list_tools()
                    self._client = client
                    self._ready.set_result({
                        tool.name: tool.model_dump(by_alias=True)["inputSchema"] for tool in tools.tools
                    })
                    await self._stop.wait()

    def list_tools(self, timeout_s: float | None = None) -> dict[str, dict[str, Any]]:
        try:
            return self._ready.result(timeout=self._timeout if timeout_s is None else timeout_s)
        except TimeoutError as error:
            raise ValueError("YASA MCP handshake timed out") from error
        except (OSError, ExceptionGroup, MCPError) as error:
            raise _Disconnected("YASA MCP handshake failed") from error

    def call_tool(self, tool_name: str, arguments: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        self.list_tools()
        loop = self._loop
        if self._closed.is_set() or not self._thread.is_alive() or loop is None:
            raise _Disconnected("YASA MCP session stopped")

        async def call():
            async with asyncio.timeout(timeout_s):
                response = await self._client.call_tool(tool_name, arguments)
                return response.model_dump(by_alias=True, mode="json", exclude_none=True)

        request = call()
        try:
            future = asyncio.run_coroutine_threadsafe(request, loop)
        except RuntimeError as error:
            request.close()
            raise _Disconnected("YASA MCP session stopped") from error
        try:
            return future.result(timeout=timeout_s + 1)
        except TimeoutError as error:
            future.cancel()
            raise ValueError(f"YASA {tool_name} timed out") from error
        except (anyio.ClosedResourceError, anyio.BrokenResourceError, anyio.EndOfStream, ConnectionError) as error:
            raise _Disconnected("YASA MCP connection closed") from error
        except MCPError as error:
            if "connection closed" in error.error.message.lower():
                raise _Disconnected("YASA MCP connection closed") from error
            raise ValueError(f"YASA {tool_name} failed with MCP error {error.error.code}") from error

    def close(self) -> None:
        self._closed.set()
        if self._loop is not None and not self._loop.is_closed():
            try:
                if self._ready.done():
                    self._loop.call_soon_threadsafe(self._stop.set)
                else:
                    self._loop.call_soon_threadsafe(self._owner.cancel)
            except RuntimeError:
                # The event loop closed between the check and scheduling.
                if not self._loop.is_closed():
                    raise
        self._thread.join(timeout=8)
        if self._thread.is_alive():
            raise RuntimeError("YASA MCP stdio did not close")


class _PathCleanup:
    def __init__(self, run_dir: Path):
        self.workspace = yasa_workspace_dir(run_dir.resolve())
        prefixes = {}
        for run in {run_dir.absolute(), run_dir.resolve()}:
            workspace = yasa_workspace_dir(run)
            for path, target in (
                (workspace / "src", ""), (workspace / "decompiled", "decompiled/"),
                (run / "src", ""), (run / "decompiled", "decompiled/"),
                (workspace, ""), (run, ""),
            ):
                for spelling in {str(path), path.as_posix(), path.as_posix().replace("/", "\\"), path.as_uri()}:
                    prefixes[spelling] = target.rstrip("/")
        self._targets = prefixes
        alternatives = "|".join(re.escape(path) for path in sorted(prefixes, key=len, reverse=True))
        self._pattern = re.compile(rf"({alternatives})([/\\]|(?=$|[^\w./\\-]))")

    def text(self, value: str) -> str:
        def replace(match: re.Match[str]) -> str:
            path, slash = match[1], match[2]
            target = self._targets[path]
            return target + ("/" if target and slash else "")

        return self._pattern.sub(replace, value)

    def value(self, value: Any) -> Any:
        if isinstance(value, str):
            cleaned = self.text(value)
            if cleaned == value and value.startswith("src/"):
                try:
                    relative = _relative_path(value)
                except ValueError:
                    return cleaned
                if (self.workspace / relative).is_file():
                    return relative.removeprefix("src/")
            return cleaned
        if isinstance(value, dict):
            return {self.text(key): self.value(item) for key, item in value.items() if key != "project_path"}
        if isinstance(value, list):
            return [self.value(item) for item in value]
        return value


def _result_payload(response: dict[str, Any], cleanup: _PathCleanup) -> Any:
    if response.get("isError"):
        parts = [str(block.get("text", "")) for block in response.get("content", ())]
        raise ValueError(f"YASA query failed: {cleanup.text(' '.join(parts))[:1200]}")
    if "structuredContent" in response:
        return cleanup.value(response["structuredContent"])
    payloads = []
    for block in response.get("content", ()):
        if block.get("type") == "text":
            value = block["text"]
            try:
                value = json.loads(value)
            except json.JSONDecodeError:
                pass
            payloads.append(cleanup.value(value))
        else:
            payloads.append(cleanup.value(block))
    return payloads[0] if len(payloads) == 1 else payloads


class YasaMcpAdapter:
    name = "yasa"

    def __init__(self, resolved: ResolvedYasa):
        self.resolved = resolved
        command = shutil.which(resolved.bin) if resolved.mode != "off" else None
        self._binary = str(Path(command).resolve()) if command else None
        self._env = {
            "YASA_MCP_HOME": str(resolved.home.resolve()),
            "YASA_MCP_BIN_DIR": str(resolved.tools_dir.resolve()),
        }
        version = detect_yasa_version(self._binary, env={**os.environ, **self._env}) if self._binary else None
        self.version = version or __version__
        self._lock = RLock()
        self._session: _YasaMcpSession | None = None
        self._binding: tuple[Path, str, str] | None = None
        self._registered = False

    @classmethod
    def from_config(cls, config: CorvusConfig | None = None) -> YasaMcpAdapter:
        return cls(resolve_yasa(config))

    def doctor(self) -> ToolHealth:
        if self.resolved.mode == "off":
            return ToolHealth(False, "YASA-MCP is disabled")
        if not self._binary:
            return ToolHealth(False, "yasamcp is unavailable; use corvus tools yasa install")
        return ToolHealth(True, f"yasamcp {self.version}")

    def _env_for_run(self, run_dir: Path) -> dict[str, str]:
        isolated_home = _ensure_isolated_home(run_dir, self.resolved)
        return {
            **self._env,
            "HOME": str(isolated_home),
            "USERPROFILE": str(isolated_home),
        }

    def prepare(self, run: RunContext, *, force: bool = False) -> PrepareResult:
        health = self.doctor()
        if not health.available:
            raise RuntimeError(health.detail)
        workspace = yasa_workspace_dir(run.run_dir.resolve())
        with self._lock, _workspace_lock(run.run_dir):
            inputs = _workspace_inputs(run, self.resolved.include_decompiled)
            status = yasa_cache_status(run.run_dir)
            if not force and (
                status["status"], status["fingerprint"], status["yasa_version"]
            ) == ("ready", inputs.fingerprint, self.version):
                return PrepareResult(len(inputs.files), "YASA cache already prepared")
            self.close()
            state = dict(fingerprint=inputs.fingerprint, yasa_version=self.version, **inputs.counts)
            _write_state(run.run_dir, status="preparing", **state)
            cleanup = _PathCleanup(run.run_dir)
            try:
                _build_workspace(workspace, inputs)
                command = [self._binary, "init", str(workspace), "--no-progress"]
                tools_dir = self.resolved.tools_dir.resolve()
                if tools_dir.is_dir():
                    command.extend(("-b", str(tools_dir)))
                run_env = {**os.environ, **self._env_for_run(run.run_dir)}
                result = subprocess.run(
                    command, cwd=workspace, env=run_env,
                    capture_output=True, text=True, errors="replace", timeout=self.resolved.init_timeout_s,
                )
                if result.returncode:
                    detail = cleanup.text((result.stderr or result.stdout).strip())[-1200:]
                    raise RuntimeError(f"yasamcp init exited with code {result.returncode}: {detail}")
                if not _directory_without_links(workspace / _CACHE):
                    raise RuntimeError("yasamcp init did not create the workspace cache")
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                detail = cleanup.text(str(error))
                _write_state(run.run_dir, status="failed", detail=detail, **state)
                raise RuntimeError(f"could not prepare YASA cache: {detail}") from error
            detail = "YASA cache prepared"
            _write_state(run.run_dir, status="ready", prepared_at=datetime.now(UTC).isoformat(), detail=detail, **state)
        return PrepareResult(len(inputs.files), detail)

    def operations(self) -> list[OperationSpec]:
        return [mapping.spec for mapping in _MAPPINGS.values()]

    def _open_session(self, run_dir: Path, binding: tuple[Path, str, str]) -> _YasaMcpSession:
        if self._session is not None and self._binding != binding:
            self.close()
        if self._session is None:
            command = StdioServerParameters(
                command=self._binary,
                args=["server"],
                env=self._env_for_run(run_dir),
                cwd=binding[0],
            )
            self._session = _YasaMcpSession(command, self.resolved.call_timeout_s)
            self._binding = binding
            if not self._registered:
                atexit.register(self.close)
                self._registered = True
        return self._session

    def call(self, run: RunContext, op: str, args: dict[str, Any]) -> ToolOutput:
        mapping = _MAPPINGS.get(op)
        if mapping is None:
            raise ValueError("operation is outside the YASA read-only allowlist")
        validated = mapping.spec.parameters.model_validate(args)
        health = self.doctor()
        if not health.available:
            raise ValueError(health.detail)
        with self._lock:
            status = yasa_cache_status(run.run_dir)
            if status["status"] != "ready":
                raise ValueError("YASA cache is not ready; use corvus tools yasa prepare")
            workspace = yasa_workspace_dir(run.run_dir.resolve())
            binding = workspace, status["fingerprint"], status["prepared_at"]
            cleanup = _PathCleanup(run.run_dir)
            deadline = monotonic() + self.resolved.call_timeout_s
            for attempt in range(2):
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise ValueError(f"YASA {mapping.upstream} timed out")
                session = self._open_session(run.run_dir, binding)
                try:
                    schema = session.list_tools(remaining).get(mapping.upstream)
                    if schema is None:
                        raise ValueError(f"installed YASA does not expose {mapping.upstream}")
                    results = []
                    for upstream in _upstream_args(mapping, validated, schema, workspace):
                        remaining = deadline - monotonic()
                        if remaining <= 0:
                            raise ValueError(f"YASA {mapping.upstream} timed out")
                        response = session.call_tool(mapping.upstream, upstream, remaining)
                        results.append(_result_payload(response, cleanup))
                    if len(results) == 1:
                        result = results[0]
                        return ToolOutput(text=result) if isinstance(result, str) else ToolOutput.from_json(result)
                    return ToolOutput.from_json(results)
                except _Disconnected as error:
                    self.close()
                    if attempt:
                        raise ValueError(f"YASA MCP connection failed for {mapping.upstream}") from error
            raise AssertionError("unreachable YASA retry")

    def close(self) -> None:
        with self._lock:
            if self._session is not None:
                self._session.close()
                self._session = None
                self._binding = None
            if self._registered:
                atexit.unregister(self.close)
                self._registered = False
