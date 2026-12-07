"""Lease-bound access and append-only auditing for static snapshot tools."""

import asyncio
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from hashlib import sha256
from math import isfinite
import os
from pathlib import Path
from secrets import token_hex
from time import monotonic, time
from typing import Any, Literal
from uuid import uuid4

from pydantic import ValidationError

from .config import CorvusConfig, load_config, resolve_yasa
from .models import ToolCallRecord
from .store import BlackboardStore
from .tools import (
    BuiltinIndexAdapter,
    DecompilerAdapter,
    OperationSpec,
    RunContext,
    ToolAdapter,
    ToolOutput,
    YasaMcpAdapter,
    truncate_and_persist,
    yasa_cache_ready,
    yasa_cache_status,
)
from .tools.builtin_index import resolve_readable_path, resolve_snapshot_path
from .tools.protocol import canonical_json


_TOKEN_TABLE = """
CREATE TABLE IF NOT EXISTS mcp_attempt_tokens (
    digest TEXT PRIMARY KEY, run_id TEXT NOT NULL,
    task_id TEXT NOT NULL, attempt_no INTEGER NOT NULL, agent_role TEXT NOT NULL, expires_at REAL NOT NULL
)
"""
_QUOTA_TABLE = """
CREATE TABLE IF NOT EXISTS mcp_attempt_usage (
    run_id TEXT NOT NULL, attempt_ref TEXT NOT NULL, calls INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (run_id, attempt_ref)
)
"""
_CACHE_TABLE = """
CREATE TABLE IF NOT EXISTS mcp_result_cache (
    tool TEXT NOT NULL, version TEXT NOT NULL, run_id TEXT NOT NULL,
    op TEXT NOT NULL, args_norm TEXT NOT NULL, output_text TEXT NOT NULL,
    PRIMARY KEY (tool, version, run_id, op, args_norm)
)
"""


@dataclass(frozen=True)
class AttemptIdentity:
    run_id: str
    task_id: str
    attempt_no: int
    agent_role: str
    expires_at: float

    @property
    def ref(self) -> str:
        return f"{self.task_id}#{self.attempt_no}"


@dataclass(frozen=True)
class ToolInvocation(ToolOutput):
    tool_call_id: str = ""
    policy_decision: Literal["allow", "deny"] = "allow"
    policy_reason: str = ""
    cache_hit: bool = False
    result_sha256: str = ""
    duration_ms: int = 0
    error: str | None = None


def _token_digest(token: str) -> str:
    return sha256(token.encode("utf-8")).hexdigest()


def default_adapters(
    config: CorvusConfig | None = None,
    *,
    store: BlackboardStore | None = None,
    run_dir: Path | None = None,
) -> list[ToolAdapter]:
    """Built-in read-only tool adapters shared by CLI, server, and stdio MCP.

    When `store` is supplied and has no registered binary artifacts, decompiler operations are
    omitted so agents do not mistakenly invoke `decompile.class` on plain source files.
    """
    if config is None and run_dir is not None:
        config_path = run_dir / "corvus.yaml"
        if config_path.is_file():
            config = load_config(config_path)
    adapters: list[ToolAdapter] = [BuiltinIndexAdapter()]
    if store is None or store.list_artifacts():
        adapters.append(DecompilerAdapter.from_config(config) if config is not None else DecompilerAdapter())
    if run_dir is not None and yasa_cache_ready(run_dir) and resolve_yasa(config).mode != "off":
        yasa = YasaMcpAdapter.from_config(config)
        if yasa.doctor().available:
            adapters.append(yasa)
    return adapters


def _yasa_cache_generation(run_dir: Path) -> tuple[str, str] | None:
    status = yasa_cache_status(run_dir)
    fingerprint, prepared_at = status["fingerprint"], status["prepared_at"]
    if status["status"] == "ready" and fingerprint and prepared_at:
        return fingerprint, prepared_at
    return None


class ToolBroker:
    """Broker for one initialized run and its immutable source snapshot."""

    def __init__(
        self, run: RunContext, *, adapters: list[ToolAdapter] | None = None,
        allowed_operations: set[str] | None = None, max_calls: int = 60,
        max_tool_seconds: float | None = 300.0,
    ):
        if max_calls < 0:
            raise ValueError("max_calls must be nonnegative")
        if max_tool_seconds is not None and (not isfinite(max_tool_seconds) or max_tool_seconds < 0):
            raise ValueError("max_tool_seconds must be nonnegative and finite")
        self.run = run
        self.max_calls = max_calls
        self.max_tool_seconds = max_tool_seconds
        self.allowed_operations = frozenset(allowed_operations) if allowed_operations is not None else None
        self._closed = False
        self._adapters = tuple(
            default_adapters(store=run.store, run_dir=run.run_dir) if adapters is None else adapters
        )
        self._operations: dict[str, tuple[ToolAdapter, OperationSpec]] = {}
        for adapter in self._adapters:
            for operation in adapter.operations():
                if operation.name in self._operations:
                    raise ValueError(f"duplicate tool operation: {operation.name}")
                self._operations[operation.name] = adapter, operation
        run.store.get_run(run.run_id)
        existing = {
            row[0] for row in run.store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name IN ('mcp_attempt_tokens', 'mcp_attempt_usage', 'mcp_result_cache')"
            ).fetchall()
        }
        if len(existing) < 3:
            with run.store.transaction(immediate=True) as connection:
                for table in (_TOKEN_TABLE, _QUOTA_TABLE, _CACHE_TABLE):
                    connection.execute(table)
        cols = {
            row["name"]
            for row in run.store.conn.execute("PRAGMA table_info(mcp_attempt_usage)").fetchall()
        }
        if "duration_ms" not in cols:
            with run.store.transaction(immediate=True) as connection:
                connection.execute(
                    "ALTER TABLE mcp_attempt_usage ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0"
                )

    def __enter__(self) -> "ToolBroker":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        with ExitStack() as stack:
            for adapter in self._adapters:
                if close := getattr(adapter, "close", None):
                    stack.callback(close)

    def _operation_allowed(self, spec: OperationSpec) -> bool:
        return spec.read_only and (self.allowed_operations is None or spec.name in self.allowed_operations)

    def operations(self) -> list[OperationSpec]:
        return [spec for _, spec in self._operations.values() if self._operation_allowed(spec)]

    def _active_attempt(self, task_id: str, attempt_no: int, agent_role: str):
        row = self.run.store.conn.execute(
            "SELECT a.no, a.agent_role, a.status, a.lease_until "
            "FROM attempts a JOIN tasks t ON t.id = a.task_id "
            "WHERE a.task_id = ? AND t.status = 'running' ORDER BY a.no DESC LIMIT 1",
            (task_id,),
        ).fetchone()
        if row is not None and (row["no"], row["agent_role"], row["status"]) == (attempt_no, agent_role, "running"):
            return row
        return None

    def issue_attempt_token(self, task_id: str, attempt_no: int, agent_role: str, *, ttl_s: float = 120) -> str:
        """Issue a token for the latest running attempt, bounded by its initial lease."""
        if not isfinite(ttl_s) or ttl_s <= 0:
            raise ValueError("lease duration must be positive and finite")
        token = token_hex(32)
        with self.run.store.transaction(immediate=True) as connection:
            attempt = self._active_attempt(task_id, attempt_no, agent_role)
            if attempt is None:
                raise ValueError("attempt is not running for this task and role")
            now = time()
            expires = now + ttl_s
            if attempt["lease_until"] is not None:
                lease = datetime.fromisoformat(attempt["lease_until"])
                if lease.tzinfo is None:
                    lease = lease.replace(tzinfo=UTC)
                expires = min(expires, lease.timestamp())
            if expires <= now:
                raise ValueError("attempt lease has expired")
            connection.execute(
                "INSERT INTO mcp_attempt_tokens VALUES (?, ?, ?, ?, ?, ?)",
                (_token_digest(token), self.run.run_id, task_id, attempt_no, agent_role, expires),
            )
        return token

    def _check_token(self, token: str) -> tuple[AttemptIdentity | None, str]:
        row = self.run.store.conn.execute(
            "SELECT run_id, task_id, attempt_no, agent_role, expires_at FROM mcp_attempt_tokens "
            "WHERE digest = ? AND run_id = ?",
            (_token_digest(token), self.run.run_id),
        ).fetchone()
        if row is None:
            return None, "invalid attempt token"
        identity = AttemptIdentity(**dict(row))
        if identity.expires_at <= time() or self._active_attempt(
            identity.task_id, identity.attempt_no, identity.agent_role,
        ) is None:
            return identity, "attempt lease has expired or ended"
        return identity, ""

    def validate_attempt_token(self, token: str) -> AttemptIdentity | None:
        identity, reason = self._check_token(token)
        return None if reason else identity

    def renew_attempt_token(self, token: str, *, ttl_s: float = 120) -> None:
        """Extend a live token when the scheduler renews its attempt lease."""
        if not isfinite(ttl_s) or ttl_s <= 0:
            raise ValueError("lease duration must be positive and finite")
        with self.run.store.transaction(immediate=True) as connection:
            _, denial = self._check_token(token)
            if denial:
                raise ValueError(denial)
            connection.execute(
                "UPDATE mcp_attempt_tokens SET expires_at = ? WHERE digest = ? AND run_id = ?",
                (time() + ttl_s, _token_digest(token), self.run.run_id),
            )

    def revoke_attempt_token(self, token: str) -> None:
        with self.run.store.transaction(immediate=True) as connection:
            connection.execute(
                "DELETE FROM mcp_attempt_tokens WHERE digest = ? AND run_id = ?",
                (_token_digest(token), self.run.run_id),
            )

    def _authorize(self, record: ToolCallRecord, attempt_ref: str | None, token: str | None) -> str:
        if attempt_ref == "human" and token is None:
            record.attempt_ref = "human"
            return ""
        if attempt_ref is not None or not token:
            return "an attempt token is required"
        with self.run.store.transaction(immediate=True) as connection:
            identity, denial = self._check_token(token)
            if identity is not None:
                record.attempt_ref = identity.ref
            if denial:
                return denial
            if self.max_calls == 0:
                return "per_attempt.max_calls exceeded"
            max_tool_ms = (
                int(self.max_tool_seconds * 1000)
                if self.max_tool_seconds is not None
                else None
            )
            if max_tool_ms is not None and max_tool_ms <= 0:
                return "per_attempt.max_tool_seconds exceeded"
            if max_tool_ms is not None:
                reserved = connection.execute(
                    "INSERT INTO mcp_attempt_usage (run_id, attempt_ref, calls, duration_ms) VALUES (?, ?, 1, 0) "
                    "ON CONFLICT (run_id, attempt_ref) DO UPDATE SET calls = calls + 1 "
                    "WHERE calls < ? AND duration_ms < ?",
                    (self.run.run_id, identity.ref, self.max_calls, max_tool_ms),
                )
            else:
                reserved = connection.execute(
                    "INSERT INTO mcp_attempt_usage (run_id, attempt_ref, calls, duration_ms) VALUES (?, ?, 1, 0) "
                    "ON CONFLICT (run_id, attempt_ref) DO UPDATE SET calls = calls + 1 WHERE calls < ?",
                    (self.run.run_id, identity.ref, self.max_calls),
                )
            if reserved.rowcount == 1:
                return ""
            row = connection.execute(
                "SELECT calls, duration_ms FROM mcp_attempt_usage WHERE run_id = ? AND attempt_ref = ?",
                (self.run.run_id, identity.ref),
            ).fetchone()
            if max_tool_ms is not None and row is not None and int(row["duration_ms"]) >= max_tool_ms:
                return "per_attempt.max_tool_seconds exceeded"
            return "per_attempt.max_calls exceeded"

    def _finish(
        self, record: ToolCallRecord, started: float, output: ToolOutput | None = None, *, error: str | None = None,
    ) -> ToolInvocation:
        record.duration_ms = int((monotonic() - started) * 1000)
        with self.run.store.transaction(immediate=True) as connection:
            self.run.store.insert_tool_call(record)
            if record.policy_decision == "allow" and record.attempt_ref and record.attempt_ref != "human":
                connection.execute(
                    "UPDATE mcp_attempt_usage SET duration_ms = duration_ms + ? "
                    "WHERE run_id = ? AND attempt_ref = ?",
                    (record.duration_ms, self.run.run_id, record.attempt_ref),
                )
        return ToolInvocation(
            **asdict(output or ToolOutput(text="")), tool_call_id=record.id,
            policy_decision=record.policy_decision, policy_reason=record.policy_reason or "",
            cache_hit=record.cache_hit, result_sha256=record.result_sha256, duration_ms=record.duration_ms, error=error,
        )

    def _deny(self, record: ToolCallRecord, started: float, reason: str) -> ToolInvocation:
        record.policy_decision = "deny"
        record.policy_reason = reason
        return self._finish(record, started, error=reason)

    def invoke(
        self, op: str, args: dict[str, Any], *, attempt_ref: str | None = None,
        attempt_token: str | None = None, cursor: int = 0,
    ) -> ToolInvocation:
        if self._closed:
            raise RuntimeError("tool broker is closed")
        started = monotonic()
        operation = self._operations.get(op)
        record = ToolCallRecord(
            id=uuid4().hex, op=op,
            tool=operation[0].name if operation else "",
            version=operation[0].version if operation else "",
        )
        args_valid = True
        try:
            record.args_norm = canonical_json(args)
            record.args_norm.encode("utf-8")
        except (ValueError, TypeError):
            record.args_norm = ""
            args_valid = False
        denial = self._authorize(record, attempt_ref, attempt_token)
        if denial:
            return self._deny(record, started, denial)
        if not args_valid:
            return self._deny(record, started, "arguments must be valid JSON")
        if operation is None or not self._operation_allowed(operation[1]):
            return self._deny(record, started, "operation is outside the read-only allowlist")
        adapter, spec = operation
        if type(cursor) is not int or cursor < 0:
            return self._deny(record, started, "cursor must be a nonnegative character offset")
        try:
            arguments = spec.parameters.model_validate(args).model_dump(mode="json")
            if op in {"fs.read_lines", "fs.grep"}:
                resolve_readable_path(self.run, arguments["path"])
        except ValidationError as error:
            fields = ", ".join(
                ".".join(map(str, entry["loc"])) or "object" for entry in error.errors(include_input=False)
            )
            return self._deny(record, started, f"invalid tool arguments ({fields})")
        except (PermissionError, ValueError) as error:
            return self._deny(record, started, str(error))

        canonical_args = canonical_json(arguments)
        record.args_norm = canonical_json({**arguments, "cursor": cursor}) if cursor else canonical_args
        cacheable = spec.cacheable
        cache_args = canonical_args
        generation = None
        if isinstance(adapter, YasaMcpAdapter):
            health = adapter.doctor()
            if not health.available:
                return self._finish(record, started, error=health.detail)
            generation = _yasa_cache_generation(self.run.run_dir)
            cacheable = generation is not None
            if cacheable:
                # A rebuild can replace the index without changing its input bytes or the adapter version.
                cache_args = canonical_json([generation, arguments])
        key = (adapter.name, adapter.version, self.run.run_id, op, cache_args)
        store = self.run.store
        cached = None
        if cacheable:
            cached = store.conn.execute(
                "SELECT output_text FROM mcp_result_cache "
                "WHERE tool = ? AND version = ? AND run_id = ? AND op = ? AND args_norm = ?",
                key,
            ).fetchone()
        try:
            full = cached["output_text"] if cached is not None else adapter.call(self.run, op, arguments).text
            if generation is not None and generation != _yasa_cache_generation(self.run.run_dir):
                raise ValueError("YASA cache changed during the query; retry with the prepared index")
        except (ValueError, OSError) as error:
            # Keep OS paths out of the result. A failed operation cannot serve as evidence.
            if isinstance(error, FileNotFoundError):
                detail = "snapshot path does not exist (try path='.' with an optional glob)"
            elif isinstance(error, OSError):
                detail = "could not read the snapshot path"
            else:
                detail = str(error)
            return self._finish(record, started, error=detail)
        try:
            output = truncate_and_persist(full, self.run.toolcalls_dir, cursor=cursor)
        except ValueError as error:
            return self._deny(record, started, str(error))

        record.result_sha256 = sha256(full.encode("utf-8")).hexdigest()
        record.cache_hit = cached is not None
        with store.transaction(immediate=True):
            if cacheable and cached is None:
                store.conn.execute("INSERT OR IGNORE INTO mcp_result_cache VALUES (?, ?, ?, ?, ?, ?)", (*key, full))
            return self._finish(record, started, output)


def create_mcp_server(broker: ToolBroker, attempt_token: str):
    """Register the broker's read-only operations on the installed MCP SDK."""
    from mcp import types
    from mcp.server import Server

    tools = []
    for operation in broker.operations():
        schema = operation.input_schema
        schema["properties"]["cursor"] = {"type": "integer", "minimum": 0, "description": "Result character offset"}
        tools.append(types.Tool(
            name=operation.name, description=operation.description, inputSchema=schema,
        ))

    def invoke(name: str, arguments: dict[str, Any] | None):
        args = dict(arguments or {})
        cursor = args.pop("cursor", 0)
        result = broker.invoke(name, args, attempt_token=attempt_token, cursor=cursor)
        payload = asdict(result)
        if result.output_path is not None:
            payload["output_path"] = result.output_path.relative_to(broker.run.run_dir).as_posix()
        return result, [types.TextContent(type="text", text=canonical_json(payload))]

    # Route validation through the broker so rejected MCP requests are audited too.
    if hasattr(Server, "list_tools"):
        server = Server("corvus-mcp")

        @server.list_tools()
        async def list_tools():
            return tools

        async def call_tool(request):
            result, content = invoke(request.params.name, request.params.arguments)
            return types.ServerResult(types.CallToolResult(content=content, isError=result.error is not None))

        server.request_handlers[types.CallToolRequest] = call_tool
        return server

    async def list_tools(context, params):
        return types.ListToolsResult(tools=tools)

    async def call_tool(context, params):
        result, content = invoke(params.name, params.arguments)
        return types.CallToolResult(content=content, isError=result.error is not None)

    return Server("corvus-mcp", on_list_tools=list_tools, on_call_tool=call_tool)


async def _serve_stdio(broker: ToolBroker, token: str) -> None:
    from mcp.server.stdio import stdio_server

    server = create_mcp_server(broker, token)
    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())


def main() -> None:
    run_dir = Path(os.environ["CORVUS_RUN_DIR"]).resolve(strict=True)
    token = os.environ["CORVUS_ATTEMPT_TOKEN"]
    db_path = run_dir / "run.db"
    src_root = run_dir / "src"
    if not db_path.is_file() or not src_root.is_dir() or not src_root.resolve().is_relative_to(run_dir):
        raise SystemExit("CORVUS_RUN_DIR must contain run.db and a source snapshot")
    config_path = run_dir / "corvus.yaml"
    config = load_config(config_path) if config_path.is_file() else CorvusConfig()
    with BlackboardStore(db_path) as store:
        runs = store.conn.execute("SELECT id FROM runs LIMIT 2").fetchall()
        if len(runs) != 1:
            raise SystemExit("run.db must contain exactly one audit run")
        run = RunContext(store, runs[0]["id"], src_root, run_dir)
        per_attempt = config.tools.get("per_attempt", {})
        with ToolBroker(
            run,
            adapters=default_adapters(config, store=store, run_dir=run_dir),
            max_calls=int(per_attempt.get("max_calls", 60)),
            max_tool_seconds=float(per_attempt.get("max_tool_seconds", 300)),
        ) as broker:
            if broker.validate_attempt_token(token) is None:
                raise SystemExit("invalid or expired CORVUS_ATTEMPT_TOKEN")
            asyncio.run(_serve_stdio(broker, token))


if __name__ == "__main__":
    main()
