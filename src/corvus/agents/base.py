"""Agent request/response types, adapter protocol and tolerant JSON extraction."""

from __future__ import annotations

import json
import re
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from pydantic import BaseModel

from .schemas import parse_output

_FENCE = re.compile(r"```(?:json|JSON)?\s*\n(.*?)\n\s*```", re.S)
_WS_RE = re.compile(r"\s+")
PLACEHOLDER_MODELS = frozenset({"", "mock", "default", "claude", "codex"})


def effective_cli_model(model: str | None) -> str:
    """Return a real model identifier to forward via `--model`, or `""` to use the CLI default."""
    cleaned = (model or "").strip()
    return "" if cleaned.lower() in PLACEHOLDER_MODELS else cleaned


def compact_single_line(text: str, max_len: int = 120) -> str:
    """Collapse newlines/whitespace so a live CLI snippet fits cleanly on one line."""
    cleaned = _WS_RE.sub(" ", text).strip()
    if len(cleaned) > max_len:
        return cleaned[: max(1, max_len - 1)].rstrip() + "…"
    return cleaned


def _short_path(value: Any) -> str:
    raw = str(value)
    return Path(raw).name if len(raw) > 40 else raw


def _brief_value(value: Any) -> str:
    """Scalar as text; a list shows its first two items followed by `(+n)`."""
    if not isinstance(value, (list, tuple)):
        return str(value)
    items = [str(item) for item in value]
    head = ", ".join(items[:2])
    return f"{head} (+{len(items) - 2})" if len(items) > 2 else head


def format_tool_call_brief(op: str, args: dict[str, Any] | str | None = None) -> str:
    """Format an MCP tool invocation into a compact single-line preview."""
    name = op.removeprefix("mcp__corvus__").removeprefix("corvus__").strip()
    parsed: dict[str, Any] = {}
    if isinstance(args, dict):
        parsed = args
    elif isinstance(args, str) and args.strip():
        try:
            loaded = json.loads(args)
            if isinstance(loaded, dict):
                parsed = loaded
        except json.JSONDecodeError:
            pass
    if not parsed:
        return name

    if "path" in parsed:
        short_path = _short_path(parsed["path"])
        start = parsed.get("start_line")
        end = parsed.get("end_line")
        if start is not None and end is not None:
            return f"{name}({short_path}:{start}-{end})"
        if start is not None:
            return f"{name}({short_path}:{start}+)"
        return f"{name}({short_path})"
    # YASA keys come first: what is queried (symbol / class / API) says more than its qualifiers (direction, depth, line)
    for key in ("target", "function_name", "class_name", "api_name", "keyword", "call_name", "file_path", "symbol_name",
                "pattern", "symbol", "fqcn", "query", "key", "kind", "category", "dir", "prefix"):
        val = parsed.get(key)
        if val in (None, "", []):
            continue
        if key == "file_path":
            val = [_short_path(v) for v in val] if isinstance(val, list) else _short_path(val)
        return f"{name}({compact_single_line(_brief_value(val), 48)})"
    first_val = next((v for v in parsed.values() if v not in (None, "", [], {})), None)
    if first_val is not None:
        return f"{name}({compact_single_line(_brief_value(first_val), 48)})"
    return name


def run_streaming_subprocess(
    cmd: list[str],
    input_text: str,
    *,
    timeout_s: float,
    env: dict[str, str],
    cwd: Path | str | None = None,
    on_line: Callable[[str], None] | None = None,
) -> tuple[int, str, str]:
    """Run a CLI subprocess while streaming stdout lines safely without stdin/stderr pipe deadlocks."""
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        env=env,
        cwd=str(cwd) if cwd else None,
    )
    timed_out = threading.Event()
    stderr_chunks: list[str] = []
    stdout_lines: list[str] = []

    def _write_stdin() -> None:
        assert proc.stdin is not None
        try:
            proc.stdin.write(input_text)
        except BrokenPipeError:
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    def _read_stderr() -> None:
        assert proc.stderr is not None
        try:
            for chunk in proc.stderr:
                stderr_chunks.append(chunk)
        finally:
            try:
                proc.stderr.close()
            except OSError:
                pass

    def _on_timeout() -> None:
        timed_out.set()
        try:
            proc.kill()
        except OSError:
            pass

    writer = threading.Thread(target=_write_stdin, daemon=True)
    err_reader = threading.Thread(target=_read_stderr, daemon=True)
    timer = threading.Timer(timeout_s, _on_timeout)
    writer.start()
    err_reader.start()
    timer.start()
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            stdout_lines.append(line)
            if on_line is not None:
                try:
                    on_line(line)
                except Exception:
                    pass
        proc.wait()
    finally:
        timer.cancel()
        writer.join(timeout=2.0)
        err_reader.join(timeout=2.0)
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass

    stdout_text = "".join(stdout_lines)
    stderr_text = "".join(stderr_chunks)
    if timed_out.is_set():
        raise subprocess.TimeoutExpired(cmd, timeout_s, output=stdout_text, stderr=stderr_text)
    return proc.returncode, stdout_text, stderr_text


@dataclass
class AgentRequest:
    role: str                       # recon | recon_audit | rank | summarize | analyze | followup | challenge
    system: str
    user: str
    model: str = ""
    timeout_s: int = 600
    run_dir: Path | None = None
    attempt_token: str = ""         # CORVUS_ATTEMPT_TOKEN for corvus-mcp
    attempt_no: int = 1
    context: dict[str, Any] = field(default_factory=dict)   # scheduler metadata (unit_id, step_ids, ...)
    on_status: Callable[[str], None] | None = field(default=None, repr=False, compare=False)


@dataclass
class AgentResponse:
    raw_text: str
    parsed: BaseModel
    tokens_in: int = 0
    tokens_out: int = 0
    cost: float = 0.0


class AgentAdapter(Protocol):
    name: str

    def run(self, request: AgentRequest) -> AgentResponse: ...


def extract_json_payload(text: str) -> dict:
    """Return the first JSON object in `text` (```json fences stripped, surrounding prose ignored)."""
    candidates = [m.group(1) for m in _FENCE.finditer(text)] + [text]
    decoder = json.JSONDecoder()
    for chunk in candidates:
        for i, ch in enumerate(chunk):
            if ch != "{":
                continue
            try:
                obj, _ = decoder.raw_decode(chunk, i)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                return obj
    raise ValueError(f"no JSON object found in agent output: {text[:200]!r}")


def build_response(role: str, raw_text: str, tokens_in: int = 0, tokens_out: int = 0,
                   cost: float = 0.0) -> AgentResponse:
    """Parse + validate the agent's raw text against the role's output schema (raises ValueError)."""
    return AgentResponse(raw_text=raw_text, parsed=parse_output(role, extract_json_payload(raw_text)),
                         tokens_in=tokens_in, tokens_out=tokens_out, cost=cost)
