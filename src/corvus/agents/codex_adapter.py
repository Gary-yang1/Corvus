"""Codex CLI adapter (heterogeneous blind challenge): `codex exec` with only corvus-mcp tools.

Shell / exec / browser / computer-use / apps tools are disabled, the sandbox is read-only and the
user's config (its MCP servers, profiles) is ignored, so the model can only read code via corvus-mcp.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

from .base import (
    AgentRequest,
    AgentResponse,
    build_response,
    compact_single_line,
    effective_cli_model,
    format_tool_call_brief,
    run_streaming_subprocess,
)

DISABLED_FEATURES = ("shell_tool", "unified_exec", "browser_use", "computer_use", "apps")

# OpenAI prompt-cache reads carry a ~90% discount (0.1x of uncached input tokens); in Responses API
# usage payloads, `cached_input_tokens` is a subset of `input_tokens`.
CACHE_READ_TOKEN_WEIGHT = 0.1


def _effective_codex_input_tokens(usage: dict) -> int:
    raw_in = int(usage.get("input_tokens") or 0)
    cached_in = min(raw_in, max(0, int(usage.get("cached_input_tokens") or 0)))
    return (raw_in - cached_in) + round(cached_in * CACHE_READ_TOKEN_WEIGHT)


def _toml_str(value: str) -> str:
    return json.dumps(value)   # JSON string literal is a valid TOML basic string


def _summarize_codex_event(line: str) -> str | None:
    """Extract a concise single-line status update from a `codex exec --json` JSONL line."""
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        event = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(event, dict):
        return None
    etype = event.get("type")
    if etype == "thread.started":
        return "session started"
    if etype == "turn.started":
        return "thinking..."
    if etype in ("item.started", "item.completed"):
        item = event.get("item") or {}
        if not isinstance(item, dict):
            return None
        itype = item.get("type")
        if itype == "mcp_tool_call":
            tool_name = str(item.get("tool") or item.get("name") or "mcp")
            return f"tool: {format_tool_call_brief(tool_name, item.get('arguments'))}"
        if itype == "reasoning" and item.get("text"):
            return f"reasoning: {compact_single_line(str(item['text']), 84)}"
        if itype == "agent_message" and item.get("text"):
            return compact_single_line(str(item["text"]), 96)
    if etype == "turn.completed":
        usage = event.get("usage") or {}
        total = int(usage.get("input_tokens") or 0) + int(usage.get("output_tokens") or 0)
        return f"turn completed ({total:,} tok)" if total else "turn completed"
    return None


class CodexCliAdapter:
    name = "codex"

    def __init__(self, binary: str = "codex", mcp_command: str = "corvus-mcp"):
        self.binary = binary
        self.mcp_command = mcp_command

    def build_command(self, request: AgentRequest, last_message_file: Path) -> list[str]:
        cmd = [self.binary, "exec",
               "--sandbox", "read-only", "--skip-git-repo-check", "--ephemeral", "--ignore-user-config",
               "--json", "-o", str(last_message_file)]
        for feature in DISABLED_FEATURES:
            cmd += ["--disable", feature]
        mcp = "mcp_servers.corvus"
        cmd += ["-c", f"{mcp}.command={_toml_str(self.mcp_command)}",
                "-c", f"{mcp}.env.CORVUS_RUN_DIR={_toml_str(str(request.run_dir or ''))}",
                "-c", f"{mcp}.env.CORVUS_ATTEMPT_TOKEN={_toml_str(request.attempt_token)}"]
        model = effective_cli_model(request.model)
        if model:
            cmd += ["--model", model]
        if request.run_dir:
            cmd += ["-C", str(request.run_dir)]
        return cmd + ["-"]                               # prompt read from stdin

    @staticmethod
    def prompt_text(request: AgentRequest) -> str:
        return f"{request.system}\n\n{request.user}"

    @staticmethod
    def parse_usage(jsonl: str) -> tuple[int, int]:
        tokens_in = tokens_out = 0
        for line in jsonl.splitlines():
            if not line.startswith("{"):
                continue
            usage = json.loads(line).get("usage")
            if usage:
                tokens_in += _effective_codex_input_tokens(usage)
                tokens_out += int(usage.get("output_tokens") or 0)
        return tokens_in, tokens_out

    def run(self, request: AgentRequest) -> AgentResponse:
        with tempfile.TemporaryDirectory(prefix="corvus-codex-") as tmp:
            last = Path(tmp) / "last_message.txt"
            cmd = self.build_command(request, last)
            env = {**os.environ, "CORVUS_RUN_DIR": str(request.run_dir or ""),
                   "CORVUS_ATTEMPT_TOKEN": request.attempt_token}
            if request.on_status is not None:
                def _handle_line(line: str) -> None:
                    summary = _summarize_codex_event(line)
                    if summary and request.on_status is not None:
                        request.on_status(summary)

                rc, stdout, stderr = run_streaming_subprocess(
                    cmd, self.prompt_text(request), timeout_s=request.timeout_s,
                    env=env, on_line=_handle_line,
                )
                if rc != 0:
                    detail = stderr.strip() or stdout.strip()
                    raise RuntimeError(f"codex CLI exited {rc}: {detail[:500]}")
                text = last.read_text(encoding="utf-8")
                tokens_in, tokens_out = self.parse_usage(stdout)
                return build_response(request.role, text, tokens_in, tokens_out)

            proc = subprocess.run(cmd, input=self.prompt_text(request),
                                  capture_output=True, text=True, timeout=request.timeout_s, env=env)
            if proc.returncode != 0:
                detail = proc.stderr.strip() or proc.stdout.strip()
                raise RuntimeError(f"codex CLI exited {proc.returncode}: {detail[:500]}")
            text = last.read_text(encoding="utf-8")
        tokens_in, tokens_out = self.parse_usage(proc.stdout)
        return build_response(request.role, text, tokens_in, tokens_out)
