"""Claude Code CLI adapter: `claude -p` subprocess with corvus-mcp as the only tool server."""

from __future__ import annotations

import json
import os
import subprocess

from .base import (
    AgentRequest,
    AgentResponse,
    build_response,
    compact_single_line,
    effective_cli_model,
    format_tool_call_brief,
    run_streaming_subprocess,
)

# Anthropic bills prompt-cache reads at 10% of uncached input tokens. Counting every repeated
# multi-turn tool-call cache read at 1.0x inflates budget usage 5-15x relative to real cost and
# `corvus plan` estimates.
CACHE_READ_TOKEN_WEIGHT = 0.1


def _effective_input_tokens(usage: dict) -> int:
    """Compute cost-weighted input tokens from a Claude CLI `usage` object."""
    uncached = int(usage.get("input_tokens") or 0)
    cache_create = int(usage.get("cache_creation_input_tokens") or 0)
    cache_read = int(usage.get("cache_read_input_tokens") or 0)
    return uncached + cache_create + round(cache_read * CACHE_READ_TOKEN_WEIGHT)


def mcp_server_spec(request: AgentRequest, mcp_command: str) -> dict:
    return {"command": mcp_command, "args": [],
            "env": {"CORVUS_RUN_DIR": str(request.run_dir or ""), "CORVUS_ATTEMPT_TOKEN": request.attempt_token}}


def _summarize_claude_stream_event(line: str) -> str | None:
    """Extract a concise single-line status update from a Claude `--output-format stream-json` NDJSON line."""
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
    if etype == "assistant":
        message = event.get("message") or {}
        content = message.get("content") or []
        if isinstance(content, list):
            for block in reversed(content):
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if btype == "tool_use":
                    name = str(block.get("name") or "")
                    return f"tool: {format_tool_call_brief(name, block.get('input'))}"
                if btype == "text" and block.get("text"):
                    return compact_single_line(str(block["text"]), 96)
                if btype == "thinking" and block.get("thinking"):
                    return f"thinking: {compact_single_line(str(block['thinking']), 84)}"
    elif etype == "system" and event.get("subtype") == "init":
        model = event.get("model")
        return f"session ready ({model})" if model else "session ready"
    elif etype == "result":
        turns = event.get("num_turns")
        return f"completed ({turns} turns)" if turns else "completed"
    return None


class ClaudeCliAdapter:
    name = "claude"

    def __init__(self, binary: str = "claude", mcp_command: str = "corvus-mcp"):
        self.binary = binary
        self.mcp_command = mcp_command

    def build_command(self, request: AgentRequest) -> list[str]:
        mcp = json.dumps({"mcpServers": {"corvus": mcp_server_spec(request, self.mcp_command)}})
        streaming = request.on_status is not None
        cmd = [self.binary, "-p",                       # prompt is passed on stdin (no ARG_MAX issues)
               "--output-format", "stream-json" if streaming else "json",
               *(["--verbose"] if streaming else []),
               "--system-prompt", request.system,
               "--mcp-config", mcp, "--strict-mcp-config",
               "--tools", "",                           # no built-in Read/Bash/Edit: code only via corvus-mcp
               "--allowedTools", "mcp__corvus"]
        model = effective_cli_model(request.model)
        if model:
            cmd += ["--model", model]
        return cmd

    def build_env(self, request: AgentRequest) -> dict[str, str]:
        return {**os.environ, "CORVUS_RUN_DIR": str(request.run_dir or ""),
                "CORVUS_ATTEMPT_TOKEN": request.attempt_token}

    @staticmethod
    def parse_cli_output(stdout: str) -> tuple[str, int, int, float]:
        data: dict | None = None
        stripped = stdout.strip()
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                data = parsed
        except json.JSONDecodeError:
            for line in stripped.splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(event, dict) and event.get("type") == "result":
                    data = event
        if data is None:
            raise RuntimeError(f"claude CLI returned unparseable output: {stripped[:500]}")
        if data.get("is_error") or data.get("subtype", "success") != "success":
            raise RuntimeError(f"claude CLI returned an error: {str(data.get('result'))[:500]}")
        usage = data.get("usage") or {}
        if usage:
            tokens_in = _effective_input_tokens(usage)
            tokens_out = int(usage.get("output_tokens") or 0)
        else:
            tokens_in = int(data.get("total_input_tokens") or 0)
            tokens_out = int(data.get("total_output_tokens") or 0)
        return data["result"], tokens_in, tokens_out, float(data.get("total_cost_usd") or 0.0)

    def run(self, request: AgentRequest) -> AgentResponse:
        cmd = self.build_command(request)
        env = self.build_env(request)
        if request.on_status is not None:
            def _handle_line(line: str) -> None:
                summary = _summarize_claude_stream_event(line)
                if summary and request.on_status is not None:
                    request.on_status(summary)

            rc, stdout, stderr = run_streaming_subprocess(
                cmd, request.user, timeout_s=request.timeout_s, env=env,
                cwd=request.run_dir or None, on_line=_handle_line,
            )
            if rc != 0:
                detail = stderr.strip() or stdout.strip()
                raise RuntimeError(f"claude CLI exited {rc}: {detail[:500]}")
            text, tokens_in, tokens_out, cost = self.parse_cli_output(stdout)
            return build_response(request.role, text, tokens_in, tokens_out, cost)

        proc = subprocess.run(cmd, input=request.user, capture_output=True, text=True,
                              timeout=request.timeout_s, env=env,
                              cwd=request.run_dir or None)
        if proc.returncode != 0:
            detail = proc.stderr.strip() or proc.stdout.strip()
            raise RuntimeError(f"claude CLI exited {proc.returncode}: {detail[:500]}")
        text, tokens_in, tokens_out, cost = self.parse_cli_output(proc.stdout)
        return build_response(request.role, text, tokens_in, tokens_out, cost)
