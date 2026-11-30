"""Claude Code CLI adapter: `claude -p` subprocess with corvus-mcp as the only tool server."""

from __future__ import annotations

import json
import os
import subprocess

from .base import AgentRequest, AgentResponse, build_response, effective_cli_model


def mcp_server_spec(request: AgentRequest, mcp_command: str) -> dict:
    return {"command": mcp_command, "args": [],
            "env": {"CORVUS_RUN_DIR": str(request.run_dir or ""), "CORVUS_ATTEMPT_TOKEN": request.attempt_token}}


class ClaudeCliAdapter:
    name = "claude"

    def __init__(self, binary: str = "claude", mcp_command: str = "corvus-mcp"):
        self.binary = binary
        self.mcp_command = mcp_command

    def build_command(self, request: AgentRequest) -> list[str]:
        mcp = json.dumps({"mcpServers": {"corvus": mcp_server_spec(request, self.mcp_command)}})
        cmd = [self.binary, "-p",                       # prompt is passed on stdin (no ARG_MAX issues)
               "--output-format", "json",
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
        data = json.loads(stdout)
        if data.get("is_error") or data.get("subtype", "success") != "success":
            raise RuntimeError(f"claude CLI returned an error: {str(data.get('result'))[:500]}")
        usage = data.get("usage") or {}
        tokens_in = (usage.get("input_tokens", 0) + usage.get("cache_read_input_tokens", 0)
                     + usage.get("cache_creation_input_tokens", 0))
        return data["result"], tokens_in, usage.get("output_tokens", 0), float(data.get("total_cost_usd") or 0.0)

    def run(self, request: AgentRequest) -> AgentResponse:
        proc = subprocess.run(self.build_command(request), input=request.user, capture_output=True, text=True,
                              timeout=request.timeout_s, env=self.build_env(request),
                              cwd=request.run_dir or None)
        if proc.returncode != 0:
            detail = proc.stderr.strip() or proc.stdout.strip()
            raise RuntimeError(f"claude CLI exited {proc.returncode}: {detail[:500]}")
        text, tokens_in, tokens_out, cost = self.parse_cli_output(proc.stdout)
        return build_response(request.role, text, tokens_in, tokens_out, cost)
