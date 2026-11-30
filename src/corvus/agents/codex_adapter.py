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

from .base import AgentRequest, AgentResponse, build_response, effective_cli_model

DISABLED_FEATURES = ("shell_tool", "unified_exec", "browser_use", "computer_use", "apps")


def _toml_str(value: str) -> str:
    return json.dumps(value)   # JSON string literal is a valid TOML basic string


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
                tokens_in += usage.get("input_tokens", 0)
                tokens_out += usage.get("output_tokens", 0)
        return tokens_in, tokens_out

    def run(self, request: AgentRequest) -> AgentResponse:
        with tempfile.TemporaryDirectory(prefix="corvus-codex-") as tmp:
            last = Path(tmp) / "last_message.txt"
            proc = subprocess.run(self.build_command(request, last), input=self.prompt_text(request),
                                  capture_output=True, text=True, timeout=request.timeout_s,
                                  env={**os.environ, "CORVUS_RUN_DIR": str(request.run_dir or ""),
                                       "CORVUS_ATTEMPT_TOKEN": request.attempt_token})
            if proc.returncode != 0:
                detail = proc.stderr.strip() or proc.stdout.strip()
                raise RuntimeError(f"codex CLI exited {proc.returncode}: {detail[:500]}")
            text = last.read_text(encoding="utf-8")
        tokens_in, tokens_out = self.parse_usage(proc.stdout)
        return build_response(request.role, text, tokens_in, tokens_out)
