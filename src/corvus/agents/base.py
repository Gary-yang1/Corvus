"""Agent request/response types, adapter protocol and tolerant JSON extraction."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel

from .schemas import parse_output

_FENCE = re.compile(r"```(?:json|JSON)?\s*\n(.*?)\n\s*```", re.S)
PLACEHOLDER_MODELS = frozenset({"", "mock", "default", "claude", "codex"})


def effective_cli_model(model: str | None) -> str:
    """Return a real model identifier to forward via `--model`, or `""` to use the CLI default."""
    cleaned = (model or "").strip()
    return "" if cleaned.lower() in PLACEHOLDER_MODELS else cleaned


@dataclass
class AgentRequest:
    role: str                       # recon | rank | summarize | analyze | followup | challenge
    system: str
    user: str
    model: str = ""
    timeout_s: int = 600
    run_dir: Path | None = None
    attempt_token: str = ""         # CORVUS_ATTEMPT_TOKEN for corvus-mcp
    attempt_no: int = 1
    context: dict[str, Any] = field(default_factory=dict)   # scheduler metadata (unit_id, step_ids, ...)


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
