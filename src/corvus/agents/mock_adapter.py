"""Scriptable mock adapter: zero-cost, offline end-to-end runs for tests and demos.

`script[role]` is a queue; each item is a dict / JSON string / callable(request) -> dict|str.
When a role's queue is empty a minimal valid default output for that role is returned.
"""

from __future__ import annotations

import copy
import json
from collections import defaultdict, deque
from typing import Any, Callable

from .base import AgentRequest, AgentResponse, build_response

ScriptItem = dict | str | Callable[[AgentRequest], "dict | str"]


def _default_output(request: AgentRequest) -> dict:
    role, ctx = request.role, request.context
    if role == "recon":
        return {
            "conventions": [],
            "active_references": {},
            "extra_targets": [],
            "discovery_rules": {},
            "missing_dependency_jars": [],
            "evidence": [],
        }
    if role == "recon_audit":
        return {
            "extra_targets": [],
            "extra_rules": {},
            "missing_dependency_jars": [],
            "coverage_notes": [],
            "evidence": [],
        }
    if role == "auth_recon":
        return {
            "routing_semantics": {},
            "bypass_primitives": [],
            "entry_verdicts": [],
            "notes": [],
            "evidence": [],
        }
    if role == "rank":
        return {"score": 1, "reason": "mock: default suspicion"}
    if role == "summarize":
        return {"facts": {"control_status": "unknown"}, "taint_flows": [], "evidence": [], "uses": []}
    if role in ("analyze", "followup"):
        gaps = [{"key": f"g_{s}", "step": s, "type": "mock_unscripted", "need": "mock adapter has no script"}
                for s in ctx.get("step_ids", [])]
        if role == "followup":
            return {"steps": {}, "evidence": [], "hypotheses": [], "gaps": gaps, "followups": []}
        return {"steps": {}, "conclusion": "incomplete", "evidence": [], "hypotheses": [],
                "shared_facts": [], "summary_disputes": [], "gaps": gaps, "followups": []}
    if role == "challenge":
        return {"verdict": "undetermined", "counter_claim": "mock: no script", "evidence": [], "searched": []}
    raise KeyError(f"unknown agent role: {role}")


class MockAgentAdapter:
    name = "mock"

    def __init__(self, script: dict[str, list[ScriptItem]] | None = None):
        self.script: dict[str, deque[ScriptItem]] = defaultdict(deque)
        for role, items in (script or {}).items():
            self.script[role].extend(items)
        self.calls: list[AgentRequest] = []

    def add(self, role: str, *items: ScriptItem) -> "MockAgentAdapter":
        self.script[role].extend(items)
        return self

    def run(self, request: AgentRequest) -> AgentResponse:
        self.calls.append(request)
        queue = self.script[request.role]
        item = queue.popleft() if queue else _default_output
        out = item(request) if callable(item) else item
        raw = out if isinstance(out, str) else json.dumps(out, ensure_ascii=False)
        return build_response(request.role, raw, tokens_in=(len(request.system) + len(request.user)) // 4,
                              tokens_out=len(raw) // 4)


def shift_evidence_lines(output: dict, offset: int) -> dict:
    """Copy of an analyze/followup output whose code/config evidence line numbers are off by `offset`."""
    shifted = copy.deepcopy(output)
    for ev in shifted.get("evidence", []):
        for key in ("start_line", "end_line"):
            if ev.get(key) is not None:
                ev[key] += offset
    return shifted


def relocation_retry(correct: dict, offset: int = 1) -> Callable[[AgentRequest], dict]:
    """First attempt submits line-shifted evidence (validator rejects); retries submit the corrected output."""
    def respond(request: AgentRequest) -> dict:
        return shift_evidence_lines(correct, offset) if request.attempt_no == 1 else copy.deepcopy(correct)
    return respond


def refuting_challenge(counter_claim: str, evidence: list[dict[str, Any]], searched: list[str] = ()) -> dict:
    return {"verdict": "refuted", "counter_claim": counter_claim, "evidence": evidence,
            "searched": list(searched)}


def not_found_challenge(searched: list[str], counter_claim: str = "未找到反证") -> dict:
    return {"verdict": "not_found", "counter_claim": counter_claim, "evidence": [], "searched": list(searched)}
