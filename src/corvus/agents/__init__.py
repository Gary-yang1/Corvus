"""Multi-role LLM agent adapters (mock / claude / codex) and prompt assembly."""

from .base import AgentAdapter, AgentRequest, AgentResponse, build_response, extract_json_payload
from .claude_adapter import ClaudeCliAdapter
from .codex_adapter import CodexCliAdapter
from .mock_adapter import MockAgentAdapter
from .prompts import (Prompt, build_analyze_prompt, build_challenge_prompt, build_recon_audit_prompt,
                      build_recon_prompt, build_simple_prompt, build_summarize_prompt, wrap_untrusted_code)
from .schemas import ROLE_SCHEMAS, parse_output

ADAPTERS = {"mock": MockAgentAdapter, "claude": ClaudeCliAdapter, "codex": CodexCliAdapter}


def make_adapter(name: str, **kwargs) -> AgentAdapter:
    """Adapter by `corvus.yaml` agents.<role>.adapter name."""
    return ADAPTERS[name](**kwargs)


__all__ = [
    "ADAPTERS", "AgentAdapter", "AgentRequest", "AgentResponse", "ClaudeCliAdapter", "CodexCliAdapter",
    "MockAgentAdapter", "Prompt", "ROLE_SCHEMAS", "build_analyze_prompt", "build_challenge_prompt",
    "build_recon_audit_prompt", "build_recon_prompt", "build_response", "build_simple_prompt",
    "build_summarize_prompt", "extract_json_payload", "make_adapter", "parse_output", "wrap_untrusted_code",
]
