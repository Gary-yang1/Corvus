"""YASA guidance enters a role prompt only when enabled; terminal previews show what a `yasa.*` call queries."""

import json
import re
import stat
import sys
from pathlib import Path

import pytest

from corvus import models as m
from corvus.agents import (AgentRequest, ClaudeCliAdapter, CodexCliAdapter, build_analyze_prompt,
                           build_challenge_prompt, build_recon_audit_prompt, build_recon_prompt, build_simple_prompt,
                           build_summarize_prompt)
from corvus.agents.base import format_tool_call_brief
from corvus.agents.prompts import INJECTION_RULE, JSON_RULE, ROLE_INTRO, TOOL_RULE, YASA_TOOL_RULE
from corvus.skills import discover_skills
from corvus.validator import NEGATIVE_PROOF_OPS

ROOT = Path(__file__).resolve().parents[1]
SKILLS = discover_skills(ROOT / "skills")
TENANT, CMD, DESER = SKILLS["tenant-idor"], SKILLS["cmd-injection"], SKILLS["deserialization"]

# the 9 read-only operations frozen in dev-plan/yasa-integration/UPSTREAM_CONTRACT.md §2
YASA_OPS = {"yasa.search_symbol", "yasa.class_info", "yasa.function", "yasa.file_search", "yasa.api", "yasa.callees",
            "yasa.callers", "yasa.call_graph", "yasa.imports"}
SYSTEM_ROLES = ("recon", "recon_audit", "summarize", "analyze", "challenge")

UNIT = m.AuditUnit(id="U-1", unit_mode="entry", target_id="t1", skill_id="tenant-idor",
                   prefilter={"result": "reach", "chain": ["A#b", "M#q"]},
                   dep_files=["src/main/java/demo/cards/CardQueries.java"])
TARGET = m.TargetSymbol(id="t1", symbol_id="java:demo.CardQueries#previewTitle(java.lang.String)", target_kind="entry",
                        protocol_or_category="http", path_or_pattern="GET /cards/{id}")
CONVS = [m.Convention(key="tenant.column", value="tenant_id", status="confirmed")]
HYP = m.HypothesisRecord(id="H-001", unit_id="U-1", path_key="pk", root_key="rk", claim="runShell 使用 sh -c 拼接 host",
                         missing_control="shell 元字符净化", agent_confidence=0.97, score=0.83, status="pending_challenge")
EVIDENCE = [m.EvidenceRecord(id="e1", kind="code", path="src/ShellRunner.java", start_line=5, end_line=7,
                             quote='new ProcessBuilder("sh", "-c", cmd).start();', role="命令构造",
                             status="verified", attempt_ref="T-an-1#2", producer="analyze")]


def role_prompts(**yasa):
    """Every prompt builder, each given the same keyword (`{}` = defaults)."""
    return {
        "recon": build_recon_prompt([TENANT, DESER], "symbols: 120, entries: 14", ["com.alibaba:fastjson:1.2.47"],
                                    "src/main/java/...", **yasa),
        "recon_audit": build_recon_audit_prompt([TENANT, DESER], "0 命中技能: deserialization", None, **yasa),
        "summarize": build_summarize_prompt(CMD, [], "String runShell(String c) { return exec(c); }", [], **yasa),
        "analyze": build_analyze_prompt(TENANT, [], UNIT, CONVS, [], [], target=TARGET, **yasa),
        "challenge": build_challenge_prompt(DESER, ["references/jdk-readobject.md"], HYP, EVIDENCE, **yasa),
        "followup": build_simple_prompt("followup", CMD, "question: 实现在哪", **yasa),
        "rank": build_simple_prompt("rank", CMD, "void ping(String host) {...}", **yasa),
    }


def text(prompt):
    """System and user text with the random untrusted-data boundary tokens masked, so two builds compare equal."""
    return prompt.system, re.sub(r"UNTRUSTED_DATA_[0-9a-f]{12}", "UNTRUSTED_DATA_<token>", prompt.user)


# ------------------------------------------------------------ ① prompts: opt-in YASA guidance

def test_yasa_guidance_is_off_by_default():
    default, off = role_prompts(), role_prompts(yasa_enabled=False)
    assert set(default) == set(SYSTEM_ROLES) | {"followup", "rank"}
    for role, prompt in default.items():
        assert text(prompt) == text(off[role]), role
        assert "`yasa." not in prompt.system + prompt.user and "ADR-002" not in prompt.system, role
    # byte-compatible with the pre-YASA layout: an absent rule must not leave even a blank line behind
    legacy = {role: f"{ROLE_INTRO[role]}\n\n{TOOL_RULE}\n{INJECTION_RULE}\n{JSON_RULE}" for role in SYSTEM_ROLES}
    for role in ("followup", "rank"):
        legacy[role] = f"{default[role].system.split(chr(10) * 2, 1)[0]}\n\n{INJECTION_RULE}\n{JSON_RULE}"
    assert {role: prompt.system for role, prompt in default.items()} == legacy


@pytest.mark.parametrize("role", SYSTEM_ROLES)
def test_enabled_yasa_guidance_joins_the_system_prompt_after_the_tool_rule(role):
    default, enabled = role_prompts()[role], role_prompts(yasa_enabled=True)[role]
    assert text(enabled)[1] == text(default)[1]     # guidance is an instruction, never wrapped as project data
    assert enabled.system == default.system.replace(f"\n{INJECTION_RULE}", f"\n{YASA_TOOL_RULE}\n{INJECTION_RULE}")
    assert enabled.system.index(TOOL_RULE) < enabled.system.index(YASA_TOOL_RULE) < enabled.system.index(INJECTION_RULE)


def test_simple_prompts_guide_only_the_followup_agent():
    default, enabled = role_prompts(), role_prompts(yasa_enabled=True)
    assert text(enabled["followup"])[1] == text(default["followup"])[1]
    assert enabled["followup"].system == default["followup"].system.replace(
        f"\n{INJECTION_RULE}", f"\n{YASA_TOOL_RULE}\n{INJECTION_RULE}")
    # the ranker only scores the supplied material (no attempt token = no tool access), so it never gets tool guidance
    assert text(enabled["rank"]) == text(default["rank"])


def test_yasa_rule_names_real_tools_and_keeps_the_adr_002_red_line():
    mentioned = set(re.findall(r"`(yasa\.[a-z_]+)`", YASA_TOOL_RULE))
    assert mentioned <= YASA_OPS
    # the "built-in index is not enough" toolkit the rule points to
    assert {"yasa.call_graph", "yasa.callers", "yasa.callees", "yasa.class_info", "yasa.function", "yasa.api",
            "yasa.search_symbol"} <= mentioned
    for trigger in ("`q.callers`", "`q.callees`", "`q.impls`"):
        assert trigger in YASA_TOOL_RULE
    for required in ("ADR-002", "高精度线索", "不是证据", "`fs.read_lines`", "code/config 证据", "查空判定安全"):
        assert required in YASA_TOOL_RULE
    # the negative searches the rule sends the agent to are real negative-proof operations, and `yasa.*` is not one
    negative_proofs = set(re.findall(r"`([a-z]+\.[a-z_]+)`", YASA_TOOL_RULE.split("否定性检索")[1]))
    assert negative_proofs == {"q.filters", "q.config", "fs.grep"} <= NEGATIVE_PROOF_OPS
    assert not any(op.startswith("yasa.") for op in NEGATIVE_PROOF_OPS)


# ------------------------------------------------------------ ② terminal preview of `yasa.*` calls

@pytest.mark.parametrize("op,args,expected", [
    ("mcp__corvus__yasa.call_graph", {"target": "com.acme.OrderService#submit", "direction": "callers", "depth": 2},
     "yasa.call_graph(com.acme.OrderService#submit)"),
    # qualifiers come first in the argument order: the queried target must still win over `2`
    ("yasa.call_graph", {"depth": 2, "maxcallees": 10, "target": "com.acme.OrderService#submit"},
     "yasa.call_graph(com.acme.OrderService#submit)"),
    ("corvus__yasa.callers", {"function_name": "com.acme.OrderService#submit", "file_path": "src/OrderService.java",
                              "line": 80},
     "yasa.callers(com.acme.OrderService#submit)"),
    ("yasa.callees", {"call_name": "exec", "file_path": "src/OrderService.java", "line": 42}, "yasa.callees(exec)"),
    ("yasa.class_info", {"class_name": ["com.acme.OrderService", "com.acme.UserService", "com.acme.PayService",
                                        "com.acme.GiftService"], "include_methods": True},
     "yasa.class_info(com.acme.OrderService, com.acme.UserService (+2))"),
    ("yasa.class_info", {"class_name": ["com.acme.OrderService", "com.acme.UserService"]},
     "yasa.class_info(com.acme.OrderService, com.acme.UserService)"),
    ("yasa.function", {"function_name": ["OrderService#submit", "OrderService#cancel"],
                       "file_path": "src/OrderService.java", "include_body": False},
     "yasa.function(OrderService#submit, OrderService#cancel)"),
    ("yasa.api", {"api_name": ["/order/submit", "/order/cancel", "/order/pay", "/order/refund"]},
     "yasa.api(/order/submit, /order/cancel (+2))"),
    ("yasa.search_symbol", {"keyword": "OrderService", "limit": 20, "symbol_type": "class"},
     "yasa.search_symbol(OrderService)"),
    ("yasa.file_search", {"keyword": "*Mapper.xml", "use_regex": True}, "yasa.file_search(*Mapper.xml)"),
    ("yasa.imports", {"file_path": "src/OrderService.java"}, "yasa.imports(src/OrderService.java)"),
    ("yasa.imports", {"file_path": "src/main/java/com/acme/order/web/OrderController.java"},
     "yasa.imports(OrderController.java)"),
    ("yasa.imports", {"file_path": ["src/main/java/com/acme/order/web/OrderController.java",
                                    "src/main/java/com/acme/order/service/OrderService.java", "src/A.java", "src/B.java"]},
     "yasa.imports(OrderController.java, OrderService.java (+2))"),
    ("mcp__corvus__yasa.api", None, "yasa.api"),
])
def test_tool_call_brief_shows_what_a_yasa_call_queries(op, args, expected):
    assert format_tool_call_brief(op, args) == expected


@pytest.mark.parametrize("op,args,expected", [
    ("yasa.search_symbol", {"keyword": "Order\n\tService"}, "yasa.search_symbol(Order Service)"),
    ("yasa.search_symbol", {"keyword": "x" * 200}, f"yasa.search_symbol({'x' * 47}…)"),
    ("yasa.class_info", {"class_name": ["x" * 200, "y"]}, f"yasa.class_info({'x' * 47}…)"),
    ("yasa.class_info", {"class_name": []}, "yasa.class_info"),
])
def test_tool_call_brief_keeps_yasa_previews_short_and_single_line(op, args, expected):
    brief = format_tool_call_brief(op, args)
    assert brief == expected and "\n" not in brief and "\t" not in brief


@pytest.mark.parametrize("op,args,expected", [
    ("fs.read_lines", '{"path":"pom.xml","start_line":1,"end_line":50}', "fs.read_lines(pom.xml:1-50)"),
    ("mcp__corvus__fs.read_lines", {"path": "src/main/java/com/acme/DbUtil.java", "start_line": 1, "end_line": 40},
     "fs.read_lines(src/main/java/com/acme/DbUtil.java:1-40)"),
    ("fs.grep", {"pattern": "jdbc:"}, "fs.grep(jdbc:)"),
    ("q.config", {"key": "server.port"}, "q.config(server.port)"),
    ("decompile.class", {"fqcn": "com.acme.OrderService", "engine": "cfr"}, "decompile.class(com.acme.OrderService)"),
    ("decompile.bytecode", {"fqcn": "com.acme.OrderService", "method": "submit"}, "decompile.bytecode(com.acme.OrderService)"),
])
def test_tool_call_brief_of_existing_tools_is_unchanged(op, args, expected):
    assert format_tool_call_brief(op, args) == expected


def test_recon_rolling_status_shows_the_queried_symbol_of_yasa_calls():
    from corvus.cli import _ReconRollingState      # `corvus recon` previews `tool_calls.args_norm` (a JSON string)

    state = _ReconRollingState("Phase 1/3 · Recon")
    brief = format_tool_call_brief(
        "yasa.call_graph", '{"target": "com.acme.OrderService#submit", "direction": "callers", "depth": 2}')
    line = state.record_tool_calls(3, brief)
    assert line.startswith("Phase 1/3 · Recon · calls=3 · yasa.call_graph(com.acme.OrderService#submit)")
    assert "\n" not in line


def fake_cli(tmp_path: Path, name: str, script: str) -> Path:
    path = tmp_path / name
    path.write_text(f"#!{sys.executable}\n" + script)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_cli_adapters_stream_yasa_tool_calls_as_single_line_snippets(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    events: list[str] = []

    # Claude stream-json: batch class lookup, then a call graph walk
    claude_lines = [
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "mcp__corvus__yasa.class_info",
                                                       "input": {"class_name": ["com.acme.OrderService", "com.acme.UserService",
                                                                                "com.acme.PayService", "com.acme.GiftService"]}}]}},
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "mcp__corvus__yasa.call_graph",
                                                       "input": {"target": "com.acme.OrderService#submit", "depth": 2}}]}},
        {"type": "result", "subtype": "success", "is_error": False, "num_turns": 3, "total_cost_usd": 0.0,
         "result": json.dumps({"score": 2, "reason": "ok"}),
         "usage": {"input_tokens": 0, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0, "output_tokens": 0}},
    ]
    claude_script = "import sys\n_ = sys.stdin.read()\n" + "\n".join(
        f"print({json.dumps(json.dumps(line))}, flush=True)" for line in claude_lines) + "\n"
    claude_bin = fake_cli(tmp_path, "claude_yasa", claude_script)
    ClaudeCliAdapter(binary=str(claude_bin)).run(
        AgentRequest(role="rank", system="SYS", user="USR", run_dir=run_dir, attempt_token="tok-y1", timeout_s=30,
                     on_status=events.append))
    assert "tool: yasa.class_info(com.acme.OrderService, com.acme.UserService (+2))" in events
    assert "tool: yasa.call_graph(com.acme.OrderService#submit)" in events

    # Codex JSONL: arguments arrive as a JSON string
    codex_lines = [
        {"type": "item.started", "item": {"type": "mcp_tool_call", "tool": "yasa.callers",
                                          "arguments": json.dumps({"function_name": "com.acme.OrderService#submit",
                                                                   "file_path": "src/OrderService.java", "line": 80})}},
        {"type": "item.started", "item": {"type": "mcp_tool_call", "tool": "yasa.imports",
                                          "arguments": {"file_path": ["src/OrderService.java", "src/OrderMapper.java",
                                                                      "src/OrderController.java"]}}},
        {"type": "turn.completed", "usage": {"input_tokens": 0, "output_tokens": 0}},
    ]
    codex_script = (
        "import json, sys\n_ = sys.stdin.read()\n"
        "open(sys.argv[sys.argv.index('-o') + 1], 'w').write(json.dumps({'score': 1, 'reason': 'ok'}))\n"
        + "\n".join(f"print({json.dumps(json.dumps(line))}, flush=True)" for line in codex_lines) + "\n"
    )
    codex_bin = fake_cli(tmp_path, "codex_yasa", codex_script)
    CodexCliAdapter(binary=str(codex_bin)).run(
        AgentRequest(role="rank", system="SYS", user="USR", run_dir=run_dir, attempt_token="tok-y2", timeout_s=30,
                     on_status=events.append))
    assert "tool: yasa.callers(com.acme.OrderService#submit)" in events
    assert "tool: yasa.imports(src/OrderService.java, src/OrderMapper.java (+1))" in events
    assert all("\n" not in event for event in events)
