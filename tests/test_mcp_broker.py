import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
from shutil import copytree
import sys
from threading import Barrier

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from corvus.mcp_broker import ToolBroker
from corvus.models import AttemptRecord, AuditRun, Project, TaskRecord
from corvus.store import BlackboardStore
from corvus.tools import BuiltinIndexAdapter, RunContext


PROJECT = Path(__file__).resolve().parents[1]
SAMPLE = PROJECT / "examples" / "sample"
MAPPER = "src/main/resources/demo/cards/CardMapper.xml"
QUERY = {"symbol": "CardMapper.previewTitle"}


@pytest.fixture
def run(tmp_path):
    run_dir = tmp_path / "run"
    src_root = run_dir / "src"
    copytree(SAMPLE, src_root)
    with BlackboardStore(run_dir / "run.db") as store:
        store.init_schema()
        store.create_project(Project(id="test", repo_identity="sample", created_at="2026-11-27"))
        store.create_run(AuditRun(id="run", project_id="test"))
        context = RunContext(store, "run", src_root, run_dir)
        assert BuiltinIndexAdapter().prepare(context).files == 7
        yield context


def add_attempt(run: RunContext, task_id: str, *, no: int = 1, role="analyze", lease_until=None) -> None:
    if no == 1:
        run.store.enqueue_task(TaskRecord(id=task_id, type="analyze", status="running", dedup_key=task_id))
    run.store.insert_attempt(AttemptRecord(task_id=task_id, no=no, agent_role=role, lease_until=lease_until))


def test_queries_and_source_reads_are_logged_and_cached(run):
    broker = ToolBroker(run)
    mapper = broker.invoke("q.mapper", QUERY, attempt_ref="human")
    (statement,) = json.loads(mapper.text)
    assert statement["tables"] == ["training_card"]
    assert statement["where_columns"] == ["card_code"]
    assert mapper.result_sha256 == sha256(mapper.text.encode()).hexdigest()

    args = {"path": MAPPER, "start_line": 4, "end_line": 5}
    read = broker.invoke("fs.read_lines", args, attempt_ref="human")
    assert json.loads(read.text) == {
        "path": MAPPER, "lines": [
            {"line": 4, "text": "        SELECT title FROM training_card"},
            {"line": 5, "text": "        WHERE card_code = #{code}"},
        ],
    }
    second = broker.invoke("fs.read_lines", dict(reversed(list(args.items()))), attempt_ref="human")
    assert second.cache_hit and second.text == read.text and second.tool_call_id != read.tool_call_id

    add_attempt(run, "review", role="challenge")
    token = broker.issue_attempt_token("review", 1, "challenge")
    cached = broker.invoke("q.mapper", QUERY, attempt_token=token)
    assert cached.cache_hit and cached.result_sha256 == mapper.result_sha256

    records = run.store.list_tool_calls()
    assert [record.id for record in records] == [mapper.tool_call_id, read.tool_call_id, second.tool_call_id, cached.tool_call_id]
    assert [record.attempt_ref for record in records] == ["human", "human", "human", "review#1"]
    assert [record.cache_hit for record in records] == [False, False, True, True]
    assert records[1].args_norm == records[2].args_norm
    assert all(record.policy_decision == "allow" and record.duration_ms >= 0 for record in records)


def test_scope_and_allowlist_are_enforced_before_cache(run):
    allowed = {"fs.read_lines", "fs.grep"}
    broker = ToolBroker(run, allowed_operations=allowed)
    outside = run.run_dir / "private.txt"
    outside.write_text("private-only-marker\n")
    (run.src_root / "external.pem").symlink_to(outside)
    (run.src_root / "external-dir").symlink_to(run.run_dir, target_is_directory=True)
    alias = run.src_root / "alias.txt"
    alias.symlink_to(run.src_root / "pom.xml")
    assert broker.invoke("fs.read_lines", {"path": "alias.txt"}, attempt_ref="human").policy_decision == "allow"
    alias.unlink()
    alias.symlink_to(outside)

    requests = [
        ("fs.read_lines", {"path": "../../etc/passwd"}),
        ("fs.read_lines", {"path": str(outside)}),
        ("fs.read_lines", {"path": "alias.txt"}),
        ("fs.grep", {"path": "external-dir", "pattern": "private-only-marker"}),
        ("fs.grep", {"path": "external.pem", "pattern": "private-only-marker"}),
        ("q.mapper", QUERY),
        ("fs.write", {"path": MAPPER}),
    ]
    for op, args in requests:
        denied = broker.invoke(op, args, attempt_ref="human")
        assert denied.policy_decision == "deny" and not denied.result_sha256 and not denied.cache_hit
    broad_grep = broker.invoke("fs.grep", {"pattern": "private-only-marker"}, attempt_ref="human")
    assert json.loads(broad_grep.text) == []
    records = run.store.list_tool_calls()
    assert [record.policy_decision for record in records] == ["allow", *["deny"] * 7, "allow"]
    assert "outside the source snapshot" in records[1].policy_reason
    assert "allowlist" in records[-2].policy_reason


def test_attempt_tokens_are_bound_to_latest_running_lease(run, monkeypatch):
    start = datetime(2026, 11, 27, tzinfo=UTC).timestamp()
    now = [start]
    monkeypatch.setattr("corvus.mcp_broker.time", lambda: now[0])
    add_attempt(run, "task", lease_until=datetime.fromtimestamp(start + 5, UTC).isoformat())
    broker = ToolBroker(run)

    with pytest.raises(ValueError, match="not running"):
        broker.issue_attempt_token("task", 1, "challenge")
    token = broker.issue_attempt_token("task", 1, "analyze", ttl_s=60)
    binding = broker.validate_attempt_token(token)
    assert (binding.run_id, binding.task_id, binding.attempt_no, binding.agent_role) == ("run", "task", 1, "analyze")
    assert binding.expires_at == start + 5
    digest = run.store.conn.execute("SELECT digest FROM mcp_attempt_tokens").fetchone()[0]
    assert digest == sha256(token.encode()).hexdigest()

    now[0] += 3
    broker.renew_attempt_token(token, ttl_s=5)
    now[0] += 3
    assert broker.validate_attempt_token(token)
    now[0] += 2
    expired = broker.invoke("q.mapper", QUERY, attempt_token=token)
    assert expired.policy_decision == "deny" and "lease" in expired.policy_reason
    assert run.store.list_tool_calls("task#1")[0].id == expired.tool_call_id

    add_attempt(run, "task", no=2)
    retry = broker.issue_attempt_token("task", 2, "analyze")
    assert broker.invoke("q.mapper", QUERY, attempt_token=retry).policy_decision == "allow"
    assert broker.invoke("q.mapper", QUERY, attempt_ref="task#2").policy_decision == "deny"
    assert broker.invoke("q.mapper", QUERY, attempt_token="wrong", attempt_ref="human").policy_decision == "deny"
    broker.revoke_attempt_token(retry)
    assert broker.validate_attempt_token(retry) is None

    new_token = broker.issue_attempt_token("task", 2, "analyze")
    add_attempt(run, "task", no=3)
    assert broker.validate_attempt_token(new_token) is None
    last = broker.issue_attempt_token("task", 3, "analyze")
    run.store.update_task_status("task", "done")
    assert broker.validate_attempt_token(last) is None


def test_parallel_connections_share_attempt_quota(run):
    add_attempt(run, "task")
    broker = ToolBroker(run, max_calls=1)
    token = broker.issue_attempt_token("task", 1, "analyze")
    second_token = broker.issue_attempt_token("task", 1, "analyze")
    ready = Barrier(3, timeout=10)

    def invoke(credentials):
        with BlackboardStore(run.store.db_path) as connection:
            worker_run = RunContext(connection, run.run_id, run.src_root, run.run_dir)
            worker = ToolBroker(worker_run, max_calls=1)
            ready.wait()
            return worker.invoke("q.mapper", QUERY, attempt_token=credentials)

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(invoke, [token, second_token, token]))
    assert sorted(result.policy_decision for result in results) == ["allow", "deny", "deny"]
    records = run.store.list_tool_calls("task#1")
    assert len({record.id for record in records}) == 3
    assert all(record.policy_reason == "per_attempt.max_calls exceeded" for record in records if record.policy_decision == "deny")
    assert all(json.loads(record.args_norm) == QUERY for record in records)


def test_large_utf8_results_persist_and_page_with_one_hash(run):
    (run.src_root / "large.txt").write_text("字" * 21_000 + "\n", encoding="utf-8")
    broker = ToolBroker(run)
    args = {"path": "large.txt"}
    first = broker.invoke("fs.read_lines", args, attempt_ref="human")
    assert first.truncated and first.next_cursor == 20_000 and len(first.text) == 20_000
    assert first.output_path == run.toolcalls_dir / f"{first.result_sha256}.json"
    full = first.output_path.read_text(encoding="utf-8")
    assert sha256(full.encode("utf-8")).hexdigest() == first.result_sha256
    assert json.loads(full)["lines"][0]["text"] == "字" * 21_000
    second = broker.invoke("fs.read_lines", args, attempt_ref="human", cursor=first.next_cursor)
    assert second.cache_hit and second.result_sha256 == first.result_sha256 and second.next_cursor is None
    assert first.text + second.text == full
    assert len(list(run.toolcalls_dir.glob("*.json"))) == 1
    assert broker.invoke("fs.read_lines", args, attempt_ref="human", cursor=len(full)).policy_decision == "deny"


def test_grep_is_literal_and_argument_errors_are_audited(run):
    broker = ToolBroker(run)
    found = broker.invoke("fs.grep", {"path": "src/main", "pattern": "#{tenantId}", "glob": "*.xml"}, attempt_ref="human")
    assert json.loads(found.text) == [
        {"path": MAPPER, "line": 10, "text": "        WHERE tenant_id = #{tenantId} AND card_code = #{code}"},
    ]
    forged = broker.invoke("q.mapper", {**QUERY, "attempt_ref": "human"}, attempt_ref="human")
    assert forged.policy_decision == "deny" and "attempt_ref" in forged.policy_reason
    backwards = broker.invoke("fs.read_lines", {"path": MAPPER, "start_line": 5, "end_line": 4}, attempt_ref="human")
    assert backwards.policy_decision == "deny"
    assert run.store.list_tool_calls()[-1].id == backwards.tool_call_id


def test_stdio_registers_tools_and_audits_with_subprocess_token(run):
    add_attempt(run, "stdio")
    broker = ToolBroker(run)
    token = broker.issue_attempt_token("stdio", 1, "analyze")
    warm = broker.invoke("q.mapper", QUERY, attempt_ref="human")
    (run.run_dir / "corvus.yaml").write_text("tools:\n  per_attempt: {max_calls: 3}\n", encoding="utf-8")

    async def exchange():
        parameters = StdioServerParameters(
            command=sys.executable, args=["-m", "corvus.mcp_broker"],
            env={
                "PYTHONPATH": os.pathsep.join(filter(None, (str(PROJECT / "src"), os.environ.get("PYTHONPATH")))),
                "PYTHONDONTWRITEBYTECODE": "1",
                "CORVUS_RUN_DIR": str(run.run_dir),
                "CORVUS_ATTEMPT_TOKEN": token,
            },
        )
        async with stdio_client(parameters) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                await asyncio.wait_for(session.initialize(), timeout=10)
                tools = await session.list_tools()
                tool_names = {tool.name for tool in tools.tools}
                assert tool_names == {operation.name for operation in broker.operations()}
                # Source-only runs (no registered artifacts) hide decompile.* so agents read source directly
                assert not any(name.startswith("decompile.") for name in tool_names)
                mapper = await session.call_tool("q.mapper", QUERY)
                source = await session.call_tool("fs.read_lines", {"path": MAPPER, "end_line": 1})
                malformed = await session.call_tool("q.mapper", {**QUERY, "attempt_ref": "human"})
                denied = await session.call_tool("q.mapper", QUERY)
                return [json.loads(item.content[0].text) for item in (mapper, source, malformed, denied)]

    mapper, source, malformed, denied = asyncio.run(asyncio.wait_for(exchange(), timeout=20))
    assert mapper["cache_hit"] and mapper["result_sha256"] == warm.result_sha256
    assert json.loads(source["text"])["lines"][0]["line"] == 1
    assert malformed["policy_decision"] == "deny" and "attempt_ref" in malformed["policy_reason"]
    assert denied["policy_decision"] == "deny" and "max_calls" in denied["policy_reason"]
    assert [row.id for row in run.store.list_tool_calls("stdio#1")] == [
        mapper["tool_call_id"], source["tool_call_id"], malformed["tool_call_id"], denied["tool_call_id"],
    ]
