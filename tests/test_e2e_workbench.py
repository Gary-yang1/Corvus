"""Full-lifecycle E2E acceptance tests for T16 (`corvus serve` live 4-view workbench).

Covers all 6 stages end-to-end on `examples/sample/` against real SQLite WAL & HTTP:
  1. `corvus init` freezes snapshot, builds index, and runs deterministic prefilter;
  2. View 01 (Setup & Gate): gate blocks premature run, unit include/exclude & convention confirm -> ready;
  3. View 02 (Agent Monitor): `POST /api/run` in background -> 3 skill clusters, retry-relocated edge,
     blind challenge rays, and concurrent hot summaries;
  4. View 03 (Path Graph & Review): gap-blocked hypothesis rejected on confirm, same-root hypotheses
     merge into one Finding, false positive dismissed, optimistic lock conflict -> 409;
  5. Summary invalidation cascade: `POST /api/summaries/<id>/invalidate` -> `superseded`,
     dependent hypotheses `stale`, `explore_graph` edges transition to `blocked_gap`;
  6. View 04 (Report & Offline Parity): `GET /api/report.md` matches `corvus report` byte-for-byte
     and `GET /api/state` matches offline `corvus graph` HTML data 1:1.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from typer.testing import CliRunner

from corvus.agents.base import AgentRequest
from corvus.agents.mock_adapter import MockAgentAdapter, not_found_challenge, refuting_challenge
from corvus.cli import _demo_mock, app
from corvus.config import load_config, save_config
from corvus.mcp_broker import ToolBroker
from corvus.store import BlackboardStore
from corvus.tools import BuiltinIndexAdapter, RunContext
from corvus.web.server import WorkbenchServer, create_server

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DIR = ROOT / "examples" / "sample"

OPS_PATH = "src/main/java/demo/ops/NodeDiagnostics.java"
SERIAL_PATH = "src/main/java/demo/serial/SessionDeserializers.java"


def _http(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=15) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    status, _, raw = _http(url, method=method, payload=payload)
    return status, json.loads(raw.decode("utf-8"))


def _extract_embedded_view(html: str) -> dict[str, Any]:
    m = re.search(r'<script id="batch-data" type="application/json">(.*?)</script>', html, re.DOTALL)
    assert m is not None, "batch-data script block missing from exported HTML"
    return json.loads(m.group(1))


def _start_bg_server(
    run_dir: Path,
    *,
    adapters_factory=None,
) -> tuple[WorkbenchServer, threading.Thread]:
    httpd = create_server(run_dir, host="127.0.0.1", port=0, adapters_factory=adapters_factory)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, thread


def _make_full_lifecycle_adapters(run_dir: Path):
    """Build deterministic mock adapters exercising summaries, retry-relocation, and blind challenge."""
    with BlackboardStore(run_dir / "run.db") as store:
        broker = ToolBroker(
            RunContext(store, run_dir.name, run_dir / "src", run_dir),
            adapters=[BuiltinIndexAdapter()],
        )
        tc_filters = broker.invoke("q.filters", {}, attempt_ref="human")
        unit_entries = {
            u.id: str(u.prefilter.get("entry_symbol") or "")
            for u in store.list_units()
        }

    base_demo = _demo_mock()
    retry_lock = threading.Lock()
    retried_once: set[str] = set()

    def analyze_with_retry_and_shared_root(req: AgentRequest) -> dict[str, Any]:
        resp = base_demo.run(req)
        data = resp.parsed.model_dump(mode="json")
        uid = req.context["unit_id"]
        entry = unit_entries.get(uid, "")

        # Align shared sink/root_key for previewTitle + shareTitle (CardMapper#previewTitle)
        # and pingNode + traceNode (ShellRunner#runShell) so root-cause merging is realistic.
        for hyp in data.get("hypotheses", []):
            if "previewTitle" in entry or "shareTitle" in entry:
                hyp["sink"] = "java:demo.cards.CardMapper#previewTitle(java.lang.String)"
                hyp["missing_control"] = "tenant_id_filter"
            elif "pingNode" in entry or "traceNode" in entry:
                hyp["sink"] = "java:demo.ops.ShellRunner#runShell(java.lang.String)"
                hyp["missing_control"] = "shell_c_concat"

        # Inject a genuine validator rejection on Attempt #1 for pingNode -> triggers retry_relocated edge
        if "pingNode" in entry:
            with retry_lock:
                first_try = uid not in retried_once
                if first_try:
                    retried_once.add(uid)
            if first_try and data.get("evidence"):
                data["evidence"][0]["quote"] = "NON_EXISTENT_HALLUCINATED_LINE_FOR_RETRY_TEST"
        return data

    def summarize_cb(req: AgentRequest) -> dict[str, Any]:
        return base_demo.run(req).parsed.model_dump(mode="json")

    def challenge_cb(req: AgentRequest) -> dict[str, Any]:
        hyp_id = req.context.get("target_id", "")
        with BlackboardStore(run_dir / "run.db") as w_store:
            hyp = w_store.get_hypothesis(hyp_id)
            unit = w_store.get_unit(hyp.unit_id)
            entry = str(unit.prefilter.get("entry_symbol") or "")
        if "safeArpLookup" in entry:
            return refuting_challenge(
                "HOST_WHITELIST regex + array args isolate command execution",
                evidence=[{
                    "key": "c_arp", "kind": "code", "path": OPS_PATH, "start_line": 21, "end_line": 26,
                    "quote": "    String safeArpLookup(String host) {\n"
                             "        if (!HOST_WHITELIST.matcher(host).matches()) {\n"
                             '            throw new IllegalArgumentException("Invalid host");\n'
                             "        }\n"
                             '        return shell.runArgs("arp", "-n", host);\n'
                             "    }",
                }],
                searched=[tc_filters.tool_call_id],
            )
        if "importSafeProfile" in entry:
            return refuting_challenge(
                "ObjectInputFilter enforces strict CardProfile whitelist",
                evidence=[{
                    "key": "c_ser", "kind": "code", "path": SERIAL_PATH, "start_line": 23, "end_line": 24,
                    "quote": '            ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("demo.serial.CardProfile;!*"));\n'
                             "            return (CardProfile) ois.readObject();",
                }],
                searched=[tc_filters.tool_call_id],
            )
        return not_found_challenge([tc_filters.tool_call_id], "独立盲审未发现全局过滤或白名单控制")

    class LifecycleMainMock(MockAgentAdapter):
        def run(self, request: AgentRequest):
            if request.role == "analyze":
                self.add("analyze", analyze_with_retry_and_shared_root)
            elif request.role == "summarize":
                self.add("summarize", summarize_cb)
            return super().run(request)

    class LifecycleChallengeMock(MockAgentAdapter):
        def run(self, request: AgentRequest):
            if request.role == "challenge":
                self.add("challenge", challenge_cb)
            return super().run(request)

    def factory(_adapter: str, _challenge_adapter: str):
        return {"default": LifecycleMainMock(), "challenge": LifecycleChallengeMock()}

    return factory


# ---------------------------------------------------------------- 6-stage full-lifecycle E2E test

def test_full_lifecycle_6_stage_e2e_workbench_and_offline_parity(tmp_path: Path):
    runner = CliRunner()
    ws = tmp_path / "ws"

    # ---- Stage 1: `corvus init` freezes examples/sample (3-skill baseline), builds index, runs prefilter
    res = runner.invoke(
        app,
        [
            "init", str(SAMPLE_DIR),
            "--skills", "tenant-idor",
            "--skills", "cmd-injection",
            "--skills", "deserialization",
            "--workspace", str(ws),
        ],
    )
    assert res.exit_code == 0, res.output
    run_dir = ws / "run_001"
    assert (run_dir / "run.db").is_file()

    # Lower hot_threshold to 2 so CardMapper#previewTitle & ShellRunner#runShell are both hot on sample
    cfg = load_config(run_dir / "corvus.yaml")
    cfg.summaries.hot_threshold = 2
    assert cfg.concurrency["agents"] == 2  # exercise default 2-agent concurrency
    save_config(cfg, run_dir / "corvus.yaml")

    httpd, thread = _start_bg_server(run_dir, adapters_factory=_make_full_lifecycle_adapters(run_dir))
    try:
        # Live root page serves mode="live" HTML with same-origin connect-src CSP & live bridge
        code, headers, body = _http(f"{httpd.url}/")
        assert code == 200
        html = body.decode("utf-8")
        assert "connect-src 'self'" in html
        assert "connect-src 'self'" in headers.get("Content-Security-Policy", "")
        assert "__CORVUS_LIVE__" in html
        initial_view = _extract_embedded_view(html)
        assert initial_view["mode"] == "live"
        assert initial_view["run_id"] == "run_001"
        assert {s["id"] for s in initial_view["skills"]} == {"tenant-idor", "cmd-injection", "deserialization"}

        # ---- Stage 2 (01 Setup & Gate): gate rejects before convention confirm; include/exclude + confirm works
        code, gate_err = _http_json(f"{httpd.url}/api/run", method="POST", payload={"adapter": "mock"})
        assert code == 409 and gate_err["code"] == "gate_blocked"

        # Force-include an excluded unit, verify persistence, then restore exclusion
        excluded_unit = next(u for u in initial_view["units"] if u["state"] == "excluded")
        code, inc_res = _http_json(
            f"{httpd.url}/api/units/{excluded_unit['id']}/include",
            method="POST",
            payload={"include": True, "reason": "e2e override check"},
        )
        assert code == 200 and inc_res["unit"]["applicable"] is True and inc_res["unit"]["status"] == "pending"
        code, exc_res = _http_json(
            f"{httpd.url}/api/units/{excluded_unit['id']}/include",
            method="POST",
            payload={"include": False, "reason": "restore excluded"},
        )
        assert code == 200 and exc_res["unit"]["status"] == "not_applicable"

        # Confirm required conventions via POST /api/conventions/confirm -> AuditRun moves to `ready`
        code, conv_res = _http_json(
            f"{httpd.url}/api/conventions/confirm",
            method="POST",
            payload={
                "set": {
                    "tenant.identity_source": "MemberContext#tenantId()",
                    "tenant.column": "tenant_id",
                },
                "confirmed": True,
            },
        )
        assert code == 200 and conv_res["ok"] is True
        assert conv_res["run_status"] == "ready"
        assert conv_res["missing_required"] == []

        # ---- Stage 3 (02 Agent Monitor): trigger background run & verify 3 clusters, retry edge, challenge rays
        code, run_res = _http_json(
            f"{httpd.url}/api/run",
            method="POST",
            payload={"adapter": "mock", "challenge_adapter": "mock", "budget_tokens": 5_000_000},
        )
        assert code == 202 and run_res["status"] == "running"

        final_run_state = httpd.wait_for_run(timeout=30.0)
        assert final_run_state["running"] is False
        assert final_run_state["status"] == "done", f"background run failed: {final_run_state}"

        code, state = _http_json(f"{httpd.url}/api/state")
        assert code == 200
        assert state["mode"] == "live"
        assert state["status"] == "review_pending"
        assert state["analyzed"] is True

        # Explore graph assertions: 3 skill clusters, retry-relocated edge, blind challenge rays
        eg = state["explore_graph"]
        cluster_ids = {c["id"] for c in eg["clusters"]}
        assert {"tenant-idor", "cmd-injection", "deserialization"}.issubset(cluster_ids)

        retry_edges = [
            e for e in eg["edges"]
            if "retry_relocated" in e.get("states", {}).values() or len(e.get("attempts", [])) >= 2
        ]
        assert retry_edges, "expected at least one retry_relocated edge from pingNode Attempt #1 rejection"

        challenge_edges = [
            e for e in eg["edges"]
            if "Challenge" in e.get("agent", "")
            or "challenge_scan" in e.get("states", {}).values()
        ]
        assert challenge_edges, "expected blind challenge scan rays in explore_graph"

        # Both hot methods summarized concurrently without overwriting each other
        assert len(state["summaries"]) == 2
        assert all(s["status"] == "valid" for s in state["summaries"].values())

        # Verify Challenge actually refuted safeArpLookup and lowered its score <= 0.15
        cases = [u for u in state["units"] if u.get("case_id")]
        safe_arp_case = next(u for u in cases if "safeArpLookup" in u.get("title", "") or "safeArpLookup" in u["entry"])
        assert safe_arp_case["challenge"]["verdict"] == "refuted"
        assert safe_arp_case["score"] <= 0.15

        # ---- Stage 4 (03 Path Graph & Review): gap block, root-cause merge, dismiss, optimistic lock
        gap_case = next(u for u in cases if u.get("gap"))
        code, gap_err = _http_json(
            f"{httpd.url}/api/reviews",
            method="POST",
            payload={
                "hyp_id": gap_case["case_id"],
                "verdict": "confirmed",
                "reason": "attempting to confirm gap-blocked hypothesis",
                "reviewer": "alice",
                "expected_prev_review_id": 0,
            },
        )
        assert code == 409 and gap_err["code"] == "gap_blocked"

        # Confirm previewTitle and shareTitle -> same root_key merges into single Finding F-001
        prev_case = next(u for u in cases if "previewTitle" in u["entry"])
        share_case = next(u for u in cases if "shareTitle" in u["entry"])
        assert prev_case["root"] == share_case["root"]

        code, rev1 = _http_json(
            f"{httpd.url}/api/reviews",
            method="POST",
            payload={
                "hyp_id": prev_case["case_id"],
                "verdict": "confirmed",
                "reason": "CardMapper#previewTitle missing tenant_id filter",
                "reviewer": "alice",
                "expected_prev_review_id": 0,
            },
        )
        assert code == 200 and rev1["revision"] == 1 and len(rev1["findings"]) == 1
        f_id = rev1["findings"][0]["id"]

        code, rev2 = _http_json(
            f"{httpd.url}/api/reviews",
            method="POST",
            payload={
                "hyp_id": share_case["case_id"],
                "verdict": "confirmed",
                "reason": "shareTitle hits the same unguarded CardMapper#previewTitle",
                "reviewer": "alice",
                "expected_prev_review_id": 0,
            },
        )
        assert code == 200 and rev2["revision"] == 2
        assert len(rev2["findings"]) == 1 and rev2["findings"][0]["id"] == f_id
        assert "previewTitle" in rev2["findings"][0]["impact"] and "shareTitle" in rev2["findings"][0]["impact"]

        # Dismiss refuted false positive safeArpLookup
        code, rev3 = _http_json(
            f"{httpd.url}/api/reviews",
            method="POST",
            payload={
                "hyp_id": safe_arp_case["case_id"],
                "verdict": "dismissed",
                "reason": "HOST_WHITELIST regex + array exec verified safe",
                "reviewer": "alice",
                "expected_prev_review_id": 0,
            },
        )
        assert code == 200 and rev3["revision"] == 3 and len(rev3["findings"]) == 1

        # Optimistic lock conflict: stale expected_prev_review_id=0 on already-reviewed prev_case -> 409
        code, lock_err = _http_json(
            f"{httpd.url}/api/reviews",
            method="POST",
            payload={
                "hyp_id": prev_case["case_id"],
                "verdict": "dismissed",
                "reason": "stale concurrent review attempt",
                "reviewer": "bob",
                "expected_prev_review_id": 0,
            },
        )
        assert code == 409 and lock_err["code"] == "review_conflict"

        # ---- Stage 5: Invalidate CardMapper#previewTitle summary -> dependent hypotheses stale + explore_graph updated
        mapper_sum = next(
            s for s in state["summaries"].values()
            if s["skill"] == "tenant-idor"
        )
        code, inv_res = _http_json(
            f"{httpd.url}/api/summaries/{mapper_sum['id']}/invalidate",
            method="POST",
            payload={"reason": "人工标记摘要遗漏租户分支", "actor": "alice", "force": True},
        )
        assert code == 200 and inv_res["report"]["executed"] is True
        assert {prev_case["case_id"], share_case["case_id"]}.issubset(set(inv_res["report"]["affected_hypotheses"]))

        code, state_after = _http_json(f"{httpd.url}/api/state")
        assert code == 200
        assert state_after["summaries"][mapper_sum["id"]]["status"] == "superseded"
        units_after = {u["case_id"]: u for u in state_after["units"] if u.get("case_id")}
        assert units_after[prev_case["case_id"]]["stale"] is True
        assert units_after[share_case["case_id"]]["stale"] is True

        # Explore graph edges depending on invalidated summary now transition to `blocked_gap`
        inv_edges = [
            e for e in state_after["explore_graph"]["edges"]
            if e.get("summary_dep") == mapper_sum["id"]
        ]
        assert inv_edges, "expected explore_graph edges linked to invalidated summary"
        for edge in inv_edges:
            last_step = max(edge["states"], key=int)
            assert edge["states"][last_step] == "blocked_gap"

        # ---- Stage 6 (04 Delivery Report & Offline Graph Parity)
        code, rep_headers, rep_bytes = _http(f"{httpd.url}/api/report.md")
        assert code == 200
        assert "text/markdown" in rep_headers.get("Content-Type", "")
        live_md = rep_bytes.decode("utf-8")
        assert f_id in live_md
        assert mapper_sum["id"] in live_md
        assert "r0003" in rep_headers.get("Content-Disposition", "")

        code, rep_json = _http_json(f"{httpd.url}/api/report.json")
        assert code == 200 and rep_json["revision"] == 3 and rep_json["batch"]["run_id"] == "run_001"

        # Export offline report & offline graph HTML via CLI and verify 100% parity with live API
        r_rep = runner.invoke(app, ["report", "--format", "md", "--workspace", str(ws)])
        assert r_rep.exit_code == 0, r_rep.output
        offline_md = (run_dir / "reports" / "report-r0003.md").read_text(encoding="utf-8")
        assert live_md == offline_md

        r_graph = runner.invoke(app, ["graph", "--workspace", str(ws)])
        assert r_graph.exit_code == 0, r_graph.output
        offline_html = (run_dir / "reports" / "graph-r0003.html").read_text(encoding="utf-8")
        offline_view = _extract_embedded_view(offline_html)
        assert offline_view["mode"] == "offline"

        live_comparable = {k: v for k, v in state_after.items() if k not in ("mode", "server_run")}
        offline_comparable = {k: v for k, v in offline_view.items() if k != "mode"}
        assert live_comparable == offline_comparable

        # Restore invalidated summary via POST /api/summaries/<id>/restore and verify persistence
        code, rest_res = _http_json(
            f"{httpd.url}/api/summaries/{mapper_sum['id']}/restore",
            method="POST",
            payload={"reason": "undo accidental invalidation", "actor": "alice"},
        )
        assert code == 200 and rest_res["summary"]["status"] == "valid"
        code, state_restored = _http_json(f"{httpd.url}/api/state")
        assert code == 200 and state_restored["summaries"][mapper_sum["id"]]["status"] == "valid"
        units_restored = {u["case_id"]: u for u in state_restored["units"] if u.get("case_id")}
        assert units_restored[prev_case["case_id"]]["stale"] is False
        assert units_restored[share_case["case_id"]]["stale"] is False

        # Resolve archivedTitle gap via POST /api/gaps/resolve and confirm hypothesis unlocks
        code, gap_res = _http_json(
            f"{httpd.url}/api/gaps/resolve",
            method="POST",
            payload={"hyp_id": gap_case["case_id"], "reason": "accepted runtime assumption", "actor": "alice"},
        )
        assert code == 200 and len(gap_res["report"]["resolved_gap_ids"]) >= 1
        code, confirm_after = _http_json(
            f"{httpd.url}/api/reviews",
            method="POST",
            payload={
                "hyp_id": gap_case["case_id"],
                "verdict": "confirmed",
                "reason": "confirmed after resolving gap",
                "reviewer": "alice",
            },
        )
        assert code == 200 and confirm_after["review"]["verdict"] == "confirmed"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


# ---------------------------------------------------------------- default mock run & CLI/error contract tests

def test_default_mock_run_alias_routes_and_error_responses(tmp_path: Path):
    """Verify default `adapter=mock` run (no custom factory), `/api/conventions` alias, and 4xx handling."""
    runner = CliRunner()
    ws = tmp_path / "ws2"
    res = runner.invoke(app, ["init", str(SAMPLE_DIR), "--skills", "cmd-injection", "--workspace", str(ws)])
    assert res.exit_code == 0, res.output
    run_dir = ws / "run_001"

    httpd, thread = _start_bg_server(run_dir)
    try:
        # Alias route POST /api/conventions (used by T05 graph.js)
        code, conv = _http_json(
            f"{httpd.url}/api/conventions",
            method="POST",
            payload={"set": {"cmd.sandbox_wrapper": "ShellRunner"}, "confirmed": True},
        )
        assert code == 200 and conv["run_status"] == "ready"

        # Default adapter="mock" runs cleanly in background without custom injection
        code, run_res = _http_json(f"{httpd.url}/api/run", method="POST", payload={"adapter": "mock"})
        assert code == 202 and run_res["status"] == "running"
        done = httpd.wait_for_run(timeout=30.0)
        assert done["status"] == "done" and done["completed_runs"] == 1

        code, st = _http_json(f"{httpd.url}/api/state")
        assert code == 200 and st["status"] == "review_pending" and len(st["units"]) >= 3

        # Clean 404 / 400 error codes
        code, err = _http_json(f"{httpd.url}/api/nonexistent")
        assert code == 404 and err["code"] == "not_found"

        code, err = _http_json(f"{httpd.url}/api/summaries/S-999/invalidate", method="POST", payload={"reason": "x"})
        assert code == 404 and err["code"] == "not_found"

        code, err = _http_json(f"{httpd.url}/api/units/U-missing/include", method="POST", payload={"include": True})
        assert code == 404 and err["code"] == "not_found"

        code, err = _http_json(f"{httpd.url}/api/reviews", method="POST", payload={"hyp_id": "", "verdict": ""})
        assert code == 400 and err["code"] == "invalid_request"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_corvus_serve_cli_subprocess_serves_live_workbench(tmp_path: Path):
    """Verify the real `corvus serve` CLI entrypoint binds 127.0.0.1, serves live HTML + API, and stops cleanly."""
    runner = CliRunner()
    ws = tmp_path / "ws_cli"
    res = runner.invoke(app, ["init", str(SAMPLE_DIR), "--skills", "cmd-injection", "--workspace", str(ws)])
    assert res.exit_code == 0, res.output

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    proc = subprocess.Popen(
        [sys.executable, "-m", "corvus.cli", "serve", "--port", str(port), "--workspace", str(ws)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        base = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 10.0
        last_err: Exception | None = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise AssertionError(f"corvus serve exited early: {proc.stderr.read()}")
            try:
                code, _, body = _http(f"{base}/")
                if code == 200:
                    assert b"__CORVUS_LIVE__" in body
                    break
            except Exception as exc:
                last_err = exc
                time.sleep(0.1)
        else:
            raise AssertionError(f"corvus serve did not respond in time: {last_err}")

        code, state = _http_json(f"{base}/api/state")
        assert code == 200 and state["mode"] == "live" and state["run_id"] == "run_001"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
