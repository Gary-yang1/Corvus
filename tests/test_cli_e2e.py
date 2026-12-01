"""T14: CLI end-to-end over examples/sample + interactive terminal review loop."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from corvus.cli import app
from corvus.review import symbol_label
from corvus.store import BlackboardStore

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "sample"
CONVENTIONS = ["--set", "tenant.column=tenant_id", "--set", "tenant.identity_source=MemberContext#tenantId()"]

runner = CliRunner()


def cli(*args: str, code: int = 0, input: str | None = None) -> str:
    result = runner.invoke(app, [str(a) for a in args], input=input)
    assert result.exit_code == code, f"corvus {' '.join(map(str, args))} -> {result.exit_code}\n{result.output}" \
                                     f"\n{result.exception!r}"
    return result.output


def run_dir(ws: Path) -> Path:
    return ws / (ws / "current").read_text().strip()


def open_store(ws: Path) -> BlackboardStore:
    return BlackboardStore(run_dir(ws) / "run.db")


def set_config(ws: Path, agents: int | None = None, **summaries) -> None:
    path = run_dir(ws) / "corvus.yaml"
    data = yaml.safe_load(path.read_text())
    data["summaries"].update(summaries)
    if agents is not None:
        data["concurrency"]["agents"] = agents
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False))


# ---------------------------------------------------------------- acceptance chain

def test_full_cli_chain_on_sample(tmp_path: Path):
    ws = tmp_path / "ws"
    skills_out = cli("skills", "list")
    for expected_sid in ("tenant-idor", "cmd-injection", "deserialization", "sql-injection",
                         "ssrf", "xxe", "auth-bypass-bfla", "spring-config-exposure", "dependency-cve-reachability"):
        assert expected_sid in skills_out
    assert "tenant_in_query" in cli("skills", "show", "tenant-idor")

    out = cli("init", SAMPLE, "--skills", "tenant-idor", "--skills", "cmd-injection", "--skills", "deserialization",
              "--workspace", ws)
    assert "19 units · 10 retained · 9 excluded" in out
    rd = run_dir(ws)
    assert (rd / "corvus.yaml").is_file() and (rd / "src" / "pom.xml").is_file()
    assert not (rd / "src" / "skills").exists()                       # scope excludes the sample's skill copies
    assert sorted(p.name for p in (rd / "skills").iterdir()) == ["cmd-injection", "deserialization", "tenant-idor"]

    plan_out = cli("plan", "-w", ws)
    assert "analyze" in plan_out and "[cmd-injection@" in plan_out and "tenant-idor@" in plan_out
    out = cli("units", "-w", ws)
    assert "no_reach_closed" in out and "reach" in out

    out = cli("conventions", *CONVENTIONS, "--confirm-all", "--ref", "tenant-idor:references/mybatis-plus-tenant.md",
              "-w", ws)
    assert "run status: ready" in out
    with open_store(ws) as store:
        assert {c.key for c in store.list_conventions(status="confirmed")} == {"tenant.column", "tenant.identity_source"}

    out = cli("run", "--adapter", "mock", "-w", ws)
    assert "run finished" in out and "status=review_pending" in out
    assert "pending review 10" in cli("status", "-w", ws)

    with open_store(ws) as store:
        hyps = store.list_hypotheses()
        units = {u.id: u for u in store.list_units()}
        assert store.get_run(rd.name).status == "review_pending"
        assert all(e.status == "verified" for e in store.list_evidence())       # demo quotes pass the validator
    gap_hyp = next(h for h in hyps if units[h.unit_id].status == "partial")
    ok = [h for h in hyps if units[h.unit_id].status == "complete"]
    assert len(ok) == 9

    queue = cli("review", "-w", ws)
    assert all(h.id in queue for h in hyps)
    shown = cli("show", ok[0].id, "-w", ws)
    assert ok[0].id in shown and "路径" in shown and "src/main/" in shown and "[support" in shown

    assert "→ confirmed (review r0001)" in cli("review", ok[0].id, "--confirm", "--reason", "tenant filter absent",
                                               "--actor", "alice", "-w", ws)
    assert "→ dismissed (review r0002)" in cli("review", ok[1].id, "--dismiss", "--reason", "guarded upstream",
                                               "-w", ws)
    blocked = cli("review", gap_hyp.id, "--confirm", "--reason", "x", "-w", ws, code=3)
    assert "blocked by gap" in blocked
    cli("review", ok[2].id, "--confirm", "-w", ws, code=1)                         # reason is mandatory
    with open_store(ws) as store:
        assert [r.verdict for r in store.list_reviews()] == ["confirmed", "dismissed"]
        assert store.current_revision() == 2
    assert "effective findings 1" in cli("status", "-w", ws)

    assert "report-r0002.md" in cli("report", "-w", ws)
    assert "report-r0002.json" in cli("report", "--format", "json", "-w", ws)
    assert "graph-r0002.html" in cli("graph", "-w", ws)
    md = (rd / "reports" / "report-r0002.md").read_text()
    assert "F-001" in md and json.loads((rd / "reports" / "report-r0002.json").read_text())["findings"]
    html = (rd / "reports" / "graph-r0002.html").read_text()
    assert html.lower().startswith("<!doctype html>") and ok[0].id in html

    out = cli("eval", "all", "--adapter", "mock")
    assert "预筛召回率 | 100.0%" in out and "全部门禁达标" in out


# ---------------------------------------------------------------- gate, queries, tools, incremental

def test_gate_queries_tools_and_incremental_init(tmp_path: Path):
    ws = tmp_path / "ws"
    cli("init", SAMPLE, "--workspace", ws, "--skills", "tenant-idor", "--skills", "cmd-injection")
    blocked = cli("run", "-w", ws, code=2)
    assert "recon_pending" in blocked and "tenant.column" in blocked
    with open_store(ws) as store:
        assert store.get_run(run_dir(ws).name).status == "recon_pending"
        assert not store.list_tasks(type="analyze")

    callers = json.loads(cli("q", "callers", "demo.ops.ShellRunner#runShell", "-w", ws))
    assert {e["src"] for e in callers} == {"java:demo.ops.NodeDiagnostics#pingNode(java.lang.String)",
                                           "java:demo.ops.NodeDiagnostics#traceNode(java.lang.String)"}
    cli("q", "nope", "-w", ws, code=1)
    out = cli("tool", "fs.grep", "pattern=runShell", "path=.", "-w", ws)
    assert "policy allow" in out and "NodeDiagnostics.java" in out
    with open_store(ws) as store:
        assert [c.op for c in store.list_tool_calls(attempt_ref="human")] == ["fs.grep"]

    excluded = next(u.id for u in BlackboardStore(run_dir(ws) / "run.db").list_units(status="not_applicable"))
    assert "re-admitted (pending)" in cli("units", "--include-excluded", excluded, "-w", ws)
    assert "git" in cli("tools", "doctor")

    # incremental batch on the unchanged sample: inherits units from the baseline
    cli("conventions", *CONVENTIONS, "--confirm-all", "-w", ws)
    cli("run", "-w", ws)
    refused = cli("init", SAMPLE, "--workspace", ws, "--base", "latest", code=1)   # baseline has no report yet
    assert "refused" in refused and not (ws / "run_002").exists() and run_dir(ws).name == "run_001"
    cli("report", "-w", ws)
    out = cli("init", SAMPLE, "--workspace", ws, "--skills", "tenant-idor", "--skills", "cmd-injection",
              "--base", "latest")
    assert "incremental: base run_001" in out
    assert run_dir(ws).name == "run_002"
    with open_store(ws) as store:
        assert store.get_run("run_002").base_run_id == "run_001"
        assert any(u.status == "inherited" for u in store.list_units())


# ---------------------------------------------------------------- interactive TUI review

def test_interactive_review_loop_with_summary_invalidation(tmp_path: Path):
    ws = tmp_path / "ws"
    cli("init", SAMPLE, "--workspace", ws)
    # default concurrency.agents=2 is safe after T11's BEGIN IMMEDIATE atomic ID fix
    set_config(ws, hot_threshold=2)
    cli("conventions", *CONVENTIONS, "--confirm-all", "-w", ws)
    cli("run", "-w", ws)
    out = cli("summaries", "-w", ws)
    assert "S-001" in out and "S-002" in out and "CardMapper#previewTitle()" in out

    with open_store(ws) as store:
        units = {u.id: u for u in store.list_units()}
        summary = store.list_summaries()[0]
        users = {u.unit_id for u in store.list_summary_uses(summary_id=summary.id) if u.unit_id}
        first = next(h for h in store.list_hypotheses() if h.unit_id in users)          # cites S-001
        gap = next(h for h in store.list_hypotheses() if units[h.unit_id].status == "partial")
        other = next(h for h in store.list_hypotheses()
                     if h.unit_id not in users and units[h.unit_id].status == "complete")

    # gap hypothesis: [c] is refused and stays on the card, [i] records "need", then quit
    out = cli("review", gap.id, "--interactive", "--actor", "bob", "-w", ws,
              input="c\nlooks real\ni\nArchiveCatalog implementation jar\nq\n")
    assert "不能确认" in out and "→ inconclusive" in out

    # summary-backed hypothesis: [s] shows it, [k] shows SKILL.md, [!] previews impact, confirm with y
    out = cli("review", first.id, "--interactive", "--actor", "bob", "-w", ws,
              input="s\nk\n!\nmisses the tenant filter\ny\nq\n")
    assert f"{summary.id} · {symbol_label(summary.symbol_id)}" in out
    assert f"{units[first.unit_id].skill_id}@" in out and "SKILL.md" in out and "required_steps" in out
    assert re.search(r"将使 \d+ 个单元、\d+ 条假设失效", out) and "已失效" in out

    # plain verdict by key
    out = cli("review", other.id, "--interactive", "--actor", "bob", "-w", ws, input="d\nfalse positive\nq\n")
    assert f"{other.id} → dismissed" in out

    with open_store(ws) as store:
        assert store.list_summaries()[0].status == "superseded"
        assert store.get_hypothesis(first.id).status == "stale"
        assert {(r.hyp_id, r.verdict, r.reviewer) for r in store.list_reviews()} == {
            (gap.id, "inconclusive", "bob"), (other.id, "dismissed", "bob")}
        assert any(t.dedup_key.startswith("reanalyze:") for t in store.list_tasks())
    assert "superseded" in cli("summaries", "--superseded", "-w", ws)


def test_missing_workspace_fails_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.chdir(tmp_path)
    out = cli("status", code=1)
    assert "corvus init" in out


def test_artifact_init_decompile_tool_and_doctor(tmp_path: Path):
    import zipfile

    ws = tmp_path / "ws"
    jar = tmp_path / "sample-app.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr("META-INF/maven/demo/sample-app/pom.properties",
                    "groupId=demo\nartifactId=sample-app\nversion=1.0.0\n")
        zf.writestr("demo/security/HiddenTenantFilter.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x3d")

    out = cli("init", SAMPLE, "--artifact", jar, "--skills", "tenant-idor", "--workspace", ws)
    assert "artifacts: 1 registered" in out
    with open_store(ws) as store:
        arts = store.list_artifacts()
        assert len(arts) == 1 and arts[0].role == "app"

    found = cli("tool", "decompile.find", "pattern=HiddenTenantFilter", "-w", ws)
    assert "policy allow" in found and "demo.security.HiddenTenantFilter" in found

    doc = cli("tools", "doctor", "-w", ws)
    assert "decompiler" in doc and "vineflower" in doc and "jdk" in doc


def test_cli_init_and_switch_jdk_profiles(tmp_path: Path):
    ws = tmp_path / "ws"
    jdk8 = tmp_path / "jdk-8"
    jdk17 = tmp_path / "temurin-17.jdk" / "Contents" / "Home"
    for home, ver in ((jdk8, "1.8.0_412"), (jdk17, "17.0.11")):
        (home / "bin").mkdir(parents=True)
        java = home / "bin" / "java"
        java.write_text(f"#!/bin/sh\necho 'openjdk version \"{ver}\"' >&2\n", encoding="utf-8")
        java.chmod(0o755)
        javap = home / "bin" / "javap"
        javap.write_text("#!/bin/sh\necho 'javap 17'\n", encoding="utf-8")
        javap.chmod(0o755)

    # init pinned to JDK 8
    out = cli("init", SAMPLE, "--jdk", str(jdk8), "--skills", "cmd-injection", "--workspace", ws)
    assert "1.8.0_412" in out and str(jdk8) in out

    # register named profiles (passing macOS .jdk bundle root) and switch to profile 17
    out = cli("tools", "jdk", "--add-profile", f"8={jdk8}", "--add-profile", f"17={tmp_path / 'temurin-17.jdk'}",
              "17", "-w", ws)
    assert "17.0.11" in out and "config.jdk.profiles[17]" in out
    doc = cli("tools", "doctor", "-w", ws)
    assert "17.0.11" in doc and "config.jdk.profiles[17]" in doc and "temurin-17.jdk" in doc
    saved = yaml.safe_load((run_dir(ws) / "corvus.yaml").read_text(encoding="utf-8"))
    assert saved["jdk"]["active"] == "17" and saved["jdk"]["profiles"]["17"] == str(jdk17)


def test_runtime_config_strips_mock_model_and_applies_cli_model_overrides(tmp_path: Path):
    from corvus.cli import _open, _runtime_config

    ws = tmp_path / "ws"
    cli("init", SAMPLE, "--skills", "cmd-injection", "--workspace", ws)

    with _open(ws) as open_ws:
        # Real adapters must not inherit placeholder "mock" from default corvus.yaml
        cfg_default = _runtime_config(open_ws, "claude", "codex")
        assert cfg_default.agents["analyze"].model == ""
        assert cfg_default.agents["summarize"].model == ""
        assert cfg_default.agents["challenge"].model == ""

        # Explicit CLI overrides propagate to main roles and challenge separately
        cfg_override = _runtime_config(
            open_ws, "claude", "codex",
            model="claude-sonnet-4-6", challenge_model="gpt-5.4",
        )
        assert cfg_override.agents["analyze"].model == "claude-sonnet-4-6"
        assert cfg_override.agents["summarize"].model == "claude-sonnet-4-6"
        assert cfg_override.agents["recon"].model == "claude-sonnet-4-6"
        assert cfg_override.agents["challenge"].model == "gpt-5.4"


def test_cli_challenge_custom_model_binary_and_auto_review(tmp_path: Path):
    import stat
    import sys

    ws = tmp_path / "ws"
    cli("init", SAMPLE, "--skills", "cmd-injection", "--workspace", ws)
    cli("conventions", "--confirm-all", "-w", ws)
    cli("run", "--adapter", "mock", "--no-challenge", "-w", ws)

    with open_store(ws) as store:
        hyps = store.list_hypotheses()
        assert len(hyps) == 3 and store.list_challenges() == []
        # Record a real tool_call so `not_found` has a real tool_call_id, and pick one hyp to refute + one gap-blocked
        from corvus.cli import _open
        with _open(ws) as open_ws:
            tc = open_ws.broker().invoke("q.filters", {}, attempt_ref="human")
        refute_hyp = hyps[0]
        gap_hyp = hyps[1]
        confirm_hyp = hyps[2]
        store.insert_gap(
            __import__("corvus.models", fromlist=["GapRecord"]).GapRecord(
                id="G-block-ch", unit_id=gap_hyp.unit_id, step_id="locate_exec_sink",
                type="missing_artifact", need="external helper jar",
            )
        )
        # Grab a real line inside refute_hyp's entry method for verifiable, relevant counter-evidence
        refute_unit = store.get_unit(refute_hyp.unit_id)
        ref_sym = store.get_symbol(refute_unit.prefilter["entry_symbol"])
        assert ref_sym is not None and ref_sym.path and ref_sym.start_line
        ref_path = ref_sym.path
        ref_line_no = ref_sym.start_line
        ref_line = (run_dir(ws) / "src" / ref_path).read_text(encoding="utf-8").splitlines()[ref_line_no - 1]

    # Fake claude CLI that records argv (verifying --model) and returns refuted / not_found per hyp id
    log_file = tmp_path / "challenge_argv.jsonl"
    fake_bin = tmp_path / "fake-claude"
    fake_bin.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        f"open({str(log_file)!r}, 'a', encoding='utf-8').write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "prompt = sys.stdin.read()\n"
        f"if {refute_hyp.id!r} in prompt:\n"
        "    inner = {\n"
        "        'verdict': 'refuted',\n"
        "        'counter_claim': 'verified guard found in source',\n"
        "        'evidence': [{'key': 'c1', 'kind': 'code', 'path': " + repr(ref_path) + f", 'start_line': {ref_line_no}, 'end_line': {ref_line_no}, 'quote': " + repr(ref_line) + "}],\n"
        "        'searched': [" + repr(tc.tool_call_id) + "],\n"
        "    }\n"
        "else:\n"
        "    inner = {\n"
        "        'verdict': 'not_found',\n"
        "        'counter_claim': 'no sanitizer found',\n"
        "        'evidence': [],\n"
        "        'searched': [" + repr(tc.tool_call_id) + "],\n"
        "    }\n"
        "out = {'type': 'result', 'subtype': 'success', 'is_error': False, 'total_cost_usd': 0.01,\n"
        "       'result': json.dumps(inner, ensure_ascii=False),\n"
        "       'usage': {'input_tokens': 200, 'output_tokens': 50}}\n"
        "print(json.dumps(out))\n",
        encoding="utf-8",
    )
    fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)

    out = cli(
        "challenge",
        "--adapter", "claude",
        "--model", "claude-opus-4-6",
        "--binary", str(fake_bin),
        "--auto-dismiss",
        "--auto-confirm",
        "--min-score", "0.50",
        "-j", "1",
        "-w", ws,
    )
    assert "enqueued=3" in out and "refuted=1" in out and "not_found=2" in out
    assert "confirmed=1" in out and "dismissed=1" in out and "gap_blocked=1" in out

    # Confirm custom --model was passed to the custom binary on every invocation
    argvs = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(argvs) == 3
    assert all(argv[argv.index("--model") + 1] == "claude-opus-4-6" for argv in argvs)

    with open_store(ws) as store:
        assert store.get_hypothesis(refute_hyp.id).score <= 0.15
        reviews = {r.hyp_id: r for r in store.list_reviews()}
        assert reviews[refute_hyp.id].verdict == "dismissed"
        assert reviews[refute_hyp.id].reviewer == "ai-challenge:claude-opus-4-6"
        assert reviews[confirm_hyp.id].verdict == "confirmed"
        assert gap_hyp.id not in reviews  # gap invariant preserved!

    # Without --rerun, already-challenged hypotheses are skipped (enqueued=0)
    out2 = cli("challenge", "--adapter", "mock", "-w", ws)
    assert "enqueued=0" in out2

    # Targeted --hyp --rerun re-challenges only that hypothesis and never overwrites existing reviews
    out3 = cli("challenge", "--adapter", "mock", "--hyp", confirm_hyp.id, "--rerun", "--auto-dismiss", "-w", ws)
    assert "enqueued=1" in out3 and "skipped_reviewed=1" in out3

    # Gap resolution CLI: list open gap, resolve with signed reason, unlock partial -> complete & score > 0.55, confirm!
    gap_list = cli("gaps", "-w", ws)
    assert "G-block-ch" in gap_list and "open" in gap_list
    cli("review", gap_hyp.id, "--confirm", "--reason", "try before resolve", "-w", ws, code=3)
    res_out = cli("gaps", "--hyp", gap_hyp.id, "--resolve-all", "--reason", "accepted default config", "--actor", "alice", "-w", ws)
    assert "resolved 1 gap(s)" in res_out
    with open_store(ws) as store:
        assert store.list_gaps(unit_id=gap_hyp.unit_id) == []
        assert len(store.list_gaps(unit_id=gap_hyp.unit_id, include_resolved=True)) == 1
        assert store.get_unit(gap_hyp.unit_id).status == "complete"
        assert store.get_hypothesis(gap_hyp.id).score > 0.55
    assert "→ confirmed" in cli("review", gap_hyp.id, "--confirm", "--reason", "verified after gap resolution", "-w", ws)
    assert "resolved (alice)" in cli("gaps", "--all", "-w", ws)
