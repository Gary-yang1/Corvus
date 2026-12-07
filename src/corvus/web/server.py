"""Local live 4-view audit workbench server (`corvus serve`, T16).

Serves the single-page 4-view workbench in `mode="live"` on `127.0.0.1` and exposes
read/write REST endpoints backed directly by `<run_dir>/run.db` (SQLite WAL).
"""

from __future__ import annotations

from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
from typing import Any
from urllib.parse import unquote, urlparse

from ..agents import AgentAdapter, make_adapter
from ..challenge import make_challenge_handler, make_ranker_handler
from ..config import CorvusConfig, default_config, load_config, save_config
from ..explore_events import ExploreEventRecorder
from ..mcp_broker import ToolBroker, default_adapters
from ..models import Convention, RunStatus, UnitStatus
from ..prefilter import include_excluded_unit
from ..report import render_json_report, render_markdown_report
from ..review import GapBlockedError, ReviewConflict, load_skills, resolve_gaps, submit_review, sync_findings
from ..scheduler import BlackboardScheduler, GateBlockedError
from ..store import BlackboardStore
from ..summaries import (
    enqueue_hot_summary_tasks,
    invalidate_summary,
    make_dispute_handler,
    make_summary_handler,
    restore_summary,
)
from ..tools import RunContext
from .exporter import build_view_model, render_html

_LIVE_CSP = (
    "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
)
_OFFLINE_CSP_PREFIX = "default-src 'none'; style-src 'unsafe-inline'"
_LIVE_CSP_PREFIX = "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'"
_MAX_BODY_BYTES = 2 * 1024 * 1024

# Lightweight live bridge injected ONLY when serving live mode:
# - serializes `persist()` calls so View 01 "confirm + launch" never races on the wire
# - polls `/api/state` every 1s ONLY while a background run is active, reloading on completion
_LIVE_BRIDGE_SCRIPT = """
<script>
(() => {
  const initial = JSON.parse(document.getElementById("batch-data").textContent);
  let queue = Promise.resolve();
  let pollTimer = null;
  let seenCompleted = Number(initial.server_run?.completed_runs || 0);

  function startRunPolling() {
    if (pollTimer) return;
    pollTimer = setInterval(async () => {
      try {
        const res = await fetch("/api/state", { cache: "no-store" });
        if (!res.ok) return;
        const st = await res.json();
        const sr = st.server_run || {};
        if (!sr.running && Number(sr.completed_runs || 0) > seenCompleted) {
          clearInterval(pollTimer);
          pollTimer = null;
          location.hash = "#view=monitor";
          location.reload();
        }
      } catch (_) {}
    }, 1000);
  }

  window.__CORVUS_LIVE__ = (path, payload) => {
    const task = queue.then(async () => {
      const res = await fetch("/api/" + path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload ?? {}),
      });
      const text = await res.text();
      let data = null;
      try { data = text ? JSON.parse(text) : null; } catch (_) {}
      if (!res.ok) {
        throw new Error((data && data.error) || text || res.statusText);
      }
      if (path === "run") startRunPolling();
      return data;
    });
    queue = task.catch(() => {});
    return task;
  };

  if (initial.server_run?.running) startRunPolling();
})();
</script>
"""

AdaptersFactory = Callable[[str, str], dict[str, AgentAdapter]]


def _resolve_run_id(store: BlackboardStore, run_dir: Path, explicit: str | None = None) -> str:
    if explicit:
        store.get_run(explicit)
        return explicit
    try:
        store.get_run(run_dir.name)
        return run_dir.name
    except KeyError:
        row = store.conn.execute("SELECT id FROM runs ORDER BY rowid DESC LIMIT 1").fetchone()
        if row is None:
            raise KeyError(f"no runs found in {run_dir / 'run.db'}")
        return str(row["id"])


def _load_run_config(run_dir: Path, store: BlackboardStore, run_id: str) -> CorvusConfig:
    cfg_path = run_dir / "corvus.yaml"
    if cfg_path.is_file():
        return load_config(cfg_path)
    run = store.get_run(run_id)
    cfg = default_config(repo=str(run_dir / "src"), commit=run.commit_oid, skills=list(run.skills_lock))
    if run.budget:
        cfg.budget = dict(run.budget)
    return cfg


def _default_adapters(adapter: str, challenge_adapter: str) -> dict[str, AgentAdapter]:
    from ..cli import _demo_mock

    def build(name: str) -> AgentAdapter:
        return _demo_mock() if name == "mock" else make_adapter(name)

    return {"default": build(adapter), "challenge": build(challenge_adapter)}


def render_live_html(view: dict[str, Any]) -> str:
    """Render the 4-view workbench HTML configured for live same-origin API persistence."""
    html = render_html(view)
    html = html.replace(_OFFLINE_CSP_PREFIX, _LIVE_CSP_PREFIX, 1)
    return html.replace("</body>", f"{_LIVE_BRIDGE_SCRIPT}</body>", 1)


class _RunController:
    """Thread-safe coordinator for background `BlackboardScheduler` executions."""

    def __init__(
        self,
        run_dir: Path,
        run_id: str,
        *,
        adapters_factory: AdaptersFactory | None = None,
    ):
        self.run_dir = run_dir
        self.run_id = run_id
        self.adapters_factory = adapters_factory or _default_adapters
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._running = False
        self._status = "idle"
        self._error: str | None = None
        self._last_summary: dict[str, Any] | None = None
        self._completed_runs = 0

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "status": self._status,
                "error": self._error,
                "last_summary": self._last_summary,
                "completed_runs": self._completed_runs,
            }

    def wait(self, timeout: float = 30.0) -> dict[str, Any]:
        with self._lock:
            t = self._thread
        if t is not None:
            t.join(timeout=timeout)
        return self.snapshot()

    def _build_scheduler(
        self,
        store: BlackboardStore,
        cfg: CorvusConfig,
        adapter: str,
        challenge_adapter: str,
        *,
        enable_challenge: bool,
    ) -> BlackboardScheduler:
        src_root = self.run_dir / "src"
        skills = load_skills(store, self.run_id)
        adapters = self.adapters_factory(adapter, challenge_adapter)
        per_attempt = cfg.tools.get("per_attempt", {})
        max_calls = int(per_attempt.get("max_calls", 60))
        max_tool_seconds = float(per_attempt.get("max_tool_seconds", 300))
        broker = ToolBroker(
            RunContext(store, self.run_id, src_root, self.run_dir),
            adapters=default_adapters(cfg, store=store, run_dir=self.run_dir),
            max_calls=max_calls,
            max_tool_seconds=max_tool_seconds,
        )
        ranker = make_ranker_handler(skills, src_root) if cfg.prefilter.ranker.get("enabled") else None
        return BlackboardScheduler(
            store,
            self.run_dir,
            cfg,
            skills,
            adapters,
            broker,
            run_id=self.run_id,
            summary_handler=(
                make_summary_handler(
                    src_root,
                    challenge_threshold=cfg.summaries.challenge_threshold,
                    closure_depth=cfg.prefilter.closure_depth,
                    confirm_over=cfg.summaries.invalidation_confirm_over,
                )
                if cfg.summaries.enabled
                else None
            ),
            dispute_handler=make_dispute_handler() if cfg.summaries.enabled else None,
            challenge_handler=(
                make_challenge_handler(src_root, confirm_over=cfg.summaries.invalidation_confirm_over)
                if enable_challenge
                else None
            ),
            ranker_handler=ranker,
        )

    def start(
        self,
        *,
        adapter: str = "mock",
        challenge_adapter: str = "mock",
        accept_plan: bool = False,
        budget_tokens: int | None = None,
        enable_challenge: bool = True,
        resume: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            if self._running:
                raise RuntimeError("already_running")

            # Synchronously update budget & validate gate before spawning background thread
            with BlackboardStore(self.run_dir / "run.db") as store:
                cfg = _load_run_config(self.run_dir, store, self.run_id)
                if budget_tokens is not None:
                    cfg.budget["max_tokens"] = int(budget_tokens)
                    cfg_path = self.run_dir / "corvus.yaml"
                    if cfg_path.is_file():
                        save_config(cfg, cfg_path)
                    with store.transaction(immediate=True):
                        store.conn.execute(
                            "UPDATE runs SET budget_json = ? WHERE id = ?",
                            (json.dumps(cfg.budget, ensure_ascii=False), self.run_id),
                        )
                sched_check = self._build_scheduler(
                    store, cfg, adapter, challenge_adapter, enable_challenge=enable_challenge,
                )
                with sched_check.broker:
                    sched_check.check_gate(accept_plan=accept_plan)

            self._running = True
            self._status = "running"
            self._error = None

            def worker() -> None:
                try:
                    with BlackboardStore(self.run_dir / "run.db") as w_store:
                        w_cfg = _load_run_config(self.run_dir, w_store, self.run_id)
                        skills = list(load_skills(w_store, self.run_id).values())
                        if w_cfg.summaries.enabled:
                            enqueue_hot_summary_tasks(
                                w_store,
                                self.run_id,
                                skills,
                                hot_threshold=w_cfg.summaries.hot_threshold,
                                closure_depth=w_cfg.prefilter.closure_depth,
                            )
                        sched = self._build_scheduler(
                            w_store, w_cfg, adapter, challenge_adapter, enable_challenge=enable_challenge,
                        )
                        with sched.broker:
                            if resume:
                                sched.recover_stale_attempts()
                            summary = sched.run(accept_plan=accept_plan)
                        summary_dict = summary.model_dump(mode="json") if hasattr(summary, "model_dump") else dict(summary.__dict__)
                    with self._lock:
                        self._running = False
                        self._status = "done"
                        self._last_summary = summary_dict
                        self._completed_runs += 1
                except Exception as exc:
                    with self._lock:
                        self._running = False
                        self._status = "error"
                        self._error = str(exc)
                        self._completed_runs += 1

            self._thread = threading.Thread(target=worker, name=f"corvus-run-{self.run_id}", daemon=True)
            self._thread.start()
            return {"ok": True, "status": "running", "run_id": self.run_id}


class WorkbenchServer(ThreadingHTTPServer):
    """Multi-threaded local workbench HTTP server bound to loopback."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        run_dir: Path,
        *,
        run_id: str | None = None,
        adapters_factory: AdaptersFactory | None = None,
    ):
        self.run_dir = Path(run_dir).resolve()
        with BlackboardStore(self.run_dir / "run.db") as store:
            self.run_id = _resolve_run_id(store, self.run_dir, run_id)
        self.controller = _RunController(self.run_dir, self.run_id, adapters_factory=adapters_factory)
        super().__init__(server_address, _WorkbenchHandler)

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

    def run_state(self) -> dict[str, Any]:
        return self.controller.snapshot()

    def wait_for_run(self, timeout: float = 30.0) -> dict[str, Any]:
        return self.controller.wait(timeout=timeout)


class _WorkbenchHandler(BaseHTTPRequestHandler):
    server: WorkbenchServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, raw, "application/json; charset=utf-8")

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0 or length > _MAX_BODY_BYTES:
            raise ValueError("request body too large")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON request body must be an object")
        return data

    def _open_store(self) -> BlackboardStore:
        return BlackboardStore(self.server.run_dir / "run.db")

    # ------------------------------------------------------------ GET routes

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path.rstrip("/") or "/"
        try:
            if path in ("/", "/index.html"):
                with self._open_store() as store:
                    view = build_view_model(store, self.server.run_id, mode="live")
                view["server_run"] = self.server.run_state()
                html = render_live_html(view).encode("utf-8")
                self._send_bytes(
                    HTTPStatus.OK,
                    html,
                    "text/html; charset=utf-8",
                    extra_headers={"Content-Security-Policy": _LIVE_CSP},
                )
                return

            if path == "/api/state":
                with self._open_store() as store:
                    view = build_view_model(store, self.server.run_id, mode="live")
                view["server_run"] = self.server.run_state()
                self._send_json(HTTPStatus.OK, view)
                return

            if path == "/api/report.md":
                with self._open_store() as store:
                    rev = store.current_revision(self.server.run_id)
                    md = render_markdown_report(store, self.server.run_id, src_root=self.server.run_dir / "src")
                self._send_bytes(
                    HTTPStatus.OK,
                    md.encode("utf-8"),
                    "text/markdown; charset=utf-8",
                    extra_headers={"Content-Disposition": f'inline; filename="report-r{rev:04d}.md"'},
                )
                return

            if path == "/api/report.json":
                with self._open_store() as store:
                    doc = render_json_report(store, self.server.run_id)
                self._send_json(HTTPStatus.OK, doc)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"unknown endpoint: {path}", "code": "not_found"})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc), "code": "internal_error"})

    # ------------------------------------------------------------ POST routes

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path.rstrip("/")
        try:
            body = self._read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc), "code": "invalid_json"})
            return

        if path in ("/api/conventions/confirm", "/api/conventions"):
            self._handle_conventions(body)
            return

        if path == "/api/reviews":
            self._handle_review(body)
            return

        if path == "/api/run":
            self._handle_run(body)
            return

        if path == "/api/gaps/resolve":
            self._handle_gaps_resolve(body)
            return

        parts = [unquote(p) for p in path.split("/") if p]
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "units" and parts[3] == "include":
            self._handle_unit_include(parts[2], body)
            return

        if len(parts) == 4 and parts[0] == "api" and parts[1] == "summaries" and parts[3] == "invalidate":
            self._handle_summary_invalidate(parts[2], body)
            return

        if len(parts) == 4 and parts[0] == "api" and parts[1] == "summaries" and parts[3] == "restore":
            self._handle_summary_restore(parts[2], body)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"unknown endpoint: {path}", "code": "not_found"})

    def _handle_conventions(self, body: dict[str, Any]) -> None:
        confirmed_flag = bool(body.get("confirmed", True))
        raw_keys = body.get("keys")
        active_refs = [str(r) for r in (body.get("active_refs") or [])]

        with self._open_store() as store:
            # Optional upsert of new/updated conventions (dict `set` or list `conventions`)
            to_set: list[dict[str, Any]] = []
            if isinstance(body.get("set"), dict):
                for k, v in body["set"].items():
                    to_set.append({"key": str(k), "value": str(v)})
            if isinstance(body.get("conventions"), list):
                for entry in body["conventions"]:
                    if isinstance(entry, dict) and entry.get("key"):
                        to_set.append(entry)
            for entry in to_set:
                key = str(entry["key"]).strip()
                val = str(entry.get("value", "")).strip()
                if not key or not val:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid convention entry: {entry}", "code": "invalid_request"})
                    return
                refs = list(dict.fromkeys([*(entry.get("active_refs") or []), *active_refs]))
                store.upsert_convention(Convention(
                    key=key,
                    value=val,
                    source=str(entry.get("source") or "user"),
                    status="confirmed" if confirmed_flag else "proposed",
                    active_refs=refs,
                ))

            existing = store.list_conventions()
            if raw_keys is None or raw_keys == "all":
                target_keys = {c.key for c in existing}
            else:
                target_keys = {str(k) for k in raw_keys}

            target_status = "confirmed" if confirmed_flag else "proposed"
            updated_keys: list[str] = []
            for conv in existing:
                if conv.key in target_keys:
                    merged_refs = list(dict.fromkeys([*conv.active_refs, *active_refs]))
                    store.upsert_convention(conv.model_copy(update={"status": target_status, "active_refs": merged_refs}))
                    updated_keys.append(conv.key)

            skills = load_skills(store, self.server.run_id)
            confirmed_keys = {c.key for c in store.list_conventions(status="confirmed")}
            required_keys = {k for s in skills.values() for k in s.requires_conventions}
            missing_required = sorted(required_keys - confirmed_keys)

            run = store.get_run(self.server.run_id)
            if run.status in (RunStatus.initialized, RunStatus.recon_pending, RunStatus.ready):
                new_status = RunStatus.recon_pending if missing_required else RunStatus.ready
                store.update_run_status(self.server.run_id, new_status)
                run = store.get_run(self.server.run_id)

            convs = [c.model_dump(mode="json") for c in store.list_conventions()]

        self._send_json(HTTPStatus.OK, {
            "ok": True,
            "run_status": run.status,
            "updated": sorted(updated_keys),
            "confirmed": sorted(confirmed_keys),
            "missing_required": missing_required,
            "conventions": convs,
        })

    def _handle_unit_include(self, unit_id: str, body: dict[str, Any]) -> None:
        include = bool(body.get("include", True))
        reason = str(body.get("reason") or "manual override via web workbench")
        with self._open_store() as store:
            try:
                if include:
                    unit = include_excluded_unit(store, self.server.run_id, unit_id, reason=reason)
                else:
                    existing = store.get_unit(unit_id)
                    unit = existing.model_copy(update={
                        "applicable": False,
                        "status": UnitStatus.not_applicable,
                        "reason": reason,
                        "prefilter": {**existing.prefilter, "manual_include": False},
                    })
                    store.upsert_unit(unit)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc), "code": "not_found"})
                return
        self._send_json(HTTPStatus.OK, {"ok": True, "unit": unit.model_dump(mode="json")})

    def _handle_review(self, body: dict[str, Any]) -> None:
        hyp_id = str(body.get("hyp_id") or "").strip()
        verdict = str(body.get("verdict") or "").strip()
        reason = str(body.get("reason") or "").strip()
        reviewer = str(body.get("reviewer") or body.get("actor") or "web").strip()
        expected_prev = body.get("expected_prev_review_id")
        if expected_prev is not None:
            expected_prev = int(expected_prev)
        severity = body.get("severity")

        if not hyp_id or not verdict:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "hyp_id and verdict are required", "code": "invalid_request"})
            return

        with self._open_store() as store:
            try:
                rec = submit_review(
                    store,
                    self.server.run_id,
                    hyp_id,
                    verdict,
                    reason,
                    reviewer,
                    expected_prev_review_id=expected_prev,
                    severity=str(severity) if severity else None,
                )
            except GapBlockedError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc), "code": "gap_blocked"})
                return
            except ReviewConflict as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc), "code": "review_conflict"})
                return
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc), "code": "not_found"})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc), "code": "invalid_request"})
                return

            revision = store.current_revision(self.server.run_id)
            hyp = store.get_hypothesis(hyp_id)
            findings = sync_findings(store, self.server.run_id)

        self._send_json(HTTPStatus.OK, {
            "ok": True,
            "review": rec.model_dump(mode="json"),
            "revision": revision,
            "hypothesis": hyp.model_dump(mode="json"),
            "findings": [f.model_dump(mode="json") for f in findings],
        })

    def _handle_summary_invalidate(self, summary_id: str, body: dict[str, Any]) -> None:
        reason = str(body.get("reason") or "manual invalidation via web workbench").strip()
        actor = str(body.get("actor") or "web").strip()
        force = bool(body.get("force", False))

        with self._open_store() as store:
            cfg = _load_run_config(self.server.run_dir, store, self.server.run_id)
            confirm_over = int(body.get("confirm_over", cfg.summaries.invalidation_confirm_over))
            try:
                rep = invalidate_summary(
                    store,
                    self.server.run_id,
                    summary_id,
                    reason,
                    actor,
                    force=force,
                    confirm_over=confirm_over,
                )
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc), "code": "not_found"})
                return

            # Project summary invalidation onto affected explore_graph edges so both live `/api/state`
            # and offline `corvus graph` HTML render those edges in `blocked_gap` state immediately.
            if rep.executed:
                affected_sums = set(rep.affected_summaries)
                recorder = ExploreEventRecorder(store, self.server.run_id)
                edge_pairs: set[tuple[str | None, str, str]] = set()
                for ev in store.list_explore_events(self.server.run_id):
                    ev_sum = ev.detail.get("summary_id")
                    if ev_sum in affected_sums and ev.src_symbol and ev.dst_symbol:
                        edge_pairs.add((ev.skill_id, ev.src_symbol, ev.dst_symbol))
                for skill_id, src_sym, dst_sym in sorted(edge_pairs):
                    recorder.record_summary_superseded(
                        summary_id=summary_id,
                        reason=reason,
                        actor=actor,
                        skill_id=skill_id,
                        src_symbol=src_sym,
                        dst_symbol=dst_sym,
                        affected_units=rep.affected_units,
                        badge=f"⚠ {summary_id} 失效",
                        store=store,
                    )

            revision = store.current_revision(self.server.run_id)

        self._send_json(HTTPStatus.OK, {
            "ok": True,
            "revision": revision,
            "report": rep.model_dump(mode="json"),
        })

    def _handle_summary_restore(self, summary_id: str, body: dict[str, Any]) -> None:
        reason = str(body.get("reason") or "restored via web workbench").strip()
        actor = str(body.get("actor") or "web").strip()
        with self._open_store() as store:
            try:
                summary = restore_summary(store, self.server.run_id, summary_id, actor=actor, reason=reason)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc), "code": "not_found"})
                return
            revision = store.current_revision(self.server.run_id)
        self._send_json(HTTPStatus.OK, {
            "ok": True,
            "revision": revision,
            "summary": summary.model_dump(mode="json"),
        })

    def _handle_gaps_resolve(self, body: dict[str, Any]) -> None:
        gap_ids = [str(g) for g in (body.get("gap_ids") or [])] or None
        unit_id = str(body["unit_id"]) if body.get("unit_id") else None
        hyp_id = str(body["hyp_id"]) if body.get("hyp_id") else None
        resolve_all = bool(body.get("resolve_all", False))
        reason = str(body.get("reason") or "").strip()
        actor = str(body.get("actor") or "web").strip()
        with self._open_store() as store:
            try:
                rep = resolve_gaps(
                    store, self.server.run_id, gap_ids,
                    unit_id=unit_id, hyp_id=hyp_id, resolve_all=resolve_all,
                    reviewer=actor, reason=reason,
                )
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc), "code": "not_found"})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc), "code": "invalid_request"})
                return
            revision = store.current_revision(self.server.run_id)
        self._send_json(HTTPStatus.OK, {
            "ok": True,
            "revision": revision,
            "report": rep.model_dump(mode="json"),
        })

    def _handle_run(self, body: dict[str, Any]) -> None:
        adapter = str(body.get("adapter") or "mock")
        challenge_adapter = str(body.get("challenge_adapter") or adapter)
        accept_plan = bool(body.get("accept_plan", False))
        enable_challenge = not bool(body.get("no_challenge", False))
        resume = bool(body.get("resume", False))
        budget_tokens = int(body["budget_tokens"]) if body.get("budget_tokens") is not None else None

        try:
            res = self.server.controller.start(
                adapter=adapter,
                challenge_adapter=challenge_adapter,
                accept_plan=accept_plan,
                budget_tokens=budget_tokens,
                enable_challenge=enable_challenge,
                resume=resume,
            )
        except GateBlockedError as exc:
            self._send_json(HTTPStatus.CONFLICT, {"error": str(exc), "code": "gate_blocked"})
            return
        except RuntimeError as exc:
            if str(exc) == "already_running":
                self._send_json(HTTPStatus.CONFLICT, {"error": "scheduler run already in progress", "code": "already_running"})
                return
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc), "code": "run_error"})
            return

        self._send_json(HTTPStatus.ACCEPTED, res)


def create_server(
    run_dir: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    run_id: str | None = None,
    adapters_factory: AdaptersFactory | None = None,
) -> WorkbenchServer:
    """Create a configured `WorkbenchServer` without blocking (ideal for tests & embedding)."""
    return WorkbenchServer((host, port), Path(run_dir), run_id=run_id, adapters_factory=adapters_factory)


def serve(run_dir: Path, port: int = 8765, host: str = "127.0.0.1") -> None:
    """Entry point invoked by `corvus serve [--port]` (blocks until Ctrl-C)."""
    httpd = create_server(run_dir, host=host, port=port)
    print(f"corvus live workbench serving {httpd.run_id} at {httpd.url} (Ctrl-C to stop)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
