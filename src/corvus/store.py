"""SQLite (WAL) blackboard for one audit run (`<run_dir>/run.db`).

Plain `sqlite3` + SQL. Append-only tables (evidence, reviews, attempts,
tool_calls, explore_events) only expose insert_*/list_* and are additionally
guarded by triggers that abort any UPDATE/DELETE.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, TypeVar

from pydantic import BaseModel

from .models import (
    Artifact,
    AttemptRecord,
    AuditRun,
    AuditUnit,
    ChallengeRecord,
    Convention,
    EdgeRecord,
    EvidenceRecord,
    ExploreEvent,
    FindingRecord,
    GapRecord,
    HypEvidenceLink,
    HypothesisRecord,
    LeadRecord,
    MethodSummary,
    Project,
    ReviewRecord,
    SharedFact,
    SnapshotFile,
    StepAnswerRecord,
    SummaryUse,
    SymbolRecord,
    TargetSymbol,
    TaskRecord,
    TaskStatus,
    ToolCallRecord,
    UsageStat,
    VerificationRecord,
)

M = TypeVar("M", bound=BaseModel)

APPEND_ONLY_TABLES = ("evidence", "reviews", "attempts", "tool_calls", "explore_events")

# Model fields stored as JSON in a column named `<field>_json`.
_JSON_SUFFIX = {
    "skills_lock", "agents", "budget", "dependencies", "consistency", "active_refs", "prefilter",
    "dep_files", "facts", "taint_flows", "fact", "symbols", "detail",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY, repo_identity TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id), base_run_id TEXT,
    commit_oid TEXT NOT NULL DEFAULT '', manifest_sha256 TEXT NOT NULL DEFAULT '',
    skills_lock_json TEXT NOT NULL DEFAULT '{}', tools_lock_sha256 TEXT NOT NULL DEFAULT '',
    agents_json TEXT NOT NULL DEFAULT '{}', budget_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY, filename TEXT NOT NULL, sha256 TEXT NOT NULL, role TEXT NOT NULL,
    in_scope INTEGER NOT NULL, provenance TEXT, dependencies_json TEXT, consistency_json TEXT
);
CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY, origin TEXT NOT NULL, blob_oid_or_sha256 TEXT NOT NULL,
    artifact_id TEXT REFERENCES artifacts(id), engine TEXT, engine_version TEXT, class_sha256 TEXT,
    in_scope INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS symbols (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, path TEXT, start_line INTEGER, end_line INTEGER, signature TEXT
);
CREATE TABLE IF NOT EXISTS edges (
    src TEXT NOT NULL, dst TEXT NOT NULL, kind TEXT NOT NULL, resolved INTEGER NOT NULL,
    PRIMARY KEY (src, dst, kind)
);
CREATE TABLE IF NOT EXISTS targets (
    id TEXT PRIMARY KEY, symbol_id TEXT NOT NULL, target_kind TEXT NOT NULL, protocol_or_category TEXT,
    path_or_pattern TEXT, source TEXT, enabled INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS conventions (
    key TEXT PRIMARY KEY, value TEXT NOT NULL, source TEXT, status TEXT NOT NULL, evidence_ids TEXT,
    active_refs_json TEXT, inherited_from TEXT
);
CREATE TABLE IF NOT EXISTS units (
    id TEXT PRIMARY KEY, unit_mode TEXT NOT NULL, target_id TEXT NOT NULL REFERENCES targets(id),
    skill_id TEXT NOT NULL, applicable INTEGER NOT NULL, prefilter_json TEXT, status TEXT NOT NULL,
    conclusion TEXT, reason TEXT, dep_files_json TEXT, inherited_from TEXT
);
CREATE TABLE IF NOT EXISTS summaries (
    id TEXT PRIMARY KEY, symbol_id TEXT NOT NULL, skill_id TEXT NOT NULL, facts_json TEXT,
    taint_flows_json TEXT, evidence_ids TEXT, validity_key TEXT, status TEXT NOT NULL,
    producer_attempt TEXT, inherited_from TEXT
);
CREATE TABLE IF NOT EXISTS summary_uses (
    summary_id TEXT NOT NULL REFERENCES summaries(id), unit_id TEXT, hyp_id TEXT, step_id TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_summary_uses ON summary_uses(
    summary_id, COALESCE(unit_id, ''), COALESCE(hyp_id, ''), COALESCE(step_id, '')
);
CREATE TABLE IF NOT EXISTS shared_facts (
    id TEXT PRIMARY KEY, scope_symbol_or_path TEXT NOT NULL, skill_id TEXT NOT NULL, kind TEXT NOT NULL,
    fact_json TEXT, evidence_ids TEXT, producer_attempt TEXT, status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, type TEXT NOT NULL, unit_id TEXT,
    symbol_id TEXT, parent_id TEXT, depth INTEGER NOT NULL, question TEXT, dedup_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL, attempts_left INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
    task_id TEXT NOT NULL REFERENCES tasks(id), no INTEGER NOT NULL, agent_role TEXT NOT NULL, model TEXT,
    lease_until TEXT, status TEXT NOT NULL, idem_key TEXT, receipt TEXT, tokens_in INTEGER,
    tokens_out INTEGER, cost REAL, PRIMARY KEY (task_id, no)
);
CREATE TABLE IF NOT EXISTS tool_calls (
    id TEXT PRIMARY KEY, attempt_ref TEXT, tool TEXT NOT NULL, version TEXT, op TEXT NOT NULL, args_norm TEXT,
    result_sha256 TEXT, cache_hit INTEGER NOT NULL, duration_ms INTEGER, env_id TEXT,
    policy_decision TEXT NOT NULL, policy_reason TEXT
);
CREATE TABLE IF NOT EXISTS leads (
    id TEXT PRIMARY KEY, tool_call_id TEXT NOT NULL REFERENCES tool_calls(id), kind TEXT NOT NULL,
    symbols_json TEXT, unit_id TEXT
);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, path TEXT, blob_oid TEXT, start_line INTEGER, end_line INTEGER,
    sha256 TEXT, quote TEXT, role TEXT, observation TEXT, tool_call_id TEXT REFERENCES tool_calls(id),
    exchange_id TEXT, item TEXT, producer TEXT, attempt_ref TEXT, status TEXT NOT NULL,
    relocated INTEGER NOT NULL, relevant INTEGER NOT NULL, inherited_from TEXT
);
CREATE TABLE IF NOT EXISTS hypotheses (
    id TEXT PRIMARY KEY, unit_id TEXT NOT NULL REFERENCES units(id), path_key TEXT NOT NULL,
    root_key TEXT NOT NULL, claim TEXT NOT NULL, missing_control TEXT, agent_confidence REAL,
    score REAL NOT NULL, status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hyp_evidence (
    hyp_id TEXT NOT NULL REFERENCES hypotheses(id), evidence_id TEXT NOT NULL REFERENCES evidence(id),
    stance TEXT NOT NULL, PRIMARY KEY (hyp_id, evidence_id)
);
CREATE TABLE IF NOT EXISTS step_answers (
    unit_id TEXT NOT NULL REFERENCES units(id), step_id TEXT NOT NULL, answer TEXT NOT NULL,
    evidence_ids TEXT, summary_ids TEXT, shared_fact_ids TEXT, gap_id TEXT, attempt_ref TEXT,
    revoked INTEGER NOT NULL, PRIMARY KEY (unit_id, step_id)
);
CREATE TABLE IF NOT EXISTS challenges (
    id TEXT PRIMARY KEY, target_type TEXT NOT NULL, target_id TEXT NOT NULL, attempt_ref TEXT, model TEXT,
    verdict TEXT NOT NULL, counter_claim TEXT, evidence_ids TEXT, searched_tool_calls TEXT
);
CREATE TABLE IF NOT EXISTS verifications (
    id TEXT PRIMARY KEY, hyp_id TEXT NOT NULL REFERENCES hypotheses(id), attempt_ref TEXT, env_id TEXT,
    verdict TEXT NOT NULL, evidence_ids TEXT
);
CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT, hyp_id TEXT NOT NULL REFERENCES hypotheses(id),
    reviewer TEXT NOT NULL, verdict TEXT NOT NULL, reason TEXT, evidence_ids TEXT,
    prev_review_id INTEGER REFERENCES reviews(id), inherited_from TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY, root_key TEXT NOT NULL UNIQUE, skill_id TEXT NOT NULL, severity TEXT NOT NULL,
    title TEXT NOT NULL, impact TEXT, remediation TEXT, first_seen_run TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS gaps (
    id TEXT PRIMARY KEY, unit_id TEXT, hyp_id TEXT, step_id TEXT, type TEXT NOT NULL, need TEXT
);
CREATE TABLE IF NOT EXISTS gap_resolutions (
    gap_id TEXT PRIMARY KEY, resolved_by TEXT NOT NULL, reason TEXT NOT NULL, resolved_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS usage_stats (
    skill_id TEXT NOT NULL, task_type TEXT NOT NULL, model TEXT NOT NULL, tokens_p50 INTEGER NOT NULL,
    tokens_p90 INTEGER NOT NULL, samples INTEGER NOT NULL, PRIMARY KEY (skill_id, task_type, model)
);
CREATE TABLE IF NOT EXISTS explore_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, seq INTEGER NOT NULL, stage TEXT NOT NULL,
    event_type TEXT NOT NULL, agent_role TEXT NOT NULL, task_id TEXT, attempt_no INTEGER, skill_id TEXT,
    src_symbol TEXT, dst_symbol TEXT, state TEXT, badge TEXT, detail_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_symbols_path ON symbols(path);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst);
CREATE INDEX IF NOT EXISTS idx_units_skill ON units(skill_id, status);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status, seq);
CREATE INDEX IF NOT EXISTS idx_summaries_symbol ON summaries(symbol_id, skill_id);
CREATE INDEX IF NOT EXISTS idx_summary_uses_unit ON summary_uses(unit_id);
CREATE INDEX IF NOT EXISTS idx_hypotheses_unit ON hypotheses(unit_id);
CREATE INDEX IF NOT EXISTS idx_hypotheses_root ON hypotheses(root_key);
CREATE INDEX IF NOT EXISTS idx_reviews_hyp ON reviews(hyp_id, id);
CREATE INDEX IF NOT EXISTS idx_explore_run ON explore_events(run_id, seq);
""" + "".join(
    f"""
CREATE TRIGGER IF NOT EXISTS {t}_no_update BEFORE UPDATE ON {t}
BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END;
CREATE TRIGGER IF NOT EXISTS {t}_no_delete BEFORE DELETE ON {t}
BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END;
"""
    for t in APPEND_ONLY_TABLES
)


def _encode(model: BaseModel) -> dict[str, Any]:
    row: dict[str, Any] = {}
    for key, value in model.model_dump(mode="json").items():
        if isinstance(value, (dict, list)):
            row[f"{key}_json" if key in _JSON_SUFFIX else key] = json.dumps(value, ensure_ascii=False)
        elif isinstance(value, bool):
            row[key] = int(value)
        else:
            row[key] = value
    return row


def _decode(cls: type[M], row: sqlite3.Row) -> M:
    data: dict[str, Any] = {}
    for key in cls.model_fields:
        if key in _JSON_SUFFIX:
            raw = row[f"{key}_json"]
            data[key] = json.loads(raw) if raw is not None else None
        else:
            value = row[key]
            if isinstance(value, str) and cls.model_fields[key].annotation in (list[str],):
                value = json.loads(value)
            data[key] = value
    return cls.model_validate({k: v for k, v in data.items() if v is not None})


class BlackboardStore:
    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path)
        self.conn = sqlite3.connect(self.db_path, isolation_level=None, timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout=30000")
        self.conn.execute("PRAGMA foreign_keys=ON")
        mode = self.conn.execute("PRAGMA journal_mode").fetchone()
        if not mode or str(mode[0]).lower() != "wal":
            self.conn.execute("PRAGMA journal_mode=WAL")

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "BlackboardStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def init_schema(self) -> None:
        self.conn.executescript(SCHEMA)

    @contextmanager
    def transaction(self, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        """Commit on success, roll back on error. Nested calls join the outer transaction."""
        if self.conn.in_transaction:
            yield self.conn
            return
        self.conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
        try:
            yield self.conn
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        self.conn.execute("COMMIT")

    # ------------------------------------------------------------ generic helpers

    def _write(self, table: str, models: list[BaseModel], conflict: tuple[str, ...] | None = None) -> None:
        if not models:
            return
        rows = [_encode(m) for m in models]
        cols = [c for c in rows[0] if not (c == "id" and rows[0][c] is None)]
        sql = f"INSERT INTO {table} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})"
        if conflict:
            updates = [c for c in cols if c not in conflict]
            sql += f" ON CONFLICT ({','.join(conflict)}) DO " + (
                "UPDATE SET " + ",".join(f"{c}=excluded.{c}" for c in updates) if updates else "NOTHING"
            )
        with self.transaction(immediate=True):
            self.conn.executemany(sql, [[r[c] for c in cols] for r in rows])

    def _select(self, cls: type[M], sql: str, params: tuple | list = ()) -> list[M]:
        return [_decode(cls, r) for r in self.conn.execute(sql, params).fetchall()]

    def _update(self, table: str, where: str, params: tuple, **fields: Any) -> None:
        fields = {k: v for k, v in fields.items() if v is not None}
        sets = ",".join(f"{k}=?" for k in fields)
        with self.transaction(immediate=True):
            cur = self.conn.execute(f"UPDATE {table} SET {sets} WHERE {where}", (*fields.values(), *params))
        if cur.rowcount == 0:
            raise KeyError(f"{table}: no row matches {where} {params}")

    # ------------------------------------------------------------ projects / runs

    def create_project(self, project: Project) -> None:
        self._write("projects", [project], ("id",))

    def create_run(self, run: AuditRun) -> None:
        self._write("runs", [run])

    def get_run(self, run_id: str) -> AuditRun:
        runs = self._select(AuditRun, "SELECT * FROM runs WHERE id=?", (run_id,))
        if not runs:
            raise KeyError(f"run not found: {run_id}")
        return runs[0]

    def update_run_status(self, run_id: str, status: str) -> None:
        self._update("runs", "id=?", (run_id,), status=str(status))

    def update_run_manifest(self, run_id: str, manifest_sha256: str, commit_oid: str | None = None) -> None:
        fields: dict[str, Any] = {"manifest_sha256": manifest_sha256}
        if commit_oid is not None:
            fields["commit_oid"] = commit_oid
        self._update("runs", "id=?", (run_id,), **fields)

    # ------------------------------------------------------------ snapshot & index

    def upsert_artifacts(self, artifacts: list[Artifact]) -> None:
        self._write("artifacts", artifacts, ("id",))

    def list_artifacts(self) -> list[Artifact]:
        return self._select(Artifact, "SELECT * FROM artifacts ORDER BY id")

    def upsert_files(self, files: list[SnapshotFile]) -> None:
        self._write("files", files, ("path",))

    def list_files(self) -> list[SnapshotFile]:
        return self._select(SnapshotFile, "SELECT * FROM files ORDER BY path")

    def insert_symbols(self, symbols: list[SymbolRecord]) -> None:
        self._write("symbols", symbols, ("id",))

    def get_symbol(self, symbol_id: str) -> SymbolRecord | None:
        found = self._select(SymbolRecord, "SELECT * FROM symbols WHERE id=?", (symbol_id,))
        return found[0] if found else None

    def list_symbols(self, kind: str | None = None) -> list[SymbolRecord]:
        if kind:
            return self._select(SymbolRecord, "SELECT * FROM symbols WHERE kind=? ORDER BY id", (kind,))
        return self._select(SymbolRecord, "SELECT * FROM symbols ORDER BY id")

    def insert_edges(self, edges: list[EdgeRecord]) -> None:
        self._write("edges", edges, ("src", "dst", "kind"))

    def list_edges(self, src: str | None = None, dst: str | None = None) -> list[EdgeRecord]:
        sql, params = "SELECT * FROM edges WHERE 1=1", []
        if src:
            sql, params = sql + " AND src=?", [*params, src]
        if dst:
            sql, params = sql + " AND dst=?", [*params, dst]
        return self._select(EdgeRecord, sql + " ORDER BY src, dst, kind", params)

    def upsert_targets(self, targets: list[TargetSymbol]) -> None:
        self._write("targets", targets, ("id",))

    def list_targets(self, target_kind: str | None = None) -> list[TargetSymbol]:
        if target_kind:
            return self._select(TargetSymbol, "SELECT * FROM targets WHERE target_kind=? ORDER BY id", (target_kind,))
        return self._select(TargetSymbol, "SELECT * FROM targets ORDER BY id")

    # ------------------------------------------------------------ conventions

    def upsert_convention(self, convention: Convention) -> None:
        self._write("conventions", [convention], ("key",))

    def list_conventions(self, status: str | None = None) -> list[Convention]:
        if status:
            return self._select(Convention, "SELECT * FROM conventions WHERE status=? ORDER BY key", (status,))
        return self._select(Convention, "SELECT * FROM conventions ORDER BY key")

    # ------------------------------------------------------------ units

    def upsert_unit(self, unit: AuditUnit) -> None:
        self._write("units", [unit], ("id",))

    def get_unit(self, unit_id: str) -> AuditUnit:
        found = self._select(AuditUnit, "SELECT * FROM units WHERE id=?", (unit_id,))
        if not found:
            raise KeyError(f"unit not found: {unit_id}")
        return found[0]

    def list_units(self, skill_id: str | None = None, status: str | None = None) -> list[AuditUnit]:
        sql, params = "SELECT * FROM units WHERE 1=1", []
        if skill_id:
            sql, params = sql + " AND skill_id=?", [*params, skill_id]
        if status:
            sql, params = sql + " AND status=?", [*params, str(status)]
        return self._select(AuditUnit, sql + " ORDER BY id", params)

    def update_unit_state(self, unit_id: str, status: str, conclusion: str | None = None, reason: str | None = None) -> None:
        self._update("units", "id=?", (unit_id,), status=str(status),
                     conclusion=str(conclusion) if conclusion else None, reason=reason)

    # ------------------------------------------------------------ summaries & shared facts

    def upsert_summary(self, summary: MethodSummary) -> None:
        self._write("summaries", [summary], ("id",))

    def list_summaries(self, symbol_id: str | None = None, skill_id: str | None = None,
                       status: str | None = None) -> list[MethodSummary]:
        sql, params = "SELECT * FROM summaries WHERE 1=1", []
        for col, val in (("symbol_id", symbol_id), ("skill_id", skill_id), ("status", status)):
            if val:
                sql, params = sql + f" AND {col}=?", [*params, val]
        return self._select(MethodSummary, sql + " ORDER BY id", params)

    def update_summary_status(self, summary_id: str, status: str) -> None:
        self._update("summaries", "id=?", (summary_id,), status=status)

    def add_summary_use(self, use: SummaryUse) -> None:
        # NULL-safe dedup (plain UNIQUE treats NULLs as distinct; see uq_summary_uses)
        with self.transaction():
            self.conn.execute(
                "INSERT OR IGNORE INTO summary_uses (summary_id, unit_id, hyp_id, step_id) VALUES (?,?,?,?)",
                (use.summary_id, use.unit_id, use.hyp_id, use.step_id),
            )

    def list_summary_uses(self, summary_id: str | None = None, unit_id: str | None = None) -> list[SummaryUse]:
        sql, params = "SELECT * FROM summary_uses WHERE 1=1", []
        if summary_id:
            sql, params = sql + " AND summary_id=?", [*params, summary_id]
        if unit_id:
            sql, params = sql + " AND unit_id=?", [*params, unit_id]
        return self._select(SummaryUse, sql + " ORDER BY rowid", params)

    def insert_shared_fact(self, fact: SharedFact) -> None:
        self._write("shared_facts", [fact])

    def list_shared_facts(self, skill_id: str | None = None) -> list[SharedFact]:
        if skill_id:
            return self._select(SharedFact, "SELECT * FROM shared_facts WHERE skill_id=? ORDER BY id", (skill_id,))
        return self._select(SharedFact, "SELECT * FROM shared_facts ORDER BY id")

    # ------------------------------------------------------------ tasks

    def enqueue_task(self, task: TaskRecord) -> bool:
        """Insert a task; returns False if a task with the same dedup_key already exists."""
        with self.transaction():
            before = self.conn.total_changes
            row = _encode(task)
            cols = list(row)
            self.conn.execute(
                f"INSERT INTO tasks ({','.join(cols)}) VALUES ({','.join('?' * len(cols))}) "
                "ON CONFLICT (dedup_key) DO NOTHING",
                [row[c] for c in cols],
            )
            return self.conn.total_changes > before

    def get_task(self, task_id: str) -> TaskRecord:
        found = self._select(TaskRecord, "SELECT * FROM tasks WHERE id=?", (task_id,))
        if not found:
            raise KeyError(f"task not found: {task_id}")
        return found[0]

    def list_tasks(self, status: str | None = None, type: str | None = None) -> list[TaskRecord]:
        sql, params = "SELECT * FROM tasks WHERE 1=1", []
        if status:
            sql, params = sql + " AND status=?", [*params, str(status)]
        if type:
            sql, params = sql + " AND type=?", [*params, str(type)]
        return self._select(TaskRecord, sql + " ORDER BY seq", params)

    def claim_next_task(self, types: list[str] | None = None) -> TaskRecord | None:
        """Atomically move the oldest pending task (optionally of given types) to `running`."""
        sql, params = "SELECT id FROM tasks WHERE status='pending'", []
        if types:
            sql += f" AND type IN ({','.join('?' * len(types))})"
            params = [str(t) for t in types]
        with self.transaction(immediate=True):
            row = self.conn.execute(sql + " ORDER BY seq LIMIT 1", params).fetchone()
            if row is None:
                return None
            self.conn.execute("UPDATE tasks SET status='running' WHERE id=?", (row["id"],))
            return self.get_task(row["id"])

    def update_task_status(self, task_id: str, status: str, attempts_left: int | None = None) -> None:
        self._update("tasks", "id=?", (task_id,), status=str(status), attempts_left=attempts_left)

    # ------------------------------------------------------------ append-only: attempts / tool calls

    def insert_attempt(self, attempt: AttemptRecord) -> None:
        self._write("attempts", [attempt])

    def list_attempts(self, task_id: str | None = None) -> list[AttemptRecord]:
        if task_id:
            return self._select(AttemptRecord, "SELECT * FROM attempts WHERE task_id=? ORDER BY no", (task_id,))
        return self._select(AttemptRecord, "SELECT * FROM attempts ORDER BY rowid")

    def insert_tool_call(self, call: ToolCallRecord) -> None:
        self._write("tool_calls", [call])

    def list_tool_calls(self, attempt_ref: str | None = None) -> list[ToolCallRecord]:
        if attempt_ref:
            return self._select(ToolCallRecord, "SELECT * FROM tool_calls WHERE attempt_ref=? ORDER BY rowid", (attempt_ref,))
        return self._select(ToolCallRecord, "SELECT * FROM tool_calls ORDER BY rowid")

    def insert_lead(self, lead: LeadRecord) -> None:
        self._write("leads", [lead])

    def list_leads(self) -> list[LeadRecord]:
        return self._select(LeadRecord, "SELECT * FROM leads ORDER BY id")

    # ------------------------------------------------------------ append-only: evidence

    def insert_evidence(self, evidence: EvidenceRecord) -> None:
        self._write("evidence", [evidence])

    def list_evidence(self, ids: list[str] | None = None) -> list[EvidenceRecord]:
        if ids is not None:
            if not ids:
                return []
            return self._select(EvidenceRecord, f"SELECT * FROM evidence WHERE id IN ({','.join('?' * len(ids))}) ORDER BY rowid", ids)
        return self._select(EvidenceRecord, "SELECT * FROM evidence ORDER BY rowid")

    # ------------------------------------------------------------ step answers

    def upsert_step_answer(self, answer: StepAnswerRecord) -> None:
        self._write("step_answers", [answer], ("unit_id", "step_id"))

    def list_step_answers(self, unit_id: str, include_revoked: bool = False) -> list[StepAnswerRecord]:
        sql = "SELECT * FROM step_answers WHERE unit_id=?" + ("" if include_revoked else " AND revoked=0")
        return self._select(StepAnswerRecord, sql + " ORDER BY rowid", (unit_id,))

    def revoke_step_answers(self, unit_id: str, step_ids: list[str] | None = None) -> int:
        sql, params = "UPDATE step_answers SET revoked=1 WHERE unit_id=? AND revoked=0", [unit_id]
        if step_ids:
            sql += f" AND step_id IN ({','.join('?' * len(step_ids))})"
            params += step_ids
        with self.transaction():
            return self.conn.execute(sql, params).rowcount

    # ------------------------------------------------------------ hypotheses

    def upsert_hypothesis(self, hyp: HypothesisRecord) -> None:
        self._write("hypotheses", [hyp], ("id",))

    def get_hypothesis(self, hyp_id: str) -> HypothesisRecord:
        found = self._select(HypothesisRecord, "SELECT * FROM hypotheses WHERE id=?", (hyp_id,))
        if not found:
            raise KeyError(f"hypothesis not found: {hyp_id}")
        return found[0]

    def list_hypotheses(self, unit_id: str | None = None, status: str | None = None) -> list[HypothesisRecord]:
        sql, params = "SELECT * FROM hypotheses WHERE 1=1", []
        if unit_id:
            sql, params = sql + " AND unit_id=?", [*params, unit_id]
        if status:
            sql, params = sql + " AND status=?", [*params, str(status)]
        return self._select(HypothesisRecord, sql + " ORDER BY score DESC, id", params)

    def update_hypothesis(self, hyp_id: str, status: str | None = None, score: float | None = None) -> None:
        self._update("hypotheses", "id=?", (hyp_id,), status=str(status) if status else None, score=score)

    def link_hyp_evidence(self, link: HypEvidenceLink) -> None:
        self._write("hyp_evidence", [link], ("hyp_id", "evidence_id"))

    def list_hyp_evidence(self, hyp_id: str) -> list[HypEvidenceLink]:
        return self._select(HypEvidenceLink, "SELECT * FROM hyp_evidence WHERE hyp_id=? ORDER BY rowid", (hyp_id,))

    # ------------------------------------------------------------ challenges / verifications / gaps

    def insert_challenge(self, challenge: ChallengeRecord) -> None:
        self._write("challenges", [challenge])

    def list_challenges(self, target_id: str | None = None) -> list[ChallengeRecord]:
        if target_id:
            return self._select(ChallengeRecord, "SELECT * FROM challenges WHERE target_id=? ORDER BY rowid", (target_id,))
        return self._select(ChallengeRecord, "SELECT * FROM challenges ORDER BY rowid")

    def insert_verification(self, verification: VerificationRecord) -> None:
        self._write("verifications", [verification])

    def list_verifications(self, hyp_id: str | None = None) -> list[VerificationRecord]:
        if hyp_id:
            return self._select(VerificationRecord, "SELECT * FROM verifications WHERE hyp_id=? ORDER BY rowid", (hyp_id,))
        return self._select(VerificationRecord, "SELECT * FROM verifications ORDER BY rowid")

    def insert_gap(self, gap: GapRecord) -> None:
        self._write("gaps", [gap], conflict=("id",))

    def _ensure_gap_resolutions_table(self) -> None:
        has = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='gap_resolutions'"
        ).fetchone()
        if has is None:
            with self.transaction(immediate=True):
                self.conn.execute(
                    "CREATE TABLE IF NOT EXISTS gap_resolutions ("
                    "gap_id TEXT PRIMARY KEY, resolved_by TEXT NOT NULL, reason TEXT NOT NULL, resolved_at TEXT NOT NULL)"
                )

    def resolve_gap(self, gap_id: str, *, resolved_by: str, reason: str, resolved_at: str) -> None:
        self._ensure_gap_resolutions_table()
        exists = self.conn.execute("SELECT 1 FROM gaps WHERE id=?", (gap_id,)).fetchone()
        if exists is None:
            raise KeyError(f"gap '{gap_id}' not found")
        with self.transaction(immediate=True):
            self.conn.execute(
                "INSERT INTO gap_resolutions (gap_id, resolved_by, reason, resolved_at) VALUES (?,?,?,?) "
                "ON CONFLICT (gap_id) DO UPDATE SET resolved_by=excluded.resolved_by, "
                "reason=excluded.reason, resolved_at=excluded.resolved_at",
                (gap_id, resolved_by, reason, resolved_at),
            )

    def resolved_gap_ids(self) -> set[str]:
        has = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='gap_resolutions'"
        ).fetchone()
        if has is None:
            return set()
        return {r[0] for r in self.conn.execute("SELECT gap_id FROM gap_resolutions").fetchall()}

    def list_gap_resolutions(self) -> dict[str, dict[str, str]]:
        has = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='gap_resolutions'"
        ).fetchone()
        if has is None:
            return {}
        return {
            r["gap_id"]: {
                "resolved_by": r["resolved_by"],
                "reason": r["reason"],
                "resolved_at": r["resolved_at"],
            }
            for r in self.conn.execute("SELECT gap_id, resolved_by, reason, resolved_at FROM gap_resolutions").fetchall()
        }

    def list_gaps(
        self, unit_id: str | None = None, hyp_id: str | None = None, *, include_resolved: bool = False,
    ) -> list[GapRecord]:
        sql, params = "SELECT * FROM gaps WHERE 1=1", []
        if unit_id:
            sql, params = sql + " AND unit_id=?", [*params, unit_id]
        if hyp_id:
            sql, params = sql + " AND hyp_id=?", [*params, hyp_id]
        gaps = self._select(GapRecord, sql + " ORDER BY rowid", params)
        if include_resolved:
            return gaps
        resolved = self.resolved_gap_ids()
        return [g for g in gaps if g.id not in resolved] if resolved else gaps

    # ------------------------------------------------------------ append-only: reviews

    def insert_review(self, review: ReviewRecord) -> int:
        with self.transaction():
            self._write("reviews", [review])
            return self.conn.execute("SELECT last_insert_rowid()").fetchone()[0]

    def list_reviews(self, hyp_id: str | None = None) -> list[ReviewRecord]:
        if hyp_id:
            return self._select(ReviewRecord, "SELECT * FROM reviews WHERE hyp_id=? ORDER BY id", (hyp_id,))
        return self._select(ReviewRecord, "SELECT * FROM reviews ORDER BY id")

    def current_revision(self, run_id: str | None = None) -> int:
        """Latest reviews.id (the run's review revision) or 0. One run.db holds one run."""
        return self.conn.execute("SELECT COALESCE(MAX(id), 0) FROM reviews").fetchone()[0]

    # ------------------------------------------------------------ findings

    def upsert_finding(self, finding: FindingRecord) -> None:
        self._write("findings", [finding], ("root_key",))

    def list_findings(self) -> list[FindingRecord]:
        return self._select(FindingRecord, "SELECT * FROM findings ORDER BY id")

    # ------------------------------------------------------------ usage stats

    def upsert_usage_stat(self, stat: UsageStat) -> None:
        self._write("usage_stats", [stat], ("skill_id", "task_type", "model"))

    def list_usage_stats(self) -> list[UsageStat]:
        return self._select(UsageStat, "SELECT * FROM usage_stats ORDER BY skill_id, task_type, model")

    # ------------------------------------------------------------ append-only: explore events

    def insert_explore_event(self, event: ExploreEvent) -> int:
        with self.transaction():
            self._write("explore_events", [event])
            return self.conn.execute("SELECT last_insert_rowid()").fetchone()[0]

    def list_explore_events(self, run_id: str, after_id: int = 0) -> list[ExploreEvent]:
        return self._select(ExploreEvent, "SELECT * FROM explore_events WHERE run_id=? AND id>? ORDER BY id",
                            (run_id, after_id))
