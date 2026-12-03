"""Deterministic queries and UTF-8 source reads within a frozen snapshot."""

from fnmatch import fnmatchcase
from itertools import islice
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .. import __version__
from ..indexer import query
from .protocol import OperationSpec, PrepareResult, RunContext, ToolHealth, ToolOutput


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class _Symbol(_Args):
    symbol: str = Field(min_length=1)


class _Neighbors(_Symbol):
    depth: int = Field(default=1, ge=0)


class _Kind(_Args):
    kind: str | None = None


class _Category(_Args):
    category: str | None = None


class _Mapper(_Args):
    symbol: str | None = None


class _Dependency(_Args):
    pattern: str | None = None


class _Config(_Args):
    key: str | None = None


class _ReadLines(_Args):
    path: str = Field(min_length=1)
    start_line: int = Field(default=1, ge=1)
    end_line: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def ordered_range(self):
        if self.end_line is not None and self.end_line < self.start_line:
            raise ValueError("end_line must be at least start_line")
        return self


class _Grep(_Args):
    pattern: str = Field(min_length=1)
    path: str = Field(default=".", min_length=1)
    glob: str | None = None


_INDEX_OPERATIONS = (
    (OperationSpec("q.symbol", "Read an indexed symbol by identifier.", _Symbol), query.q_symbol),
    (OperationSpec("q.callers", "Read incoming edges for an indexed symbol.", _Neighbors), query.q_callers),
    (OperationSpec("q.callees", "Read outgoing edges for an indexed symbol.", _Neighbors), query.q_callees),
    (OperationSpec("q.impls", "List the indexed implementations of a Java symbol.", _Symbol), query.q_impls),
    (OperationSpec("q.entries", "List indexed source entry points.", _Kind), query.q_entries),
    (OperationSpec("q.sinks", "List indexed sink call sites.", _Category), query.q_sinks),
    (OperationSpec("q.mapper", "Read indexed MyBatis SQL statements.", _Mapper), query.q_mapper),
    (OperationSpec("q.filters", "List indexed security filters and controls.", _Category), query.q_filters),
    (OperationSpec("q.deps", "List build dependencies in the snapshot.", _Dependency), query.q_deps),
    (OperationSpec("q.config", "List indexed application configuration.", _Config), query.q_config),
)
_QUERY = {spec.name: handler for spec, handler in _INDEX_OPERATIONS}
_OPERATIONS = (
    *(spec for spec, _ in _INDEX_OPERATIONS),
    OperationSpec("fs.read_lines", "Read a 1-based inclusive line range from a snapshot file.", _ReadLines),
    OperationSpec("fs.grep", "Find literal text in snapshot files, optionally filtered by a path glob.", _Grep),
)


def resolve_snapshot_path(src_root: Path, path: str) -> Path:
    relative = Path(path)
    if relative.is_absolute() or ".." in relative.parts:
        raise PermissionError("path is outside the source snapshot")
    root = src_root.resolve()
    try:
        candidate = (root / relative).resolve()
    except RuntimeError as error:
        raise PermissionError("path could not be resolved within the source snapshot") from error
    if not candidate.is_relative_to(root):
        raise PermissionError("path is outside the source snapshot")
    return candidate


def resolve_readable_path(run: RunContext, path: str) -> tuple[str, Path]:
    """Resolve a path in `src_root` or a registered in-scope `decompiled/...` artifact file."""
    norm = path.strip().replace("\\", "/").lstrip("./")
    if norm.startswith("decompiled/"):
        from ..validator import resolve_evidence_file

        files_index = {f.path.replace("\\", "/").lstrip("./"): f for f in run.store.list_files()}
        if norm in files_index and files_index[norm].origin == "decompiled":
            return resolve_evidence_file(
                run.src_root,
                path,
                run_dir=run.run_dir,
                files_index=files_index,
                require_registered_decompiled=True,
            )
    target = resolve_snapshot_path(run.src_root, path)
    return target.relative_to(run.src_root.resolve()).as_posix(), target


def _read_lines(run: RunContext, path: str, start_line: int, end_line: int | None) -> dict[str, Any]:
    rel, target = resolve_readable_path(run, path)
    if not target.is_file():
        raise FileNotFoundError("expected a regular snapshot file")
    with target.open(encoding="utf-8") as source:
        lines = [
            {"line": number, "text": text.rstrip("\n")}
            for number, text in enumerate(islice(source, start_line - 1, end_line), start_line)
        ]
    return {"path": rel, "lines": lines}


def _grep(run: RunContext, pattern: str, path: str, glob: str | None) -> list[dict[str, Any]]:
    norm_path = path.strip().replace("\\", "/").lstrip("./")
    search_targets: list[tuple[str, Path]] = []

    def _registered_decompiled(prefix: str = "") -> list[tuple[str, Path]]:
        run_root = run.run_dir.resolve()
        decompiled_root = (run_root / "decompiled").resolve()
        if not decompiled_root.is_dir():
            return []
        out: list[tuple[str, Path]] = []
        norm_prefix = prefix.rstrip("/")
        for rec in sorted(run.store.list_files(), key=lambda f: f.path):
            if not rec.in_scope or rec.origin != "decompiled":
                continue
            rpath = rec.path.replace("\\", "/").lstrip("./")
            if not rpath.startswith("decompiled/"):
                continue
            if norm_prefix and rpath != norm_prefix and not rpath.startswith(f"{norm_prefix}/"):
                continue
            try:
                cand = (run_root / rpath).resolve()
            except OSError:
                continue
            if cand.is_relative_to(decompiled_root) and not cand.is_symlink() and cand.is_file():
                out.append((rpath, cand))
        return out

    if norm_path in ("", "."):
        src_root = run.src_root.resolve()
        for file in sorted(src_root.rglob("*")):
            if file.is_symlink() or not file.is_file():
                continue
            search_targets.append((file.relative_to(src_root).as_posix(), file))
        search_targets.extend(_registered_decompiled())
    elif norm_path == "decompiled" or norm_path.startswith("decompiled/"):
        search_targets = _registered_decompiled(norm_path)
        if not search_targets:
            # Fall back to single-file resolution for proper error semantics
            rel, target = resolve_readable_path(run, path)
            if not target.exists():
                raise FileNotFoundError("snapshot search path does not exist")
            search_targets = [(rel, target)]
    else:
        rel, target = resolve_readable_path(run, path)
        if not target.exists():
            raise FileNotFoundError("snapshot search path does not exist")
        base_root = run.run_dir.resolve() if rel.startswith("decompiled/") else run.src_root.resolve()
        files = sorted(target.rglob("*")) if target.is_dir() else [target]
        for file in files:
            # The snapshot builder omits symlinks. Skip links encountered in recursive searches.
            if file.is_symlink() or not file.is_file():
                continue
            search_targets.append((file.relative_to(base_root).as_posix(), file))

    matches = []
    for relative, file in search_targets:
        if glob is not None and not fnmatchcase(relative, glob):
            continue
        try:
            lines = file.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            continue
        matches.extend(
            {"path": relative, "line": number, "text": text}
            for number, text in enumerate(lines, 1) if pattern in text
        )
    return matches


class BuiltinIndexAdapter:
    name = "index"
    version = __version__

    def doctor(self) -> ToolHealth:
        return ToolHealth(available=True, detail="Built-in source index and snapshot reader")

    def prepare(self, run: RunContext) -> PrepareResult:
        result = query.build_index(run.store, run.run_id, run.src_root, run_dir=run.run_dir)
        return PrepareResult(files=result.files, detail=f"{result.symbols} symbols, {result.edges} edges")

    def operations(self) -> list[OperationSpec]:
        return list(_OPERATIONS)

    def call(self, run: RunContext, op: str, args: dict[str, Any]) -> ToolOutput:
        if op == "fs.read_lines":
            return ToolOutput.from_json(_read_lines(run, **args))
        if op == "fs.grep":
            return ToolOutput.from_json(_grep(run, **args))

        if run.store.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='index_details'"
        ).fetchone() is None:
            raise ValueError("source index has not been prepared")
        result = _QUERY[op](run.store, **args)
        if isinstance(result, list):
            result = [record.model_dump(mode="json") for record in result]
        elif result is not None:
            result = result.model_dump(mode="json")
        return ToolOutput.from_json(result)
