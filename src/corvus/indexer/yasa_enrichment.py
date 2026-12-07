"""Additive-only YASA call-graph enrichment for unresolved Corvus edges (Y08 / ADR-007).

Reads call relationships from `<run_dir>/.yasa/workspace/.yasa/yasamcp/.codegraph/codegraph.db`
(read-only SQLite) and optionally queries `YasaMcpAdapter` (`yasa.call_graph`) for hotspot callers
that still have `resolved=0` call edges in the blackboard `edges` table.

Hard ADR-007 invariant:
- Strictly additive (`INSERT OR IGNORE` only): ONLY adds new resolved edges that expand call-graph
  closure reachability.
- NEVER deletes existing edges and NEVER mutates an existing `resolved=0` edge to `resolved=1`,
  ensuring YASA can never cause false pruning when its graph is partial or empty.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import json
import logging
from pathlib import Path
import sqlite3
from typing import TYPE_CHECKING, Any

from ..config import CorvusConfig, load_config, resolve_yasa
from ..models import EdgeRecord, SymbolRecord
from ..store import BlackboardStore

if TYPE_CHECKING:
    from ..tools.yasa_mcp import YasaMcpAdapter

logger = logging.getLogger(__name__)

_CALL_EDGE_KINDS = frozenset({"call", "dispatch"})
_CODEGRAPH_CALL_KINDS = ("calls", "call", "dispatch", "dispatches", "invokes")
_CODEGRAPH_REL = Path(".yasa") / "yasamcp" / ".codegraph" / "codegraph.db"


@dataclass(frozen=True)
class YasaEnrichmentReport:
    run_id: str
    cache_ready: bool
    source: str
    unresolved_edges_scanned: int = 0
    unresolved_callers: int = 0
    matched_callers: int = 0
    added_edges: int = 0
    skipped_existing: int = 0
    mcp_queries: int = 0
    added_edge_keys: tuple[tuple[str, str, str], ...] = ()
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class _YasaNodeRef:
    qualified_name: str
    name: str
    file_path: str | None = None
    line: int | None = None


@dataclass(frozen=True)
class _YasaCallLink:
    src: _YasaNodeRef
    dst: _YasaNodeRef
    kind: str = "calls"


def _normalize_path_candidates(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    norm = raw.replace("\\", "/").strip()
    if not norm:
        return ()
    while norm.startswith("./"):
        norm = norm[2:]
    if norm.startswith("decompiled/"):
        return (norm,)
    # `yasa.call_graph` (MCP) already strips workspace `src/`, whereas `codegraph.db` stores `src/<rel>`.
    if norm.startswith("src/"):
        return (norm, norm[4:])
    return (norm,)


def _split_java_symbol(symbol_id: str) -> tuple[str, str, int | None]:
    """Return `(owner_fqcn, method_name, arity_or_None)` for a Corvus Java method or MyBatis SQL symbol."""
    if symbol_id.startswith("mybatis:"):
        body = symbol_id[len("mybatis:"):]
        owner, _, method = body.rpartition(".")
        return owner, method, None
    body = symbol_id.removeprefix("java:")
    if "#" not in body:
        return body, "", None
    owner, _, rest = body.partition("#")
    if "(" in rest and rest.endswith(")"):
        method, _, params_raw = rest.partition("(")
        params_str = params_raw[:-1].strip()
        if not params_str:
            arity: int | None = 0
        elif "..." in params_str:
            arity = None
        else:
            arity = _count_params(params_str)
        return owner, method, arity
    return owner, rest, None


def _count_params(params_str: str) -> int:
    depth = 0
    count = 1
    for ch in params_str:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            count += 1
    return count


def _parse_yasa_owner_method(ref: _YasaNodeRef) -> tuple[tuple[str, ...], str]:
    """Extract candidate `(owner_fqcns, simple_method_name)` from a YASA qualified name or function_fqn."""
    qname = (ref.qualified_name or "").strip()
    simple = (ref.name or "").strip()

    if "#" in qname:
        owner_raw, _, rest = qname.partition("#")
        method = rest.split("(", 1)[0].strip() or simple
        owner_clean = owner_raw.removeprefix("java:").replace("::", ".").strip(".")
        return _owner_variants(owner_clean), method

    if "::" in qname:
        parts = [p for p in qname.split("::") if p]
        if len(parts) >= 2:
            method = parts[-1].split("(", 1)[0].strip() or simple
            owner_parts = parts[:-1]
            owner_dot = ".".join(owner_parts)
            variants = list(_owner_variants(owner_dot))
            if len(owner_parts) >= 2:
                # Inner class form: pkg::Outer::Inner::m -> pkg.Outer$Inner
                dollar = f"{owner_parts[0]}." + "$".join(owner_parts[1:]) if "." in owner_parts[0] else "$".join(owner_parts)
                if dollar not in variants:
                    variants.append(dollar)
            return tuple(variants), method

    if "." in qname:
        owner_raw, _, tail = qname.rpartition(".")
        method = tail.split("(", 1)[0].strip() or simple
        return _owner_variants(owner_raw), method

    return (), simple or qname


def _owner_variants(owner: str) -> tuple[str, ...]:
    clean = owner.strip(".")
    if not clean:
        return ()
    out = [clean]
    if "$" in clean:
        out.append(clean.replace("$", "."))
    return tuple(out)


class _SymbolResolver:
    """Resolve YASA node references onto canonical Corvus `SymbolRecord.id`s without inventing symbols."""

    def __init__(self, symbols: list[SymbolRecord]):
        self.by_id: dict[str, SymbolRecord] = {s.id: s for s in symbols}
        self._known_paths: set[str] = set()
        self._by_path_line: dict[tuple[str, int], list[SymbolRecord]] = defaultdict(list)
        self._by_path_method: dict[tuple[str, str], list[SymbolRecord]] = defaultdict(list)
        self._by_owner_method: dict[tuple[str, str], list[SymbolRecord]] = defaultdict(list)
        self._meta: dict[str, tuple[str, str, int | None]] = {}

        for sym in symbols:
            if sym.kind not in ("method", "sql"):
                continue
            owner, method, arity = _split_java_symbol(sym.id)
            self._meta[sym.id] = (owner, method, arity)
            if sym.path:
                norm_path = sym.path.replace("\\", "/").lstrip("./")
                self._known_paths.add(norm_path)
                if sym.start_line is not None:
                    self._by_path_line[(norm_path, int(sym.start_line))].append(sym)
                if method:
                    self._by_path_method[(norm_path, method)].append(sym)
            if owner and method:
                self._by_owner_method[(owner, method)].append(sym)
                if "$" in owner:
                    self._by_owner_method[(owner.replace("$", "."), method)].append(sym)

    def _resolve_path(self, raw: str | None) -> str | None:
        candidates = _normalize_path_candidates(raw)
        for cand in candidates:
            if cand in self._known_paths:
                return cand
        return candidates[-1] if candidates else None

    def method_meta(self, symbol_id: str) -> tuple[str, str, int | None]:
        return self._meta.get(symbol_id) or _split_java_symbol(symbol_id)

    def resolve(self, ref: _YasaNodeRef) -> list[str]:
        owners, method = _parse_yasa_owner_method(ref)
        method_candidates = [method] if method else []
        if method and owners:
            simple_owner = owners[0].rsplit(".", 1)[-1].rsplit("$", 1)[-1]
            if method == simple_owner and "<init>" not in method_candidates:
                method_candidates.append("<init>")

        norm_path = self._resolve_path(ref.file_path)

        # 1) Highest precision: exact (file_path, start_line) match filtered by method name.
        if norm_path and ref.line is not None:
            exact = self._by_path_line.get((norm_path, int(ref.line)), ())
            if exact:
                named = [s.id for s in exact if self.method_meta(s.id)[1] in method_candidates]
                if named:
                    return list(dict.fromkeys(named))
                if len(exact) == 1:
                    return [exact[0].id]

            # Containing span in same file with matching method name.
            in_span: list[str] = []
            for mname in method_candidates:
                for sym in self._by_path_method.get((norm_path, mname), ()):
                    if sym.start_line is not None and sym.end_line is not None:
                        if sym.start_line <= ref.line <= sym.end_line:
                            in_span.append(sym.id)
            if in_span:
                return list(dict.fromkeys(in_span))

        # 2) Canonical (owner_fqcn, method_name) lookup, narrowed by path when available.
        matched: list[SymbolRecord] = []
        for owner in owners:
            for mname in method_candidates:
                matched.extend(self._by_owner_method.get((owner, mname), ()))
        if matched:
            if norm_path:
                same_path = [
                    s.id for s in matched
                    if s.path and s.path.replace("\\", "/").lstrip("./") == norm_path
                ]
                if same_path:
                    return list(dict.fromkeys(same_path))
            return list(dict.fromkeys(s.id for s in matched))

        # 3) Fallback: unique method name within the exact file_path.
        if norm_path:
            by_file: list[str] = []
            for mname in method_candidates:
                by_file.extend(s.id for s in self._by_path_method.get((norm_path, mname), ()))
            if by_file:
                return list(dict.fromkeys(by_file))

        return []


def _yasa_mode_disabled(run_dir: Path | None, config: CorvusConfig | None) -> bool:
    cfg = config
    if cfg is None and run_dir is not None:
        cfg_path = run_dir / "corvus.yaml"
        if cfg_path.is_file():
            try:
                cfg = load_config(cfg_path)
            except Exception:
                cfg = None
    try:
        return resolve_yasa(cfg).mode == "off"
    except ValueError:
        return False


def _codegraph_db_path(run_dir: Path) -> Path:
    return run_dir.resolve() / ".yasa" / "workspace" / _CODEGRAPH_REL


def _read_codegraph_calls(db_path: Path) -> list[_YasaCallLink]:
    """Read call edges from YASA's `.codegraph/codegraph.db` strictly in read-only mode."""
    uri = f"file:{db_path.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if not {"nodes", "edges"} <= tables:
            return []
        placeholders = ",".join("?" for _ in _CODEGRAPH_CALL_KINDS)
        rows = conn.execute(
            f"""
            SELECT s.qualified_name, s.name, s.file_path, s.start_line,
                   t.qualified_name, t.name, t.file_path, t.start_line,
                   e.kind
            FROM edges e
            JOIN nodes s ON s.id = e.source
            JOIN nodes t ON t.id = e.target
            WHERE e.kind IN ({placeholders})
            """,
            _CODEGRAPH_CALL_KINDS,
        ).fetchall()
        links: list[_YasaCallLink] = []
        for s_qname, s_name, s_file, s_line, t_qname, t_name, t_file, t_line, kind in rows:
            links.append(_YasaCallLink(
                src=_YasaNodeRef(
                    qualified_name=str(s_qname or ""),
                    name=str(s_name or ""),
                    file_path=str(s_file) if s_file else None,
                    line=int(s_line) if s_line is not None else None,
                ),
                dst=_YasaNodeRef(
                    qualified_name=str(t_qname or ""),
                    name=str(t_name or ""),
                    file_path=str(t_file) if t_file else None,
                    line=int(t_line) if t_line is not None else None,
                ),
                kind=str(kind or "calls"),
            ))
        return links
    finally:
        conn.close()


def _parse_mcp_call_graph_links(payload: Any) -> list[_YasaCallLink]:
    """Parse outgoing `(caller -> callee)` links from `yasa.call_graph` JSON output."""
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except json.JSONDecodeError:
            return []
    if not isinstance(payload, dict):
        return []
    entries = payload.get("results")
    if not isinstance(entries, list):
        entries = [payload] if "caller" in payload or "callees" in payload else []

    links: list[_YasaCallLink] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        caller_raw = entry.get("caller")
        if not isinstance(caller_raw, dict):
            continue
        caller_fqn = str(caller_raw.get("function_fqn") or caller_raw.get("qualified_name") or caller_raw.get("name") or "")
        caller_name = str(caller_raw.get("name") or caller_fqn.rsplit(".", 1)[-1].rsplit("::", 1)[-1])
        caller_loc = caller_raw.get("location") if isinstance(caller_raw.get("location"), dict) else {}
        caller_ref = _YasaNodeRef(
            qualified_name=caller_fqn,
            name=caller_name,
            file_path=str(caller_raw.get("file_path") or caller_loc.get("file_path") or "") or None,
            line=int(caller_raw["line"]) if isinstance(caller_raw.get("line"), int) else (
                int(caller_loc["start_line"]) if isinstance(caller_loc.get("start_line"), int) else None
            ),
        )
        callees = entry.get("callees")
        if not isinstance(callees, list):
            continue
        for callee_raw in callees:
            if not isinstance(callee_raw, dict):
                continue
            callee_fqn = str(
                callee_raw.get("function_fqn") or callee_raw.get("qualified_name") or callee_raw.get("name") or ""
            )
            callee_name = str(callee_raw.get("name") or callee_fqn.rsplit(".", 1)[-1].rsplit("::", 1)[-1])
            loc = callee_raw.get("location") if isinstance(callee_raw.get("location"), dict) else {}
            callee_file = str(callee_raw.get("file_path") or loc.get("file_path") or "") or None
            callee_line = (
                int(callee_raw["line"]) if isinstance(callee_raw.get("line"), int)
                else (int(loc["start_line"]) if isinstance(loc.get("start_line"), int) else None)
            )
            links.append(_YasaCallLink(
                src=caller_ref,
                dst=_YasaNodeRef(
                    qualified_name=callee_fqn,
                    name=callee_name,
                    file_path=callee_file,
                    line=callee_line,
                ),
                kind="calls",
            ))
    return links


def _matches_unresolved_edge(
    unresolved_edges: list[EdgeRecord],
    dst_id: str,
    dst_method: str,
    dst_arity: int | None,
    symbols_by_id: dict[str, SymbolRecord],
) -> tuple[bool, str]:
    """Return `(matched, edge_kind)` if `dst_id` can resolve one of the caller's `resolved=0` call edges."""
    if not dst_method:
        return False, "call"
    for edge in unresolved_edges:
        edge_owner, edge_method, edge_arity = _split_java_symbol(edge.dst)
        if edge_method != dst_method:
            continue
        if edge_arity is not None and dst_arity is not None and edge_arity != dst_arity:
            continue
        if dst_id.startswith("mybatis:"):
            return True, "mapper"
        if edge.kind == "dispatch":
            return True, "dispatch"
        # Use `dispatch` only when resolving a declared base/interface owner to a different concrete class.
        dst_owner = _split_java_symbol(dst_id)[0]
        if edge_owner and dst_owner and edge_owner != dst_owner and f"java:{edge_owner}" in symbols_by_id:
            return True, "dispatch"
        return True, "call"
    return False, "call"


def enrich_unresolved_edges_from_yasa(
    store: BlackboardStore,
    run_id: str,
    run_dir: Path,
    *,
    config: CorvusConfig | None = None,
    adapter: YasaMcpAdapter | None = None,
    codegraph_db: Path | None = None,
    max_mcp_queries: int = 40,
) -> YasaEnrichmentReport:
    """Incrementally add resolved call edges from YASA for `resolved=0` Corvus edges (ADR-007 additive-only).

    Never deletes existing edges and never flips existing `resolved=0` rows to `resolved=1`.
    """
    store.get_run(run_id)
    eff_run_dir = Path(run_dir).resolve()

    if _yasa_mode_disabled(eff_run_dir, config):
        return YasaEnrichmentReport(run_id=run_id, cache_ready=False, source="none")

    from ..tools.protocol import RunContext
    from ..tools.yasa_mcp import yasa_cache_ready

    ready = yasa_cache_ready(eff_run_dir)
    db_path = Path(codegraph_db).resolve() if codegraph_db is not None else _codegraph_db_path(eff_run_dir)
    if codegraph_db is None and not ready:
        return YasaEnrichmentReport(run_id=run_id, cache_ready=False, source="none")

    all_edges = store.list_edges()
    existing_keys = {(e.src, e.dst, e.kind) for e in all_edges}
    unresolved_by_src: dict[str, list[EdgeRecord]] = defaultdict(list)
    for edge in all_edges:
        if not edge.resolved and edge.kind in _CALL_EDGE_KINDS:
            unresolved_by_src[edge.src].append(edge)

    unresolved_count = sum(len(v) for v in unresolved_by_src.values())
    if not unresolved_by_src:
        return YasaEnrichmentReport(
            run_id=run_id,
            cache_ready=ready or db_path.is_file(),
            source="none",
            unresolved_edges_scanned=0,
            unresolved_callers=0,
        )

    resolver = _SymbolResolver(store.list_symbols())
    links: list[_YasaCallLink] = []
    sources_used: list[str] = []
    warnings: list[str] = []

    # Primary source: read-only local SQLite `.codegraph/codegraph.db`
    if db_path.is_file() and not db_path.is_symlink():
        try:
            cg_links = _read_codegraph_calls(db_path)
            links.extend(cg_links)
            sources_used.append("codegraph_db")
        except (sqlite3.Error, OSError) as exc:
            msg = f"failed reading YASA codegraph.db ({db_path}): {exc}"
            logger.warning(msg)
            warnings.append(msg)

    # Map codegraph links to Corvus symbols first so MCP fallback only queries still-unmatched callers.
    candidates_by_src: dict[str, list[tuple[str, str]]] = defaultdict(list)

    def _ingest_links(batch: list[_YasaCallLink]) -> None:
        for link in batch:
            src_ids = resolver.resolve(link.src)
            if not src_ids:
                continue
            relevant_srcs = [sid for sid in src_ids if sid in unresolved_by_src]
            if not relevant_srcs:
                continue
            dst_ids = resolver.resolve(link.dst)
            if not dst_ids:
                continue
            for src_id in relevant_srcs:
                unres_list = unresolved_by_src[src_id]
                for dst_id in dst_ids:
                    if dst_id == src_id:
                        continue
                    _, dst_method, dst_arity = resolver.method_meta(dst_id)
                    ok, kind = _matches_unresolved_edge(unres_list, dst_id, dst_method, dst_arity, resolver.by_id)
                    if ok:
                        if link.kind in ("dispatch", "dispatches") and kind == "call":
                            kind = "dispatch"
                        candidates_by_src[src_id].append((dst_id, kind))

    _ingest_links(links)

    # Optional MCP fallback via `YasaMcpAdapter` for callers with unresolved edges not yet matched by codegraph.db.
    mcp_queries = 0
    if adapter is not None and max_mcp_queries > 0 and adapter.doctor().available and ready:
        remaining_callers = [
            src_id for src_id in sorted(unresolved_by_src, key=lambda s: (-len(unresolved_by_src[s]), s))
            if not candidates_by_src.get(src_id)
        ]
        run_ctx = RunContext(store, run_id, eff_run_dir / "src", eff_run_dir)
        mcp_links: list[_YasaCallLink] = []
        for src_id in remaining_callers[:max_mcp_queries]:
            _, method_name, _ = resolver.method_meta(src_id)
            if not method_name or method_name == "<init>":
                continue
            mcp_queries += 1
            try:
                out = adapter.call(run_ctx, "yasa.call_graph", {"target": method_name, "depth": 1})
                mcp_links.extend(_parse_mcp_call_graph_links(out.text))
            except Exception as exc:
                msg = f"YASA MCP call_graph enrichment failed for {src_id}: {exc}"
                logger.warning(msg)
                warnings.append(msg)
        if mcp_queries:
            sources_used.append("mcp")
            _ingest_links(mcp_links)

    to_insert: list[tuple[str, str, str]] = []
    skipped_existing = 0
    seen_new: set[tuple[str, str, str]] = set()
    matched_callers: set[str] = set()

    for src_id, pairs in candidates_by_src.items():
        for dst_id, kind in pairs:
            key = (src_id, dst_id, kind)
            if key in existing_keys:
                skipped_existing += 1
                matched_callers.add(src_id)
                continue
            if key in seen_new:
                continue
            seen_new.add(key)
            to_insert.append(key)
            matched_callers.add(src_id)

    if to_insert:
        # ADR-007 SQL guardrail: strictly INSERT OR IGNORE (never DELETE, never UPDATE existing edges).
        with store.transaction(immediate=True) as conn:
            conn.executemany(
                "INSERT OR IGNORE INTO edges (src, dst, kind, resolved) VALUES (?, ?, ?, 1)",
                to_insert,
            )

    return YasaEnrichmentReport(
        run_id=run_id,
        cache_ready=ready or db_path.is_file(),
        source="+".join(sources_used) if sources_used else "none",
        unresolved_edges_scanned=unresolved_count,
        unresolved_callers=len(unresolved_by_src),
        matched_callers=len(matched_callers),
        added_edges=len(to_insert),
        skipped_existing=skipped_existing,
        mcp_queries=mcp_queries,
        added_edge_keys=tuple(sorted(to_insert)),
        warnings=tuple(warnings),
    )
