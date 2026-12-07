"""Build the index once per snapshot and query it through the blackboard."""

from collections import deque
from fnmatch import fnmatchcase
import json
from pathlib import Path
from typing import Any

from . import IndexedSymbol, IndexSummary, MapperStatement, SinkSite, _Index
from .config_dep_index import index_config_dependencies, index_java_controls
from .java_index import JavaIndex
from .mybatis_index import index_mybatis
from .yasa_enrichment import YasaEnrichmentReport, enrich_unresolved_edges_from_yasa
from ..models import EdgeRecord, SymbolRecord, TargetSymbol, java_symbol_id
from ..store import BlackboardStore


_INHERITANCE = {"implements", "extends"}
_GRAPH = {"call", "dispatch", "mapper", "reads_table", "writes_table", "include"}


def build_index(
    store: BlackboardStore,
    run_id: str,
    src_root: Path,
    *,
    extra_rules: Any = None,
    run_dir: Path | None = None,
    include_decompiled: bool = True,
    enrich_yasa: bool = True,
) -> IndexSummary:
    """Index the immutable source snapshot and any materialized in-scope `decompiled/` files."""
    store.get_run(run_id)
    root = src_root.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(root)
    src_paths = sorted(path for path in root.rglob("*") if not path.is_symlink() and path.is_file())
    rel_paths: dict[Path, str] = {p: p.relative_to(root).as_posix() for p in src_paths}
    all_paths: list[Path] = list(src_paths)

    eff_run_dir = (
        Path(run_dir).resolve()
        if run_dir is not None
        else (
            store.db_path.parent.resolve()
            if getattr(store, "db_path", None) and str(store.db_path) != ":memory:"
            else (root.parent if root.name == "src" else None)
        )
    )
    if include_decompiled and eff_run_dir is not None:
        decompiled_root = (eff_run_dir / "decompiled").resolve()
        if decompiled_root.is_dir():
            for rec in store.list_files():
                if not rec.in_scope or rec.origin != "decompiled":
                    continue
                norm = rec.path.replace("\\", "/").lstrip("./")
                if not norm.startswith("decompiled/"):
                    continue
                try:
                    cand = (eff_run_dir / norm).resolve()
                except OSError:
                    continue
                if cand.is_relative_to(decompiled_root) and not cand.is_symlink() and cand.is_file():
                    if cand not in rel_paths:
                        rel_paths[cand] = norm
                        all_paths.append(cand)

    all_paths.sort(key=lambda p: rel_paths[p])
    java_paths = [path for path in all_paths if path.suffix == ".java"]
    index = _Index()
    java = JavaIndex(index, root, java_paths, extra_rules=extra_rules, rel_paths=rel_paths)
    mappers = index_mybatis(
        index, java, root, [path for path in all_paths if path.suffix == ".xml"], rel_paths=rel_paths,
    )
    settings = index_config_dependencies(index, root, all_paths, rel_paths=rel_paths)
    index_java_controls(index, java, extra_rules=extra_rules)
    java.write_calls()

    with store.transaction(immediate=True) as connection:
        # Keep parser-specific metadata alongside the frozen blackboard schema.
        connection.execute("""
            CREATE TABLE IF NOT EXISTS index_details (
                id TEXT PRIMARY KEY, detail_json TEXT NOT NULL
            )
        """)
        existing = {target.id: target for target in store.list_targets()}
        for target in index.targets.values():
            if target.id in existing:
                prev = existing[target.id]
                target.enabled = prev.enabled
                if prev.source in {"user", "recon_audit"} and target.source == "index":
                    target.source = prev.source
        store.insert_symbols(list(index.symbols.values()))
        store.insert_edges(list(index.edges.values()))
        store.upsert_targets(list(index.targets.values()))
        connection.executemany(
            "INSERT INTO index_details (id, detail_json) VALUES (?, ?) "
            "ON CONFLICT (id) DO UPDATE SET detail_json=excluded.detail_json",
            ((key, json.dumps(value, ensure_ascii=False, sort_keys=True)) for key, value in index.details.items()),
        )
    added_yasa_edges = 0
    if enrich_yasa and eff_run_dir is not None:
        enrichment = enrich_unresolved_edges_from_yasa(store, run_id, eff_run_dir)
        added_yasa_edges = enrichment.added_edges
    return IndexSummary(
        run_id=run_id, files=len(set(java_paths) | mappers | settings),
        symbols=len(index.symbols), edges=len(index.edges) + added_yasa_edges, targets=len(index.targets),
        unresolved_edges=sum(not edge.resolved for edge in index.edges.values()),
    )


def _details(store: BlackboardStore, records: list[SymbolRecord] | list[TargetSymbol]) -> dict[str, dict[str, Any]]:
    if not records or store.conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='index_details'"
    ).fetchone() is None:
        return {}
    details = {}
    for offset in range(0, len(records), 500):
        ids = [record.id for record in records[offset:offset + 500]]
        placeholders = ",".join("?" for _ in ids)
        rows = store.conn.execute(f"SELECT id, detail_json FROM index_details WHERE id IN ({placeholders})", ids)
        details.update((row["id"], json.loads(row["detail_json"])) for row in rows)
    return details


def _enrich(store: BlackboardStore, symbols: list[SymbolRecord]) -> list[IndexedSymbol]:
    details = _details(store, symbols)
    results = []
    for symbol in symbols:
        fields = details.get(symbol.id, {}).copy()
        annotations = fields.pop("annotations", [])
        results.append(IndexedSymbol(**symbol.model_dump(), annotations=annotations, details=fields))
    return results


def _symbol_matches(symbol_id: str, name: str) -> bool:
    if symbol_id == name:
        return True
    if ":" in name:
        prefix, name = name.split(":", 1)
        if not symbol_id.startswith(f"{prefix}:"):
            return False
    identifier = symbol_id.split(":", 1)[-1]
    if identifier == name:
        return True
    if "#" in identifier:
        owner, _, signature = identifier.partition("#")
        simple_method = signature.split("(", 1)[0]
        return any(candidate == name for kind in (owner, owner.rsplit(".", 1)[-1]) for candidate in (
            f"{kind}#{signature}", f"{kind}#{simple_method}",
        ))
    return identifier.endswith(f".{name}")


def _symbol_ids(store: BlackboardStore, name: str) -> list[str]:
    if store.get_symbol(name) or (name.startswith("java:") and "(" in name):
        return [name]
    return [record.id for record in store.list_symbols() if _symbol_matches(record.id, name)] or [name]


def q_symbol(store: BlackboardStore, symbol: str) -> IndexedSymbol | None:
    """Return one symbol by canonical ID or an unambiguous name."""
    ids = _symbol_ids(store, symbol)
    record = store.get_symbol(ids[0]) if len(ids) == 1 else None
    return _enrich(store, [record])[0] if record else None


def _neighbors(store: BlackboardStore, symbol: str, depth: int, *, reverse: bool) -> list[EdgeRecord]:
    queue = deque((name, 0) for name in _symbol_ids(store, symbol))
    visited = set()
    results = {}
    while queue:
        current, level = queue.popleft()
        if current in visited or level >= depth:
            continue
        visited.add(current)
        edges = store.list_edges(dst=current) if reverse else store.list_edges(src=current)
        for edge in edges:
            if edge.kind not in _GRAPH:
                continue
            results[edge.src, edge.dst, edge.kind] = edge
            queue.append((edge.src if reverse else edge.dst, level + 1))
    return list(results.values())


def q_callers(store: BlackboardStore, symbol: str, depth: int = 1) -> list[EdgeRecord]:
    """Return incoming invocation and data links, including unresolved ones."""
    return _neighbors(store, symbol, depth, reverse=True)


def q_callees(store: BlackboardStore, symbol: str, depth: int = 1) -> list[EdgeRecord]:
    """Return outgoing invocation and data links, including unresolved ones."""
    return _neighbors(store, symbol, depth, reverse=False)


def q_impls(store: BlackboardStore, symbol: str) -> list[IndexedSymbol]:
    """Find indexed subtypes or matching method declarations in those types."""
    declarations = {}
    for symbol_id in _symbol_ids(store, symbol):
        owner, _, signature = symbol_id.partition("#")
        queue = deque([owner])
        seen = {owner}
        while queue:
            for edge in store.list_edges(dst=queue.popleft()):
                if edge.kind not in _INHERITANCE or edge.src in seen:
                    continue
                seen.add(edge.src)
                queue.append(edge.src)
                candidate = f"{edge.src}#{signature}" if signature else edge.src
                record = store.get_symbol(candidate)
                if record:
                    declarations[candidate] = record
    return _enrich(store, [declarations[key] for key in sorted(declarations)])


def q_entries(store: BlackboardStore, kind: str | None = None) -> list[TargetSymbol]:
    return [entry for entry in store.list_targets("entry") if kind is None or entry.protocol_or_category == kind]


def q_sinks(store: BlackboardStore, category: str | None = None) -> list[SinkSite]:
    targets = [sink for sink in store.list_targets("sink") if category is None or sink.protocol_or_category == category]
    details = _details(store, targets)
    return [SinkSite(**sink.model_dump(), **details.get(sink.id, {})) for sink in targets]


def q_mapper(store: BlackboardStore, symbol: str | None = None) -> list[MapperStatement]:
    """Query SQL by statement ID, mapper name, or Java method symbol."""
    symbols = store.list_symbols("sql")
    if symbol is not None:
        java_ids = {java_symbol_id(symbol)} if "#" in symbol and not symbol.startswith("java:") else set()
        if "#" in symbol:
            java_ids.update(_symbol_ids(store, symbol))
        mapped = {edge.dst for name in java_ids for edge in store.list_edges(src=name) if edge.kind == "mapper"}
        symbols = [
            record for record in symbols
            if record.id in mapped or _symbol_matches(record.id, symbol)
            or _symbol_matches(record.id.rsplit(".", 1)[0], symbol)
        ]
    details = _details(store, symbols)
    return [MapperStatement(**record.model_dump(), **details[record.id]) for record in symbols if record.id in details]


def q_filters(store: BlackboardStore, category: str | None = None) -> list[TargetSymbol]:
    return [control for control in store.list_targets("config") if category is None or control.protocol_or_category == category]


def q_deps(store: BlackboardStore, pattern: str | None = None) -> list[IndexedSymbol]:
    return _enrich(store, [
        record for record in store.list_symbols("dep")
        if pattern is None or pattern in record.signature or fnmatchcase(record.signature, pattern)
    ])


def q_config(store: BlackboardStore, key: str | None = None) -> list[IndexedSymbol]:
    return _enrich(store, [
        record for record in store.list_symbols("config")
        if key is None or key in {record.id, record.signature} or fnmatchcase(record.signature, key)
    ])
