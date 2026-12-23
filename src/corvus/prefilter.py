"""Three-mode deterministic prefilter (entry / sink / config) per docs/analysis.md §2.

Principle (ADR-007): never drop a unit unless proven unreachable with a closed call graph
or proven compile-time constant sink arguments. Anything uncertain stays retained.
"""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timezone
from fnmatch import fnmatchcase
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from .discovery import DiscoveryRules, load_discovery_rules, upsert_target_with_details
from .indexer import MapperStatement, SinkSite
from .indexer.query import q_config, q_deps, q_entries, q_filters, q_mapper, q_sinks
from .models import (
    AuditUnit,
    EdgeRecord,
    ExploreEvent,
    SkillSpec,
    SymbolRecord,
    TargetSymbol,
    UnitMode,
    UnitStatus,
)
from .snapshot import path_matches
from .store import BlackboardStore

_GRAPH_EDGES = frozenset({"call", "dispatch", "mapper", "reads_table", "writes_table", "include"})
_CALL_EDGES = frozenset({"call", "dispatch", "mapper", "include"})

# Calls that imply reflection or dynamic proxy dispatch must ALWAYS keep the closure open.
_DYNAMIC_DISPATCH_MARKERS = (
    "java.lang.reflect.",
    "java.lang.invoke.",
    "java.lang.Class#forName",
    "java.lang.Class#newInstance",
    "java.lang.Class#getMethod",
    "java.lang.Class#getDeclaredMethod",
    "java.lang.ClassLoader#",
    "java.util.ServiceLoader#",
    "ReflectionUtils#",
    "BeanUtils#",
    "AopProxy",
    "MethodInterceptor",
)

# Standard JDK packages that cannot conceal a business DAO / MyBatis query.
_BENIGN_JDK_PREFIXES = (
    "java:java.lang.",
    "java:java.util.",
    "java:java.io.",
    "java:java.nio.",
    "java:java.math.",
    "java:java.time.",
    "java:java.text.",
    "java:java.security.",
    "java:java.net.URI",
    "java:java.net.URLEncoder",
    "java:java.net.URLDecoder",
)

# Simple JDK class names that appear in un-typed chained calls (e.g. Base64.getDecoder()#decode).
_BENIGN_JDK_SIMPLE_ROOTS = frozenset({
    "Arrays", "Base64", "BigDecimal", "BigInteger", "Boolean", "Byte", "Character",
    "Collections", "Collectors", "Double", "Duration", "Files", "Float", "Instant",
    "Integer", "LocalDate", "LocalDateTime", "Long", "Math", "Matcher", "ObjectInputFilter",
    "Objects", "Optional", "Paths", "Pattern", "Short", "StandardCharsets", "Stream",
    "String", "StringBuilder", "StringBuffer", "System", "Thread", "UUID",
})

_PROCESS_BUILDER_SETUP = frozenset({
    "java.lang.ProcessBuilder#<init>",
    "java.lang.ProcessBuilder#command",
})
_PROCESS_BUILDER_START = "java.lang.ProcessBuilder#start"

_CUSTOM_TARGET_SOURCES = frozenset({"recon_rule", "recon_audit", "recon", "user"})
_PRESERVED_UNIT_STATUSES = frozenset({
    UnitStatus.complete,
    UnitStatus.partial,
    UnitStatus.in_progress,
    UnitStatus.inherited,
    UnitStatus.failed,
    UnitStatus.skipped_budget,
})


# ---------------------------------------------------------------- helpers

def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unit_id(skill_id: str, *parts: str) -> str:
    payload = "|".join([skill_id, *parts]).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:12]
    return f"U-{skill_id}-{digest}"


def _next_event_seq(store: BlackboardStore, run_id: str) -> int:
    events = store.list_explore_events(run_id)
    return (events[-1].seq + 1) if events else 1


def _load_target_details(store: BlackboardStore) -> dict[str, dict[str, Any]]:
    """Return `{target_id: detail_dict}` from `index_details` when available."""
    has_table = store.conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='index_details'"
    ).fetchone()
    if has_table is None:
        return {}
    rows = store.conn.execute(
        "SELECT t.id, d.detail_json FROM targets t JOIN index_details d ON t.id = d.id"
    ).fetchall()
    return {row["id"]: json.loads(row["detail_json"]) for row in rows}


def _load_field_types(store: BlackboardStore) -> dict[tuple[str, str], str]:
    """Return {(owner_fqcn, field_name): resolved_type} from T03 index_details when available."""
    has_table = store.conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='index_details'"
    ).fetchone()
    if has_table is None:
        return {}
    rows = store.conn.execute(
        "SELECT s.id, d.detail_json FROM symbols s JOIN index_details d ON s.id = d.id WHERE s.kind = 'field'"
    ).fetchall()
    field_types: dict[tuple[str, str], str] = {}
    for row in rows:
        sid = row["id"].removeprefix("java:")
        owner, _, field_name = sid.rpartition(".")
        if owner and field_name:
            detail = json.loads(row["detail_json"])
            if isinstance(detail.get("type"), str):
                field_types[(owner, field_name)] = detail["type"]
    return field_types


def _is_dynamic_dispatch(symbol_id: str) -> bool:
    return any(marker in symbol_id for marker in _DYNAMIC_DISPATCH_MARKERS)


def _is_benign_jdk_call(
    edge: EdgeRecord,
    symbols_by_id: dict[str, SymbolRecord],
    field_types: dict[tuple[str, str], str],
) -> bool:
    """Return True iff an unresolved call targets a benign JDK stdlib utility (not reflection/project code)."""
    dst = edge.dst
    if _is_dynamic_dispatch(dst):
        return False
    # Any symbol declared in the snapshot (e.g. an unimplemented project interface) is NOT benign.
    sym = symbols_by_id.get(dst)
    if sym is not None and sym.path:
        return False
    if dst.startswith(_BENIGN_JDK_PREFIXES):
        return True
    # Check chained expressions rooted at a JDK class or a JDK-typed field of the caller's class.
    owner_expr = dst.removeprefix("java:").partition("#")[0]
    root_ident = re.split(r"[.(\[]", owner_expr, maxsplit=1)[0]
    if root_ident in _BENIGN_JDK_SIMPLE_ROOTS:
        return True
    caller_owner = edge.src.removeprefix("java:").partition("#")[0]
    if caller_owner and root_ident:
        ftype = field_types.get((caller_owner, root_ident), "")
        if ftype and f"java:{ftype}".startswith(_BENIGN_JDK_PREFIXES) and not _is_dynamic_dispatch(ftype):
            return True
    return False


def _strip_java_sig(symbol_id: str) -> str:
    s = symbol_id.removeprefix("java:")
    return s.split("(", 1)[0] if "#" in s else s


def _sink_matches_patterns(site: SinkSite, patterns: list[str]) -> bool:
    if not patterns:
        return True
    stripped = _strip_java_sig(site.symbol_id)
    candidates = (site.path_or_pattern, stripped, site.symbol_id, site.protocol_or_category)
    for pat in patterns:
        clean = pat.removeprefix("java:")
        for cand in candidates:
            if not cand:
                continue
            if cand == pat or cand == clean or fnmatchcase(cand, pat) or fnmatchcase(cand, clean):
                return True
    return False


def _collect_dep_files(
    symbol_ids: set[str],
    symbols_by_id: dict[str, SymbolRecord],
    extra_paths: list[str] | None = None,
) -> list[str]:
    paths: set[str] = set(extra_paths or ())
    for sid in symbol_ids:
        sym = symbols_by_id.get(sid)
        if sym is not None and sym.path:
            paths.add(sym.path)
    return sorted(paths)


def _conventions_map(store: BlackboardStore) -> dict[str, str]:
    """Return non-rejected conventions keyed by key, preferring confirmed over proposed."""
    result: dict[str, str] = {}
    for conv in store.list_conventions():
        if conv.status == "rejected":
            continue
        if conv.key not in result or conv.status == "confirmed":
            result[conv.key] = conv.value
    return result


def _parse_list_value(raw: str) -> list[str]:
    raw = raw.strip()
    if not raw:
        return []
    if raw.startswith("["):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except json.JSONDecodeError:
            pass
    return [part.strip() for part in re.split(r"[,;\s]+", raw) if part.strip()]


# ---------------------------------------------------------------- forward / backward graph helpers

def _build_adj(edges: list[EdgeRecord], allowed_kinds: frozenset[str]) -> tuple[dict[str, list[EdgeRecord]], dict[str, list[EdgeRecord]]]:
    fwd: dict[str, list[EdgeRecord]] = defaultdict(list)
    bwd: dict[str, list[EdgeRecord]] = defaultdict(list)
    for edge in edges:
        if edge.kind in allowed_kinds:
            fwd[edge.src].append(edge)
            bwd[edge.dst].append(edge)
    return fwd, bwd


def _forward_closure(
    start: str,
    fwd: dict[str, list[EdgeRecord]],
    max_depth: int,
) -> tuple[set[str], list[EdgeRecord], dict[str, list[str]]]:
    """Bounded forward BFS returning (visited_symbols, traversed_edges, shortest_path_to_symbol)."""
    visited: set[str] = {start}
    paths: dict[str, list[str]] = {start: [start]}
    traversed: list[EdgeRecord] = []
    queue: deque[tuple[str, int]] = deque([(start, 0)])
    while queue:
        cur, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for edge in fwd.get(cur, ()):
            traversed.append(edge)
            if edge.dst not in visited:
                visited.add(edge.dst)
                paths[edge.dst] = [*paths[cur], edge.dst]
                queue.append((edge.dst, depth + 1))
    return visited, traversed, paths


def _backward_slice(
    start: str,
    bwd: dict[str, list[EdgeRecord]],
    max_depth: int,
    *,
    stop_at: set[str] | frozenset[str] | None = None,
) -> tuple[set[str], dict[str, list[str]]]:
    """Bounded backward BFS returning (visited_symbols, shortest_forward_chain_from_symbol_to_start).

    When `stop_at` is provided, matching nodes are recorded as reachable but not expanded further
    upstream, so entry-to-entry delegation (e.g. Servlet `doGet -> doPost`) collapses to the closer
    entry without dropping independent non-delegated paths.
    """
    visited: set[str] = {start}
    chains: dict[str, list[str]] = {start: [start]}
    queue: deque[tuple[str, int]] = deque([(start, 0)])
    while queue:
        cur, depth = queue.popleft()
        if depth >= max_depth:
            continue
        if stop_at and cur in stop_at:
            continue
        for edge in bwd.get(cur, ()):
            if edge.src not in visited:
                visited.add(edge.src)
                chains[edge.src] = [edge.src, *chains[cur]]
                queue.append((edge.src, depth + 1))
    return visited, chains


ClosureGraph = tuple[
    dict[str, list[EdgeRecord]],
    dict[str, list[EdgeRecord]],
    dict[str, TargetSymbol],
]


def build_closure_graph(
    store: BlackboardStore,
    *,
    edges: list[EdgeRecord] | None = None,
    targets_by_id: dict[str, TargetSymbol] | None = None,
) -> ClosureGraph:
    """Precompute call-graph adjacency lists and target lookup once for batch closure queries."""
    edge_list = store.list_edges() if edges is None else edges
    fwd, bwd = _build_adj(edge_list, _GRAPH_EDGES)
    targets = {t.id: t for t in store.list_targets()} if targets_by_id is None else targets_by_id
    return fwd, bwd, targets


def unit_closure_symbols(
    store: BlackboardStore,
    unit: AuditUnit,
    closure_depth: int = 12,
    *,
    graph: ClosureGraph | None = None,
) -> set[str]:
    """Return all symbols belonging to a unit's call closure / slice."""
    if unit.unit_mode == UnitMode.sink:
        chain = unit.prefilter.get("chain")
        if isinstance(chain, list) and chain:
            result = {s for s in chain if isinstance(s, str)}
            sink_caller = unit.prefilter.get("sink_caller")
            if isinstance(sink_caller, str):
                result.add(sink_caller)
            return result

    fwd, bwd, targets = build_closure_graph(store) if graph is None else graph
    target = targets.get(unit.target_id)
    if target is None:
        return set()

    if unit.unit_mode == UnitMode.entry:
        visited, _, _ = _forward_closure(target.symbol_id, fwd, closure_depth)
        return visited

    if unit.unit_mode == UnitMode.sink:
        visited, _ = _backward_slice(target.symbol_id, bwd, closure_depth)
        return visited

    return {target.symbol_id}


# ---------------------------------------------------------------- mode A: entry (forward)

def _resolve_entry_target_sinks(
    store: BlackboardStore,
    skill: SkillSpec,
    conventions: dict[str, str],
    target_details: dict[str, dict[str, Any]] | None = None,
) -> set[str]:
    """Determine target sink symbol IDs for a forward (`unit_mode == 'entry'`) skill."""
    extra = skill.prefilter.model_extra or {}
    sink_type = str(extra.get("sink", "")).strip()
    sink_filter = str(extra.get("sink_filter", "")).strip()
    details = target_details or {}
    target_sinks: set[str] = set()

    for site in q_sinks(store):
        if not site.enabled or site.source == "fallback":
            continue
        bound_skill = site.skill_id or details.get(site.id, {}).get("skill_id")
        if site.source in _CUSTOM_TARGET_SOURCES and bound_skill == skill.id:
            target_sinks.add(site.symbol_id)
            if site.caller_symbol:
                target_sinks.add(site.caller_symbol)
        elif skill.prefilter.sink_patterns and _sink_matches_patterns(site, skill.prefilter.sink_patterns):
            target_sinks.add(site.symbol_id)
            if site.caller_symbol:
                target_sinks.add(site.caller_symbol)

    if sink_type == "mybatis_statement" or not target_sinks:
        mappers: list[MapperStatement] = q_mapper(store)
        if mappers:
            # Resolve multi-tenant tables if convention is available
            multi_tenant_tables: set[str] = set()
            if "tenant.tables" in conventions:
                multi_tenant_tables.update(t.lower() for t in _parse_list_value(conventions["tenant.tables"]))

            col_var = re.search(r"\$([A-Za-z0-9_.-]+)", sink_filter)
            col_key = col_var.group(1) if col_var else "tenant.column"
            col_name = conventions.get(col_key, "").strip().lower()
            if col_name:
                for stmt in mappers:
                    cols = {c.lower() for c in stmt.where_columns}
                    if col_name in cols or re.search(rf"\b{re.escape(col_name)}\b", stmt.sql, re.IGNORECASE):
                        multi_tenant_tables.update(t.lower() for t in stmt.tables)

            if multi_tenant_tables:
                for stmt in mappers:
                    if any(t.lower() in multi_tenant_tables for t in stmt.tables):
                        target_sinks.add(stmt.id)
            else:
                # Conservative fallback: unable to determine scoped tables -> all mapper SQL are sinks.
                target_sinks.update(stmt.id for stmt in mappers)

    return target_sinks


def _prefilter_entry_skill(
    store: BlackboardStore,
    skill: SkillSpec,
    closure_depth: int,
    symbols_by_id: dict[str, SymbolRecord],
    fwd: dict[str, list[EdgeRecord]],
    field_types: dict[tuple[str, str], str],
    conventions: dict[str, str],
    target_details: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[AuditUnit], list[dict[str, Any]]]:
    extra = skill.prefilter.model_extra or {}
    depth = int(extra.get("closure_depth", closure_depth))
    entry_kinds = set(extra.get("entry_kinds", []))
    details = target_details or {}
    entries: list[TargetSymbol] = []
    for e in q_entries(store):
        if not e.enabled:
            continue
        bound_skill = details.get(e.id, {}).get("skill_id")
        if bound_skill:
            if bound_skill == skill.id:
                entries.append(e)
            continue
        if not entry_kinds or e.protocol_or_category in entry_kinds:
            entries.append(e)

    units: list[AuditUnit] = []
    events_spec: list[dict[str, Any]] = []

    if skill.prefilter.mode == "entry_exposure":
        # Auth / access-control skills audit every matching externally exposed entry point directly,
        # attaching global security/filter/config files so the agent can verify auth enforcement.
        extra_paths: list[str] = []
        for ctrl in q_filters(store):
            sym = symbols_by_id.get(ctrl.symbol_id)
            if sym and sym.path:
                extra_paths.append(sym.path)
        if skill.prefilter.config_patterns:
            for sym in (*q_deps(store), *q_config(store)):
                if sym.path and path_matches(sym.path, skill.prefilter.config_patterns):
                    extra_paths.append(sym.path)
        for entry in entries:
            visited, _, _ = _forward_closure(entry.symbol_id, fwd, min(depth, 4))
            dep_files = _collect_dep_files(visited, symbols_by_id, extra_paths)
            uid = _unit_id(skill.id, entry.id)
            pf_meta: dict[str, Any] = {
                "verdict": "reach",
                "entry_symbol": entry.symbol_id,
                "entry_kind": entry.protocol_or_category,
                "route": entry.path_or_pattern,
                "sinks": [],
                "chain": [entry.symbol_id],
                "unresolved_edges": [],
                "priority": 2,
            }
            if entry.source != "index":
                pf_meta["discovery_source"] = entry.source
            unit = AuditUnit(
                id=uid,
                unit_mode=UnitMode.entry,
                target_id=entry.id,
                skill_id=skill.id,
                applicable=True,
                prefilter=pf_meta,
                status=UnitStatus.pending,
                reason=f"prefilter retained (entry_exposure): {entry.protocol_or_category} endpoint {entry.path_or_pattern or entry.symbol_id}",
                dep_files=dep_files,
            )
            events_spec.append({
                "event_type": "node_born",
                "state": "exploring",
                "badge": "入口暴露",
                "src_symbol": entry.symbol_id,
                "dst_symbol": None,
                "detail": {"unit_id": uid, "verdict": "reach", "entry_kind": entry.protocol_or_category, "detail": unit.reason},
            })
            units.append(unit)
        return units, events_spec

    target_sinks = _resolve_entry_target_sinks(store, skill, conventions, target_details=details)

    for entry in entries:
        visited, traversed, paths = _forward_closure(entry.symbol_id, fwd, depth)
        hit_sinks = sorted(visited & target_sinks)
        open_edges = sorted({
            e.dst for e in traversed
            if (not e.resolved and not _is_benign_jdk_call(e, symbols_by_id, field_types))
            or _is_dynamic_dispatch(e.dst)
        })
        dep_files = _collect_dep_files(visited, symbols_by_id)
        uid = _unit_id(skill.id, entry.id)
        source_meta = {"discovery_source": entry.source} if entry.source != "index" else {}
        explicit_for_skill = details.get(entry.id, {}).get("skill_id") == skill.id

        if hit_sinks:
            first_sink = hit_sinks[0]
            chain = paths.get(first_sink, [entry.symbol_id, first_sink])
            unit = AuditUnit(
                id=uid,
                unit_mode=UnitMode.entry,
                target_id=entry.id,
                skill_id=skill.id,
                applicable=True,
                prefilter={
                    "verdict": "reach",
                    "entry_symbol": entry.symbol_id,
                    "sinks": hit_sinks,
                    "chain": chain,
                    "unresolved_edges": open_edges,
                    "priority": 2,
                    **source_meta,
                },
                status=UnitStatus.pending,
                reason=f"prefilter retained (reach): reaches {len(hit_sinks)} target sink(s) ({', '.join(hit_sinks[:3])})",
                dep_files=dep_files,
            )
            events_spec.append({
                "event_type": "node_born",
                "state": "exploring",
                "badge": "预筛保留",
                "src_symbol": entry.symbol_id,
                "dst_symbol": chain[1] if len(chain) > 1 else first_sink,
                "detail": {"unit_id": uid, "verdict": "reach", "sinks": hit_sinks, "detail": unit.reason},
            })
        elif open_edges or explicit_for_skill:
            first_open = open_edges[0] if open_edges else entry.symbol_id
            chain = paths.get(first_open, [entry.symbol_id, first_open]) if open_edges else [entry.symbol_id]
            unit = AuditUnit(
                id=uid,
                unit_mode=UnitMode.entry,
                target_id=entry.id,
                skill_id=skill.id,
                applicable=True,
                prefilter={
                    "verdict": "no_reach_open" if open_edges else "reach",
                    "entry_symbol": entry.symbol_id,
                    "sinks": [],
                    "chain": chain,
                    "unresolved_edges": open_edges,
                    "priority": 1 if open_edges else 2,
                    **source_meta,
                },
                status=UnitStatus.pending,
                reason=(
                    f"prefilter retained (no_reach_open): {len(open_edges)} unresolved/dynamic edge(s) ({open_edges[0]})"
                    if open_edges else
                    f"prefilter retained ({entry.source}): explicit entry target {entry.symbol_id}"
                ),
                dep_files=dep_files,
            )
            events_spec.append({
                "event_type": "node_born",
                "state": "exploring",
                "badge": "未闭合保留" if open_edges else "显式入口",
                "src_symbol": entry.symbol_id,
                "dst_symbol": first_open if open_edges else None,
                "detail": {"unit_id": uid, "verdict": unit.prefilter["verdict"], "unresolved_edges": open_edges, "detail": unit.reason},
            })
        else:
            unit = AuditUnit(
                id=uid,
                unit_mode=UnitMode.entry,
                target_id=entry.id,
                skill_id=skill.id,
                applicable=False,
                prefilter={
                    "verdict": "no_reach_closed",
                    "entry_symbol": entry.symbol_id,
                    "sinks": [],
                    "chain": [entry.symbol_id],
                    "unresolved_edges": [],
                    "priority": 0,
                    **source_meta,
                },
                status=UnitStatus.not_applicable,
                reason="prefilter excluded (no_reach_closed): closed call graph reaches no target sink",
                dep_files=dep_files,
            )
            events_spec.append({
                "event_type": "pruned",
                "state": "pruned",
                "badge": "预筛排除",
                "src_symbol": entry.symbol_id,
                "dst_symbol": None,
                "detail": {"unit_id": uid, "verdict": "no_reach_closed", "detail": unit.reason},
            })

        units.append(unit)

    return units, events_spec


# ---------------------------------------------------------------- mode B: sink (backward)

def _collapse_process_builder_sites(sites: list[SinkSite]) -> list[SinkSite]:
    """Avoid double-counting ProcessBuilder#<init>/#command when the same caller also calls #start."""
    callers_with_start = {
        site.caller_symbol
        for site in sites
        if site.origin_id is None and site.path_or_pattern == _PROCESS_BUILDER_START
    }
    collapsed: list[SinkSite] = []
    for site in sites:
        if site.path_or_pattern in _PROCESS_BUILDER_SETUP and site.caller_symbol in callers_with_start:
            continue
        collapsed.append(site)
    return collapsed


def _strip_java_comments_line(line: str, in_block_comment: bool) -> tuple[str, bool]:
    """Strip Java `//` and `/* ... */` comments on a single line while preserving string literals."""
    out: list[str] = []
    i = 0
    n = len(line)
    in_str = False
    in_char = False
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if in_char:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_char = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "'":
            in_char = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out), in_block_comment


def _fallback_scan_sink_skill(
    store: BlackboardStore,
    skill: SkillSpec,
    symbols_by_id: dict[str, SymbolRecord],
    bwd: dict[str, list[EdgeRecord]],
    enabled_entries: set[str],
    covered_methods: set[str],
    extra_config_paths: list[str],
    slice_depth: int,
    *,
    src_root: Path | None = None,
    discovery_rules: DiscoveryRules | None = None,
    max_fallback_units: int = 50,
) -> tuple[list[AuditUnit], list[dict[str, Any]]]:
    """Lightweight regex fallback scan for sink skills, deduplicated against AST-covered methods."""
    if src_root is None or not src_root.is_dir() or max_fallback_units <= 0:
        return [], []

    raw_patterns = list(skill.prefilter.fallback_patterns)
    if discovery_rules is not None:
        raw_patterns.extend(discovery_rules.fallback_keywords.get(skill.id, []))

    compiled: list[tuple[str, re.Pattern[str]]] = []
    seen_pats: set[str] = set()
    for pat in raw_patterns:
        pat_str = pat.strip()
        if not pat_str or pat_str in seen_pats:
            continue
        try:
            compiled.append((pat_str, re.compile(pat_str)))
            seen_pats.add(pat_str)
        except re.error:
            continue
    if not compiled:
        return [], []

    methods_by_path: dict[str, list[SymbolRecord]] = defaultdict(list)
    for sym in symbols_by_id.values():
        if sym.kind != "method" or not sym.path or sym.start_line is None or sym.end_line is None:
            continue
        # Exclude synthetic default constructors spanning the entire class body.
        if sym.id.endswith("#<init>"):
            cls_sym = symbols_by_id.get(sym.id.removesuffix("#<init>"))
            if cls_sym is not None and cls_sym.start_line == sym.start_line and cls_sym.end_line == sym.end_line:
                continue
        methods_by_path[sym.path].append(sym)

    in_scope_files = [
        f.path for f in store.list_files()
        if f.in_scope and f.path.endswith(".java")
    ]
    if not in_scope_files:
        in_scope_files = sorted(methods_by_path)

    hits_by_method: dict[str, list[tuple[int, str, str]]] = defaultdict(list)
    for rel_path in sorted(in_scope_files):
        methods = methods_by_path.get(rel_path)
        if not methods:
            continue
        if rel_path.startswith("decompiled/"):
            run_dir_cand = store.db_path.parent if getattr(store, "db_path", None) else src_root.parent
            full_path = run_dir_cand / rel_path
        else:
            full_path = src_root / rel_path
        if not full_path.is_file():
            continue
        try:
            content = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        in_block_comment = False
        for lineno, raw_line in enumerate(content.splitlines(), 1):
            code_line, in_block_comment = _strip_java_comments_line(raw_line, in_block_comment)
            stripped = code_line.strip()
            if not stripped or stripped.startswith(("import ", "package ")):
                continue
            line_matched_pats = [pat_str for pat_str, rx in compiled if rx.search(code_line)]
            if not line_matched_pats:
                continue
            enclosing = [m for m in methods if m.start_line <= lineno <= m.end_line]
            if not enclosing:
                continue
            method = min(enclosing, key=lambda m: (m.end_line - m.start_line, m.id))
            if method.id in covered_methods:
                continue
            for pat_str in line_matched_pats:
                hits_by_method[method.id].append((lineno, pat_str, stripped[:160]))

    units: list[AuditUnit] = []
    events_spec: list[dict[str, Any]] = []
    for method_id in sorted(hits_by_method)[:max_fallback_units]:
        method = symbols_by_id[method_id]
        matches = hits_by_method[method_id]
        matched_lines = sorted({ln for ln, _, _ in matches})
        matched_pats = list(dict.fromkeys(pat for _, pat, _ in matches))

        tid = f"sink:{method_id}@fallback:{skill.id}"
        target = TargetSymbol(
            id=tid,
            symbol_id=method_id,
            target_kind=UnitMode.sink,
            protocol_or_category=f"fallback:{skill.id}",
            path_or_pattern="; ".join(matched_pats[:3]),
            source="fallback",
            enabled=True,
        )
        upsert_target_with_details(store, target, {
            "skill_id": skill.id,
            "caller_symbol": method_id,
            "path": method.path,
            "line": matched_lines[0],
            "end_line": matched_lines[-1],
            "all_args_constant": False,
            "fallback_patterns": matched_pats,
            "matched_lines": matched_lines,
        })

        visited, chains = _backward_slice(method_id, bwd, slice_depth, stop_at=enabled_entries)
        reachable_entries = sorted(visited & enabled_entries)
        if reachable_entries:
            entry_sym = reachable_entries[0]
            chain = list(chains[entry_sym])
            dep_syms = set(chain) | set(reachable_entries)
        else:
            entry_sym = method_id
            chain = [method_id]
            dep_syms = {method_id}
        dep_files = _collect_dep_files(dep_syms, symbols_by_id, extra_config_paths)
        if method.path and method.path not in dep_files:
            dep_files = sorted([*dep_files, method.path])

        uid = _unit_id(skill.id, "fallback", method_id)
        pf_meta: dict[str, Any] = {
            "verdict": "fallback_match",
            "discovery_source": "fallback",
            "entry_symbol": entry_sym,
            "sink_symbol": method_id,
            "sink_caller": method_id,
            "sink_pattern": matched_pats[0],
            "fallback_patterns": matched_pats,
            "matched_lines": matched_lines,
            "all_args_constant": False,
            "chain": chain,
            "sinks": [method_id],
            "priority": 1,
        }
        if reachable_entries:
            pf_meta["entries"] = reachable_entries

        unit = AuditUnit(
            id=uid,
            unit_mode=UnitMode.sink,
            target_id=tid,
            skill_id=skill.id,
            applicable=True,
            prefilter=pf_meta,
            status=UnitStatus.pending,
            reason=(
                f"prefilter retained (fallback_match): matched {len(matched_pats)} fallback pattern(s) "
                f"at line(s) {','.join(str(ln) for ln in matched_lines[:5])}"
            ),
            dep_files=dep_files,
        )
        units.append(unit)
        events_spec.append({
            "event_type": "node_born",
            "state": "exploring",
            "badge": "关键词兜底",
            "src_symbol": entry_sym,
            "dst_symbol": method_id,
            "detail": {
                "unit_id": uid,
                "verdict": "fallback_match",
                "patterns": matched_pats,
                "lines": matched_lines,
                "detail": unit.reason,
            },
        })

    return units, events_spec


def _prefilter_sink_skill(
    store: BlackboardStore,
    skill: SkillSpec,
    closure_depth: int,
    symbols_by_id: dict[str, SymbolRecord],
    bwd: dict[str, list[EdgeRecord]],
    target_details: dict[str, dict[str, Any]] | None = None,
    *,
    src_root: Path | None = None,
    discovery_rules: DiscoveryRules | None = None,
    max_fallback_units: int = 50,
) -> tuple[list[AuditUnit], list[dict[str, Any]]]:
    extra = skill.prefilter.model_extra or {}
    slice_depth = int(extra.get("slice_depth", closure_depth))
    exclude_const = str(extra.get("exclude_when", "")) == "all_sink_args_compile_time_constants"
    details = target_details or {}

    matched_sites: list[SinkSite] = []
    for site in q_sinks(store):
        if not site.enabled or site.source == "fallback":
            continue
        raw_bound = site.skill_id or details.get(site.id, {}).get("skill_id")
        bound_skill = raw_bound if isinstance(raw_bound, str) and raw_bound else None
        if bound_skill:
            if bound_skill == skill.id:
                matched_sites.append(site)
            continue
        if _sink_matches_patterns(site, skill.prefilter.sink_patterns):
            matched_sites.append(site)
    matched_sites = _collapse_process_builder_sites(matched_sites)

    base_sites = [site for site in matched_sites if site.origin_id is None]
    overrides_by_origin: dict[str, dict[str, SinkSite]] = defaultdict(dict)
    for site in matched_sites:
        if site.origin_id and site.context_symbol:
            overrides_by_origin[site.origin_id][site.context_symbol] = site

    enabled_entries = {e.symbol_id for e in q_entries(store) if e.enabled}
    # If skill references dependency/config files (e.g. deserialization), include those paths in dep_files.
    extra_config_paths: list[str] = []
    if skill.prefilter.config_patterns:
        for sym in (*q_deps(store), *q_config(store)):
            if sym.path and path_matches(sym.path, skill.prefilter.config_patterns):
                extra_config_paths.append(sym.path)

    units: list[AuditUnit] = []
    events_spec: list[dict[str, Any]] = []
    covered_methods: set[str] = set()

    for base in base_sites:
        if base.caller_symbol:
            covered_methods.add(base.caller_symbol)
        if base.symbol_id:
            covered_methods.add(base.symbol_id)
        start_caller = base.caller_symbol or base.symbol_id
        visited, chains = _backward_slice(start_caller, bwd, slice_depth, stop_at=enabled_entries)
        reachable_entries = sorted(visited & enabled_entries)
        reachable_set = set(reachable_entries)
        origin_overrides = overrides_by_origin.get(base.id, {})
        site_meta: dict[str, Any] = {}
        if base.source != "index":
            site_meta["discovery_source"] = base.source
        if base.weak_match:
            site_meta["weak_match"] = True

        if reachable_entries:
            for entry_sym in reachable_entries:
                caller_chain = chains[entry_sym]
                full_chain = [*caller_chain, base.symbol_id] if caller_chain[-1] != base.symbol_id else list(caller_chain)

                # Record outer entries that delegate to `entry_sym` (e.g. Servlet `doGet -> doPost`)
                # as aliases on this unit instead of spawning duplicate units for the same sink.
                rem_depth = max(0, slice_depth - (len(caller_chain) - 1))
                if rem_depth > 0 and bwd.get(entry_sym):
                    up_visited, _ = _backward_slice(entry_sym, bwd, rem_depth)
                    delegating_entries = sorted((up_visited & enabled_entries) - reachable_set)
                else:
                    delegating_entries = []
                entries = [entry_sym, *delegating_entries]

                # Check if any node along entry -> caller has a proven compile-time constant override
                const_override = next(
                    (origin_overrides[node] for node in caller_chain if node in origin_overrides and origin_overrides[node].all_args_constant),
                    None,
                )
                effective_site = const_override or base
                is_const = bool(effective_site.all_args_constant) and not base.weak_match
                dep_files = _collect_dep_files(set(full_chain) | set(delegating_entries), symbols_by_id, extra_config_paths)
                if base.path and base.path not in dep_files:
                    dep_files = sorted([*dep_files, base.path])

                uid = _unit_id(skill.id, entry_sym, base.id)
                extra_meta = {"delegated_entries": delegating_entries} if delegating_entries else {}
                if exclude_const and is_const:
                    unit = AuditUnit(
                        id=uid,
                        unit_mode=UnitMode.sink,
                        target_id=effective_site.id,
                        skill_id=skill.id,
                        applicable=False,
                        prefilter={
                            "verdict": "no_reach_closed",
                            "entry_symbol": entry_sym,
                            "sink_symbol": base.symbol_id,
                            "sink_caller": base.caller_symbol,
                            "sink_pattern": base.path_or_pattern,
                            "all_args_constant": True,
                            "chain": full_chain,
                            "entries": entries,
                            "sinks": [base.symbol_id],
                            "priority": 0,
                            **extra_meta,
                            **site_meta,
                        },
                        status=UnitStatus.not_applicable,
                        reason=(
                            f"prefilter excluded (no_reach_closed): all arguments to {base.path_or_pattern} "
                            f"from {entry_sym} are compile-time constants"
                        ),
                        dep_files=dep_files,
                    )
                    events_spec.append({
                        "event_type": "pruned",
                        "state": "pruned",
                        "badge": "常量排除",
                        "src_symbol": entry_sym,
                        "dst_symbol": full_chain[1] if len(full_chain) > 1 else base.symbol_id,
                        "detail": {"unit_id": uid, "verdict": "no_reach_closed", "detail": unit.reason},
                    })
                else:
                    unit = AuditUnit(
                        id=uid,
                        unit_mode=UnitMode.sink,
                        target_id=base.id,
                        skill_id=skill.id,
                        applicable=True,
                        prefilter={
                            "verdict": "reach",
                            "entry_symbol": entry_sym,
                            "sink_symbol": base.symbol_id,
                            "sink_caller": base.caller_symbol,
                            "sink_pattern": base.path_or_pattern,
                            "all_args_constant": False,
                            "chain": full_chain,
                            "entries": entries,
                            "sinks": [base.symbol_id],
                            "priority": 2,
                            **extra_meta,
                            **site_meta,
                        },
                        status=UnitStatus.pending,
                        reason=f"prefilter retained (reach): {entry_sym} reaches sink {base.path_or_pattern}",
                        dep_files=dep_files,
                    )
                    events_spec.append({
                        "event_type": "node_born",
                        "state": "exploring",
                        "badge": "逆向命中",
                        "src_symbol": entry_sym,
                        "dst_symbol": full_chain[1] if len(full_chain) > 1 else base.symbol_id,
                        "detail": {"unit_id": uid, "verdict": "reach", "sink": base.symbol_id, "detail": unit.reason},
                    })
                units.append(unit)
        else:
            # No indexed entry reached this sink: exclude only if compile-time constant, else keep conservatively
            full_chain = [start_caller, base.symbol_id] if start_caller != base.symbol_id else [base.symbol_id]
            dep_files = _collect_dep_files(set(full_chain), symbols_by_id, extra_config_paths)
            if base.path and base.path not in dep_files:
                dep_files = sorted([*dep_files, base.path])
            uid = _unit_id(skill.id, base.id)
            if exclude_const and base.all_args_constant and not base.weak_match:
                unit = AuditUnit(
                    id=uid,
                    unit_mode=UnitMode.sink,
                    target_id=base.id,
                    skill_id=skill.id,
                    applicable=False,
                    prefilter={
                        "verdict": "no_reach_closed",
                        "entry_symbol": start_caller,
                        "sink_symbol": base.symbol_id,
                        "sink_caller": base.caller_symbol,
                        "sink_pattern": base.path_or_pattern,
                        "all_args_constant": True,
                        "chain": full_chain,
                        "sinks": [base.symbol_id],
                        "priority": 0,
                        **site_meta,
                    },
                    status=UnitStatus.not_applicable,
                    reason=f"prefilter excluded (no_reach_closed): all arguments to {base.path_or_pattern} are compile-time constants",
                    dep_files=dep_files,
                )
                events_spec.append({
                    "event_type": "pruned",
                    "state": "pruned",
                    "badge": "常量排除",
                    "src_symbol": start_caller,
                    "dst_symbol": base.symbol_id,
                    "detail": {"unit_id": uid, "verdict": "no_reach_closed", "detail": unit.reason},
                })
            else:
                unit = AuditUnit(
                    id=uid,
                    unit_mode=UnitMode.sink,
                    target_id=base.id,
                    skill_id=skill.id,
                    applicable=True,
                    prefilter={
                        "verdict": "no_reach_open",
                        "entry_symbol": start_caller,
                        "sink_symbol": base.symbol_id,
                        "sink_caller": base.caller_symbol,
                        "sink_pattern": base.path_or_pattern,
                        "all_args_constant": False,
                        "chain": full_chain,
                        "sinks": [base.symbol_id],
                        "priority": 1,
                        **site_meta,
                    },
                    status=UnitStatus.pending,
                    reason=f"prefilter retained (no_reach_open): non-constant sink {base.path_or_pattern} has no indexed entry",
                    dep_files=dep_files,
                )
                events_spec.append({
                    "event_type": "node_born",
                    "state": "exploring",
                    "badge": "独立Sink保留",
                    "src_symbol": start_caller,
                    "dst_symbol": base.symbol_id,
                    "detail": {"unit_id": uid, "verdict": "no_reach_open", "detail": unit.reason},
                })
            units.append(unit)

    fb_units, fb_events = _fallback_scan_sink_skill(
        store,
        skill,
        symbols_by_id,
        bwd,
        enabled_entries,
        covered_methods,
        extra_config_paths,
        slice_depth,
        src_root=src_root,
        discovery_rules=discovery_rules,
        max_fallback_units=max_fallback_units,
    )
    units.extend(fb_units)
    events_spec.extend(fb_events)

    return units, events_spec


# ---------------------------------------------------------------- mode C: config (global aspect/dep/config)

def _prefilter_config_skill(
    store: BlackboardStore,
    skill: SkillSpec,
    symbols_by_id: dict[str, SymbolRecord],
    target_details: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[AuditUnit], list[dict[str, Any]]]:
    extra = skill.prefilter.model_extra or {}
    config_patterns = list(skill.prefilter.config_patterns)
    dep_patterns = list(extra.get("dep_patterns", []))
    filter_categories = set(extra.get("filter_categories", []))
    key_patterns = list(extra.get("config_keys", []))
    details = target_details or {}

    matched_targets: list[TargetSymbol] = []
    seen_target_ids: set[str] = set()

    # 1. Check indexed global security controls (q_filters)
    for ctrl in q_filters(store):
        if not ctrl.enabled:
            continue
        bound_skill = details.get(ctrl.id, {}).get("skill_id")
        if bound_skill:
            if bound_skill == skill.id:
                matched_targets.append(ctrl)
                seen_target_ids.add(ctrl.id)
            continue
        if filter_categories and ctrl.protocol_or_category in filter_categories:
            matched_targets.append(ctrl)
            seen_target_ids.add(ctrl.id)
        elif config_patterns and any(
            fnmatchcase(ctrl.symbol_id, p) or fnmatchcase(ctrl.protocol_or_category, p) or p in ctrl.symbol_id
            for p in config_patterns
        ):
            matched_targets.append(ctrl)
            seen_target_ids.add(ctrl.id)

    # 2. Check dependencies (q_deps) and config keys (q_config)
    synthetic_targets: list[TargetSymbol] = []
    all_deps = q_deps(store)
    for dep in all_deps:
        if any(p in dep.signature or fnmatchcase(dep.signature, p) for p in (*dep_patterns, *config_patterns)):
            tid = f"config:{dep.id}@{skill.id}"
            if tid not in seen_target_ids:
                seen_target_ids.add(tid)
                synthetic_targets.append(TargetSymbol(
                    id=tid, symbol_id=dep.id, target_kind=UnitMode.config,
                    protocol_or_category="dep", path_or_pattern=dep.signature, source="prefilter",
                ))

    all_configs = q_config(store)
    group_by_file = bool(extra.get("group_by_file", False))
    grouped_keys_by_tid: dict[str, list[str]] = {}
    if group_by_file:
        by_path: dict[str, list[SymbolRecord]] = defaultdict(list)
        for cfg in all_configs:
            matched_key = any(p in cfg.signature or fnmatchcase(cfg.signature, p) for p in key_patterns)
            matched_file = bool(cfg.path and config_patterns and path_matches(cfg.path, config_patterns))
            if matched_key or matched_file:
                by_path[cfg.path or cfg.id].append(cfg)
        for cfg_path, cfgs in sorted(by_path.items()):
            first = cfgs[0]
            tid = f"config:file:{cfg_path}@{skill.id}"
            if tid not in seen_target_ids:
                seen_target_ids.add(tid)
                keys = sorted({c.signature for c in cfgs})
                grouped_keys_by_tid[tid] = keys
                synthetic_targets.append(TargetSymbol(
                    id=tid, symbol_id=first.id, target_kind=UnitMode.config,
                    protocol_or_category="config", path_or_pattern=cfg_path, source="prefilter",
                ))
    else:
        for cfg in all_configs:
            matched_key = any(p in cfg.signature or fnmatchcase(cfg.signature, p) for p in key_patterns)
            matched_file = bool(cfg.path and config_patterns and path_matches(cfg.path, config_patterns))
            if matched_key or matched_file:
                tid = f"config:{cfg.id}@{skill.id}"
                if tid not in seen_target_ids:
                    seen_target_ids.add(tid)
                    synthetic_targets.append(TargetSymbol(
                        id=tid, symbol_id=cfg.id, target_kind=UnitMode.config,
                        protocol_or_category="config", path_or_pattern=cfg.signature, source="prefilter",
                    ))

    if synthetic_targets:
        store.upsert_targets(synthetic_targets)
        matched_targets.extend(synthetic_targets)

    units: list[AuditUnit] = []
    events_spec: list[dict[str, Any]] = []

    if matched_targets:
        for target in matched_targets:
            uid = _unit_id(skill.id, target.id)
            dep_files = _collect_dep_files({target.symbol_id}, symbols_by_id)
            matched_keys = grouped_keys_by_tid.get(target.id)
            prefilter_meta: dict[str, Any] = {
                "verdict": "reach",
                "target_symbol": target.symbol_id,
                "chain": [target.symbol_id],
                "priority": 2,
            }
            if target.source not in ("index", "prefilter"):
                prefilter_meta["discovery_source"] = target.source
            if matched_keys:
                prefilter_meta["matched_keys"] = matched_keys
            unit = AuditUnit(
                id=uid,
                unit_mode=UnitMode.config,
                target_id=target.id,
                skill_id=skill.id,
                applicable=True,
                prefilter=prefilter_meta,
                status=UnitStatus.pending,
                reason=(
                    f"prefilter retained (reach): matched {len(matched_keys)} config key(s) in {target.path_or_pattern}"
                    if matched_keys else
                    f"prefilter retained (reach): matched global config/component {target.symbol_id}"
                ),
                dep_files=dep_files,
            )
            units.append(unit)
            events_spec.append({
                "event_type": "node_born",
                "state": "exploring",
                "badge": "全局配置命中",
                "src_symbol": target.symbol_id,
                "dst_symbol": None,
                "detail": {"unit_id": uid, "verdict": "reach", "detail": unit.reason},
            })
    else:
        absent_target = TargetSymbol(
            id=f"config:{skill.id}@absent",
            symbol_id=f"config:{skill.id}",
            target_kind=UnitMode.config,
            protocol_or_category="absent",
            path_or_pattern=",".join([*dep_patterns, *config_patterns, *sorted(filter_categories)]),
            source="prefilter",
        )
        store.upsert_targets([absent_target])
        uid = _unit_id(skill.id, absent_target.id)
        unit = AuditUnit(
            id=uid,
            unit_mode=UnitMode.config,
            target_id=absent_target.id,
            skill_id=skill.id,
            applicable=False,
            prefilter={"verdict": "no_reach_closed", "chain": [], "priority": 0},
            status=UnitStatus.not_applicable,
            reason=f"prefilter excluded (no_reach_closed): target framework/component absent for skill '{skill.id}'",
            dep_files=[],
        )
        units.append(unit)
        events_spec.append({
            "event_type": "pruned",
            "state": "pruned",
            "badge": "组件未引入",
            "src_symbol": absent_target.symbol_id,
            "dst_symbol": None,
            "detail": {"unit_id": uid, "verdict": "no_reach_closed", "detail": unit.reason},
        })

    return units, events_spec


# ---------------------------------------------------------------- public API

def compute_sink_skill_units(
    store: BlackboardStore,
    skill: SkillSpec,
    *,
    closure_depth: int = 12,
    src_root: Path | None = None,
    discovery_rules: DiscoveryRules | None = None,
    max_fallback_units: int = 50,
) -> list[AuditUnit]:
    """Compute sink-mode prefilter units without writing to `units` or `explore_events`."""
    if str(skill.unit_mode) != str(UnitMode.sink):
        raise ValueError(
            f"compute_sink_skill_units requires unit_mode='sink', got {skill.id!r} ({skill.unit_mode})"
        )
    if src_root is None and getattr(store, "db_path", None):
        candidate = store.db_path.parent / "src"
        if candidate.is_dir():
            src_root = candidate
    if discovery_rules is None and getattr(store, "db_path", None):
        discovery_rules = load_discovery_rules(store.db_path.parent)

    symbols_by_id = {s.id: s for s in store.list_symbols()}
    _, bwd_calls = _build_adj(store.list_edges(), _CALL_EDGES)
    target_details = _load_target_details(store)
    units, _ = _prefilter_sink_skill(
        store,
        skill,
        closure_depth,
        symbols_by_id,
        bwd_calls,
        target_details,
        src_root=src_root,
        discovery_rules=discovery_rules,
        max_fallback_units=max_fallback_units,
    )
    return units


def generate_and_prefilter_units(
    store: BlackboardStore,
    run_id: str,
    skills: list[SkillSpec],
    closure_depth: int = 12,
    *,
    src_root: Path | None = None,
    discovery_rules: DiscoveryRules | None = None,
    max_fallback_units: int = 50,
) -> list[AuditUnit]:
    """Generate/incrementally update AuditUnits using deterministic entry/sink/config prefiltering."""
    store.get_run(run_id)
    if src_root is None:
        candidate = store.db_path.parent / "src"
        if candidate.is_dir():
            src_root = candidate
    if discovery_rules is None:
        discovery_rules = load_discovery_rules(store.db_path.parent)

    symbols_by_id = {s.id: s for s in store.list_symbols()}
    edges = store.list_edges()
    fwd_all, _ = _build_adj(edges, _GRAPH_EDGES)
    _, bwd_calls = _build_adj(edges, _CALL_EDGES)
    field_types = _load_field_types(store)
    conventions = _conventions_map(store)
    target_details = _load_target_details(store)
    existing_units = {u.id: u for u in store.list_units()}

    all_units: list[AuditUnit] = []
    seq = _next_event_seq(store, run_id)
    now = _now_iso()

    for skill in skills:
        if skill.unit_mode == UnitMode.entry:
            units, ev_specs = _prefilter_entry_skill(
                store, skill, closure_depth, symbols_by_id, fwd_all, field_types, conventions,
                target_details=target_details,
            )
        elif skill.unit_mode == UnitMode.sink:
            units, ev_specs = _prefilter_sink_skill(
                store, skill, closure_depth, symbols_by_id, bwd_calls, target_details,
                src_root=src_root, discovery_rules=discovery_rules, max_fallback_units=max_fallback_units,
            )
        else:
            units, ev_specs = _prefilter_config_skill(store, skill, symbols_by_id, target_details)

        with store.transaction():
            for unit, ev in zip(units, ev_specs):
                prev = existing_units.get(unit.id)
                if prev is not None and (
                    prev.status in _PRESERVED_UNIT_STATUSES or bool(prev.prefilter.get("force_included"))
                ):
                    all_units.append(prev)
                    continue
                if prev is not None and (
                    prev.status == unit.status
                    and prev.applicable == unit.applicable
                    and prev.target_id == unit.target_id
                    and prev.prefilter == unit.prefilter
                    and prev.dep_files == unit.dep_files
                    and prev.reason == unit.reason
                ):
                    all_units.append(prev)
                    continue
                store.upsert_unit(unit)
                existing_units[unit.id] = unit
                store.insert_explore_event(ExploreEvent(
                    run_id=run_id,
                    seq=seq,
                    stage="prefilter",
                    event_type=ev["event_type"],
                    agent_role="prefilter",
                    skill_id=skill.id,
                    src_symbol=ev["src_symbol"],
                    dst_symbol=ev["dst_symbol"],
                    state=ev["state"],
                    badge=ev["badge"],
                    detail=ev["detail"],
                    created_at=now,
                ))
                seq += 1
                all_units.append(unit)

    return all_units


def include_excluded_unit(
    store: BlackboardStore,
    run_id: str,
    unit_id: str,
    *,
    reason: str = "force-included by user",
) -> AuditUnit:
    """Re-admit a prefilter-excluded (`not_applicable`) unit back into the pending analysis queue."""
    store.get_run(run_id)
    unit = store.get_unit(unit_id)
    updated_prefilter = dict(unit.prefilter)
    updated_prefilter["force_included"] = True
    updated = unit.model_copy(update={
        "applicable": True,
        "status": UnitStatus.pending,
        "conclusion": None,
        "reason": reason,
        "prefilter": updated_prefilter,
    })
    src_sym = str(updated_prefilter.get("entry_symbol") or updated_prefilter.get("target_symbol") or "")
    dst_sym = updated_prefilter.get("sink_symbol")
    with store.transaction():
        store.upsert_unit(updated)
        store.insert_explore_event(ExploreEvent(
            run_id=run_id,
            seq=_next_event_seq(store, run_id),
            stage="prefilter",
            event_type="node_born",
            agent_role="human",
            skill_id=updated.skill_id,
            src_symbol=src_sym or None,
            dst_symbol=str(dst_sym) if dst_sym else None,
            state="exploring",
            badge="强制纳入",
            detail={"unit_id": updated.id, "force_included": True, "detail": reason},
            created_at=_now_iso(),
        ))
    return updated
