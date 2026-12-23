"""Deterministic bidirectional goal-chain composer and route-compatibility anti-false-chain gates (G03).

Pipeline:
  1. `extract_goal_candidate_chains` — Sink-first backward candidate extraction + deduplicated entry inventory.
  2. `persist_auth_surface_facts` — SHA-256 evidence-gated `SharedFact` persistence (auto-downgrading any
     unverified `authenticated` claim to `unknown` per ADR-007).
  3. `check_bypass_route_compatibility` — Deterministic URL pattern, HTTP method, firewall semicolon,
     path-suffix, and trailing-slash compatibility check preventing 404 false chains.
  4. `compose_goal_chain_units` — Bidirectional convergence producing `goal-<id>` `AuditUnit`s,
     `ExploreEvent`s, and `<run_dir>/goal_funnel.json`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from fnmatch import fnmatchcase
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from .goals import (
    AUTH_FACT_KINDS,
    AuthBypassPrimitive,
    EntryAuthVerdict,
    ResolvedGoal,
    RoutingSemantics,
)
from .indexer.query import q_entries
from .models import (
    AuditUnit,
    ExploreEvent,
    SharedFact,
    SkillSpec,
    SymbolRecord,
    TargetSymbol,
    UnitMode,
    UnitStatus,
)
from .prefilter import (
    _PRESERVED_UNIT_STATUSES,
    _is_dynamic_dispatch,
    _next_event_seq,
    _now_iso,
    _strip_java_sig,
    _unit_id,
    compute_sink_skill_units,
)
from .store import BlackboardStore

GOAL_FUNNEL_FILENAME = "goal_funnel.json"

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"})
_WILDCARD_METHODS = frozenset({"*", "ALL", "ANY"})
_SPRING_METHOD_ANNOTATIONS = {
    "GetMapping": "GET",
    "PostMapping": "POST",
    "PutMapping": "PUT",
    "DeleteMapping": "DELETE",
    "PatchMapping": "PATCH",
}
_SERVLET_METHOD_NAMES = {
    "doGet": "GET",
    "doPost": "POST",
    "doPut": "PUT",
    "doDelete": "DELETE",
    "doPatch": "PATCH",
    "doHead": "HEAD",
    "doOptions": "OPTIONS",
}
_REQUEST_METHOD_RE = re.compile(r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE)\b")
_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9_-]+")
_ROUTE_INCOMPATIBLE_REASONS = frozenset({
    "http_method_disjoint",
    "semicolon_rejected_by_firewall_or_container",
    "suffix_pattern_disabled_in_router",
    "trailing_slash_match_disabled",
})


@dataclass(frozen=True)
class CandidateGoalChain:
    impact_skill_id: str
    sink_target_id: str
    sink_symbol: str
    sink_api: str
    entry_symbols: tuple[str, ...]
    chain: tuple[str, ...]
    closure_closed: bool
    dep_files: tuple[str, ...]
    base_prefilter: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "impact_skill_id": self.impact_skill_id,
            "sink_target_id": self.sink_target_id,
            "sink_symbol": self.sink_symbol,
            "sink_api": self.sink_api,
            "entry_symbols": list(self.entry_symbols),
            "chain": list(self.chain),
            "closure_closed": self.closure_closed,
            "dep_files": list(self.dep_files),
            "base_prefilter": dict(self.base_prefilter),
        }


@dataclass
class GoalFunnelStats:
    goal_id: str
    goal_skill_id: str
    entry_exposure: str
    impact_skills: list[str]
    total_sink_targets: int = 0
    reachable_sink_candidates: int = 0
    distinct_candidate_entries: int = 0
    public_entries: int = 0
    bypass_matched_entries: int = 0
    unknown_auth_entries: int = 0
    pruned_authenticated_units: int = 0
    pruned_route_incompatible_joins: int = 0
    retained_direct_units: int = 0
    retained_bypass_units: int = 0
    retained_unknown_units: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------- internal utilities

def _short_hash(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]


def _dedup_ordered(items: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _upsert_shared_fact(store: BlackboardStore, fact: SharedFact) -> None:
    """Idempotently persist a `SharedFact` without modifying `store.py` DDL."""
    store._write("shared_facts", [fact], ("id",))


def _load_symbol_annotations(store: BlackboardStore) -> dict[str, list[str]]:
    has_table = store.conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='index_details'"
    ).fetchone()
    if has_table is None:
        return {}
    rows = store.conn.execute(
        "SELECT s.id, d.detail_json FROM symbols s JOIN index_details d ON s.id = d.id WHERE s.kind = 'method'"
    ).fetchall()
    out: dict[str, list[str]] = {}
    for row in rows:
        data = json.loads(row["detail_json"])
        anns = data.get("annotations")
        if isinstance(anns, list):
            out[str(row["id"])] = [str(a) for a in anns if a]
    return out


def _split_method_and_route(raw_pattern: str | None) -> tuple[list[str], str]:
    text = (raw_pattern or "").strip()
    if not text:
        return [], ""
    parts = text.split(None, 1)
    if len(parts) == 2 and parts[0].upper() in _HTTP_METHODS:
        return [parts[0].upper()], parts[1].strip()
    return [], text


def _infer_entry_http_methods(
    entry_symbol: str,
    entry_target: TargetSymbol | None,
    annotations: Sequence[str],
) -> list[str]:
    methods: list[str] = []
    if entry_target is not None:
        from_pat, _ = _split_method_and_route(entry_target.path_or_pattern)
        methods.extend(from_pat)

    for ann in annotations:
        head = ann.lstrip("@").split("(", 1)[0].rsplit(".", 1)[-1].strip()
        if head in _SPRING_METHOD_ANNOTATIONS:
            methods.append(_SPRING_METHOD_ANNOTATIONS[head])
        elif head in _HTTP_METHODS:
            methods.append(head)
        for m_hit in _REQUEST_METHOD_RE.findall(ann):
            methods.append(m_hit.upper())

    if not methods and "#" in entry_symbol:
        method_name = entry_symbol.partition("#")[2].split("(", 1)[0]
        if method_name in _SERVLET_METHOD_NAMES:
            methods.append(_SERVLET_METHOD_NAMES[method_name])

    return _dedup_ordered(methods)


def _normalize_methods(methods: Sequence[str]) -> set[str]:
    norm = {m.strip().upper() for m in methods if m and m.strip()}
    if norm & _WILDCARD_METHODS:
        return set()
    return {m for m in norm if m in _HTTP_METHODS}


def _normalize_url_path(raw: str) -> str:
    path = raw.strip().split("?", 1)[0].strip()
    if not path:
        return ""
    _, stripped = _split_method_and_route(path)
    path = stripped or path
    if not path.startswith(("/", "*")):
        return ""
    if path.startswith("*"):
        path = f"/**/{path}"
    path = re.sub(r"/{2,}", "/", path)
    return path


def _strip_suffix_extension_from_pattern(pat: str) -> str:
    """Convert suffix bypass filter patterns like `/**/*.js` or `/*.json` into route-overlap base patterns."""
    m = re.match(r"^(.*)/\*\.([A-Za-z0-9_-]+)$", pat)
    if m:
        prefix = m.group(1)
        return f"{prefix}/*" if prefix else "/*"
    m2 = re.match(r"^(.+)\.([A-Za-z0-9_-]+)$", pat)
    if m2 and not m2.group(1).endswith("*"):
        return m2.group(1)
    return pat


def _segments(path: str) -> list[str]:
    return [seg for seg in path.strip("/").split("/") if seg]


def _ant_segments_match(pat_segs: Sequence[str], route_segs: Sequence[str]) -> bool:
    memo: dict[tuple[int, int], bool] = {}

    def _dp(pi: int, ri: int) -> bool:
        key = (pi, ri)
        if key in memo:
            return memo[key]
        if pi == len(pat_segs) and ri == len(route_segs):
            memo[key] = True
            return True
        if pi == len(pat_segs):
            memo[key] = False
            return False
        p_seg = pat_segs[pi]
        if p_seg == "**":
            ans = _dp(pi + 1, ri) or (ri < len(route_segs) and _dp(pi, ri + 1))
            memo[key] = ans
            return ans
        if ri == len(route_segs):
            memo[key] = False
            return False
        r_seg = route_segs[ri]
        is_route_var = r_seg.startswith("{") and r_seg.endswith("}")
        is_pat_var = p_seg.startswith("{") and p_seg.endswith("}")
        seg_ok = (
            is_route_var
            or is_pat_var
            or fnmatchcase(r_seg, p_seg)
            or ("*" in r_seg and fnmatchcase(p_seg, r_seg))
        )
        ans = seg_ok and _dp(pi + 1, ri + 1)
        memo[key] = ans
        return ans

    return _dp(0, 0)


def _route_variants(route_path: str, context_prefix: str) -> list[str]:
    variants = [route_path]
    ctx = _normalize_url_path(context_prefix).rstrip("/")
    if ctx and ctx != "/":
        if route_path == ctx:
            variants.append("/")
        elif route_path.startswith(f"{ctx}/"):
            variants.append(route_path[len(ctx):] or "/")
        else:
            variants.append(f"{ctx}{route_path}" if route_path != "/" else ctx)
    return _dedup_ordered(variants)


def _pattern_overlaps_entry(
    raw_pattern: str,
    raw_route: str,
    *,
    primitive: AuthBypassPrimitive,
    context_prefix: str = "",
) -> bool:
    pat = _normalize_url_path(raw_pattern)
    if not pat:
        return True
    if pat in ("/**", "/**/*"):
        return True

    if primitive.requires_suffix_match or primitive.mechanism == "path_suffix":
        pat = _strip_suffix_extension_from_pattern(pat)
        if pat in ("/**", "/**/*"):
            return True

    pat_clean = pat.rstrip("/") or "/"
    pat_segs = _segments(pat_clean)

    route_items = [part.strip() for part in raw_route.split(",") if part.strip()]
    parsed_routes = [_normalize_url_path(item) for item in route_items]
    valid_routes = [r for r in parsed_routes if r]
    if not valid_routes:
        # Non-URL entry identifier (e.g. RPC/Servlet method name) -> do not statically false-prune on URL pattern.
        return True

    for base_route in valid_routes:
        for route in _route_variants(base_route, context_prefix):
            route_clean = route.rstrip("/") or "/"
            if _ant_segments_match(pat_segs, _segments(route_clean)):
                return True
            if primitive.mechanism == "prefix_permit" and "*" not in pat_clean and "?" not in pat_clean:
                if route_clean == pat_clean or route_clean.startswith(pat_clean):
                    return True
    return False


# ---------------------------------------------------------------- 1. Sink-first candidate extraction

def _collect_goal_candidates(
    store: BlackboardStore,
    run_id: str,
    goal: ResolvedGoal,
    impact_specs: Mapping[str, SkillSpec],
    *,
    closure_depth: int = 12,
    src_root: Path | None = None,
) -> tuple[list[CandidateGoalChain], list[dict[str, Any]], int]:
    store.get_run(run_id)
    symbols_by_id = {s.id: s for s in store.list_symbols()}
    annotations_by_sym = _load_symbol_annotations(store)
    entries_by_sym: dict[str, TargetSymbol] = {}
    for entry in q_entries(store):
        if entry.enabled and entry.symbol_id not in entries_by_sym:
            entries_by_sym[entry.symbol_id] = entry

    candidates: list[CandidateGoalChain] = []
    entry_index: dict[str, dict[str, Any]] = {}
    total_sink_targets = 0

    for impact_sid in goal.impact_skills:
        spec = impact_specs.get(impact_sid)
        if spec is None:
            raise ValueError(f"missing SkillSpec for goal {goal.id!r} impact skill {impact_sid!r}")
        raw_units = compute_sink_skill_units(
            store,
            spec,
            closure_depth=closure_depth,
            src_root=src_root,
        )
        total_sink_targets += len(raw_units)
        for unit in raw_units:
            if not unit.applicable or unit.status == UnitStatus.not_applicable:
                continue
            pf = dict(unit.prefilter)
            raw_entries = pf.get("entries")
            if isinstance(raw_entries, list) and raw_entries:
                entry_syms = tuple(_dedup_ordered(str(e) for e in raw_entries if isinstance(e, str) and e))
            else:
                cand_entry = str(pf.get("entry_symbol") or "")
                entry_syms = (cand_entry,) if cand_entry in entries_by_sym else ()

            raw_chain = pf.get("chain")
            chain = (
                tuple(str(c) for c in raw_chain if isinstance(c, str) and c)
                if isinstance(raw_chain, list) and raw_chain
                else ((entry_syms[0],) if entry_syms else ())
            )
            sink_symbol = str(pf.get("sink_symbol") or pf.get("sink_caller") or (chain[-1] if chain else unit.target_id))
            sink_api = str(pf.get("sink_pattern") or sink_symbol)
            verdict = str(pf.get("verdict") or "")
            closure_closed = (
                bool(entry_syms)
                and verdict != "no_reach_open"
                and not any(_is_dynamic_dispatch(sym_id) for sym_id in chain)
            )

            cand = CandidateGoalChain(
                impact_skill_id=impact_sid,
                sink_target_id=unit.target_id,
                sink_symbol=sink_symbol,
                sink_api=sink_api,
                entry_symbols=entry_syms,
                chain=chain,
                closure_closed=closure_closed,
                dep_files=tuple(unit.dep_files),
                base_prefilter=pf,
            )
            candidates.append(cand)

            for e_sym in entry_syms:
                entry_target = entries_by_sym.get(e_sym)
                sym_rec = symbols_by_id.get(e_sym)
                _, clean_route = _split_method_and_route(entry_target.path_or_pattern if entry_target else "")
                http_methods = _infer_entry_http_methods(
                    e_sym,
                    entry_target,
                    annotations_by_sym.get(e_sym, ()),
                )
                rec = entry_index.get(e_sym)
                if rec is None:
                    rec = {
                        "entry_symbol": e_sym,
                        "symbol_id": e_sym,
                        "path": (sym_rec.path or "") if sym_rec else "",
                        "start_line": sym_rec.start_line if sym_rec else None,
                        "protocol": (entry_target.protocol_or_category or "") if entry_target else "",
                        "route_pattern": clean_route,
                        "http_methods": http_methods,
                        "reached_sinks": [],
                        "impact_skills": [],
                    }
                    entry_index[e_sym] = rec
                if sink_api and sink_api not in rec["reached_sinks"]:
                    rec["reached_sinks"].append(sink_api)
                if impact_sid not in rec["impact_skills"]:
                    rec["impact_skills"].append(impact_sid)

    return candidates, list(entry_index.values()), total_sink_targets


def extract_goal_candidate_chains(
    store: BlackboardStore,
    run_id: str,
    goal: ResolvedGoal,
    impact_specs: Mapping[str, SkillSpec],
    *,
    closure_depth: int = 12,
    src_root: Path | None = None,
) -> tuple[list[CandidateGoalChain], list[dict[str, Any]]]:
    """Extract Sink-first reachable candidate chains and deduplicated candidate entry metadata."""
    candidates, candidate_entries, _ = _collect_goal_candidates(
        store,
        run_id,
        goal,
        impact_specs,
        closure_depth=closure_depth,
        src_root=src_root,
    )
    return candidates, candidate_entries


# ---------------------------------------------------------------- 2. Route compatibility anti-false-chain gate

def check_bypass_route_compatibility(
    entry: EntryAuthVerdict,
    primitive: AuthBypassPrimitive,
    routing: RoutingSemantics,
) -> tuple[bool, str]:
    """Deterministic anti-false-chain check preventing 404/firewall-blocked bypass joins."""
    # 1. URL pattern overlap check
    if primitive.applies_to_patterns and entry.route_pattern.strip():
        if not any(
            _pattern_overlaps_entry(
                pat,
                entry.route_pattern,
                primitive=primitive,
                context_prefix=routing.context_path_or_prefix,
            )
            for pat in primitive.applies_to_patterns
        ):
            return False, "route_pattern_disjoint"

    # 2. HTTP Method intersection check
    allowed_methods = _normalize_methods(primitive.allowed_http_methods)
    entry_methods = _normalize_methods(entry.http_methods)
    if allowed_methods and entry_methods and allowed_methods.isdisjoint(entry_methods):
        return False, "http_method_disjoint"

    # 3. Semicolon matrix parameter check (e.g. Spring Security StrictHttpFirewall)
    if (primitive.requires_semicolon or primitive.mechanism == "semicolon_matrix") and routing.rejects_semicolon:
        return False, "semicolon_rejected_by_firewall_or_container"

    # 4. Static path-suffix match check (e.g. Spring Boot 3 PathPatternParser / useSuffixPatternMatch=false)
    if primitive.requires_suffix_match or primitive.mechanism == "path_suffix":
        explicit_suffix_disabled = (
            not routing.suffix_pattern_enabled
            and (
                routing.matcher_type != "Unknown"
                or "suffix_pattern_enabled" in routing.model_fields_set
                or routing.framework.strip().lower() not in ("", "unknown")
                or bool(routing.spring_boot_version.strip())
            )
        )
        if routing.matcher_type == "PathPatternParser" or explicit_suffix_disabled:
            return False, "suffix_pattern_disabled_in_router"

    # 5. Trailing-slash match check (e.g. Spring Boot 3 trailing slash matching disabled by default)
    if (
        primitive.requires_trailing_slash_match or primitive.mechanism == "trailing_slash"
    ) and not routing.trailing_slash_match_enabled:
        return False, "trailing_slash_match_disabled"

    return True, "compatible_or_needs_code_check"


# ---------------------------------------------------------------- 3. Evidence-gated SharedFact persistence

def _resolve_verified_ev_ids(
    raw_keys: Sequence[str],
    verified_ev_map: Mapping[str, str] | None,
) -> list[str]:
    if not verified_ev_map or not raw_keys:
        return []
    return _dedup_ordered(
        verified_ev_map[key]
        for key in raw_keys
        if key in verified_ev_map and verified_ev_map[key]
    )


def persist_auth_surface_facts(
    store: BlackboardStore,
    goal_skill_id: str,
    *,
    routing_semantics: RoutingSemantics | None = None,
    bypass_primitives: Sequence[AuthBypassPrimitive] = (),
    entry_verdicts: Sequence[EntryAuthVerdict] = (),
    verified_ev_map: Mapping[str, str] | None = None,
    producer_attempt: str | None = None,
) -> dict[str, str]:
    """Persist `auth.*` SharedFacts with ADR-007 anti-hallucination downgrade on unverified `authenticated`."""
    fact_ids: dict[str, str] = {}

    if routing_semantics is not None:
        r_ev_ids = _resolve_verified_ev_ids(routing_semantics.evidence, verified_ev_map)
        r_fact = routing_semantics.model_dump(mode="json")
        r_fact["_explicit_fields"] = sorted(routing_semantics.model_fields_set)
        r_id = f"SF-auth-routing-{_short_hash(goal_skill_id)}"
        _upsert_shared_fact(
            store,
            SharedFact(
                id=r_id,
                scope_symbol_or_path="project",
                skill_id=goal_skill_id,
                kind="auth.routing_semantics",
                fact=r_fact,
                evidence_ids=r_ev_ids,
                producer_attempt=producer_attempt,
                status="valid",
            ),
        )
        fact_ids["routing"] = r_id

    for bp in bypass_primitives:
        bp_ev_ids = _resolve_verified_ev_ids(bp.evidence, verified_ev_map)
        slug = _SAFE_SLUG_RE.sub("-", bp.id.strip()).strip("-") or "bp"
        bp_id = f"SF-auth-bp-{slug}-{_short_hash(goal_skill_id, bp.id, bp.control_symbol_or_path)[:8]}"
        bp_fact = bp.model_dump(mode="json")
        bp_fact["evidence_verified"] = bool(bp_ev_ids)
        _upsert_shared_fact(
            store,
            SharedFact(
                id=bp_id,
                scope_symbol_or_path=bp.control_symbol_or_path.strip() or "global",
                skill_id=goal_skill_id,
                kind="auth.bypass_primitive",
                fact=bp_fact,
                evidence_ids=bp_ev_ids,
                producer_attempt=producer_attempt,
                status="valid",
            ),
        )
        fact_ids[f"bypass:{bp.id}"] = bp_id

    for ev in entry_verdicts:
        ev_ids = _resolve_verified_ev_ids(ev.evidence, verified_ev_map)
        ev_fact = ev.model_dump(mode="json")
        # ADR-007 Hard Gate: never allow an unverified `authenticated` claim to prune a candidate chain.
        if ev.auth_status == "authenticated" and not ev_ids:
            ev_fact["original_auth_status"] = "authenticated"
            ev_fact["auth_status"] = "unknown"
            ev_fact["downgraded_reason"] = "unverified_auth_evidence"
        sf_id = f"SF-auth-entry-{_short_hash(goal_skill_id, ev.entry_symbol)}"
        _upsert_shared_fact(
            store,
            SharedFact(
                id=sf_id,
                scope_symbol_or_path=ev.entry_symbol,
                skill_id=goal_skill_id,
                kind="auth.entry_surface",
                fact=ev_fact,
                evidence_ids=ev_ids,
                producer_attempt=producer_attempt,
                status="valid",
            ),
        )
        fact_ids[f"entry:{ev.entry_symbol}"] = sf_id

    return fact_ids


# ---------------------------------------------------------------- 4. Bidirectional goal-chain composition

def _reconstruct_routing(sf: SharedFact | None) -> RoutingSemantics:
    if sf is None or not isinstance(sf.fact, dict):
        return RoutingSemantics()
    payload = {k: v for k, v in sf.fact.items() if k in RoutingSemantics.model_fields}
    explicit = sf.fact.get("_explicit_fields")
    if isinstance(explicit, list):
        explicit_set = {str(k) for k in explicit}
        payload = {k: v for k, v in payload.items() if k in explicit_set}
    return RoutingSemantics.model_validate(payload)


def _has_verified_evidence_in_store(store: BlackboardStore, evidence_ids: Sequence[str]) -> bool:
    if not evidence_ids:
        return False
    records = store.list_evidence(list(evidence_ids))
    return any(rec.status != "rejected" for rec in records)


def _resolve_control_symbols_and_paths(
    store: BlackboardStore,
    control_ref: str,
    symbols_by_id: Mapping[str, SymbolRecord],
    evidence_ids: Sequence[str],
) -> tuple[list[str], list[str]]:
    """Resolve a bypass `control_symbol_or_path` + its verified evidence to canonical symbols and file paths."""
    resolved_syms: list[str] = []
    resolved_paths: list[str] = []
    ref = control_ref.strip()

    if ref:
        norm_path = ref.replace("\\", "/").lstrip("./")
        known_files = {f.path for f in store.list_files()}
        if norm_path in known_files or norm_path.endswith((".java", ".xml", ".yml", ".yaml", ".properties", ".ini")):
            resolved_paths.append(norm_path)
            for sid, sym in symbols_by_id.items():
                if sym.path == norm_path:
                    resolved_syms.append(sid)

        with_java = ref if ref.startswith("java:") else f"java:{ref}"
        owner_cls = with_java.partition("#")[0]
        method_prefix = with_java.split("(", 1)[0]
        simple_name = owner_cls.removeprefix("java:").rsplit(".", 1)[-1]

        if owner_cls in symbols_by_id:
            resolved_syms.append(owner_cls)
            if symbols_by_id[owner_cls].path:
                resolved_paths.append(symbols_by_id[owner_cls].path)

        for sid, sym in symbols_by_id.items():
            if (
                sid == ref
                or sid == with_java
                or sid.split("(", 1)[0] == method_prefix
                or (not ref.startswith("java:") and "." not in ref and "#" not in ref and sym.kind == "class" and sid.endswith(f".{simple_name}"))
            ):
                resolved_syms.append(sid)
                if sym.path:
                    resolved_paths.append(sym.path)

        resolved_syms.append(ref)

    if evidence_ids:
        for ev in store.list_evidence(list(evidence_ids)):
            if ev.status == "rejected" or not ev.path:
                continue
            ev_path = ev.path.replace("\\", "/").lstrip("./")
            resolved_paths.append(ev_path)
            for sid, sym in symbols_by_id.items():
                if sym.path != ev_path:
                    continue
                if sym.kind == "class" or (
                    sym.start_line is not None
                    and sym.end_line is not None
                    and ev.start_line is not None
                    and ev.end_line is not None
                    and ev.start_line <= sym.end_line
                    and ev.end_line >= sym.start_line
                ):
                    resolved_syms.append(sid)

    return _dedup_ordered(resolved_syms), _dedup_ordered(resolved_paths)


def load_goal_funnel(run_dir: Path | str | None) -> dict[str, Any] | None:
    """Load `<run_dir>/goal_funnel.json` if present, otherwise return None."""
    if run_dir is None:
        return None
    path = Path(run_dir) / GOAL_FUNNEL_FILENAME
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def compose_goal_chain_units(
    store: BlackboardStore,
    run_id: str,
    goal: ResolvedGoal,
    goal_skill: SkillSpec,
    impact_specs: Mapping[str, SkillSpec],
    *,
    closure_depth: int = 12,
    src_root: Path | None = None,
    run_dir: Path | None = None,
) -> tuple[list[AuditUnit], GoalFunnelStats]:
    """Compose bidirectional `goal-<id>` AuditUnits, persist ExploreEvents, and write `goal_funnel.json`."""
    candidates, candidate_entries, total_sink_targets = _collect_goal_candidates(
        store,
        run_id,
        goal,
        impact_specs,
        closure_depth=closure_depth,
        src_root=src_root,
    )
    symbols_by_id = {s.id: s for s in store.list_symbols()}
    cand_entry_meta = {item["entry_symbol"]: item for item in candidate_entries}

    stats = GoalFunnelStats(
        goal_id=goal.id,
        goal_skill_id=goal.skill_id,
        entry_exposure=goal.entry_exposure,
        impact_skills=list(goal.impact_skills),
        total_sink_targets=total_sink_targets,
        reachable_sink_candidates=len(candidates),
        distinct_candidate_entries=len(candidate_entries),
    )

    auth_facts = [
        sf
        for sf in store.list_shared_facts(skill_id=goal.skill_id)
        if sf.status == "valid" and sf.kind in AUTH_FACT_KINDS
    ]
    has_auth_facts = len(auth_facts) > 0

    routing_sf = next((sf for sf in auth_facts if sf.kind == "auth.routing_semantics"), None)
    routing = _reconstruct_routing(routing_sf)

    bypasses: list[tuple[SharedFact, AuthBypassPrimitive]] = []
    for sf in auth_facts:
        if sf.kind != "auth.bypass_primitive" or not isinstance(sf.fact, dict):
            continue
        bp_payload = {k: v for k, v in sf.fact.items() if k in AuthBypassPrimitive.model_fields}
        bypasses.append((sf, AuthBypassPrimitive.model_validate(bp_payload)))

    exact_verdicts: dict[str, tuple[SharedFact, EntryAuthVerdict]] = {}
    stripped_verdicts: dict[str, list[tuple[SharedFact, EntryAuthVerdict]]] = {}
    for sf in auth_facts:
        if sf.kind != "auth.entry_surface" or not isinstance(sf.fact, dict):
            continue
        ev_payload = {k: v for k, v in sf.fact.items() if k in EntryAuthVerdict.model_fields}
        verdict = EntryAuthVerdict.model_validate(ev_payload)
        # Enforce ADR-007 even if a SharedFact was inserted directly without verified evidence in store.
        if verdict.auth_status == "authenticated" and not _has_verified_evidence_in_store(store, sf.evidence_ids):
            verdict = verdict.model_copy(update={"auth_status": "unknown"})
        exact_verdicts[verdict.entry_symbol] = (sf, verdict)
        stripped_verdicts.setdefault(_strip_java_sig(verdict.entry_symbol), []).append((sf, verdict))

    def _lookup_entry_verdict(entry_sym: str) -> tuple[SharedFact | None, EntryAuthVerdict]:
        hit = exact_verdicts.get(entry_sym)
        if hit is None:
            by_strip = stripped_verdicts.get(_strip_java_sig(entry_sym), [])
            if len(by_strip) == 1:
                hit = by_strip[0]
        meta = cand_entry_meta.get(entry_sym, {})
        idx_route = str(meta.get("route_pattern") or "")
        idx_methods = list(meta.get("http_methods") or [])
        if hit is None:
            return None, EntryAuthVerdict(
                entry_symbol=entry_sym,
                route_pattern=idx_route,
                http_methods=idx_methods,
                auth_status="unknown",
            )
        sf_rec, v = hit
        updates: dict[str, Any] = {}
        if not v.route_pattern and idx_route:
            updates["route_pattern"] = idx_route
        if not v.http_methods and idx_methods:
            updates["http_methods"] = idx_methods
        return sf_rec, (v.model_copy(update=updates) if updates else v)

    # Entry-level funnel tallies across deduplicated candidate entries
    for entry_meta in candidate_entries:
        e_sym = entry_meta["entry_symbol"]
        if not has_auth_facts:
            stats.unknown_auth_entries += 1
            continue
        _, verdict = _lookup_entry_verdict(e_sym)
        if verdict.auth_status == "public":
            stats.public_entries += 1
        elif verdict.auth_status == "unknown":
            stats.unknown_auth_entries += 1
        else:
            if (
                goal.entry_exposure == "unauthenticated_or_bypass"
                and goal.allow_bypass_join
                and any(check_bypass_route_compatibility(verdict, bp, routing)[0] for _, bp in bypasses)
            ):
                stats.bypass_matched_entries += 1

    existing_units = {u.id: u for u in store.list_units(skill_id=goal.skill_id)}
    composed_specs: list[tuple[AuditUnit, dict[str, Any]]] = []
    seen_unit_ids: set[str] = set()

    for cand in candidates:
        primary_entry = cand.entry_symbols[0] if cand.entry_symbols else ""
        uid = _unit_id(
            goal.skill_id,
            cand.impact_skill_id,
            cand.sink_target_id,
            *([primary_entry] if primary_entry else []),
        )
        seen_unit_ids.add(uid)

        pf = dict(cand.base_prefilter)
        pf["goal_id"] = goal.id
        pf["impact_skill_id"] = cand.impact_skill_id
        pf["sink_api"] = cand.sink_api
        pf["closure_closed"] = cand.closure_closed
        dep_files = list(cand.dep_files)
        extra_symbols: list[str] = list(pf.get("symbols") or [])
        shared_fact_ids: list[str] = [routing_sf.id] if routing_sf is not None else []

        if not has_auth_facts or goal.entry_exposure == "any":
            chain_kind = "any_exposure" if goal.entry_exposure == "any" else "unverified_exposure"
            applicable = True
            status = UnitStatus.pending
            pf["chain_kind"] = chain_kind
            pf["auth_status"] = "any" if chain_kind == "any_exposure" else "unknown"
            pf["priority"] = int(cand.base_prefilter.get("priority", 2))
            reason = (
                f"goal retained ({chain_kind}): {primary_entry or cand.sink_symbol} -> "
                f"{cand.sink_api} [{cand.impact_skill_id}]"
            )
            badge = "任意暴露面" if chain_kind == "any_exposure" else "待核验暴露面"
            if chain_kind == "any_exposure" and has_auth_facts and any(
                _lookup_entry_verdict(e)[1].auth_status == "public" for e in cand.entry_symbols
            ):
                stats.retained_direct_units += 1
            else:
                stats.retained_unknown_units += 1
        else:
            public_hits: list[tuple[str, SharedFact | None, EntryAuthVerdict]] = []
            unknown_hits: list[tuple[str, SharedFact | None, EntryAuthVerdict]] = []
            auth_hits: list[tuple[str, SharedFact | None, EntryAuthVerdict]] = []
            compatible_bypasses: list[tuple[str, SharedFact | None, SharedFact, AuthBypassPrimitive]] = []
            rejected_bypasses: list[dict[str, str]] = []

            for e_sym in cand.entry_symbols:
                e_sf, verdict = _lookup_entry_verdict(e_sym)
                if verdict.auth_status == "public":
                    public_hits.append((e_sym, e_sf, verdict))
                elif verdict.auth_status == "unknown":
                    unknown_hits.append((e_sym, e_sf, verdict))
                else:
                    auth_hits.append((e_sym, e_sf, verdict))
                    if goal.entry_exposure == "unauthenticated_or_bypass" and goal.allow_bypass_join:
                        for bp_sf, bp in bypasses:
                            ok, why = check_bypass_route_compatibility(verdict, bp, routing)
                            if ok:
                                compatible_bypasses.append((e_sym, e_sf, bp_sf, bp))
                            else:
                                rejected_bypasses.append({
                                    "entry_symbol": e_sym,
                                    "bypass_id": bp.id,
                                    "mechanism": bp.mechanism,
                                    "reason": why,
                                })
                                if why in _ROUTE_INCOMPATIBLE_REASONS:
                                    stats.pruned_route_incompatible_joins += 1

            if public_hits:
                chain_kind = "direct_unauth"
                applicable = True
                status = UnitStatus.pending
                for _, e_sf, _ in public_hits:
                    if e_sf is not None:
                        shared_fact_ids.append(e_sf.id)
                pf["verdict"] = "reach"
                pf["chain_kind"] = chain_kind
                pf["auth_status"] = "public"
                pf["priority"] = 3
                pf["public_entries"] = [e_sym for e_sym, _, _ in public_hits]
                reason = (
                    f"goal retained (direct_unauth): public entry {public_hits[0][0]} reaches "
                    f"{cand.sink_api} [{cand.impact_skill_id}]"
                )
                badge = "直达未授权"
                stats.retained_direct_units += 1
            elif compatible_bypasses:
                chain_kind = "bypass_join"
                applicable = True
                status = UnitStatus.pending
                matched_bp_meta: list[dict[str, str]] = []
                seen_bp_ids: set[str] = set()
                for e_sym, e_sf, bp_sf, bp in compatible_bypasses:
                    if e_sf is not None:
                        shared_fact_ids.append(e_sf.id)
                    shared_fact_ids.append(bp_sf.id)
                    ctrl_syms, ctrl_paths = _resolve_control_symbols_and_paths(
                        store,
                        bp.control_symbol_or_path,
                        symbols_by_id,
                        bp_sf.evidence_ids,
                    )
                    extra_symbols.extend(ctrl_syms)
                    dep_files.extend(ctrl_paths)
                    if bp.id not in seen_bp_ids:
                        seen_bp_ids.add(bp.id)
                        matched_bp_meta.append({
                            "entry_symbol": e_sym,
                            "bypass_id": bp.id,
                            "mechanism": bp.mechanism,
                            "control_symbol_or_path": bp.control_symbol_or_path,
                            "shared_fact_id": bp_sf.id,
                        })
                pf["verdict"] = "reach"
                pf["chain_kind"] = chain_kind
                pf["auth_status"] = "bypass_matched"
                pf["priority"] = 3
                pf["matched_bypasses"] = matched_bp_meta
                if rejected_bypasses:
                    pf["rejected_bypasses"] = rejected_bypasses
                first_hit = compatible_bypasses[0]
                reason = (
                    f"goal retained (bypass_join): entry {first_hit[0]} + bypass {first_hit[3].id} "
                    f"({first_hit[3].mechanism}) reaches {cand.sink_api} [{cand.impact_skill_id}]"
                )
                badge = "鉴权绕过拼接"
                stats.retained_bypass_units += 1
            elif (
                cand.closure_closed
                and bool(cand.entry_symbols)
                and not unknown_hits
                and bool(auth_hits)
                and goal.prune_authenticated
            ):
                chain_kind = "excluded_authenticated_entry"
                applicable = False
                status = UnitStatus.not_applicable
                for _, e_sf, _ in auth_hits:
                    if e_sf is not None:
                        shared_fact_ids.append(e_sf.id)
                pf["verdict"] = "no_reach_closed"
                pf["chain_kind"] = chain_kind
                pf["auth_status"] = "authenticated"
                pf["priority"] = 0
                if rejected_bypasses:
                    pf["rejected_bypasses"] = rejected_bypasses
                reason = "excluded_authenticated_entry"
                badge = "强鉴权排除"
                stats.pruned_authenticated_units += 1
            else:
                chain_kind = "unknown_exposure"
                applicable = True
                status = UnitStatus.pending
                for _, e_sf, _ in (*unknown_hits, *auth_hits):
                    if e_sf is not None:
                        shared_fact_ids.append(e_sf.id)
                pf["chain_kind"] = chain_kind
                pf["auth_status"] = "unknown" if (unknown_hits or not cand.entry_symbols or not cand.closure_closed) else "authenticated_retained"
                pf["priority"] = max(1, int(cand.base_prefilter.get("priority", 1)))
                if rejected_bypasses:
                    pf["rejected_bypasses"] = rejected_bypasses
                reason = (
                    f"goal retained (unknown_exposure): {primary_entry or cand.sink_symbol} -> "
                    f"{cand.sink_api} [{cand.impact_skill_id}]"
                )
                badge = "待核验暴露面"
                stats.retained_unknown_units += 1

        if shared_fact_ids:
            pf["shared_fact_ids"] = _dedup_ordered(shared_fact_ids)
        if extra_symbols:
            pf["symbols"] = _dedup_ordered(extra_symbols)
        dep_files = sorted(set(dep_files))

        unit = AuditUnit(
            id=uid,
            unit_mode=UnitMode.sink,
            target_id=cand.sink_target_id,
            skill_id=goal_skill.id,
            applicable=applicable,
            prefilter=pf,
            status=status,
            reason=reason,
            dep_files=dep_files,
        )
        ev_spec = {
            "stage": "recon" if has_auth_facts else "prefilter",
            "event_type": "node_born" if applicable else "pruned",
            "state": "exploring" if applicable else "pruned",
            "badge": badge,
            "src_symbol": primary_entry or cand.sink_symbol,
            "dst_symbol": cand.sink_symbol if primary_entry else None,
            "detail": {
                "unit_id": uid,
                "chain_kind": pf["chain_kind"],
                "impact_skill_id": cand.impact_skill_id,
                "sink_api": cand.sink_api,
                "detail": reason,
            },
        }
        composed_specs.append((unit, ev_spec))

    out_units: list[AuditUnit] = []
    seq = _next_event_seq(store, run_id)
    now = _now_iso()

    with store.transaction():
        for unit, ev in composed_specs:
            prev = existing_units.get(unit.id)
            if prev is not None and (
                prev.status in _PRESERVED_UNIT_STATUSES or bool(prev.prefilter.get("force_included"))
            ):
                out_units.append(prev)
                continue
            if prev is not None and (
                prev.status == unit.status
                and prev.applicable == unit.applicable
                and prev.target_id == unit.target_id
                and prev.prefilter == unit.prefilter
                and prev.dep_files == unit.dep_files
                and prev.reason == unit.reason
            ):
                out_units.append(prev)
                continue
            store.upsert_unit(unit)
            existing_units[unit.id] = unit
            store.insert_explore_event(
                ExploreEvent(
                    run_id=run_id,
                    seq=seq,
                    stage=ev["stage"],
                    event_type=ev["event_type"],
                    agent_role="goal_composer",
                    skill_id=goal_skill.id,
                    src_symbol=ev["src_symbol"],
                    dst_symbol=ev["dst_symbol"],
                    state=ev["state"],
                    badge=ev["badge"],
                    detail=ev["detail"],
                    created_at=now,
                )
            )
            seq += 1
            out_units.append(unit)

        # Retire stale baseline units whose candidate slice was superseded after dynamic re-indexing.
        for old_id, prev in existing_units.items():
            if old_id in seen_unit_ids:
                continue
            if prev.status in _PRESERVED_UNIT_STATUSES or bool(prev.prefilter.get("force_included")):
                out_units.append(prev)
                continue
            if prev.applicable or prev.status != UnitStatus.not_applicable:
                retired_pf = dict(prev.prefilter)
                retired_pf["chain_kind"] = "superseded_after_reindex"
                retired = prev.model_copy(
                    update={
                        "applicable": False,
                        "status": UnitStatus.not_applicable,
                        "reason": "superseded_after_reindex",
                        "prefilter": retired_pf,
                    }
                )
                store.upsert_unit(retired)

    if run_dir is not None:
        funnel_path = Path(run_dir) / GOAL_FUNNEL_FILENAME
        funnel_path.parent.mkdir(parents=True, exist_ok=True)
        funnel_path.write_text(
            json.dumps(stats.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    return out_units, stats
