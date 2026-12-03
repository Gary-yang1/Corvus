"""Project-specific source/sink discovery rules, deterministic guardrails, and coverage anomaly reporting."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .indexer.query import _symbol_matches, q_deps, q_entries, q_sinks, q_symbol
from .models import SkillSpec, SymbolRecord, TargetSymbol, UnitMode, UnitStatus
from .store import BlackboardStore

DISCOVERY_RULES_FILENAME = "discovery_rules.json"

MAX_EXTRA_SINKS = 40
MAX_ENTRY_ANNOTATIONS = 20
MAX_ENTRY_BASE_CLASSES = 20
MAX_EXTRA_CONTROLS = 20
MAX_FALLBACK_KEYWORDS_PER_SKILL = 20

_FORBIDDEN_SINK_OWNERS = frozenset({
    "java.lang.Object", "Object",
    "java.lang.String", "String",
    "java.lang.StringBuilder", "StringBuilder",
    "java.lang.StringBuffer", "StringBuffer",
    "java.lang.CharSequence", "CharSequence",
    "java.lang.Integer", "java.lang.Long", "java.lang.Boolean", "java.lang.Number",
    "Map", "List", "Set", "Collection", "Optional", "Stream", "Objects", "Arrays", "Collections",
})

_ALWAYS_FORBIDDEN_SINK_METHODS = frozenset({"toString", "equals", "hashCode"})

_GENERIC_NOISY_METHODS = frozenset({
    "get", "set", "toString", "equals", "hashCode", "valueOf",
    "size", "isEmpty", "add", "put", "remove", "of", "build",
})

_FORBIDDEN_ENTRY_ANNOTATIONS = frozenset({
    "Override", "Deprecated", "SuppressWarnings", "FunctionalInterface", "SafeVarargs",
    "Nullable", "NotNull", "NonNull", "Nonnull",
    "Data", "Getter", "Setter", "Builder", "Slf4j", "Log4j2", "ToString", "EqualsAndHashCode",
    "AllArgsConstructor", "NoArgsConstructor", "RequiredArgsConstructor",
    "Component", "Service", "Repository", "Autowired", "Resource", "Bean", "Configuration",
    "Transactional", "Value", "Qualifier", "Primary", "Lazy", "Scope", "Profile",
})

_FORBIDDEN_BASE_CLASSES = frozenset({
    "Object", "java.lang.Object", "Serializable", "java.io.Serializable",
    "Cloneable", "java.lang.Cloneable", "Comparable", "java.lang.Comparable",
    "Exception", "java.lang.Exception", "RuntimeException", "java.lang.RuntimeException",
})

_SUSPECTED_ENTRY_MARKERS = (
    "Controller", "Resource", "Endpoint", "Servlet", "Action", "Handler", "Router", "Rpc", "Api",
)

_JDK_EDGE_PREFIXES = (
    "java:java.lang.", "java:java.util.", "java:java.io.", "java:java.nio.",
    "java:java.math.", "java:java.time.", "java:java.text.", "java:java.net.URI",
    "java:java.security.", "java:org.slf4j.", "java:org.apache.logging.",
)

_BENIGN_EDGE_ROOTS = frozenset({
    "Arrays", "Base64", "BigDecimal", "BigInteger", "Boolean", "Byte", "Character",
    "Collections", "Collectors", "Double", "Duration", "Float", "Instant", "Integer",
    "LocalDate", "LocalDateTime", "Long", "Math", "Matcher", "Objects", "Optional",
    "Paths", "Pattern", "Short", "StandardCharsets", "Stream", "String", "StringBuilder",
    "StringBuffer", "System", "Thread", "UUID", "log", "logger", "LOG", "LOGGER",
})

# High-signal dependency clues mapped to skill IDs for Phase 3 coverage anomaly checks.
_SKILL_DEP_CLUES: dict[str, tuple[str, ...]] = {
    "expression-injection": (
        "freemarker", "velocity", "groovy", "ognl", "mvel", "aviator", "qlexpress",
        "beetl", "jfinal", "jexl", "commons-text", "thymeleaf", "spring-expression", "janino",
    ),
    "jndi-jdbc-injection": (
        "mysql-connector", "mariadb-java-client", "h2", "postgresql", "derby",
        "druid", "hikaricp", "db2jcc", "ojdbc", "mssql-jdbc", "sqlite-jdbc", "clickhouse",
    ),
    "deserialization": (
        "fastjson", "jackson-databind", "snakeyaml", "hessian", "xstream",
        "kryo", "shiro", "commons-collections", "fst",
    ),
    "sql-injection": (
        "mybatis", "hibernate", "spring-jdbc", "spring-boot-starter-jdbc",
        "spring-boot-starter-data-jpa", "jooq", "beetlsql", "jfinal",
    ),
    "xxe": (
        "dom4j", "jdom", "xerces", "woodstox", "jaxb", "poi-ooxml", "xstream",
    ),
    "ssrf": (
        "httpclient", "okhttp", "jsoup", "hutool-http", "webflux", "openfeign",
    ),
    "cmd-injection": (
        "commons-exec", "zt-exec",
    ),
    "ldap-xpath-nosql-injection": (
        "spring-ldap", "unboundid-ldapsdk", "jedis", "lettuce", "mongodb", "redisson",
    ),
    "path-traversal-file": (
        "commons-io", "commons-fileupload", "zip4j",
    ),
}

_ANN_NAME_RE = re.compile(r"@([A-Za-z_][A-Za-z0-9_.]*)")
_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z_][A-Za-z0-9_.*]*)\s*;", re.M)


# ---------------------------------------------------------------- models

class _RuleModel(BaseModel):
    model_config = ConfigDict(extra="forbid", use_enum_values=True)


class EntryAnnotationRule(_RuleModel):
    annotation: str
    kind: str = "web"
    reason: str = ""


class EntryBaseClassRule(_RuleModel):
    base_class: str
    methods: list[str] = Field(default_factory=list)
    kind: str = "web"
    reason: str = ""


class SinkRule(_RuleModel):
    owner: str
    method: str
    skill_id: str
    category: str = ""
    reason: str = ""


class ControlRule(_RuleModel):
    type_name: str
    category: str
    reason: str = ""


class DiscoveryRules(_RuleModel):
    frameworks: list[str] = Field(default_factory=list)
    entry_annotations: list[EntryAnnotationRule] = Field(default_factory=list)
    entry_base_classes: list[EntryBaseClassRule] = Field(default_factory=list)
    extra_sinks: list[SinkRule] = Field(default_factory=list)
    extra_controls: list[ControlRule] = Field(default_factory=list)
    fallback_keywords: dict[str, list[str]] = Field(default_factory=dict)

    def is_empty(self) -> bool:
        return not (
            self.frameworks
            or self.entry_annotations
            or self.entry_base_classes
            or self.extra_sinks
            or self.extra_controls
            or any(self.fallback_keywords.values())
        )

    def has_index_rules(self) -> bool:
        return bool(
            self.entry_annotations
            or self.entry_base_classes
            or self.extra_sinks
            or self.extra_controls
            or any(self.fallback_keywords.values())
        )

    def total_rules(self) -> int:
        return (
            len(self.entry_annotations)
            + len(self.entry_base_classes)
            + len(self.extra_sinks)
            + len(self.extra_controls)
            + sum(len(v) for v in self.fallback_keywords.values())
        )


def merge_discovery_rules(base: DiscoveryRules, extra: DiscoveryRules) -> DiscoveryRules:
    """Merge two `DiscoveryRules` deterministically without duplicate entries."""
    frameworks = list(dict.fromkeys([*base.frameworks, *extra.frameworks]))

    ann_map: dict[str, EntryAnnotationRule] = {}
    for r in (*base.entry_annotations, *extra.entry_annotations):
        key = r.annotation.lstrip("@").rsplit(".", 1)[-1]
        ann_map[key] = r

    base_map: dict[str, EntryBaseClassRule] = {}
    for r in (*base.entry_base_classes, *extra.entry_base_classes):
        key = r.base_class.removeprefix("java:")
        if key in base_map:
            prev = base_map[key]
            methods = [] if (not prev.methods or not r.methods) else list(dict.fromkeys([*prev.methods, *r.methods]))
            base_map[key] = EntryBaseClassRule(
                base_class=r.base_class, methods=methods, kind=r.kind or prev.kind, reason=r.reason or prev.reason,
            )
        else:
            base_map[key] = r

    sink_map: dict[tuple[str, str, str], SinkRule] = {}
    for r in (*base.extra_sinks, *extra.extra_sinks):
        sink_map[(r.owner.removeprefix("java:"), r.method, r.skill_id)] = r

    ctrl_map: dict[str, ControlRule] = {}
    for r in (*base.extra_controls, *extra.extra_controls):
        ctrl_map[r.type_name.removeprefix("java:").lstrip("@")] = r

    kw_map: dict[str, list[str]] = {k: list(v) for k, v in base.fallback_keywords.items() if v}
    for sid, pats in extra.fallback_keywords.items():
        merged = list(dict.fromkeys([*kw_map.get(sid, []), *pats]))
        if merged:
            kw_map[sid] = merged

    return DiscoveryRules(
        frameworks=frameworks,
        entry_annotations=list(ann_map.values()),
        entry_base_classes=list(base_map.values()),
        extra_sinks=list(sink_map.values()),
        extra_controls=list(ctrl_map.values()),
        fallback_keywords=kw_map,
    )


def load_discovery_rules(run_dir: Path) -> DiscoveryRules:
    path = Path(run_dir) / DISCOVERY_RULES_FILENAME
    if not path.is_file():
        return DiscoveryRules()
    data = json.loads(path.read_text(encoding="utf-8"))
    return DiscoveryRules.model_validate(data)


def save_discovery_rules(run_dir: Path, rules: DiscoveryRules) -> Path:
    path = Path(run_dir) / DISCOVERY_RULES_FILENAME
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(rules.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return path


# ---------------------------------------------------------------- deterministic guardrails

def _collect_snapshot_evidence(
    store: BlackboardStore,
    src_root: Path | None = None,
) -> dict[str, set[str]]:
    """Collect indexed types, annotations, edges, deps, and optional source imports for existence checks."""
    fqcns: set[str] = set()
    simple_names: set[str] = set()
    annotations: set[str] = set()
    dep_groups: set[str] = set()
    dep_tokens: set[str] = set()
    import_packages: set[str] = set()

    def _add_type(raw: str) -> None:
        clean = raw.removeprefix("java:").split("#", 1)[0].split("(", 1)[0].removesuffix("[]").strip()
        if not clean or clean == "?":
            return
        fqcns.add(clean)
        simple = clean.rsplit(".", 1)[-1]
        if simple:
            simple_names.add(simple)

    for sym in store.list_symbols():
        if sym.kind == "dep":
            sig = sym.signature.lower()
            parts = sym.signature.split(":")
            if len(parts) >= 2:
                if parts[0]:
                    dep_groups.add(parts[0].lower())
                dep_tokens.add(parts[1].lower())
            dep_tokens.add(sig)
        elif sym.kind in ("class", "method", "field"):
            _add_type(sym.id)

    for edge in store.list_edges():
        _add_type(edge.src)
        _add_type(edge.dst)

    has_details = store.conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='index_details'"
    ).fetchone()
    if has_details is not None:
        for row in store.conn.execute("SELECT detail_json FROM index_details").fetchall():
            detail = json.loads(row["detail_json"])
            for ann in detail.get("annotations", ()):
                m = _ANN_NAME_RE.match(str(ann).strip())
                if m:
                    full = m.group(1)
                    annotations.add(full)
                    annotations.add(full.rsplit(".", 1)[-1])
            for key in ("owner", "type", "return_type"):
                val = detail.get(key)
                if isinstance(val, str) and val:
                    _add_type(val)
            for p in detail.get("parameters", ()):
                if isinstance(p, str) and p:
                    _add_type(p)

    # Optionally scan .java imports/annotations from snapshot src_root (auto-discover sibling `src/` when omitted).
    eff_root = src_root
    if eff_root is None and (store.db_path.parent / "src").is_dir():
        eff_root = store.db_path.parent / "src"
    run_dir_cand = store.db_path.parent if getattr(store, "db_path", None) else (eff_root.parent if eff_root else None)
    if eff_root is not None and eff_root.is_dir():
        java_files = [
            f.path for f in store.list_files()
            if f.in_scope and f.path.endswith(".java")
        ]
        if not java_files:
            java_files = [
                p.relative_to(eff_root).as_posix()
                for p in eff_root.rglob("*.java")
                if not p.is_symlink() and p.is_file()
            ]
        for rel in java_files:
            p = (run_dir_cand / rel) if (rel.startswith("decompiled/") and run_dir_cand is not None) else (eff_root / rel)
            if not p.is_file():
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
            for imp in _IMPORT_RE.findall(text):
                if imp.endswith(".*"):
                    import_packages.add(imp[:-2])
                else:
                    _add_type(imp)
                    pkg = imp.rpartition(".")[0]
                    if pkg:
                        import_packages.add(pkg)
            for m in _ANN_NAME_RE.finditer(text):
                full = m.group(1)
                annotations.add(full)
                annotations.add(full.rsplit(".", 1)[-1])

    return {
        "fqcns": fqcns,
        "simple_names": simple_names,
        "annotations": annotations,
        "dep_groups": dep_groups,
        "dep_tokens": dep_tokens,
        "import_packages": import_packages,
    }


def _type_exists(raw_type: str, evidence: dict[str, set[str]]) -> bool:
    clean = raw_type.removeprefix("java:").lstrip("@").strip()
    if not clean:
        return False
    simple = clean.rsplit(".", 1)[-1]
    pkg = clean.rpartition(".")[0]
    if clean in evidence["fqcns"] or simple in evidence["simple_names"]:
        return True
    if pkg and pkg in evidence["import_packages"]:
        return True
    lower_clean = clean.lower()
    lower_pkg = pkg.lower()
    for grp in evidence["dep_groups"]:
        if len(grp) >= 5 and (lower_clean.startswith(grp + ".") or lower_pkg == grp):
            return True
    # Match distinctive dependency artifact tokens only when package/class name strongly references it
    if len(simple) >= 5:
        lower_simple = simple.lower()
        for tok in evidence["dep_tokens"]:
            if len(tok) >= 4 and tok in lower_simple:
                return True
    return False


def validate_discovery_rules(
    rules: DiscoveryRules,
    store: BlackboardStore,
    skills: Mapping[str, SkillSpec] | Sequence[SkillSpec],
    *,
    src_root: Path | None = None,
) -> tuple[DiscoveryRules, list[str]]:
    """Validate LLM-proposed `DiscoveryRules` against deterministic anti-noise & existence guardrails."""
    enabled_skills = set(skills.keys()) if isinstance(skills, Mapping) else {s.id for s in skills}
    evidence = _collect_snapshot_evidence(store, src_root=src_root)
    rejected: list[str] = []

    frameworks = list(dict.fromkeys(f.strip() for f in rules.frameworks if f and f.strip()))

    # 1. entry_annotations
    clean_anns: list[EntryAnnotationRule] = []
    seen_anns: set[str] = set()
    for r in rules.entry_annotations:
        ann = r.annotation.lstrip("@").strip()
        simple = ann.rsplit(".", 1)[-1]
        if not simple or "*" in ann or "?" in ann:
            rejected.append(f"entry_annotation '{r.annotation}' rejected: empty or wildcard")
            continue
        if simple in _FORBIDDEN_ENTRY_ANNOTATIONS:
            rejected.append(f"entry_annotation '@{simple}' rejected: generic non-entry annotation")
            continue
        if ann not in evidence["annotations"] and simple not in evidence["annotations"]:
            rejected.append(f"entry_annotation '@{ann}' rejected: not found in snapshot")
            continue
        if simple in seen_anns:
            continue
        if len(clean_anns) >= MAX_ENTRY_ANNOTATIONS:
            rejected.append(f"entry_annotation '@{ann}' rejected: exceeds limit ({MAX_ENTRY_ANNOTATIONS})")
            continue
        seen_anns.add(simple)
        clean_anns.append(EntryAnnotationRule(annotation=ann, kind=r.kind or "web", reason=r.reason))

    # 2. entry_base_classes
    clean_bases: list[EntryBaseClassRule] = []
    seen_bases: set[str] = set()
    for r in rules.entry_base_classes:
        base = r.base_class.removeprefix("java:").strip()
        if not base or "*" in base or "?" in base:
            rejected.append(f"entry_base_class '{r.base_class}' rejected: empty or wildcard")
            continue
        if base in _FORBIDDEN_BASE_CLASSES or base.rsplit(".", 1)[-1] in _FORBIDDEN_BASE_CLASSES:
            rejected.append(f"entry_base_class '{base}' rejected: overly broad base class")
            continue
        if not _type_exists(base, evidence):
            rejected.append(f"entry_base_class '{base}' rejected: not found in snapshot or dependencies")
            continue
        if base in seen_bases:
            continue
        if len(clean_bases) >= MAX_ENTRY_BASE_CLASSES:
            rejected.append(f"entry_base_class '{base}' rejected: exceeds limit ({MAX_ENTRY_BASE_CLASSES})")
            continue
        seen_bases.add(base)
        clean_bases.append(EntryBaseClassRule(
            base_class=base,
            methods=[m.strip() for m in r.methods if m and m.strip()],
            kind=r.kind or "web",
            reason=r.reason,
        ))

    # 3. extra_sinks
    clean_sinks: list[SinkRule] = []
    seen_sinks: set[tuple[str, str, str]] = set()
    for r in rules.extra_sinks:
        owner = r.owner.removeprefix("java:").strip()
        method = r.method.strip()
        sid = r.skill_id.strip()
        if not owner or "*" in owner or "?" in owner:
            rejected.append(f"extra_sink '{r.owner}#{r.method}' rejected: empty or wildcard owner")
            continue
        if not method or "*" in method or "?" in method:
            rejected.append(f"extra_sink '{owner}#{r.method}' rejected: empty or wildcard method")
            continue
        if owner in _FORBIDDEN_SINK_OWNERS or owner.startswith("java.util.") or owner.startswith("java.lang.String"):
            rejected.append(f"extra_sink '{owner}#{method}' rejected: forbidden stdlib/generic owner")
            continue
        if method in _ALWAYS_FORBIDDEN_SINK_METHODS:
            rejected.append(f"extra_sink '{owner}#{method}' rejected: forbidden generic Object method")
            continue
        if method in _GENERIC_NOISY_METHODS:
            if "." not in owner or owner.startswith(("java.", "javax.", "jakarta.")):
                rejected.append(
                    f"extra_sink '{owner}#{method}' rejected: generic short method requires explicit project/third-party FQCN"
                )
                continue
        if sid not in enabled_skills:
            rejected.append(f"extra_sink '{owner}#{method}' rejected: skill_id '{sid}' is not enabled")
            continue
        if not _type_exists(owner, evidence):
            rejected.append(f"extra_sink '{owner}#{method}' rejected: owner not found in snapshot or dependencies")
            continue
        key = (owner, method, sid)
        if key in seen_sinks:
            continue
        if len(clean_sinks) >= MAX_EXTRA_SINKS:
            rejected.append(f"extra_sink '{owner}#{method}' rejected: exceeds limit ({MAX_EXTRA_SINKS})")
            continue
        seen_sinks.add(key)
        clean_sinks.append(SinkRule(
            owner=owner, method=method, skill_id=sid, category=r.category.strip() or sid, reason=r.reason,
        ))

    # 4. extra_controls
    clean_controls: list[ControlRule] = []
    seen_controls: set[str] = set()
    for r in rules.extra_controls:
        tname = r.type_name.removeprefix("java:").lstrip("@").strip()
        if not tname or "*" in tname or "?" in tname or tname in _FORBIDDEN_BASE_CLASSES:
            rejected.append(f"extra_control '{r.type_name}' rejected: invalid or overly broad type")
            continue
        ann_hit = tname in evidence["annotations"] or tname.rsplit(".", 1)[-1] in evidence["annotations"]
        if not ann_hit and not _type_exists(tname, evidence):
            rejected.append(f"extra_control '{tname}' rejected: not found in snapshot or dependencies")
            continue
        if tname in seen_controls:
            continue
        if len(clean_controls) >= MAX_EXTRA_CONTROLS:
            rejected.append(f"extra_control '{tname}' rejected: exceeds limit ({MAX_EXTRA_CONTROLS})")
            continue
        seen_controls.add(tname)
        clean_controls.append(ControlRule(type_name=tname, category=r.category.strip() or "custom_control", reason=r.reason))

    # 5. fallback_keywords
    clean_keywords: dict[str, list[str]] = {}
    for sid, patterns in rules.fallback_keywords.items():
        if sid not in enabled_skills:
            rejected.append(f"fallback_keywords[{sid}] rejected: skill_id '{sid}' is not enabled")
            continue
        accepted: list[str] = []
        for pat in patterns:
            pat_str = pat.strip()
            if len(pat_str) < 4 or pat_str in (".*", ".+", r"\w+", r"\S+"):
                rejected.append(f"fallback_keywords[{sid}] '{pat}' rejected: overly broad pattern")
                continue
            try:
                re.compile(pat_str)
            except re.error as exc:
                rejected.append(f"fallback_keywords[{sid}] '{pat}' rejected: invalid regex ({exc})")
                continue
            if pat_str not in accepted:
                if len(accepted) >= MAX_FALLBACK_KEYWORDS_PER_SKILL:
                    rejected.append(
                        f"fallback_keywords[{sid}] '{pat}' rejected: exceeds limit ({MAX_FALLBACK_KEYWORDS_PER_SKILL})"
                    )
                    continue
                accepted.append(pat_str)
        if accepted:
            clean_keywords[sid] = accepted

    return (
        DiscoveryRules(
            frameworks=frameworks,
            entry_annotations=clean_anns,
            entry_base_classes=clean_bases,
            extra_sinks=clean_sinks,
            extra_controls=clean_controls,
            fallback_keywords=clean_keywords,
        ),
        rejected,
    )


# ---------------------------------------------------------------- Phase 3 coverage anomaly report

@dataclass
class CoverageAnomalies:
    skill_zero_hits: list[tuple[str, list[str]]] = field(default_factory=list)
    skill_counts: dict[str, tuple[int, int]] = field(default_factory=dict)  # skill_id -> (retained, total)
    suspected_entry_files: list[str] = field(default_factory=list)
    top_unresolved_edges: list[tuple[str, int]] = field(default_factory=list)
    rejected_rules: list[str] = field(default_factory=list)
    transitive_business_deps: list[tuple[str, list[str]]] = field(default_factory=list)
    shell_materialized_jars: list[str] = field(default_factory=list)
    failed_decompile_classes: list[tuple[str, list[str]]] = field(default_factory=list)
    thin_repo_starters: list[str] = field(default_factory=list)
    report_text: str = ""

    @property
    def has_anomalies(self) -> bool:
        return bool(
            self.skill_zero_hits
            or self.suspected_entry_files
            or self.top_unresolved_edges
            or self.rejected_rules
            or self.transitive_business_deps
            or self.shell_materialized_jars
            or self.failed_decompile_classes
            or self.thin_repo_starters
        )


def analyze_coverage_anomalies(
    store: BlackboardStore,
    skills: Mapping[str, SkillSpec] | Sequence[SkillSpec],
    *,
    rejected_rules: Sequence[str] = (),
    run_dir: Path | None = None,
) -> CoverageAnomalies:
    """Compute deterministic index/prefilter coverage anomalies for Phase 3 Recon audit."""
    from .deps_fetcher import is_generic_framework_group, load_materialized_deps

    skill_list = list(skills.values()) if isinstance(skills, Mapping) else list(skills)
    units = store.list_units()
    by_skill_retained: Counter[str] = Counter()
    by_skill_total: Counter[str] = Counter()
    for u in units:
        by_skill_total[u.skill_id] += 1
        if u.applicable and u.status != UnitStatus.not_applicable:
            by_skill_retained[u.skill_id] += 1

    skill_counts = {s.id: (by_skill_retained[s.id], by_skill_total[s.id]) for s in skill_list}

    # 1. Zero-hit skills with matching high-signal dependencies
    dep_symbols = q_deps(store)
    deps = [d.signature for d in dep_symbols]
    deps_lower = [(d, d.lower()) for d in deps]
    skill_zero_hits: list[tuple[str, list[str]]] = []
    for s in skill_list:
        if by_skill_retained[s.id] > 0:
            continue
        clues = _SKILL_DEP_CLUES.get(s.id, ())
        matched_deps = [orig for orig, low in deps_lower if any(c in low for c in clues)]
        if matched_deps:
            skill_zero_hits.append((s.id, matched_deps[:8]))

    # 2. Suspected entry Java files with 0 indexed entry targets
    symbols_by_id = {s.id: s for s in store.list_symbols()}
    entry_paths: set[str] = set()
    for entry in q_entries(store):
        if not entry.enabled:
            continue
        sym = symbols_by_id.get(entry.symbol_id)
        if sym and sym.path:
            entry_paths.add(sym.path)

    java_paths: set[str] = {
        f.path for f in store.list_files() if f.in_scope and f.path.endswith(".java")
    }
    if not java_paths:
        java_paths = {s.path for s in symbols_by_id.values() if s.kind == "class" and s.path and s.path.endswith(".java")}

    suspected_entry_files: list[str] = []
    for rel in sorted(java_paths):
        if rel in entry_paths:
            continue
        stem = Path(rel).stem
        if any(marker in stem for marker in _SUSPECTED_ENTRY_MARKERS):
            suspected_entry_files.append(rel)
    suspected_entry_files = suspected_entry_files[:30]

    # 3. Top 20 unresolved non-JDK call edges
    unresolved_counter: Counter[str] = Counter()
    for edge in store.list_edges():
        if edge.kind != "call" or edge.resolved:
            continue
        dst = edge.dst
        if dst.startswith(_JDK_EDGE_PREFIXES):
            continue
        owner_expr = dst.removeprefix("java:").partition("#")[0]
        root_ident = re.split(r"[.(\[]", owner_expr, maxsplit=1)[0]
        if root_ident in _BENIGN_EDGE_ROOTS:
            continue
        unresolved_counter[dst] += 1
    top_unresolved = sorted(unresolved_counter.items(), key=lambda kv: (-kv[1], kv[0]))[:20]

    # 5 & 6. Materialized dependency JAR inspection: transitive business sub-modules, shell starters, failed classes
    eff_run_dir = run_dir if run_dir is not None else (store.db_path.parent if getattr(store, "db_path", None) else None)
    mat_records = load_materialized_deps(eff_run_dir) if eff_run_dir is not None else []
    mat_ga = {
        (str(r.get("group_id") or "").strip(), str(r.get("artifact_id") or "").strip())
        for r in mat_records
    }
    transitive_business_deps: list[tuple[str, list[str]]] = []
    shell_materialized_jars: list[str] = []
    failed_decompile_classes: list[tuple[str, list[str]]] = []
    for rec in mat_records:
        g = str(rec.get("group_id") or "").strip()
        a = str(rec.get("artifact_id") or "").strip()
        v = str(rec.get("version") or "").strip()
        parent_coord = f"{g}:{a}:{v}" if v else f"{g}:{a}"
        total_outer = int(rec.get("total_outer_classes") or 0)
        if total_outer <= 3:
            shell_materialized_jars.append(f"{parent_coord} (outer_classes={total_outer})")
        child_coords: list[str] = []
        for td in rec.get("transitive_deps") or ():
            cg = str(td.get("group_id") or "").strip()
            ca = str(td.get("artifact_id") or "").strip()
            cv = str(td.get("version") or "").strip()
            if not cg or not ca:
                continue
            if (cg, ca) in mat_ga or is_generic_framework_group(cg):
                continue
            child_coords.append(f"{cg}:{ca}:{cv}" if cv else f"{cg}:{ca}")
        if child_coords:
            transitive_business_deps.append((parent_coord, child_coords[:15]))
        failed_cls = [str(c) for c in (rec.get("failed_classes") or ()) if c]
        if failed_cls:
            failed_decompile_classes.append((parent_coord, failed_cls[:15]))

    # 7. Thin-repo unmaterialized business starter clue (when 0 JARs materialized so far)
    existing_dep_gap_needs = [
        g.need or "" for g in store.list_gaps() if g.type == "missing_artifact"
    ]
    thin_repo_starters: list[str] = []
    if not mat_records and len(java_paths) <= 30:
        for dep_sym in dep_symbols:
            dg = str(dep_sym.details.get("group_id") or "").strip()
            da = str(dep_sym.details.get("artifact_id") or "").strip()
            if not dg or not da or is_generic_framework_group(dg):
                continue
            # Do not re-trigger Phase 3 on deps that Phase 2 already attempted & recorded a missing_artifact Gap for
            ga_prefix = f"{dg}:{da}"
            if any(ga_prefix in need for need in existing_dep_gap_needs):
                continue
            low_a = da.lower()
            if any(tok in low_a for tok in ("starter", "core", "sdk", "module", "plugin", "engine", "bi")):
                if dep_sym.signature not in thin_repo_starters:
                    thin_repo_starters.append(dep_sym.signature)
        thin_repo_starters = thin_repo_starters[:15]

    # Render concise structured report
    lines = ["### 1. 各启用技能预筛命中统计"]
    for s in skill_list:
        ret, tot = skill_counts[s.id]
        lines.append(f"- `{s.id}` ({s.unit_mode}): retained={ret} / total={tot}")
    if skill_zero_hits:
        lines.append("\n### 1b. 依赖存在但对应技能 0 命中（高优先级盲区）")
        for sid, matched in skill_zero_hits:
            lines.append(f"- `{sid}`: retained=0, 相关依赖: {', '.join(matched)}")

    lines.append("\n### 2. 疑似入口类文件但 0 识别入口（前 30 个）")
    if suspected_entry_files:
        for rel in suspected_entry_files:
            lines.append(f"- `{rel}`")
    else:
        lines.append("- （无）")

    lines.append("\n### 3. 高频未解析调用边（Top 20 unresolved_edges）")
    if top_unresolved:
        for dst, cnt in top_unresolved:
            lines.append(f"- `{dst}` ({cnt} 次调用)")
    else:
        lines.append("- （无）")

    rejected_list = list(rejected_rules)
    if rejected_list:
        lines.append("\n### 4. Phase 1 被护栏拒绝的规则（可修正为更精确的 FQCN/方法名）")
        for reason in rejected_list:
            lines.append(f"- {reason}")

    if shell_materialized_jars or transitive_business_deps:
        lines.append("\n### 5. 已物化依赖 JAR 的二级业务传递子模块（可在 `missing_dependency_jars` 中拉取）")
        for sh in shell_materialized_jars:
            lines.append(f"- 疑似空壳/聚合 Starter：`{sh}`（核心实现可能在下方传递子模块中）")
        for parent_coord, children in transitive_business_deps:
            lines.append(f"- `{parent_coord}` 依赖未物化业务子模块: {', '.join(children)}")

    if failed_decompile_classes:
        lines.append("\n### 6. 反编译失败 / 疑似加密加壳类（盲区告警）")
        for coord, cls_list in failed_decompile_classes:
            lines.append(f"- `{coord}` ({len(cls_list)} 个失败类样例): {', '.join(cls_list[:8])}")

    if thin_repo_starters:
        lines.append("\n### 7. 薄壳仓库未物化业务/Starter 依赖（若核心代码在闭源 JAR 中，请输出 `missing_dependency_jars`）")
        for dep_sig in thin_repo_starters:
            lines.append(f"- `{dep_sig}`")

    return CoverageAnomalies(
        skill_zero_hits=skill_zero_hits,
        skill_counts=skill_counts,
        suspected_entry_files=suspected_entry_files,
        top_unresolved_edges=top_unresolved,
        rejected_rules=rejected_list,
        transitive_business_deps=transitive_business_deps,
        shell_materialized_jars=shell_materialized_jars,
        failed_decompile_classes=failed_decompile_classes,
        thin_repo_starters=thin_repo_starters,
        report_text="\n".join(lines),
    )


def build_coverage_anomaly_report(
    store: BlackboardStore,
    skills: Mapping[str, SkillSpec] | Sequence[SkillSpec],
    *,
    rejected_rules: Sequence[str] = (),
    run_dir: Path | None = None,
) -> str:
    """Return a deterministic text report highlighting index/prefilter blind spots."""
    return analyze_coverage_anomalies(
        store, skills, rejected_rules=rejected_rules, run_dir=run_dir,
    ).report_text


# ---------------------------------------------------------------- target resolution & user targets

def resolve_target_symbols(store: BlackboardStore, raw_symbol: str) -> list[SymbolRecord]:
    """Resolve a canonical symbol ID or shorthand (e.g. `Class#method`) to real indexed symbols."""
    name = raw_symbol.strip()
    if not name:
        return []
    exact = store.get_symbol(name)
    if exact is not None:
        return [exact]
    single = q_symbol(store, name)
    if single is not None:
        rec = store.get_symbol(single.id)
        if rec is not None:
            return [rec]
    matches = [sym for sym in store.list_symbols() if _symbol_matches(sym.id, name)]
    # Prefer method symbols when '#' is present
    if "#" in name:
        methods = [sym for sym in matches if sym.kind == "method"]
        if methods:
            return methods
    return matches


def resolve_target_symbol(store: BlackboardStore, raw_symbol: str) -> SymbolRecord | None:
    """Resolve to a single best matching indexed symbol (or None when nonexistent)."""
    matches = resolve_target_symbols(store, raw_symbol)
    if not matches:
        return None
    if len(matches) == 1:
        return matches[0]
    # Prefer non-synthetic snapshot symbol with path
    with_path = [m for m in matches if m.path]
    return with_path[0] if len(with_path) == 1 else matches[0]


def upsert_target_with_details(
    store: BlackboardStore,
    target: TargetSymbol,
    details: dict[str, Any] | None = None,
) -> None:
    """Persist a `TargetSymbol` and its optional metadata in `index_details` atomically."""
    with store.transaction(immediate=True) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS index_details (id TEXT PRIMARY KEY, detail_json TEXT NOT NULL)"
        )
        store.upsert_targets([target])
        if details:
            conn.execute(
                "INSERT INTO index_details (id, detail_json) VALUES (?, ?) "
                "ON CONFLICT (id) DO UPDATE SET detail_json=excluded.detail_json",
                (target.id, json.dumps(details, ensure_ascii=False, sort_keys=True)),
            )


def parse_target_include_entry(raw: str | dict[str, Any]) -> tuple[str | None, str, str, str]:
    """Parse a `corvus.yaml` `targets.include` entry into `(skill_id, kind, symbol, reason)`."""
    if isinstance(raw, dict):
        skill_id = str(raw.get("skill") or raw.get("skill_id") or "").strip() or None
        kind = str(raw.get("kind") or "sink").strip().lower()
        symbol = str(raw.get("symbol") or "").strip()
        reason = str(raw.get("reason") or "").strip()
        return skill_id, kind, symbol, reason

    text = str(raw).strip()
    parts = text.split(":", 2)
    if len(parts) == 3 and parts[1].strip().lower() in ("entry", "sink", "config"):
        return parts[0].strip() or None, parts[1].strip().lower(), parts[2].strip(), ""
    if len(parts) >= 2 and parts[0].strip().lower() in ("entry", "sink", "config"):
        return None, parts[0].strip().lower(), text.split(":", 1)[1].strip(), ""
    return None, "sink", text, ""


def apply_user_targets(
    store: BlackboardStore,
    includes: Sequence[str | dict[str, Any]],
    skills: Mapping[str, SkillSpec] | Sequence[SkillSpec],
) -> list[TargetSymbol]:
    """Resolve and persist `corvus.yaml` `targets.include` items as `source='user'` targets."""
    enabled_skills = set(skills.keys()) if isinstance(skills, Mapping) else {s.id for s in skills}
    added: list[TargetSymbol] = []
    for raw in includes:
        skill_id, kind, symbol_ref, reason = parse_target_include_entry(raw)
        if kind not in ("entry", "sink", "config") or not symbol_ref:
            continue
        if skill_id is not None and enabled_skills and skill_id not in enabled_skills:
            continue
        resolved = resolve_target_symbols(store, symbol_ref)
        for sym in resolved:
            suffix = f"user:{skill_id}" if skill_id else "user"
            target = TargetSymbol(
                id=f"{kind}:{sym.id}@{suffix}",
                symbol_id=sym.id,
                target_kind=UnitMode(kind),
                protocol_or_category=suffix,
                path_or_pattern=reason or sym.signature or sym.id,
                source="user",
                enabled=True,
            )
            details: dict[str, Any] = {"reason": reason}
            if skill_id:
                details["skill_id"] = skill_id
            if kind == "sink":
                details["caller_symbol"] = sym.id
                details["all_args_constant"] = False
            if sym.path:
                details["path"] = sym.path
            if sym.start_line is not None:
                details["line"] = sym.start_line
            if sym.end_line is not None:
                details["end_line"] = sym.end_line
            upsert_target_with_details(store, target, details)
            added.append(target)
    return added
