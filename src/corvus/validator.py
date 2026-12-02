"""Evidence verification, relevance checking, negative proofs, and unit status derivation.

Implements the hard contracts in docs/data-model.md §4 & §6.2 and docs/analysis.md §5.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .models import (
    EvidenceKind,
    EvidenceRecord,
    HypStatus,
    RequiredStep,
    SkillSpec,
    SnapshotFile,
    StepAnswerRecord,
    UnitConclusion,
    UnitStatus,
    config_symbol_id,
    dep_symbol_id,
)
from .store import BlackboardStore

MAX_EVIDENCE_LINES = 80

# Built-in deterministic index / exhaustive scan operations valid for negative_index_proof.
NEGATIVE_PROOF_OPS = frozenset({
    "q.filters",
    "q.config",
    "q.deps",
    "q.sinks",
    "q.entries",
    "q.callers",
    "q.callees",
    "q.impls",
    "q.mapper",
    "q.symbol",
    "fs.grep",
})

_CONFIG_FILE_PATTERNS = (
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "MANIFEST.MF",
    "web.xml",
    "mybatis-config.xml",
    "application*.yml",
    "application*.yaml",
    "application*.properties",
    "bootstrap*.yml",
    "bootstrap*.yaml",
    "bootstrap*.properties",
    "*.yml",
    "*.yaml",
    "*.properties",
)

_POM_PROP_RE = re.compile(r"<([A-Za-z0-9._-]+)>\s*([^<]+?)\s*</\1>")
_POM_DEP_BLOCK_RE = re.compile(r"<dependency\b[^>]*>(.*?)</dependency>", re.DOTALL)
_XML_TAG_CACHE: dict[str, re.Pattern[str]] = {
    tag: re.compile(rf"<{tag}>\s*([^<]+?)\s*</{tag}>")
    for tag in ("groupId", "artifactId", "version")
}
_GRADLE_DEP_RE = re.compile(r"""['"]([A-Za-z0-9._-]+:[A-Za-z0-9._-]+:[A-Za-z0-9._+${}-]+)['"]""")
_YAML_KV_RE = re.compile(r"^(\s*)([A-Za-z0-9_.-]+)\s*:(?:\s*(.*?))?\s*$")
_PROP_KV_RE = re.compile(r"^\s*([^#!\s=:][^=:]*?)\s*[=:]\s*(.*?)\s*$")


# ---------------------------------------------------------------- models

class EvidenceInput(BaseModel):
    model_config = ConfigDict(use_enum_values=True, extra="ignore")

    id: str = ""
    kind: EvidenceKind = EvidenceKind.code
    path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    quote: str = ""
    role: str = ""
    observation: str = ""
    tool_call_id: str | None = None
    exchange_id: str | None = None
    item: str | None = None
    sha256: str | None = None
    blob_oid: str | None = None
    producer: str = ""
    attempt_ref: str | None = None


class VerifiedEvidence(BaseModel):
    model_config = ConfigDict(use_enum_values=True)

    kind: EvidenceKind
    path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    sha256: str
    quote: str = ""
    raw_excerpt: str = ""
    relocated: bool = False
    relevant: bool = True
    role: str = ""
    observation: str = ""
    tool_call_id: str | None = None
    item: str | None = None
    extracted_meta: dict[str, Any] = Field(default_factory=dict)

    def to_evidence_record(
        self,
        evidence_id: str,
        *,
        relevant: bool | None = None,
        producer: str = "",
        attempt_ref: str | None = None,
        blob_oid: str | None = None,
    ) -> EvidenceRecord:
        return EvidenceRecord(
            id=evidence_id,
            kind=self.kind,
            path=self.path,
            blob_oid=blob_oid,
            start_line=self.start_line,
            end_line=self.end_line,
            sha256=self.sha256,
            quote=self.quote,
            role=self.role,
            observation=self.observation,
            tool_call_id=self.tool_call_id,
            item=self.item,
            producer=producer,
            attempt_ref=attempt_ref,
            status="verified",
            relocated=self.relocated,
            relevant=self.relevant if relevant is None else relevant,
        )


class Rejection(BaseModel):
    code: str
    reason: str
    needs_gap: bool = False
    gap_type: str | None = None
    path: str | None = None
    match_count: int | None = None


class StepCheckResult(BaseModel):
    step_id: str
    satisfied: bool
    matched_accepts: list[str] = Field(default_factory=list)
    reason: str = ""


class UnitStatusResult(BaseModel):
    model_config = ConfigDict(use_enum_values=True)

    unit_id: str
    status: UnitStatus
    conclusion: UnitConclusion
    reason: str
    step_results: list[StepCheckResult] = Field(default_factory=list)
    missing_steps: list[str] = Field(default_factory=list)
    invalid_steps: dict[str, str] = Field(default_factory=dict)
    gap_ids: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------- helpers

def _normalize_rel_path(path: str) -> str:
    cleaned = path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _is_config_or_dep_file(rel_path: str) -> bool:
    name = Path(rel_path).name
    return any(fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_path, pat) for pat in _CONFIG_FILE_PATTERNS)


def _is_negative_proof_op(op: str) -> bool:
    return op in NEGATIVE_PROOF_OPS or op.startswith("q.")


def _normalize_quote_lines(quote: str) -> list[str]:
    trimmed = quote.strip("\r\n")
    if not trimmed:
        return []
    return [line.strip() for line in trimmed.splitlines()]


def _extract_pom_properties(full_text: str) -> dict[str, str]:
    m = re.search(r"<properties>(.*?)</properties>", full_text, re.DOTALL)
    if not m:
        return {}
    return {k: v.strip() for k, v in _POM_PROP_RE.findall(m.group(1))}


def _resolve_pom_placeholders(value: str, props: dict[str, str]) -> str:
    return re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), value)


def _extract_config_meta(rel_path: str, full_lines: list[str], start_line: int, end_line: int) -> dict[str, Any]:
    name = Path(rel_path).name.lower()
    excerpt = "\n".join(full_lines[start_line - 1 : end_line])
    meta: dict[str, Any] = {}

    if name == "pom.xml" or (name.endswith(".xml") and "<artifactId>" in excerpt):
        props = _extract_pom_properties("\n".join(full_lines))
        blocks = _POM_DEP_BLOCK_RE.findall(excerpt) or [excerpt]
        deps: list[str] = []
        sym_ids: list[str] = []
        for block in blocks:
            g = _XML_TAG_CACHE["groupId"].search(block)
            a = _XML_TAG_CACHE["artifactId"].search(block)
            v = _XML_TAG_CACHE["version"].search(block)
            if g and a:
                gv = _resolve_pom_placeholders(g.group(1).strip(), props)
                av = _resolve_pom_placeholders(a.group(1).strip(), props)
                vv = _resolve_pom_placeholders(v.group(1).strip(), props) if v else ""
                coord = f"{gv}:{av}:{vv}" if vv else f"{gv}:{av}"
                deps.append(coord)
                sym_ids.append(dep_symbol_id(gv, av, vv))
        if deps:
            meta["dependencies"] = deps
            meta["symbol_ids"] = sym_ids
        return meta

    if name in ("build.gradle", "build.gradle.kts"):
        deps = _GRADLE_DEP_RE.findall(excerpt)
        if deps:
            meta["dependencies"] = deps
            meta["symbol_ids"] = [
                dep_symbol_id(*coord.split(":", 2)) for coord in deps if coord.count(":") == 2
            ]
        return meta

    if name.endswith((".yml", ".yaml")):
        stack: list[tuple[int, str]] = []
        keys: dict[str, str] = {}
        for lineno, line in enumerate(full_lines[:end_line], start=1):
            stripped = line.lstrip()
            if not stripped or stripped.startswith("#") or stripped.startswith("-"):
                continue
            m = _YAML_KV_RE.match(line)
            if not m:
                continue
            indent = len(m.group(1).expandtabs(2))
            key = m.group(2)
            val = (m.group(3) or "").split(" #", 1)[0].strip()
            while stack and stack[-1][0] >= indent:
                stack.pop()
            stack.append((indent, key))
            if lineno >= start_line:
                full_key = ".".join(k for _, k in stack)
                keys[full_key] = val
        if keys:
            meta["config_keys"] = keys
            meta["symbol_ids"] = [config_symbol_id(rel_path, k) for k in keys]
        return meta

    if name.endswith(".properties"):
        keys = {}
        for line in full_lines[start_line - 1 : end_line]:
            m = _PROP_KV_RE.match(line)
            if m:
                keys[m.group(1).strip()] = m.group(2).strip()
        if keys:
            meta["config_keys"] = keys
            meta["symbol_ids"] = [config_symbol_id(rel_path, k) for k in keys]
        return meta

    return meta


# ---------------------------------------------------------------- code / config verification

def resolve_evidence_file(
    src_root: Path,
    rel_path: str,
    *,
    run_dir: Path | None = None,
    files_index: dict[str, SnapshotFile] | None = None,
    require_registered_decompiled: bool = True,
) -> tuple[str, Path]:
    """Safely resolve a snapshot source/config or registered `decompiled/...` path.

    Regular paths are confined strictly inside `src_root.resolve()`.
    Paths under `decompiled/` are confined strictly inside `<run_dir>/decompiled` (no `..`
    or symlink escape), and when `files_index` is provided and `require_registered_decompiled`
    is True, must be registered in the `files` manifest with `origin='decompiled'` and `in_scope=True`.
    """
    if not rel_path or not rel_path.strip():
        raise ValueError("evidence path is empty")

    raw_text = rel_path.strip().replace("\\", "/")
    raw_path = Path(raw_text)
    norm_rel = _normalize_rel_path(raw_text)
    root_resolved = Path(src_root).resolve()

    is_decompiled = norm_rel.startswith("decompiled/")
    if is_decompiled and files_index is not None:
        indexed = files_index.get(norm_rel)
        if indexed is not None and indexed.origin != "decompiled":
            is_decompiled = False

    if is_decompiled:
        if raw_path.is_absolute() or ".." in raw_path.parts:
            raise PermissionError(f"path '{rel_path}' escapes decompiled root")
        eff_run_dir = (
            Path(run_dir).resolve()
            if run_dir is not None
            else (root_resolved.parent if root_resolved.name == "src" else None)
        )
        if eff_run_dir is None:
            raise PermissionError(f"path '{rel_path}' escapes snapshot root (missing run_dir for decompiled root)")
        decompiled_root = (eff_run_dir / "decompiled").resolve()
        try:
            candidate = (eff_run_dir / norm_rel).resolve()
        except RuntimeError as exc:
            raise PermissionError(f"path '{rel_path}' could not be resolved within decompiled root") from exc
        if not candidate.is_relative_to(decompiled_root):
            raise PermissionError(f"path '{rel_path}' escapes decompiled root")
        canonical_rel = candidate.relative_to(eff_run_dir).as_posix()
        if files_index is not None and require_registered_decompiled:
            rec = files_index.get(canonical_rel)
            if rec is None or rec.origin != "decompiled" or not rec.in_scope:
                raise PermissionError(
                    f"path '{canonical_rel}' is not registered as an in-scope decompiled artifact"
                )
        return canonical_rel, candidate

    try:
        candidate = raw_path.resolve() if raw_path.is_absolute() else (root_resolved / raw_path).resolve()
    except RuntimeError as exc:
        raise PermissionError(f"path '{rel_path}' could not be resolved within snapshot root") from exc
    if not candidate.is_relative_to(root_resolved):
        raise PermissionError(f"path '{rel_path}' escapes snapshot root")
    return candidate.relative_to(root_resolved).as_posix(), candidate


def _decompiled_fqcn(ev_path: str) -> str | None:
    """Extract Java class FQCN from a `decompiled/<engine>/<sha256>/...` path."""
    parts = _normalize_rel_path(ev_path).split("/")
    if len(parts) < 4 or parts[0] != "decompiled":
        return None
    tail = "/".join(parts[3:])
    for marker in (".jar/", ".war/"):
        idx = tail.rfind(marker)
        if idx != -1:
            tail = tail[idx + len(marker):]
    for prefix in ("BOOT-INF/classes/", "WEB-INF/classes/"):
        if tail.startswith(prefix):
            tail = tail[len(prefix):]
    for suffix in (".java", ".javap"):
        if tail.endswith(suffix):
            tail = tail[:-len(suffix)]
            break
    if not tail:
        return None
    return tail.replace("/", ".")


def verify_code_or_config_evidence(
    src_root: Path,
    ev: EvidenceInput | EvidenceRecord,
    in_scope_paths: set[str] | None = None,
    *,
    run_dir: Path | None = None,
    files_index: dict[str, SnapshotFile] | None = None,
) -> VerifiedEvidence | Rejection:
    """Verify code or config evidence against the read-only source snapshot or decompiled artifacts.

    Rules (docs/data-model.md §4.1):
    1. Path must resolve strictly inside `src_root` (or `<run_dir>/decompiled` for registered
       `origin='decompiled'` files) and within `in_scope_paths` (if given), otherwise reject
       with `needs_gap=True, gap_type="out_of_scope"`.
    2. Single evidence span must be at most 80 lines.
    3. Compare normalized `[start_line, end_line]` lines with `quote`.
    4. On mismatch, slide `quote` across the file: relocate ONLY if exactly 1 match exists;
       0 or >1 matches are rejected with explicit reason.
    5. Hash the raw matched line bytes with SHA-256; extract dependency coordinates or
       config keys for `config` evidence.
    """
    kind = str(ev.kind)
    if kind not in (EvidenceKind.code, EvidenceKind.config):
        return Rejection(code="invalid_kind", reason=f"expected code or config evidence, got '{kind}'")

    if not ev.path or not ev.path.strip():
        return Rejection(
            code="out_of_scope",
            reason="evidence path is empty",
            needs_gap=True,
            gap_type="out_of_scope",
        )

    try:
        rel_path, candidate = resolve_evidence_file(
            src_root,
            ev.path,
            run_dir=run_dir,
            files_index=files_index,
        )
    except (PermissionError, ValueError) as exc:
        return Rejection(
            code="out_of_scope",
            reason=str(exc),
            needs_gap=True,
            gap_type="out_of_scope",
            path=ev.path,
        )

    if in_scope_paths is not None:
        normalized_scope = {_normalize_rel_path(p) for p in in_scope_paths}
        if rel_path not in normalized_scope:
            return Rejection(
                code="out_of_scope",
                reason=f"path '{rel_path}' is outside manifest in-scope files",
                needs_gap=True,
                gap_type="out_of_scope",
                path=rel_path,
            )

    if not candidate.is_file():
        return Rejection(
            code="out_of_scope",
            reason=f"file '{rel_path}' does not exist in snapshot",
            needs_gap=True,
            gap_type="out_of_scope",
            path=rel_path,
        )

    # Line range & quote size validation
    if ev.start_line is not None and ev.end_line is not None:
        if ev.start_line < 1 or ev.end_line < ev.start_line:
            return Rejection(
                code="invalid_line_range",
                reason=f"invalid line range [{ev.start_line}, {ev.end_line}] for '{rel_path}'",
                path=rel_path,
            )
        if (ev.end_line - ev.start_line + 1) > MAX_EVIDENCE_LINES:
            return Rejection(
                code="line_limit_exceeded",
                reason=f"evidence spans {ev.end_line - ev.start_line + 1} lines (max {MAX_EVIDENCE_LINES})",
                path=rel_path,
            )

    quote_norm = _normalize_quote_lines(ev.quote)
    if not quote_norm or not any(quote_norm):
        return Rejection(
            code="quote_empty",
            reason=f"evidence quote is empty for '{rel_path}'",
            path=rel_path,
        )
    if len(quote_norm) > MAX_EVIDENCE_LINES:
        return Rejection(
            code="line_limit_exceeded",
            reason=f"evidence quote has {len(quote_norm)} lines (max {MAX_EVIDENCE_LINES})",
            path=rel_path,
        )

    raw_lines = candidate.read_bytes().splitlines(keepends=True)
    decoded_lines = [line.decode("utf-8", errors="replace").rstrip("\r\n") for line in raw_lines]
    norm_lines = [line.strip() for line in decoded_lines]

    matched_start: int | None = None
    matched_end: int | None = None
    relocated = False

    # Step 3: direct match at claimed [start_line, end_line]
    if (
        ev.start_line is not None
        and ev.end_line is not None
        and ev.end_line <= len(norm_lines)
        and norm_lines[ev.start_line - 1 : ev.end_line] == quote_norm
    ):
        matched_start = ev.start_line
        matched_end = ev.end_line
    else:
        # Step 4: whole-file exact sliding-window search; relocate ONLY if uniquely matched
        qlen = len(quote_norm)
        matches = [
            i for i in range(len(norm_lines) - qlen + 1)
            if norm_lines[i : i + qlen] == quote_norm
        ]
        if len(matches) == 1:
            matched_start = matches[0] + 1
            matched_end = matches[0] + qlen
            relocated = True
        elif len(matches) == 0:
            return Rejection(
                code="quote_not_found",
                reason=f"quote not found in '{rel_path}' (claimed lines {ev.start_line}-{ev.end_line})",
                path=rel_path,
                match_count=0,
            )
        else:
            return Rejection(
                code="quote_ambiguous",
                reason=(
                    f"quote does not match claimed lines {ev.start_line}-{ev.end_line} in '{rel_path}' "
                    f"and matches {len(matches)} locations; provide exact line numbers"
                ),
                path=rel_path,
                match_count=len(matches),
            )

    matched_bytes = b"".join(raw_lines[matched_start - 1 : matched_end])
    digest = hashlib.sha256(matched_bytes).hexdigest()
    raw_excerpt = matched_bytes.decode("utf-8", errors="replace")

    extracted_meta: dict[str, Any] = {}
    if kind == EvidenceKind.config:
        extracted_meta = _extract_config_meta(rel_path, decoded_lines, matched_start, matched_end)

    return VerifiedEvidence(
        kind=EvidenceKind(kind),
        path=rel_path,
        start_line=matched_start,
        end_line=matched_end,
        sha256=digest,
        quote=ev.quote,
        raw_excerpt=raw_excerpt,
        relocated=relocated,
        relevant=True,
        role=ev.role,
        observation=ev.observation,
        extracted_meta=extracted_meta,
    )


# ---------------------------------------------------------------- tool evidence verification

def verify_tool_evidence(
    store: BlackboardStore,
    run_id: str,
    ev: EvidenceInput | EvidenceRecord,
    *,
    expected_result_sha256: str | None = None,
) -> VerifiedEvidence | Rejection:
    """Verify a tool evidence anchor against `tool_calls` in this run's blackboard."""
    if str(ev.kind) != EvidenceKind.tool:
        return Rejection(code="invalid_kind", reason=f"expected tool evidence, got '{ev.kind}'")

    try:
        store.get_run(run_id)
    except KeyError:
        return Rejection(code="tool_call_wrong_run", reason=f"run '{run_id}' does not exist in blackboard")

    if not ev.tool_call_id:
        return Rejection(code="tool_call_not_found", reason="tool evidence missing tool_call_id")

    tool_calls = {tc.id: tc for tc in store.list_tool_calls()}
    tc = tool_calls.get(ev.tool_call_id)
    if tc is None:
        return Rejection(
            code="tool_call_not_found",
            reason=f"tool_call '{ev.tool_call_id}' not found in run '{run_id}'",
        )
    if tc.policy_decision != "allow":
        return Rejection(
            code="tool_call_denied",
            reason=f"tool_call '{tc.id}' was denied by policy: {tc.policy_reason or 'deny'}",
        )
    if not tc.result_sha256:
        return Rejection(
            code="tool_call_missing_hash",
            reason=f"tool_call '{tc.id}' has empty result_sha256",
        )

    expected = expected_result_sha256 or ev.sha256
    if expected and expected != tc.result_sha256:
        return Rejection(
            code="tool_call_hash_mismatch",
            reason=f"tool_call '{tc.id}' hash mismatch: expected {expected}, got {tc.result_sha256}",
        )

    return VerifiedEvidence(
        kind=EvidenceKind.tool,
        sha256=tc.result_sha256,
        quote=ev.quote,
        role=ev.role,
        observation=ev.observation,
        tool_call_id=tc.id,
        item=ev.item,
        relevant=True,
        extracted_meta={"tool": tc.tool, "op": tc.op, "is_negative_proof": _is_negative_proof_op(tc.op)},
    )


# ---------------------------------------------------------------- relevance check

@dataclass(frozen=True)
class RelevanceContext:
    """Precomputed unit relevance scope reused across all evidence items in one attempt."""

    unit_id: str
    relevant_symbols: frozenset[str]
    relevant_paths: frozenset[str]
    conv_evidences: tuple[EvidenceRecord, ...]


def _collect_unit_closure(store: BlackboardStore, seed_symbols: set[str], max_depth: int) -> set[str]:
    """Compute forward and backward directed closures separately to avoid sibling-entry leakage."""
    if not seed_symbols:
        return set()
    fwd: dict[str, list[str]] = {}
    bwd: dict[str, list[str]] = {}
    for src, dst, kind in store.conn.execute("SELECT src, dst, kind FROM edges"):
        fwd.setdefault(src, []).append(dst)
        bwd.setdefault(dst, []).append(src)
        # Allow forward reachability through interface -> implementation edges stored as Impl->Interface.
        if kind in ("impl", "implements"):
            fwd.setdefault(dst, []).append(src)

    def bfs(adj: dict[str, list[str]]) -> set[str]:
        visited = set(seed_symbols)
        queue: deque[tuple[str, int]] = deque((s, 0) for s in seed_symbols)
        while queue:
            cur, depth = queue.popleft()
            if depth >= max_depth:
                continue
            for nxt in adj.get(cur, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, depth + 1))
        return visited

    return bfs(fwd) | bfs(bwd)


def build_relevance_context(
    store: BlackboardStore,
    unit_id: str,
    *,
    extra_symbols: Iterable[str] = (),
    closure_depth: int = 12,
) -> RelevanceContext:
    """Build unit call-closure + global control/shared-fact/convention scope once per unit."""
    unit = store.get_unit(unit_id)
    targets = store.list_targets()
    target = next((t for t in targets if t.id == unit.target_id), None)

    seeds: set[str] = {s for s in extra_symbols if s}
    if target is not None:
        seeds.add(target.symbol_id)
    for key in ("chain", "sinks", "entries", "symbols"):
        val = unit.prefilter.get(key)
        if isinstance(val, list):
            seeds.update(x for x in val if isinstance(x, str))

    # 1. Unit call-path closure
    relevant_symbols = _collect_unit_closure(store, seeds, closure_depth)

    # 2. Global controls (filters, interceptors, aspects, serialization whitelists)
    for t in targets:
        if t.target_kind == "config" and t.enabled:
            relevant_symbols.add(t.symbol_id)

    # 3. Valid SharedFacts & confirmed Conventions
    relevant_paths: set[str] = set()
    for sf in store.list_shared_facts():
        if sf.status != "valid":
            continue
        scope = sf.scope_symbol_or_path
        relevant_symbols.add(scope)
        if ":" not in scope:
            relevant_paths.add(_normalize_rel_path(scope))

    conv_ev_ids: list[str] = []
    for conv in store.list_conventions(status="confirmed"):
        val = conv.value.strip()
        if val:
            relevant_symbols.add(val)
            if ":" not in val:
                relevant_symbols.add(f"java:{val}")
        conv_ev_ids.extend(conv.evidence_ids)

    conv_evidences = tuple(
        cev for cev in (store.list_evidence(conv_ev_ids) if conv_ev_ids else ())
        if cev.status != "rejected" and cev.path
    )
    return RelevanceContext(
        unit_id=unit_id,
        relevant_symbols=frozenset(relevant_symbols),
        relevant_paths=frozenset(relevant_paths),
        conv_evidences=conv_evidences,
    )


def _decompiled_is_relevant(
    store: BlackboardStore,
    unit_id: str,
    ev_path: str,
    ctx: RelevanceContext,
) -> bool:
    """Check whether an on-demand `decompiled/...` artifact file is relevant to `unit_id`."""
    row = store.conn.execute(
        "SELECT origin, in_scope FROM files WHERE path = ?",
        (ev_path,),
    ).fetchone()
    if row is None or row["origin"] != "decompiled" or not row["in_scope"]:
        return False

    fqcn = _decompiled_fqcn(ev_path)
    if not fqcn:
        return False
    simple = fqcn.rsplit(".", 1)[-1]

    # 1. Check whether the decompiled class matches any symbol or adjacent edge in the unit closure
    candidate_symbols: set[str] = set(ctx.relevant_symbols)
    if ctx.relevant_symbols:
        for src, dst in store.conn.execute("SELECT src, dst FROM edges"):
            if src in ctx.relevant_symbols:
                candidate_symbols.add(dst)
            elif dst in ctx.relevant_symbols:
                candidate_symbols.add(src)

    for sid in candidate_symbols:
        clean = sid.removeprefix("java:")
        owner = clean.partition("#")[0]
        if owner == fqcn or owner.startswith(f"{fqcn}$") or fqcn in clean:
            return True
        if simple and (owner == simple or owner.endswith(f".{simple}")):
            return True

    # 2. Check whether this unit's own tasks (or an explicit human tool call) decompiled this class
    unit_task_ids = {
        r["id"]
        for r in store.conn.execute("SELECT id FROM tasks WHERE unit_id = ?", (unit_id,)).fetchall()
    }
    tc_rows = store.conn.execute(
        "SELECT attempt_ref, args_norm FROM tool_calls "
        "WHERE op IN ('decompile.class', 'decompile.bytecode') AND policy_decision = 'allow'"
    ).fetchall()
    for tc in tc_rows:
        att_ref = str(tc["attempt_ref"] or "")
        att_task = att_ref.partition("#")[0]
        if att_ref != "human" and att_task not in unit_task_ids:
            continue
        try:
            args = json.loads(tc["args_norm"] or "{}")
        except json.JSONDecodeError:
            continue
        tc_fqcn = str(args.get("fqcn") or "").strip()
        if not tc_fqcn:
            continue
        if tc_fqcn == fqcn or tc_fqcn.startswith(f"{fqcn}$") or fqcn.startswith(f"{tc_fqcn}$"):
            return True

    return False


def check_relevance(
    store: BlackboardStore,
    unit_id: str,
    ev: VerifiedEvidence | EvidenceRecord | EvidenceInput,
    *,
    extra_symbols: Iterable[str] = (),
    closure_depth: int = 12,
    relevance_ctx: RelevanceContext | None = None,
) -> bool:
    """Check whether code/config evidence overlaps the unit's relevant scope (docs/data-model.md §4.1).

    Relevant iff evidence overlaps at least one of:
    1. Symbols on the unit's forward/backward call closure (entry, callees, sanitizers, sink, callers);
    2. Recognized global controls (`TargetSymbol` with `target_kind='config'`);
    3. Symbols/files referenced by confirmed `Convention`s or valid `SharedFact`s;
    4. Build dependency manifests or application config files;
    5. Registered in-scope on-demand `decompiled/...` classes referenced by the unit closure or
       retrieved via `decompile.*` during the unit's investigation.
    """
    if str(ev.kind) in (EvidenceKind.tool, EvidenceKind.runtime):
        return True
    if not ev.path:
        return False

    ev_path = _normalize_rel_path(ev.path)

    # 4. Build dependency manifests or application config files
    if _is_config_or_dep_file(ev_path):
        return True

    ctx = relevance_ctx if (relevance_ctx is not None and relevance_ctx.unit_id == unit_id and not extra_symbols) else (
        build_relevance_context(store, unit_id, extra_symbols=extra_symbols, closure_depth=closure_depth)
    )

    if ev_path in ctx.relevant_paths:
        return True

    # 5. Registered in-scope on-demand decompiled artifact classes
    if ev_path.startswith("decompiled/") and _decompiled_is_relevant(store, unit_id, ev_path, ctx):
        return True

    # Check overlap against confirmed convention evidence anchors
    for cev in ctx.conv_evidences:
        if _normalize_rel_path(cev.path or "") != ev_path:
            continue
        if (
            ev.start_line is None
            or ev.end_line is None
            or cev.start_line is None
            or cev.end_line is None
            or (ev.start_line <= cev.end_line and ev.end_line >= cev.start_line)
        ):
            return True

    # Check overlap against relevant symbols and indexed config/dep symbols via idx_symbols_path
    rows = store.conn.execute(
        "SELECT id, kind, start_line, end_line FROM symbols WHERE path IN (?, ?, ?)",
        (ev_path, f"./{ev_path}", ev_path.replace("/", "\\")),
    ).fetchall()
    for sid, kind, start_line, end_line in rows:
        if sid not in ctx.relevant_symbols and kind not in ("config", "dep"):
            continue
        if (
            start_line is None
            or end_line is None
            or ev.start_line is None
            or ev.end_line is None
            or (ev.start_line <= end_line and ev.end_line >= start_line)
        ):
            return True

    return False


def verify_evidence(
    src_root: Path,
    store: BlackboardStore,
    run_id: str,
    ev: EvidenceInput | EvidenceRecord,
    *,
    unit_id: str | None = None,
    in_scope_paths: set[str] | None = None,
    extra_symbols: Iterable[str] = (),
    relevance_ctx: RelevanceContext | None = None,
    run_dir: Path | None = None,
) -> VerifiedEvidence | Rejection:
    """Unified entry point to verify code, config, or tool evidence (and check relevance for a unit)."""
    if str(ev.kind) == EvidenceKind.tool:
        return verify_tool_evidence(store, run_id, ev)
    eff_run_dir = run_dir or (store.db_path.parent if getattr(store, "db_path", None) else None)
    files_index: dict[str, SnapshotFile] | None = None
    if ev.path and _normalize_rel_path(ev.path).startswith("decompiled/"):
        files_index = {_normalize_rel_path(f.path): f for f in store.list_files()}
    result = verify_code_or_config_evidence(
        src_root,
        ev,
        in_scope_paths=in_scope_paths,
        run_dir=eff_run_dir,
        files_index=files_index,
    )
    if isinstance(result, Rejection):
        return result
    if unit_id is not None:
        result.relevant = check_relevance(
            store, unit_id, result, extra_symbols=extra_symbols, relevance_ctx=relevance_ctx,
        )
    return result


# ---------------------------------------------------------------- step & unit derivation

def validate_step_answer(
    store: BlackboardStore,
    run_id: str,
    step: RequiredStep,
    answer: StepAnswerRecord | None,
    skill_id: str,
) -> StepCheckResult:
    """Check whether one required step is satisfied according to `step.accepts`."""
    store.get_run(run_id)
    if answer is None or answer.revoked:
        return StepCheckResult(step_id=step.id, satisfied=False, reason="missing or revoked step answer")
    resolved_gaps = store.resolved_gap_ids()
    if answer.gap_id:
        if answer.gap_id in resolved_gaps:
            return StepCheckResult(step_id=step.id, satisfied=True, matched_accepts=["gap_resolved"])
        return StepCheckResult(step_id=step.id, satisfied=False, reason=f"unresolved gap: {answer.gap_id}")
    if not answer.answer.strip():
        return StepCheckResult(step_id=step.id, satisfied=False, reason="step answer text is empty")

    accepts = step.accepts or ["code", "config", "summary", "convention", "negative_index_proof", "tool"]

    ev_by_id = {e.id: e for e in store.list_evidence()}
    tc_by_id = {tc.id: tc for tc in store.list_tool_calls()}
    sum_by_id = {s.id: s for s in store.list_summaries()}
    sf_by_id = {f.id: f for f in store.list_shared_facts() if f.status == "valid"}
    convs_by_key = {c.key: c for c in store.list_conventions(status="confirmed")}

    # Expand evidence IDs contributed directly or via valid SharedFacts referenced by this step
    step_ev_ids = list(answer.evidence_ids)
    for sf_id in answer.shared_fact_ids:
        sf = sf_by_id.get(sf_id)
        if sf is not None:
            step_ev_ids.extend(sf.evidence_ids)

    skill_base = skill_id.strip().split("@", 1)[0]
    matched: list[str] = []

    for acc in accepts:
        if acc == "code":
            if any(
                (ev := ev_by_id.get(eid)) is not None
                and ev.kind == EvidenceKind.code
                and ev.status == "verified"
                and ev.relevant
                and bool(ev.sha256)
                for eid in step_ev_ids
            ):
                matched.append("code")

        elif acc == "config":
            if any(
                (ev := ev_by_id.get(eid)) is not None
                and ev.kind == EvidenceKind.config
                and ev.status == "verified"
                and ev.relevant
                and bool(ev.sha256)
                for eid in step_ev_ids
            ):
                matched.append("config")

        elif acc == "summary":
            for sid in answer.summary_ids:
                summary = sum_by_id.get(sid)
                if summary is None or summary.status != "valid":
                    continue
                if summary.skill_id.strip().split("@", 1)[0] != skill_base:
                    continue
                sum_evs = [ev_by_id.get(eid) for eid in summary.evidence_ids]
                if not sum_evs or any(e is None or e.status == "rejected" for e in sum_evs):
                    continue
                if any(
                    e is not None
                    and e.status == "verified"
                    and e.kind in (EvidenceKind.code, EvidenceKind.config)
                    and bool(e.sha256)
                    for e in sum_evs
                ):
                    matched.append("summary")
                    break

        elif acc == "convention":
            refs = [*answer.shared_fact_ids, *answer.evidence_ids]
            ok = False
            for ref in refs:
                key = ref[len("convention:") :] if ref.startswith("convention:") else ref
                if key in convs_by_key:
                    ok = True
                    break
            if not ok and answer.evidence_ids:
                for conv in convs_by_key.values():
                    for eid in answer.evidence_ids:
                        if eid in conv.evidence_ids:
                            ev = ev_by_id.get(eid)
                            if ev is None or ev.status != "rejected":
                                ok = True
                                break
                    if ok:
                        break
            if ok:
                matched.append("convention")

        elif acc in ("negative_index_proof", "tool"):
            require_neg_op = acc == "negative_index_proof"
            for ref in answer.evidence_ids:
                tc = None
                ev = ev_by_id.get(ref)
                if ev is not None:
                    if ev.kind == EvidenceKind.tool and ev.status == "verified" and ev.tool_call_id:
                        tc = tc_by_id.get(ev.tool_call_id)
                elif ref in tc_by_id:
                    tc = tc_by_id[ref]
                if (
                    tc is not None
                    and tc.policy_decision == "allow"
                    and bool(tc.result_sha256)
                    and (not require_neg_op or _is_negative_proof_op(tc.op))
                ):
                    matched.append(acc)
                    break

    if matched:
        return StepCheckResult(step_id=step.id, satisfied=True, matched_accepts=matched)

    return StepCheckResult(
        step_id=step.id,
        satisfied=False,
        reason=f"step '{step.id}' lacks valid verified evidence matching accepts={accepts}",
    )


def derive_unit_status(
    store: BlackboardStore,
    run_id: str,
    unit_id: str,
    skill: SkillSpec,
    *,
    persist: bool = True,
) -> UnitStatusResult:
    """Strictly derive an AuditUnit's status and conclusion from verified blackboard state.

    - Any missing/invalid required step or unresolved Gap -> `partial` / `incomplete`.
    - All required steps verified and no Gap:
      - At least one non-stale Hypothesis -> `complete` / `has_hypothesis`.
      - Zero non-stale Hypotheses -> `complete` / `verified_safe` (ADR-011: zero review noise).
    """
    store.get_run(run_id)
    store.get_unit(unit_id)

    answers = {a.step_id: a for a in store.list_step_answers(unit_id, include_revoked=False)}
    unit_hyps = store.list_hypotheses(unit_id=unit_id)

    # Gather all unresolved gaps linked to the unit, its hypotheses, or its step answers
    resolved_gaps = store.resolved_gap_ids()
    resolved_step_ids = {
        g.step_id for g in store.list_gaps(unit_id=unit_id, include_resolved=True)
        if g.id in resolved_gaps and g.step_id
    }
    gap_ids: list[str] = []
    seen_gaps: set[str] = set()
    for g in store.list_gaps(unit_id=unit_id):
        if g.id not in seen_gaps:
            seen_gaps.add(g.id)
            gap_ids.append(g.id)
    for hyp in unit_hyps:
        for g in store.list_gaps(hyp_id=hyp.id):
            if g.id not in seen_gaps:
                seen_gaps.add(g.id)
                gap_ids.append(g.id)
    for ans in answers.values():
        if ans.gap_id and ans.gap_id not in resolved_gaps and ans.gap_id not in seen_gaps:
            seen_gaps.add(ans.gap_id)
            gap_ids.append(ans.gap_id)

    step_results: list[StepCheckResult] = []
    missing_steps: list[str] = []
    invalid_steps: dict[str, str] = {}

    for step in skill.required_steps:
        ans = answers.get(step.id)
        if ans is None:
            if step.id in resolved_step_ids:
                step_results.append(StepCheckResult(step_id=step.id, satisfied=True, matched_accepts=["gap_resolved"]))
                continue
            missing_steps.append(step.id)
            step_results.append(StepCheckResult(step_id=step.id, satisfied=False, reason="missing step answer"))
            continue
        res = validate_step_answer(store, run_id, step, ans, skill.id)
        if not res.satisfied and step.id in resolved_step_ids:
            res = StepCheckResult(step_id=step.id, satisfied=True, matched_accepts=["gap_resolved"])
        step_results.append(res)
        if not res.satisfied:
            invalid_steps[step.id] = res.reason

    if missing_steps or invalid_steps or gap_ids:
        parts: list[str] = []
        if missing_steps:
            parts.append(f"missing steps: {', '.join(missing_steps)}")
        if invalid_steps:
            parts.append(f"invalid steps: {', '.join(invalid_steps)}")
        if gap_ids:
            parts.append(f"unresolved gaps: {', '.join(gap_ids)}")
        status = UnitStatus.partial
        conclusion = UnitConclusion.incomplete
        reason = "; ".join(parts)
    else:
        active_hyps = [h for h in unit_hyps if h.status != HypStatus.stale]
        if active_hyps:
            status = UnitStatus.complete
            conclusion = UnitConclusion.has_hypothesis
            reason = (
                f"all {len(skill.required_steps)} required steps verified; "
                f"{len(active_hyps)} active hypothesis(es)"
            )
        else:
            status = UnitStatus.complete
            conclusion = UnitConclusion.verified_safe
            reason = f"all {len(skill.required_steps)} required steps verified; control confirmed safe"

    if persist:
        store.update_unit_state(unit_id, status, conclusion, reason)

    return UnitStatusResult(
        unit_id=unit_id,
        status=status,
        conclusion=conclusion,
        reason=reason,
        step_results=step_results,
        missing_steps=missing_steps,
        invalid_steps=invalid_steps,
        gap_ids=gap_ids,
    )
