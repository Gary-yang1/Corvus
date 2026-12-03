"""SKILL.md parsing (YAML frontmatter + role sections + references/) and discovery."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
from importlib import resources
import re
from pathlib import Path

import yaml

from .models import ReferenceDoc, SkillSpec

ROLE_SECTIONS = ("recon", "analyze", "summarize", "challenge", "verify")

SKILL_TIERS: tuple[str, ...] = ("critical", "high", "medium", "low")
SKILL_PRESET_TAGS: tuple[str, ...] = ("fast", "rce", "injection", "auth", "config")

# Default tier & tag mapping for built-in skills (also acts as fallback for legacy frozen snapshots).
BUILTIN_SKILL_TIERS: dict[str, str] = {
    "cmd-injection": "critical",
    "sql-injection": "critical",
    "expression-injection": "critical",
    "jndi-jdbc-injection": "critical",
    "deserialization": "critical",
    "auth-bypass-bfla": "high",
    "path-traversal-file": "high",
    "ssrf": "high",
    "xxe": "high",
    "ldap-xpath-nosql-injection": "high",
    "spring-config-exposure": "high",
    "tenant-idor": "medium",
    "dependency-cve-reachability": "medium",
    "xss-open-redirect": "medium",
    "crypto-secrets": "low",
}

BUILTIN_SKILL_TAGS: dict[str, tuple[str, ...]] = {
    "cmd-injection": ("rce", "injection", "fast"),
    "sql-injection": ("injection", "fast"),
    "expression-injection": ("rce", "injection", "fast"),
    "jndi-jdbc-injection": ("rce", "injection", "fast"),
    "deserialization": ("rce",),
    "auth-bypass-bfla": ("auth",),
    "path-traversal-file": ("fast",),
    "ssrf": ("fast",),
    "xxe": ("injection", "fast"),
    "ldap-xpath-nosql-injection": ("injection",),
    "spring-config-exposure": ("config", "fast"),
    "tenant-idor": ("auth",),
    "dependency-cve-reachability": ("config", "fast"),
    "xss-open-redirect": (),
    "crypto-secrets": ("config",),
}


def effective_skill_tier(spec: SkillSpec) -> str:
    """Return a skill's batching tier (`critical` / `high` / `medium` / `low`)."""
    raw = (spec.tier or BUILTIN_SKILL_TIERS.get(spec.id) or spec.severity_default or "medium").strip().lower()
    return raw if raw in SKILL_TIERS else "medium"


def effective_skill_tags(spec: SkillSpec) -> list[str]:
    """Return normalized lowercase tags for a skill (falling back to built-in presets for legacy snapshots)."""
    source = spec.tags if spec.tags else list(BUILTIN_SKILL_TAGS.get(spec.id, ()))
    out: list[str] = []
    for tag in source:
        clean = str(tag).strip().lower()
        if clean and clean not in out:
            out.append(clean)
    return out


def normalize_skill_tokens(selectors: Sequence[str] | None) -> list[str]:
    """Flatten repeatable and comma-separated `--skills` values into stripped non-empty tokens."""
    if not selectors:
        return []
    tokens: list[str] = []
    for raw in selectors:
        for part in str(raw).split(","):
            tok = part.strip()
            if tok:
                tokens.append(tok)
    return tokens


def select_skills(
    available: Mapping[str, SkillSpec],
    selectors: Sequence[str] | None,
) -> dict[str, SkillSpec]:
    """Resolve skill selectors supporting tiers, preset tags, exact IDs, `all`, and `-` exclusions.

    Supported tokens (comma-separated or repeatable):
      - `all` / `*`
      - Tier groups: `critical`, `high`, `medium`, `low`
      - Tag / preset groups: `fast`, `rce`, `injection`, `auth`, `config` (plus any custom SKILL.md `tags`)
      - Exact skill ID or `id@version`
      - Exclusions prefixed with `-` (e.g. `all,-auth`, `critical,-deserialization`, or pure `-auth`)
    """
    tokens = normalize_skill_tokens(selectors)
    if not tokens:
        return dict(available)

    # Build lookup indexes for tiers and tags across available skills
    by_tier: dict[str, list[str]] = {t: [] for t in SKILL_TIERS}
    by_tag: dict[str, list[str]] = {t: [] for t in SKILL_PRESET_TAGS}
    for sid, spec in available.items():
        tier = effective_skill_tier(spec)
        by_tier.setdefault(tier, []).append(sid)
        for tag in effective_skill_tags(spec):
            by_tag.setdefault(tag, []).append(sid)

    positives: list[str] = []
    negatives: list[str] = []
    for tok in tokens:
        if tok.startswith("-") and len(tok) > 1:
            negatives.append(tok[1:].strip())
        else:
            positives.append(tok)

    def _expand(token: str, *, allow_version: bool) -> list[str]:
        low = token.lower()
        if low in ("all", "*"):
            return list(available.keys())
        if low in by_tier:
            return list(by_tier[low])
        if low in by_tag:
            return list(by_tag[low])
        skill_id, _, version = token.partition("@")
        if skill_id in available:
            if allow_version and version and available[skill_id].version != version:
                raise ValueError(
                    f"skill {skill_id}: requested version {version}, found {available[skill_id].version}"
                )
            return [skill_id]
        known_groups = sorted(set(by_tier) | set(by_tag))
        raise KeyError(
            f"skill or group not found: {token} "
            f"(tiers/groups: {', '.join(known_groups)}; skills: {', '.join(sorted(available))})"
        )

    if not positives:
        chosen_ids = list(available.keys())
    else:
        chosen_ids = []
        for tok in positives:
            for sid in _expand(tok, allow_version=True):
                if sid not in chosen_ids:
                    chosen_ids.append(sid)

    if negatives:
        excluded: set[str] = set()
        for tok in negatives:
            excluded.update(_expand(tok, allow_version=False))
        chosen_ids = [sid for sid in chosen_ids if sid not in excluded]

    if not chosen_ids:
        raise ValueError(f"no skills selected for selector: {', '.join(tokens)}")

    return {sid: available[sid] for sid in chosen_ids}


def builtin_skills_dir() -> Path:
    """Resolve the built-in skills directory for both source checkouts and installed wheels."""
    repo_skills = Path(__file__).resolve().parents[2] / "skills"
    if repo_skills.is_dir() and any(repo_skills.glob("*/SKILL.md")):
        return repo_skills
    try:
        packaged = resources.files("corvus").joinpath("_builtin_skills")
        pkg_path = Path(str(packaged))
        if pkg_path.is_dir() and any(pkg_path.glob("*/SKILL.md")):
            return pkg_path
    except Exception:
        pass
    return repo_skills

_FRONTMATTER = re.compile(r"\A---\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)(.*)\Z", re.S)
_H2 = re.compile(r"^##(?!#)[ \t]+(.+?)[ \t]*$", re.M)
_ROLE = re.compile(r"[(（]\s*(" + "|".join(ROLE_SECTIONS) + r")\s*[)）]", re.I)
_H1 = re.compile(r"^#[ \t]+(.+?)[ \t]*$", re.M)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def split_sections(body: str) -> dict[str, str]:
    """Split the markdown body on `## ... (Role)` headings into the five fixed role keys."""
    sections = dict.fromkeys(ROLE_SECTIONS, "")
    headings = list(_H2.finditer(body))
    for i, h in enumerate(headings):
        role = _ROLE.search(h.group(1))
        if role is None:
            continue
        end = headings[i + 1].start() if i + 1 < len(headings) else len(body)
        sections[role.group(1).lower()] = body[h.end():end].strip()
    return sections


def load_references(skill_dir: Path) -> dict[str, ReferenceDoc]:
    refs: dict[str, ReferenceDoc] = {}
    for path in sorted((skill_dir / "references").glob("*.md")):
        if path.is_symlink():
            continue
        data = path.read_bytes()
        content = data.decode("utf-8")
        rel = f"references/{path.name}"
        title = _H1.search(content)
        refs[rel] = ReferenceDoc(path=rel, title=title.group(1) if title else path.stem,
                                 sha256=_sha256(data), content=content)
    return refs


def parse_skill_file(path: Path) -> SkillSpec:
    path = Path(path)
    data = path.read_bytes()
    text = data.decode("utf-8")
    match = _FRONTMATTER.match(text)
    if match is None:
        raise ValueError(f"{path}: missing '---' YAML frontmatter")
    meta = yaml.safe_load(match.group(1)) or {}
    if "incremental" in meta:
        meta["incremental_global_sensitive"] = (meta.pop("incremental") or {}).get("global_sensitive", [])
    spec = SkillSpec.model_validate({
        **meta,
        "skill_path": str(path.resolve()),
        "sha256": _sha256(data),
        "raw_markdown": text,
        "sections": split_sections(match.group(2)),
        "references": load_references(path.parent),
    })
    if not spec.tier:
        spec.tier = effective_skill_tier(spec)
    else:
        spec.tier = spec.tier.strip().lower()
    if not spec.tags and spec.id in BUILTIN_SKILL_TAGS:
        spec.tags = list(BUILTIN_SKILL_TAGS[spec.id])
    else:
        spec.tags = effective_skill_tags(spec)
    step_ids = [s.id for s in spec.required_steps]
    if not step_ids or len(step_ids) != len(set(step_ids)):
        raise ValueError(f"{path}: required_steps must be non-empty with unique ids, got {step_ids}")
    return spec


def _scan(skills_dir: Path) -> dict[str, SkillSpec]:
    found: dict[str, SkillSpec] = {}
    for skill_md in sorted(Path(skills_dir).glob("*/SKILL.md")):
        spec = parse_skill_file(skill_md)
        if spec.id in found:
            raise ValueError(f"duplicate skill id '{spec.id}' in {skills_dir}")
        found[spec.id] = spec
    return found


def discover_skills(
    builtin_dir: Path,
    custom_dir: Path | None = None,
    enabled: list[str] | None = None,
) -> dict[str, SkillSpec]:
    """Load skills keyed by id; custom_dir overrides builtin skills with the same id.

    `enabled` entries support exact `id` / `id@version`, `all`, tier groups
    (`critical`, `high`, `medium`, `low`), preset tags (`fast`, `rce`, `injection`, `auth`, `config`),
    comma-separated lists, and `-` exclusions (`all,-auth`, `critical,-deserialization`).
    Unknown tokens or version mismatches raise instead of silently auditing with a different skill.
    """
    skills = _scan(builtin_dir)
    if custom_dir is not None:
        skills.update(_scan(custom_dir))
    if enabled is None:
        return skills
    return select_skills(skills, enabled)


def render_skill_lock(skills: list[SkillSpec]) -> dict:
    """Version/hash lock written to runs.skills_lock_json."""
    return {
        s.id: {
            "version": s.version,
            "sha256": s.sha256,
            "unit_mode": s.unit_mode,
            "skill_path": s.skill_path,
            "references": {rel: ref.sha256 for rel, ref in s.references.items()},
        }
        for s in sorted(skills, key=lambda s: s.id)
    }
