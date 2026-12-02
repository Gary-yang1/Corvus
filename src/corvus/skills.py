"""SKILL.md parsing (YAML frontmatter + role sections + references/) and discovery."""

from __future__ import annotations

import hashlib
from importlib import resources
import re
from pathlib import Path

import yaml

from .models import ReferenceDoc, SkillSpec

ROLE_SECTIONS = ("recon", "analyze", "summarize", "challenge", "verify")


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

    `enabled` entries are `id` or `id@version` (exact match); unknown ids or version
    mismatches raise instead of silently auditing with a different skill.
    """
    skills = _scan(builtin_dir)
    if custom_dir is not None:
        skills.update(_scan(custom_dir))
    if enabled is None:
        return skills
    selected: dict[str, SkillSpec] = {}
    for ref in enabled:
        skill_id, _, version = ref.partition("@")
        if skill_id not in skills:
            raise KeyError(f"skill not found: {skill_id} (available: {sorted(skills)})")
        if version and skills[skill_id].version != version:
            raise ValueError(f"skill {skill_id}: requested version {version}, found {skills[skill_id].version}")
        selected[skill_id] = skills[skill_id]
    return selected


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
