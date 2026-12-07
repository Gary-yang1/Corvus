"""Read-only source and skill snapshots for an audit run."""

from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import subprocess
import tarfile
from pathlib import Path, PurePosixPath

from .models import SkillSpec, SnapshotFile
from .skills import parse_skill_file, render_skill_lock


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _glob_regex(pattern: str) -> re.Pattern[str]:
    """Path glob: `**/` = zero or more dirs, `**` = anything, `*`/`?` stay within one segment."""
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def path_matches(rel_path: str, patterns: list[str]) -> bool:
    return any(_glob_regex(p).match(rel_path) for p in patterns)


_EXCLUDED_HIDDEN_DIRS = frozenset({".git", ".yasamcp", ".yasa"})


def _is_excluded_hidden_path(rel: str) -> bool:
    return any(part in _EXCLUDED_HIDDEN_DIRS for part in PurePosixPath(rel).parts)


def _selected(rel: str, include: list[str] | None, exclude: list[str] | None) -> bool:
    if _is_excluded_hidden_path(rel):
        return False
    if include and not path_matches(rel, include):
        return False
    return not (exclude and path_matches(rel, exclude))


def _make_readonly(path: Path) -> None:
    path.chmod(stat.S_IMODE(path.stat().st_mode) & ~0o222)


def manifest_sha256(files: list[SnapshotFile]) -> str:
    lines = "".join(f"{f.path}\t{f.blob_oid_or_sha256}\n" for f in sorted(files, key=lambda f: f.path))
    return _sha256(lines.encode("utf-8"))


def _git_archive_files(repo: Path, commit: str) -> list[tuple[str, bytes]]:
    tar_bytes = subprocess.run(
        ["git", "-C", str(repo), "archive", "--format=tar", commit],
        check=True, capture_output=True,
    ).stdout
    files = []
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tar:
        for member in tar.getmembers():
            if not member.isfile():          # skips symlinks, dirs, pax headers
                continue
            files.append((member.name, tar.extractfile(member).read()))
    return files


def _copy_files(repo: Path) -> list[tuple[str, bytes]]:
    files = []
    for root, dirs, names in os.walk(repo):      # followlinks=False: symlinked dirs are not entered
        dirs[:] = [d for d in dirs if d not in _EXCLUDED_HIDDEN_DIRS]
        for name in names:
            path = Path(root) / name
            if path.is_symlink() or not path.is_file():
                continue
            files.append((path.relative_to(repo).as_posix(), path.read_bytes()))
    return files


def freeze_source_snapshot(
    repo_path: Path,
    dst_src_dir: Path,
    commit: str | None = None,
    include: list[str] | None = None,
    exclude: list[str] | None = None,
) -> tuple[str, list[SnapshotFile]]:
    """Export the repo (git archive of `commit`/HEAD if repo_path is a git work tree root,
    otherwise a filtered copy) into a fresh read-only directory.

    Returns (manifest_sha256, files). Symlinks are skipped; every file is chmod'ed read-only.
    """
    repo = Path(repo_path).resolve()
    dst = Path(dst_src_dir)
    if dst.exists() and any(dst.iterdir()):
        raise FileExistsError(f"snapshot directory is not empty: {dst}")

    raw = _git_archive_files(repo, commit or "HEAD") if (repo / ".git").exists() else _copy_files(repo)

    dst.mkdir(parents=True, exist_ok=True)
    root = dst.resolve()
    files: list[SnapshotFile] = []
    for rel, data in sorted(raw):
        if not _selected(rel, include, exclude):
            continue
        target = (root / PurePosixPath(rel)).resolve()
        if not target.is_relative_to(root):
            raise ValueError(f"path escapes snapshot root: {rel}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        _make_readonly(target)
        files.append(SnapshotFile(path=rel, origin="source", blob_oid_or_sha256=_sha256(data)))
    return manifest_sha256(files), files


def freeze_skills_snapshot(skills: list[SkillSpec], dst_skills_dir: Path) -> dict:
    """Write the exact parsed bytes of each SKILL.md and its references into `<run_dir>/skills/`
    (read-only), re-parse the copies and return their skills lock."""
    dst = Path(dst_skills_dir)
    frozen: list[SkillSpec] = []
    for spec in skills:
        skill_dir = dst / spec.id
        if skill_dir.exists():
            raise FileExistsError(f"skill snapshot already exists: {skill_dir}")
        (skill_dir / "references").mkdir(parents=True)
        written = [(skill_dir / "SKILL.md", spec.raw_markdown)]
        written += [(skill_dir / rel, ref.content) for rel, ref in spec.references.items()]
        for path, content in written:
            path.write_bytes(content.encode("utf-8"))
            _make_readonly(path)
        copy = parse_skill_file(skill_dir / "SKILL.md")
        if copy.sha256 != spec.sha256 or copy.references.keys() != spec.references.keys():
            raise ValueError(f"skill snapshot of {spec.id} does not match the parsed skill")
        frozen.append(copy)
    return render_skill_lock(frozen)

