"""Unit tests for YASA-MCP configuration, `.yasamcp/` hidden home resolution, and snapshot exclusions (Y01)."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

import corvus.config as cfg_mod
from corvus.config import (
    YASA_MODES,
    CorvusConfig,
    YasaConfig,
    apply_yasa_choice,
    default_config,
    default_yasa_home,
    detect_yasa_version,
    discover_local_yasa,
    load_config,
    project_root_dir,
    resolve_yasa,
    save_config,
)
from corvus.snapshot import freeze_source_snapshot

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_fake_yasa_bin(path: Path, version_out: str = "yasamcp version 1.4.2\n", exit_code: int = 0) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"#!/bin/sh\necho {version_out.strip()!r}\nexit {exit_code}\n",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _clear_yasa_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("CORVUS_YASA_HOME", "YASA_MCP_HOME", "CORVUS_YASA_BIN", "YASA_MCP_BIN_DIR"):
        monkeypatch.delenv(var, raising=False)


def test_project_root_and_default_yasa_home_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_yasa_env(monkeypatch)
    assert project_root_dir() == REPO_ROOT
    assert default_yasa_home() == REPO_ROOT / ".yasamcp"

    explicit = tmp_path / "custom-home"
    assert default_yasa_home(explicit) == explicit

    monkeypatch.setenv("YASA_MCP_HOME", str(tmp_path / "env-yasa"))
    assert default_yasa_home() == tmp_path / "env-yasa"
    assert default_yasa_home(explicit) == explicit

    monkeypatch.setenv("CORVUS_YASA_HOME", str(tmp_path / "env-corvus"))
    assert default_yasa_home() == tmp_path / "env-corvus"

    # When not running inside a source checkout (e.g. wheel in site-packages), fall back to cwd/.yasamcp then ~/.yasamcp
    _clear_yasa_env(monkeypatch)
    monkeypatch.setattr(cfg_mod, "project_root_dir", lambda: None)
    monkeypatch.chdir(tmp_path)
    assert default_yasa_home() == tmp_path / ".yasamcp"

    monkeypatch.setattr(cfg_mod, "_dir_writable", lambda p: False)
    assert default_yasa_home() == Path.home() / ".yasamcp"


def test_resolve_yasa_precedence_and_sources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_yasa_env(monkeypatch)
    fake_proj = tmp_path / "proj"
    fake_cwd = tmp_path / "cwd"
    fake_user_home = tmp_path / "userhome"
    fake_path_dir = tmp_path / "pathbin"
    for d in (fake_proj, fake_cwd, fake_user_home, fake_path_dir):
        d.mkdir(parents=True)

    monkeypatch.setattr(cfg_mod, "project_root_dir", lambda: fake_proj)
    monkeypatch.chdir(fake_cwd)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_user_home))
    monkeypatch.setenv("PATH", str(fake_path_dir))

    # 1. Nothing installed anywhere -> defaults to project .yasamcp home and bare "yasamcp" on PATH
    res = resolve_yasa()
    assert res.mode == "auto"
    assert res.bin == "yasamcp"
    assert res.home == fake_proj / ".yasamcp"
    assert res.tools_dir == fake_proj / ".yasamcp" / "tools"
    assert res.source == "PATH"
    assert res.auto_install is False
    assert res.include_decompiled is True
    assert res.init_timeout_s == 600
    assert res.call_timeout_s == 30

    # 2. PATH binary discovered
    path_bin = _make_fake_yasa_bin(fake_path_dir / "yasamcp")
    res = resolve_yasa()
    assert res.bin == str(path_bin)
    assert res.source == "PATH"

    # 3. ~/.yasamcp overrides PATH
    user_bin = _make_fake_yasa_bin(fake_user_home / ".yasamcp" / "yasamcp-cli" / "yasamcp")
    res = resolve_yasa()
    assert res.bin == str(user_bin)
    assert res.home == fake_user_home / ".yasamcp"
    assert res.tools_dir == fake_user_home / ".yasamcp" / "tools"
    assert res.source == "home_hidden"

    # 4. <cwd>/.yasamcp overrides ~/.yasamcp
    cwd_bin = _make_fake_yasa_bin(fake_cwd / ".yasamcp" / "yasamcp-cli" / "yasamcp")
    res = resolve_yasa()
    assert res.bin == str(cwd_bin)
    assert res.home == fake_cwd / ".yasamcp"
    assert res.source == "cwd_hidden"

    # 5. <project_root>/.yasamcp overrides <cwd>/.yasamcp
    proj_bin = _make_fake_yasa_bin(fake_proj / ".yasamcp" / "yasamcp-cli" / "yasamcp")
    res = resolve_yasa()
    assert res.bin == str(proj_bin)
    assert res.home == fake_proj / ".yasamcp"
    assert res.tools_dir == fake_proj / ".yasamcp" / "tools"
    assert res.source == "project_hidden"

    # 6. CORVUS_YASA_BIN + YASA_MCP_BIN_DIR override auto-discovery
    env_bin = _make_fake_yasa_bin(tmp_path / "env-bin" / "yasamcp")
    env_tools = tmp_path / "env-tools"
    monkeypatch.setenv("CORVUS_YASA_BIN", str(env_bin))
    monkeypatch.setenv("YASA_MCP_BIN_DIR", str(env_tools))
    res = resolve_yasa()
    assert res.bin == str(env_bin)
    assert res.tools_dir == env_tools
    assert res.source == "env"

    # 7. config.yasa.bin / config.yasa.tools_dir override env
    cfg_bin = _make_fake_yasa_bin(tmp_path / "cfg-bin" / "yasamcp")
    cfg = CorvusConfig(yasa=YasaConfig(mode="on", bin=str(cfg_bin), tools_dir=str(tmp_path / "cfg-tools")))
    res = resolve_yasa(cfg)
    assert res.mode == "on"
    assert res.bin == str(cfg_bin)
    assert res.tools_dir == tmp_path / "cfg-tools"
    assert res.source == "config"

    # 8. CLI overrides take top priority
    cli_bin = tmp_path / "cli-bin" / "yasamcp"
    cli_home = tmp_path / "cli-home"
    res = resolve_yasa(cfg, override_mode="off", override_bin=cli_bin, override_home=cli_home)
    assert res.mode == "off"
    assert res.bin == str(cli_bin)
    assert res.home == cli_home
    assert res.source == "cli"


def test_legacy_tools_yasa_compat_and_yaml_roundtrip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_yasa_env(monkeypatch)
    legacy_bin = _make_fake_yasa_bin(tmp_path / "legacy" / "yasamcp")
    legacy_home = tmp_path / "legacy-home"
    yaml_path = tmp_path / "corvus.yaml"
    yaml_path.write_text(
        f"""\
tools:
  per_attempt:
    max_calls: 60
  yasa:
    mode: "on"
    bin: "{legacy_bin}"
    home: "{legacy_home}"
    auto_install: true
    include_decompiled: false
    init_timeout_s: 420
    call_timeout_s: 45
""",
        encoding="utf-8",
    )
    loaded = load_config(yaml_path)
    res = resolve_yasa(loaded)
    assert res.mode == "on"
    assert res.bin == str(legacy_bin)
    assert res.home == legacy_home
    assert res.auto_install is True
    assert res.include_decompiled is False
    assert res.init_timeout_s == 420
    assert res.call_timeout_s == 45
    assert res.source == "config"

    # Explicit top-level `yasa` fields take precedence over legacy `tools.yasa`
    apply_yasa_choice(loaded, mode="off", auto_install=False)
    res2 = resolve_yasa(loaded)
    assert res2.mode == "off"
    assert res2.auto_install is False

    # Round-trip save & load keeps YasaConfig intact
    saved_path = tmp_path / "saved.yaml"
    cfg = default_config(repo=".", yasa_mode="on", yasa_home=str(tmp_path / "rt-home"))
    save_config(cfg, saved_path)
    reloaded = load_config(saved_path)
    assert reloaded.yasa.mode == "on"
    assert reloaded.yasa.home == str(tmp_path / "rt-home")


def test_invalid_yasa_mode_and_apply_choice_validation(tmp_path: Path) -> None:
    assert YASA_MODES == ("auto", "on", "off")

    with pytest.raises(ValueError, match="invalid yasa.mode"):
        resolve_yasa(override_mode="bogus")

    with pytest.raises(ValueError, match="invalid yasa.mode"):
        resolve_yasa(CorvusConfig(yasa=YasaConfig(mode="never")))

    cfg = CorvusConfig()
    with pytest.raises(ValueError, match="invalid yasa.mode"):
        apply_yasa_choice(cfg, mode="invalid")
    with pytest.raises(ValueError, match="bin_path"):
        apply_yasa_choice(cfg, bin_path="   ")
    with pytest.raises(ValueError, match="home"):
        apply_yasa_choice(cfg, home="")

    apply_yasa_choice(cfg, mode="ON", bin_path=tmp_path / "yasamcp", home=tmp_path / ".yasamcp", auto_install=True)
    assert cfg.yasa.mode == "on"
    assert cfg.yasa.bin == str(tmp_path / "yasamcp")
    assert cfg.yasa.home == str(tmp_path / ".yasamcp")
    assert cfg.yasa.auto_install is True


def test_discover_local_yasa_and_detect_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_yasa_env(monkeypatch)
    proj = tmp_path / "proj"
    cwd = tmp_path / "cwd"
    home = tmp_path / "home"
    path_dir = tmp_path / "bin"
    for d in (proj, cwd, home, path_dir):
        d.mkdir(parents=True)

    proj_bin = _make_fake_yasa_bin(proj / ".yasamcp" / "yasamcp-cli" / "yasamcp", "yasamcp version 2.3.1")
    home_bin = _make_fake_yasa_bin(home / ".yasamcp" / "yasamcp-cli" / "yasamcp", "v0.9.0-rc1")
    bad_bin = _make_fake_yasa_bin(tmp_path / "bad" / "yasamcp", "boom", exit_code=1)

    monkeypatch.setattr(cfg_mod, "project_root_dir", lambda: proj)
    monkeypatch.chdir(cwd)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setenv("PATH", str(path_dir))

    found = discover_local_yasa()
    assert list(found.keys()) == ["project_hidden", "home_hidden"]
    assert found["project_hidden"] == proj_bin.resolve()
    assert found["home_hidden"] == home_bin.resolve()

    assert detect_yasa_version(str(proj_bin)) == "2.3.1"
    assert detect_yasa_version(str(home_bin)) == "0.9.0-rc1"
    assert detect_yasa_version(str(bad_bin)) is None
    assert detect_yasa_version(str(tmp_path / "does-not-exist")) is None


def test_snapshot_excludes_yasamcp_and_yasa_dirs_and_gitignore(tmp_path: Path) -> None:
    # 1. Verify .gitignore explicitly ignores .yasamcp/ and .yasa/
    gitignore_lines = {line.strip() for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()}
    assert ".yasamcp/" in gitignore_lines
    assert ".yasa/" in gitignore_lines

    # 2. Non-git directory copy snapshot excludes top-level and nested .yasamcp/ and .yasa/
    plain_repo = tmp_path / "plain_repo"
    (plain_repo / "src" / "main" / "java").mkdir(parents=True)
    (plain_repo / "src" / "main" / "java" / "App.java").write_text("class App {}", encoding="utf-8")
    (plain_repo / ".yasamcp" / "yasamcp-cli").mkdir(parents=True)
    (plain_repo / ".yasamcp" / "yasamcp-cli" / "yasamcp").write_bytes(b"\x7fELFbinary")
    (plain_repo / ".yasa" / "workspace").mkdir(parents=True)
    (plain_repo / ".yasa" / "workspace" / "yasa.db").write_bytes(b"sqlite")
    (plain_repo / "sub" / ".yasa").mkdir(parents=True)
    (plain_repo / "sub" / ".yasa" / "cache.db").write_bytes(b"cache")

    dst_plain = tmp_path / "snap_plain"
    _, files_plain = freeze_source_snapshot(plain_repo, dst_plain)
    paths_plain = [f.path for f in files_plain]
    assert paths_plain == ["src/main/java/App.java"]
    assert not (dst_plain / ".yasamcp").exists()
    assert not (dst_plain / ".yasa").exists()
    assert not (dst_plain / "sub" / ".yasa").exists()

    # 3. Git archive snapshot ALSO filters out any accidentally committed .yasamcp/ or .yasa/ files
    git_repo = tmp_path / "git_repo"
    (git_repo / "src").mkdir(parents=True)
    (git_repo / "src" / "Main.java").write_text("class Main {}", encoding="utf-8")
    (git_repo / ".yasamcp").mkdir()
    (git_repo / ".yasamcp" / "config.json").write_text("{}", encoding="utf-8")
    (git_repo / ".yasa").mkdir()
    (git_repo / ".yasa" / "state.json").write_text("{}", encoding="utf-8")

    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(["git", "-C", str(git_repo), "init", "-q"], check=True, env=env)
    subprocess.run(["git", "-C", str(git_repo), "add", "-f", "."], check=True, env=env)
    subprocess.run(["git", "-C", str(git_repo), "commit", "-q", "-m", "init"], check=True, env=env)

    dst_git = tmp_path / "snap_git"
    _, files_git = freeze_source_snapshot(git_repo, dst_git)
    paths_git = [f.path for f in files_git]
    assert paths_git == ["src/Main.java"]
    assert not (dst_git / ".yasamcp").exists()
    assert not (dst_git / ".yasa").exists()
