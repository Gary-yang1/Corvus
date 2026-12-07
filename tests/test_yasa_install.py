"""Offline unit tests for YASA-MCP installer and `.yasamcp/` lifecycle management (Y02)."""

from __future__ import annotations

import io
import json
import stat
from pathlib import Path

import pytest

import corvus.config as cfg_mod
import corvus.tools.yasa_install as install_mod
from corvus.config import CorvusConfig
from corvus.tools.yasa_install import (
    REQUIRED_NATIVE_TOOLS,
    check_yasa_installation,
    ensure_yasa_ready,
    install_yasa,
    uninstall_yasa,
)


def _clear_yasa_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("CORVUS_YASA_HOME", "YASA_MCP_HOME", "CORVUS_YASA_BIN", "YASA_MCP_BIN_DIR"):
        monkeypatch.delenv(var, raising=False)


def _write_fake_install_script(
    path: Path,
    *,
    version: str = "1.5.0",
    tools: tuple[str, ...] = REQUIRED_NATIVE_TOOLS,
    platform_subdir: str = "mac-arm64",
    write_tilde_config: bool = False,
    marker_file: Path | None = None,
    exit_code: int = 0,
    stderr_msg: str = "",
) -> Path:
    lines = [
        "#!/bin/sh",
        "set -eu",
        'TARGET_HOME=""',
        "SKIP_PATH=0",
        'while [ "$#" -gt 0 ]; do',
        '  case "$1" in',
        '    --home) TARGET_HOME="$2"; shift 2 ;;',
        '    --skip-path) SKIP_PATH=1; shift 1 ;;',
        '    *) shift 1 ;;',
        "  esac",
        "done",
    ]
    if marker_file is not None:
        lines.append(f'printf "%s|%s|%s\\n" "$TARGET_HOME" "$SKIP_PATH" "${{YASA_MCP_HOME:-}}" >> "{marker_file}"')
    if stderr_msg:
        lines.append(f'echo "{stderr_msg}" >&2')
    if exit_code != 0:
        lines.append(f"exit {exit_code}")
    else:
        lines.extend([
            'mkdir -p "$TARGET_HOME/yasamcp-cli"',
            f'mkdir -p "$TARGET_HOME/tools/{platform_subdir}"',
            'cat > "$TARGET_HOME/yasamcp-cli/yasamcp" <<\'EOF\'',
            "#!/bin/sh",
            f'echo "yasamcp version {version}"',
            "EOF",
            'chmod +x "$TARGET_HOME/yasamcp-cli/yasamcp"',
        ])
        for tool in tools:
            lines.extend([
                f'printf "#!/bin/sh\\nexit 0\\n" > "$TARGET_HOME/tools/{platform_subdir}/{tool}"',
                f'chmod +x "$TARGET_HOME/tools/{platform_subdir}/{tool}"',
            ])
        if write_tilde_config:
            lines.append('printf \'{"binary_path": "~/.yasamcp/tools", "extra": 1}\\n\' > "$TARGET_HOME/config.json"')
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_install_into_project_hidden_dir_and_normalize_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_yasa_env(monkeypatch)
    fake_proj = tmp_path / "corvus-repo"
    fake_proj.mkdir()
    monkeypatch.setattr(cfg_mod, "project_root_dir", lambda: fake_proj)

    marker = tmp_path / "invocations.log"
    script = _write_fake_install_script(
        tmp_path / "fake-install.sh",
        version="1.6.2",
        write_tilde_config=True,
        marker_file=marker,
    )

    progress_msgs: list[str] = []
    res = install_yasa(local_script=script, on_progress=progress_msgs.append)

    expected_home = (fake_proj / ".yasamcp").resolve()
    assert res.home == expected_home
    assert res.bin_path == expected_home / "yasamcp-cli" / "yasamcp"
    assert res.tools_dir == expected_home / "tools"
    assert res.version == "1.6.2"
    assert res.already_installed is False
    assert res.source == "local_script"
    assert progress_msgs

    # Verify installer received --home <proj>/.yasamcp, --skip-path, and YASA_MCP_HOME
    invocations = marker.read_text(encoding="utf-8").strip().splitlines()
    assert invocations == [f"{expected_home}|1|{expected_home}"]

    # Verify config.json normalized ~ path to absolute tools path while preserving extra keys
    cfg_data = json.loads((expected_home / "config.json").read_text(encoding="utf-8"))
    assert cfg_data["binary_path"] == str((expected_home / "tools").resolve())
    assert cfg_data["extra"] == 1

    health = check_yasa_installation()
    assert health.installed is True
    assert health.version == "1.6.2"
    assert health.present_tools == REQUIRED_NATIVE_TOOLS
    assert health.missing_tools == ()


def test_install_idempotent_and_force_reinstall(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_yasa_env(monkeypatch)
    target_home = tmp_path / ".yasamcp"
    marker = tmp_path / "calls.log"
    script_v1 = _write_fake_install_script(tmp_path / "install-v1.sh", version="1.0.0", marker_file=marker)
    script_v2 = _write_fake_install_script(tmp_path / "install-v2.sh", version="2.0.0", marker_file=marker)

    first = install_yasa(home=target_home, local_script=script_v1)
    assert first.already_installed is False
    assert first.version == "1.0.0"

    # Second call without force skips running the script
    second = install_yasa(home=target_home, local_script=script_v2)
    assert second.already_installed is True
    assert second.source == "existing"
    assert second.version == "1.0.0"
    assert len(marker.read_text(encoding="utf-8").strip().splitlines()) == 1

    # force=True re-runs the installer and upgrades to 2.0.0
    forced = install_yasa(home=target_home, force=True, local_script=script_v2)
    assert forced.already_installed is False
    assert forced.source == "local_script"
    assert forced.version == "2.0.0"
    assert len(marker.read_text(encoding="utf-8").strip().splitlines()) == 2


def test_missing_native_engine_and_failed_installer_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_yasa_env(monkeypatch)
    target_home = tmp_path / ".yasamcp"

    # Installer omits `codegraph`
    incomplete_script = _write_fake_install_script(
        tmp_path / "incomplete.sh",
        tools=("yasa", "ripgrep", "scc"),
    )
    with pytest.raises(RuntimeError, match="codegraph"):
        install_yasa(home=target_home, local_script=incomplete_script)

    health = check_yasa_installation(target_home)
    assert health.installed is False
    assert health.missing_tools == ("codegraph",)
    assert "codegraph" in health.detail

    # Non-zero exit installer surfaces stderr summary
    failing_script = _write_fake_install_script(
        tmp_path / "failing.sh",
        exit_code=2,
        stderr_msg="download mirror unreachable",
    )
    with pytest.raises(RuntimeError, match="download mirror unreachable"):
        install_yasa(home=tmp_path / "fail-home", local_script=failing_script)

    # HTML error page rejected before execution
    html_script = tmp_path / "404.sh"
    html_script.write_text("<!DOCTYPE html><html><body>404 Not Found</body></html>", encoding="utf-8")
    with pytest.raises(RuntimeError, match="HTML"):
        install_yasa(home=tmp_path / "html-home", local_script=html_script)


def test_uninstall_yasa_handles_readonly_and_guards_unsafe_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_yasa_env(monkeypatch)
    target_home = tmp_path / ".yasamcp"
    script = _write_fake_install_script(tmp_path / "install.sh")
    install_yasa(home=target_home, local_script=script)

    # Make a nested file read-only to confirm uninstall cleans it up cleanly
    ro_file = target_home / "tools" / "readonly.dat"
    ro_file.write_text("locked", encoding="utf-8")
    ro_file.chmod(stat.S_IRUSR)

    assert uninstall_yasa(target_home) is True
    assert not target_home.exists()
    assert uninstall_yasa(target_home) is False

    # Refuse arbitrary business directory without YASA markers
    plain_dir = tmp_path / "business-app"
    plain_dir.mkdir()
    (plain_dir / "README.md").write_text("keep me", encoding="utf-8")
    with pytest.raises(ValueError, match="YASA markers"):
        uninstall_yasa(plain_dir)
    assert plain_dir.is_dir()

    # Refuse filesystem root and user home
    with pytest.raises(ValueError, match="unsafe directory"):
        uninstall_yasa(Path("/"))
    with pytest.raises(ValueError, match="unsafe directory"):
        uninstall_yasa(Path.home())


def test_ensure_yasa_ready_allow_install_false_and_true(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_yasa_env(monkeypatch)
    fake_proj = tmp_path / "proj"
    fake_cwd = tmp_path / "cwd"
    fake_user_home = tmp_path / "userhome"
    for d in (fake_proj, fake_cwd, fake_user_home):
        d.mkdir(parents=True)

    monkeypatch.setattr(cfg_mod, "project_root_dir", lambda: fake_proj)
    monkeypatch.chdir(fake_cwd)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_user_home))
    monkeypatch.setenv("PATH", "/bin:/usr/bin")

    cfg = CorvusConfig()

    # 1. Not installed + allow_install=False -> fails cleanly with install guidance
    with pytest.raises(RuntimeError, match="corvus tools yasa install"):
        ensure_yasa_ready(cfg, allow_install=False)

    # 2. Not installed + allow_install=True -> downloads via mocked urlopen (offline) & installs into <proj>/.yasamcp
    script_path = _write_fake_install_script(tmp_path / "remote-install.sh", version="3.1.0")
    script_bytes = script_path.read_bytes()

    class _FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self) -> bytes:
            return script_bytes

    def _fake_urlopen(req, timeout=60):
        assert "corvus/" in req.get_header("User-agent")
        return _FakeResp()

    monkeypatch.setattr(install_mod.urllib.request, "urlopen", _fake_urlopen)

    resolved, note = ensure_yasa_ready(cfg, allow_install=True)
    assert note is not None and "auto-installed yasamcp 3.1.0" in note
    assert resolved.home == (fake_proj / ".yasamcp").resolve()
    assert Path(resolved.bin).is_file()

    # 3. Subsequent call returns immediately with note=None and no download
    def _fail_urlopen(*args, **kwargs):
        raise AssertionError("network must not be called when already installed")

    monkeypatch.setattr(install_mod.urllib.request, "urlopen", _fail_urlopen)
    resolved2, note2 = ensure_yasa_ready(cfg, allow_install=True)
    assert note2 is None
    assert resolved2.bin == resolved.bin


def test_check_yasa_installation_supports_nested_v12_layout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify yasamcp 1.2.0 per-tool nested layout (`<platform>/<tool>[/bin]/<alias>`)."""
    _clear_yasa_env(monkeypatch)
    home = tmp_path / ".yasamcp"
    cli = home / "yasamcp-cli" / "yasamcp"
    cli.parent.mkdir(parents=True)
    cli.write_text("#!/bin/sh\necho 'yasamcp 1.2.0'\n", encoding="utf-8")
    cli.chmod(0o755)

    platform_dir = home / "tools" / "darwin-aarch64"
    nested_bins = (
        platform_dir / "yasa" / "yasa",
        platform_dir / "codegraph" / "bin" / "codegraph",
        platform_dir / "ripgrep" / "rg",
        platform_dir / "scc" / "scc",
    )
    for exe in nested_bins:
        exe.parent.mkdir(parents=True, exist_ok=True)
        exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        exe.chmod(0o755)

    (home / "config.json").write_text(
        json.dumps({"binary_path": str((home / "tools").resolve())}), encoding="utf-8"
    )

    health = check_yasa_installation(home)
    assert health.installed is True
    assert health.version == "1.2.0"
    assert health.present_tools == REQUIRED_NATIVE_TOOLS
    assert health.missing_tools == ()

