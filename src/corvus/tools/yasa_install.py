"""YASA-MCP (`yasamcp`) installer and `.yasamcp/` hidden directory lifecycle management (Y02).

Default installation target is `<corvus_project_root>/.yasamcp/` (from `config.default_yasa_home()`),
compatible with the official `yasamcp/script/install.sh --home <dir> --skip-path` layout.
No network activity occurs on import or during `check_yasa_installation()`; downloads only happen
when `install_yasa()` (without `local_script`) or `ensure_yasa_ready(..., allow_install=True)` is called.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import urllib.error
import urllib.request

from .. import __version__
from ..config import (
    CorvusConfig,
    ResolvedYasa,
    default_yasa_home,
    detect_yasa_version,
    resolve_yasa,
)

DEFAULT_INSTALL_SCRIPT_URL = (
    "https://raw.githubusercontent.com/antgroup/YASA-Engine/main/yasamcp/script/install.sh"
)
REQUIRED_NATIVE_TOOLS = ("yasa", "codegraph", "ripgrep", "scc")
_TOOL_ALIASES: dict[str, tuple[str, ...]] = {
    "yasa": ("yasa",),
    "codegraph": ("codegraph",),
    "ripgrep": ("ripgrep", "rg"),
    "scc": ("scc",),
}


@dataclass(frozen=True)
class YasaInstallHealth:
    installed: bool
    home: Path
    bin_path: Path | None
    tools_dir: Path
    version: str | None
    present_tools: tuple[str, ...]
    missing_tools: tuple[str, ...]
    detail: str


@dataclass(frozen=True)
class YasaInstallResult:
    home: Path
    bin_path: Path
    tools_dir: Path
    version: str | None
    already_installed: bool
    source: str                       # existing | official_script | local_script
    detail: str


def _is_executable_file(path: Path) -> bool:
    try:
        return path.is_file() and (os.name == "nt" or os.access(path, os.X_OK))
    except OSError:
        return False


def _default_cli_bin(home: Path) -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    return home / "yasamcp-cli" / f"yasamcp{suffix}"


def _read_config_binary_path(home: Path) -> Path | None:
    cfg_file = home / "config.json"
    if not cfg_file.is_file():
        return None
    try:
        data = json.loads(cfg_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    raw = data.get("binary_path")
    if not isinstance(raw, str) or not raw.strip():
        return None
    return Path(raw.strip()).expanduser()


def _normalize_yasa_config_json(home: Path, tools_dir: Path) -> Path:
    """Ensure `<home>/config.json` exists with an absolute `binary_path` pointing to `tools_dir`."""
    cfg_file = home / "config.json"
    expected = str(tools_dir.resolve())
    data: dict[str, object] = {}
    needs_write = True
    if cfg_file.is_file():
        try:
            loaded = json.loads(cfg_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
                raw = loaded.get("binary_path")
                if (
                    isinstance(raw, str)
                    and raw.strip()
                    and not raw.strip().startswith("~")
                    and Path(raw.strip()).is_absolute()
                    and Path(raw.strip()).is_dir()
                ):
                    needs_write = False
        except (OSError, json.JSONDecodeError):
            data = {}
    if needs_write:
        data["binary_path"] = expected
        home.mkdir(parents=True, exist_ok=True)
        cfg_file.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return cfg_file


def _find_native_tools(tools_dir: Path) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Search `<tools_dir>/` and `<tools_dir>/<platform>/` (flat or per-tool nested) for native YASA binaries."""
    search_dirs: list[Path] = []
    try:
        if tools_dir.is_dir():
            search_dirs.append(tools_dir)
            for child in sorted(tools_dir.iterdir()):
                if child.is_dir() and not child.name.startswith("."):
                    search_dirs.append(child)
    except OSError:
        pass

    suffixes = ("", ".exe")
    present: list[str] = []
    missing: list[str] = []
    for tool in REQUIRED_NATIVE_TOOLS:
        aliases = _TOOL_ALIASES.get(tool, (tool,))
        subdirs = tuple(dict.fromkeys((tool, *aliases)))
        found = False
        for d in search_dirs:
            for alias in aliases:
                for suf in suffixes:
                    exe_name = f"{alias}{suf}"
                    if _is_executable_file(d / exe_name):
                        found = True
                        break
                    if any(
                        _is_executable_file(d / sub / exe_name)
                        or _is_executable_file(d / sub / "bin" / exe_name)
                        for sub in subdirs
                    ):
                        found = True
                        break
                if found:
                    break
            if found:
                break
        if found:
            present.append(tool)
        else:
            missing.append(tool)
    return tuple(present), tuple(missing)


def _rmtree_force(path: Path) -> None:
    def _on_error(func, target, _exc_info):
        try:
            os.chmod(target, stat.S_IRWXU)
            func(target)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_on_error)


def check_yasa_installation(
    home: Path | None = None,
    *,
    bin_override: str | None = None,
    tools_dir_override: Path | None = None,
) -> YasaInstallHealth:
    """Inspect YASA-MCP installation health without triggering any network I/O."""
    target_home = default_yasa_home(home)
    cfg_binary_path = _read_config_binary_path(target_home)

    bin_path: Path | None = None
    if bin_override is not None and str(bin_override).strip():
        cand = Path(bin_override).expanduser()
        if _is_executable_file(cand):
            bin_path = cand
        elif on_path := shutil.which(str(bin_override)):
            found = Path(on_path)
            if _is_executable_file(found):
                bin_path = found
    else:
        cand = _default_cli_bin(target_home)
        if _is_executable_file(cand):
            bin_path = cand

    if tools_dir_override is not None:
        tools_dir = Path(tools_dir_override).expanduser()
    elif cfg_binary_path is not None and cfg_binary_path.is_dir():
        tools_dir = cfg_binary_path
    else:
        tools_dir = target_home / "tools"

    present_tools, missing_tools = _find_native_tools(tools_dir)
    env = {
        **os.environ,
        "YASA_MCP_HOME": str(target_home),
        "YASA_MCP_BIN_DIR": str(tools_dir),
    }
    version = detect_yasa_version(str(bin_path), env=env) if bin_path is not None else None

    require_config = bin_override is None and tools_dir_override is None
    config_ok = (not require_config) or (cfg_binary_path is not None and cfg_binary_path.is_dir())

    problems: list[str] = []
    if bin_path is None:
        expected_bin = bin_override if bin_override else str(_default_cli_bin(target_home))
        problems.append(f"missing executable yasamcp binary ({expected_bin})")
    if not config_ok:
        problems.append(f"missing or invalid config.json binary_path in {target_home / 'config.json'}")
    if missing_tools:
        problems.append(f"missing native tool(s) in {tools_dir}: {', '.join(missing_tools)}")

    installed = not problems
    if installed:
        ver_label = f" {version}" if version else ""
        detail = f"yasamcp{ver_label} ready at {target_home} (tools: {', '.join(present_tools)})"
    else:
        detail = "; ".join(problems)

    return YasaInstallHealth(
        installed=installed,
        home=target_home,
        bin_path=bin_path,
        tools_dir=tools_dir,
        version=version,
        present_tools=present_tools,
        missing_tools=missing_tools,
        detail=detail,
    )


def _load_install_script(
    *,
    script_url: str | None = None,
    local_script: Path | None = None,
    timeout_s: int = 60,
    on_progress: Callable[[str], None] | None = None,
) -> tuple[str, str]:
    """Return `(script_text, source_label)` from a local file or HTTPS download."""
    if local_script is not None:
        path = Path(local_script).expanduser()
        if not path.is_file():
            raise FileNotFoundError(f"local YASA install script not found: {path}")
        text = path.read_text(encoding="utf-8")
        source = "local_script"
    else:
        url = (script_url or DEFAULT_INSTALL_SCRIPT_URL).strip()
        if not url:
            raise ValueError("YASA install script URL must not be empty")
        if on_progress is not None:
            on_progress(f"下载 YASA-MCP 安装脚本: {url}")
        req = urllib.request.Request(url, headers={"User-Agent": f"corvus/{__version__}"})
        try:
            with urllib.request.urlopen(req, timeout=max(5, min(60, timeout_s))) as resp:
                raw = resp.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RuntimeError(f"failed to download YASA install script from {url}: {exc}") from exc
        text = raw.decode("utf-8", errors="replace")
        source = "official_script"

    stripped = text.strip()
    if not stripped:
        raise RuntimeError(f"YASA install script ({source}) is empty")
    low = stripped.lower()
    if low.startswith("<!doctype") or low.startswith("<html"):
        raise RuntimeError(f"YASA install script ({source}) looks like an HTML error page, not a shell script")
    return text, source


def install_yasa(
    home: Path | None = None,
    *,
    force: bool = False,
    skip_path: bool = True,
    script_url: str | None = None,
    local_script: Path | None = None,
    timeout_s: int = 300,
    on_progress: Callable[[str], None] | None = None,
) -> YasaInstallResult:
    """Install YASA-MCP into `<home>` (defaults to `<project_root>/.yasamcp/`)."""
    target_home = default_yasa_home(home).expanduser().resolve()

    if not force:
        existing = check_yasa_installation(target_home)
        if existing.installed and existing.bin_path is not None:
            return YasaInstallResult(
                home=target_home,
                bin_path=existing.bin_path,
                tools_dir=existing.tools_dir,
                version=existing.version,
                already_installed=True,
                source="existing",
                detail=existing.detail,
            )

    script_text, source = _load_install_script(
        script_url=script_url,
        local_script=local_script,
        timeout_s=timeout_s,
        on_progress=on_progress,
    )

    target_home.mkdir(parents=True, exist_ok=True)
    if on_progress is not None:
        on_progress(f"正在安装 YASA-MCP 到 {target_home} ...")

    stderr_tail = ""
    with tempfile.TemporaryDirectory(prefix="corvus-yasa-install-") as tmp_dir:
        script_file = Path(tmp_dir) / "install.sh"
        script_file.write_text(script_text, encoding="utf-8")
        script_file.chmod(0o700)

        sh_bin = shutil.which("sh") or ("/bin/sh" if Path("/bin/sh").is_file() else "sh")
        cmd = [sh_bin, str(script_file), "--home", str(target_home)]
        if skip_path:
            cmd.append("--skip-path")
        env = {**os.environ, "YASA_MCP_HOME": str(target_home)}
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"YASA install script timed out after {timeout_s}s") from exc
        except OSError as exc:
            raise RuntimeError(f"failed to execute YASA install script: {exc}") from exc

        raw_err = (proc.stderr or "").strip() or (proc.stdout or "").strip()
        stderr_tail = raw_err[-600:] if raw_err else ""
        if proc.returncode != 0:
            raise RuntimeError(
                f"YASA install script exited with code {proc.returncode}"
                + (f": {stderr_tail}" if stderr_tail else "")
            )

    tools_dir = target_home / "tools"
    if tools_dir.is_dir():
        _normalize_yasa_config_json(target_home, tools_dir)

    health = check_yasa_installation(target_home)
    if not health.installed or health.bin_path is None:
        note = f" (installer output: {stderr_tail})" if stderr_tail else ""
        raise RuntimeError(f"YASA installation incomplete under {target_home}: {health.detail}{note}")

    return YasaInstallResult(
        home=target_home,
        bin_path=health.bin_path,
        tools_dir=health.tools_dir,
        version=health.version,
        already_installed=False,
        source=source,
        detail=health.detail,
    )


def uninstall_yasa(home: Path | None = None) -> bool:
    """Safely remove a `.yasamcp` installation directory after verifying YASA markers."""
    target = default_yasa_home(home).expanduser().resolve()
    user_home = Path.home().resolve()
    if target == target.parent or target == user_home:
        raise ValueError(f"refusing to uninstall unsafe directory: {target}")
    if not target.exists():
        return False
    if target.is_symlink() or not target.is_dir():
        raise ValueError(f"refusing to uninstall non-directory path: {target}")

    has_marker = (
        target.name == ".yasamcp"
        or (target / "yasamcp-cli").exists()
        or (target / "config.json").is_file()
    )
    if not has_marker:
        raise ValueError(
            f"refusing to delete directory without YASA markers (.yasamcp / yasamcp-cli / config.json): {target}"
        )

    _rmtree_force(target)
    return True


def ensure_yasa_ready(
    config: CorvusConfig,
    *,
    allow_install: bool = False,
    home_override: Path | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> tuple[ResolvedYasa, str | None]:
    """Ensure a healthy YASA-MCP installation is available, optionally auto-installing into `.yasamcp/`."""
    resolved = resolve_yasa(config, override_home=home_override)
    bin_override = resolved.bin if resolved.source in ("cli", "config", "env", "PATH") else None
    tools_override = resolved.tools_dir if resolved.tools_dir != resolved.home / "tools" else None
    health = check_yasa_installation(
        resolved.home,
        bin_override=bin_override,
        tools_dir_override=tools_override,
    )
    if health.installed:
        return resolved, None

    if not allow_install:
        raise RuntimeError(
            f"YASA-MCP is not ready ({health.detail}). "
            f"Run `corvus tools yasa install` (or pass `--yasa-install`) to install into {resolved.home}."
        )

    install_home = Path(home_override).expanduser() if home_override is not None else resolved.home
    res = install_yasa(home=install_home, on_progress=on_progress)
    override_bin = res.bin_path if (config.yasa.bin and not Path(config.yasa.bin).expanduser().is_file()) else None
    updated = resolve_yasa(config, override_home=res.home, override_bin=override_bin)
    ver_label = f" {res.version}" if res.version else ""
    return updated, f"auto-installed yasamcp{ver_label} at {res.home}"
