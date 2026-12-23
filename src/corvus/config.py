"""`corvus.yaml` model, load/save and credential-reference enforcement."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

CREDENTIAL_KEYS = ("credential_ref", "key_ref")
CREDENTIAL_PREFIXES = ("keychain:", "env:", "file:")


class _Section(BaseModel):
    model_config = ConfigDict(extra="allow")


class SourceConfig(_Section):
    repo: str = "."
    commit: str = ""
    scope: dict[str, list[str]] = Field(default_factory=lambda: {
        "include": [
            "**/src/main/**",
            "**/pom.xml",
            "**/build.gradle",
            "**/build.gradle.kts",
            "**/settings.gradle",
            "**/settings.gradle.kts",
            "**/gradle.properties",
            "**/libs.versions.toml",
            "**/application*.yml",
            "**/application*.yaml",
            "**/application*.properties",
            "**/bootstrap*.yml",
            "**/bootstrap*.yaml",
            "**/bootstrap*.properties",
        ],
        "exclude": ["**/src/test/**", "**/generated/**"],
    })


class ArtifactConfig(_Section):
    path: str
    role: str = "app"
    in_scope: bool = True


class SkillsConfig(_Section):
    enabled: list[str] = Field(default_factory=list)   # "<id>@<version>" or "<id>"
    custom_dir: str | None = None


class TargetsConfig(_Section):
    auto: bool = True
    sources: list[str] = Field(default_factory=lambda: ["index"])
    include: list[str | dict[str, Any]] = Field(default_factory=list)


class PrefilterConfig(_Section):
    enabled: bool = True
    closure_depth: int = 12
    ranker: dict[str, Any] = Field(default_factory=lambda: {"enabled": False, "model": "claude-haiku-5-5"})


class SummariesConfig(_Section):
    enabled: bool = True
    hot_threshold: int = 3
    challenge_threshold: int = 10
    invalidation_confirm_over: int = 20


class IncrementalConfig(_Section):
    max_age_days: int = 90
    max_chain: int = 5


class JdkConfig(_Section):
    home: str | None = None
    version: str | None = None
    active: str | None = None
    profiles: dict[str, str] = Field(default_factory=dict)


MAVEN_MODES = ("disabled", "local_only", "download")
YASA_MODES = ("auto", "on", "off")
GOAL_EXPOSURES = ("unauthenticated_or_bypass", "public_only", "any")


class GoalConfig(_Section):
    id: str | None = None                         # e.g. "unauth-rce"; None = standard multi-skill mode
    entry_exposure: str = "unauthenticated_or_bypass"  # unauthenticated_or_bypass | public_only | any
    impact_skills: list[str] = Field(default_factory=list)
    allow_bypass_join: bool = True
    prune_authenticated: bool = True


class MavenConfig(_Section):
    bin: str | None = None
    home: str | None = None
    settings: str | None = None
    local_repo: str | None = None
    gradle_cache: str | None = None
    active: str | None = None
    profiles: dict[str, Any] = Field(default_factory=dict)
    mode: str = "download"          # disabled | local_only | download
    max_auto_jars: int = 5


class YasaConfig(_Section):
    mode: str = "auto"              # auto | on | off
    bin: str | None = None          # explicit yasamcp executable path
    home: str | None = None         # install root (default <project_root>/.yasamcp)
    tools_dir: str | None = None    # native engines dir (default <home>/tools)
    auto_install: bool = False      # enabled on `init --yasa` / explicit opt-in
    include_decompiled: bool = True # stage in_scope decompiled/*.java into YASA workspace
    init_timeout_s: int = 600       # yasamcp init timeout (seconds)
    call_timeout_s: int = 30        # single MCP tool call timeout (seconds)


class AgentConfig(_Section):
    adapter: str = "mock"
    model: str = "mock"
    timeout_s: int = 600


def _default_agents() -> dict[str, AgentConfig]:
    return {role: AgentConfig() for role in ("recon", "ranker", "summarize", "analyze", "followup", "challenge", "verify")}


class CorvusConfig(_Section):
    source: SourceConfig = Field(default_factory=SourceConfig)
    base_run: str | None = None
    jdk: JdkConfig = Field(default_factory=JdkConfig)
    maven: MavenConfig = Field(default_factory=MavenConfig)
    yasa: YasaConfig = Field(default_factory=YasaConfig)
    goal: GoalConfig = Field(default_factory=GoalConfig)
    artifacts: list[ArtifactConfig] = Field(default_factory=list)
    skills: SkillsConfig = Field(default_factory=SkillsConfig)
    targets: TargetsConfig = Field(default_factory=TargetsConfig)
    conventions: dict[str, Any] = Field(default_factory=dict)
    prefilter: PrefilterConfig = Field(default_factory=PrefilterConfig)
    summaries: SummariesConfig = Field(default_factory=SummariesConfig)
    incremental: IncrementalConfig = Field(default_factory=IncrementalConfig)
    tools: dict[str, Any] = Field(default_factory=lambda: {"per_attempt": {"max_calls": 60, "max_tool_seconds": 300}})
    agents: dict[str, AgentConfig] = Field(default_factory=_default_agents)
    pricing: dict[str, dict[str, float]] = Field(default_factory=dict)
    budget: dict[str, float] = Field(default_factory=lambda: {"max_tokens": 20_000_000, "max_hours": 6})
    concurrency: dict[str, int] = Field(default_factory=lambda: {"agents": 2, "tool_prepare": 1})


def check_credentials(data: Any, path: str = "") -> None:
    """Raise ValueError if any credential field holds a plaintext value instead of a reference."""
    if isinstance(data, dict):
        for key, value in data.items():
            here = f"{path}.{key}" if path else str(key)
            is_cred = key in CREDENTIAL_KEYS or (key == "ref" and path.endswith("login"))
            if is_cred and value is not None:
                if not isinstance(value, str) or not value.startswith(CREDENTIAL_PREFIXES):
                    raise ValueError(
                        f"plaintext credential at '{here}': only keychain:/env:/file: references are allowed"
                    )
            check_credentials(value, here)
    elif isinstance(data, list):
        for i, item in enumerate(data):
            check_credentials(item, f"{path}[{i}]")


def load_config(path: Path | str) -> CorvusConfig:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    check_credentials(data)
    return CorvusConfig.model_validate(data)


def save_config(cfg: CorvusConfig, path: Path | str) -> None:
    data = cfg.model_dump(mode="json")
    check_credentials(data)
    Path(path).write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")


@dataclass(frozen=True)
class ResolvedJdk:
    home: Path | None
    java: str
    javap: str
    javac: str
    version: str | None
    source: str


_JAVA_VERSION_RE = re.compile(r'version\s+"([^"]+)"')


def normalize_jdk_home(raw: str | Path) -> Path:
    """Expand `~` and unwrap a macOS `.jdk` bundle to its `Contents/Home` directory."""
    path = Path(raw).expanduser()
    macos_home = path / "Contents" / "Home"
    if (macos_home / "bin").is_dir():
        return macos_home
    return path


def jdk_env(home: Path | str | None) -> dict[str, str] | None:
    """Subprocess env pinned to `home` (sets JAVA_HOME and prepends bin to PATH)."""
    if home is None:
        return None
    resolved = normalize_jdk_home(home)
    env = dict(os.environ)
    env["JAVA_HOME"] = str(resolved)
    bin_dir = str(resolved / "bin")
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}" if env.get("PATH") else bin_dir
    return env


def parse_java_major_version(version_str: str | None) -> int | None:
    """Parse major Java feature version from strings like `1.8.0_472` (-> 8), `17.0.11` (-> 17), `21` (-> 21)."""
    if not version_str:
        return None
    m = re.search(r"(\d+)(?:\.(\d+))?", version_str.strip())
    if not m:
        return None
    first = int(m.group(1))
    if first == 1 and m.group(2):
        return int(m.group(2))
    return first


def detect_jdk_version(java_bin: str, home: Path | str | None = None) -> str | None:
    """Run `<java> -version` and return the quoted version string (or None when unavailable)."""
    executable = java_bin if Path(java_bin).is_file() else shutil.which(java_bin)
    if not executable:
        return None
    try:
        proc = subprocess.run([executable, "-version"], capture_output=True, text=True, timeout=5, env=jdk_env(home))
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    output = (proc.stderr or "") + "\n" + (proc.stdout or "")
    if match := _JAVA_VERSION_RE.search(output):
        return match.group(1)
    first = next((line.strip() for line in output.splitlines() if line.strip()), "")
    return first or None


def resolve_jdk(
    config: CorvusConfig | None = None,
    *,
    override: str | None = None,
    tool_cfg: dict[str, Any] | None = None,
) -> ResolvedJdk:
    """Resolve active JDK binaries (`java`/`javap`/`javac`) and `JAVA_HOME`.

    Precedence:
      1. explicit `override` (profile name or JDK home path)
      2. per-tool `tool_cfg["jdk"]` / `tool_cfg["java_home"]`
      3. `config.jdk.home`
      4. `config.jdk.profiles[config.jdk.active]` (or `profiles[config.jdk.version]`)
      5. `CORVUS_JAVA_HOME` / `JAVA_HOME` environment variables
      6. `PATH` (`java` / `javap` / `javac`)

    Explicit `tool_cfg["java"]` / `tool_cfg["javap"]` binary paths still override the derived bin.
    """
    jdk_cfg = config.jdk if config is not None else JdkConfig()
    profiles = jdk_cfg.profiles or {}
    tcfg = tool_cfg or {}

    home: Path | None = None
    version = jdk_cfg.version
    source = "PATH"

    def _pick(ref: str, label: str) -> None:
        nonlocal home, version, source
        if ref in profiles:
            home = normalize_jdk_home(profiles[ref])
            version = version or ref
            source = f"{label} (profile:{ref})"
        else:
            home = normalize_jdk_home(ref)
            source = label

    if override:
        _pick(override, "cli --jdk")
    elif tcfg.get("jdk"):
        _pick(str(tcfg["jdk"]), "tool.jdk")
    elif tcfg.get("java_home"):
        home = normalize_jdk_home(str(tcfg["java_home"]))
        source = "tool.java_home"
    elif jdk_cfg.home:
        home = normalize_jdk_home(jdk_cfg.home)
        source = "config.jdk.home"
    elif jdk_cfg.active:
        if jdk_cfg.active in profiles:
            home = normalize_jdk_home(profiles[jdk_cfg.active])
            version = version or jdk_cfg.active
            source = f"config.jdk.profiles[{jdk_cfg.active}]"
        elif "/" in jdk_cfg.active or "\\" in jdk_cfg.active or Path(jdk_cfg.active).expanduser().exists():
            home = normalize_jdk_home(jdk_cfg.active)
            source = "config.jdk.active"
        else:
            raise ValueError(f"unknown jdk profile {jdk_cfg.active!r} (configured: {', '.join(sorted(profiles)) or 'none'})")
    elif jdk_cfg.version and jdk_cfg.version in profiles:
        home = normalize_jdk_home(profiles[jdk_cfg.version])
        source = f"config.jdk.profiles[{jdk_cfg.version}]"
    elif env_home := os.environ.get("CORVUS_JAVA_HOME"):
        home = normalize_jdk_home(env_home)
        source = "env:CORVUS_JAVA_HOME"
    elif env_home := os.environ.get("JAVA_HOME"):
        home = normalize_jdk_home(env_home)
        source = "env:JAVA_HOME"

    suffix = ".exe" if os.name == "nt" else ""
    java_bin = str(home / "bin" / f"java{suffix}") if home is not None else "java"
    javap_bin = str(home / "bin" / f"javap{suffix}") if home is not None else "javap"
    javac_bin = str(home / "bin" / f"javac{suffix}") if home is not None else "javac"

    if explicit_java := tcfg.get("java"):
        if str(explicit_java) != "java":
            java_bin = str(explicit_java)
    if explicit_javap := tcfg.get("javap"):
        if str(explicit_javap) != "javap":
            javap_bin = str(explicit_javap)

    return ResolvedJdk(home=home, java=java_bin, javap=javap_bin, javac=javac_bin, version=version, source=source)


def apply_jdk_choice(cfg: CorvusConfig, value: str) -> CorvusConfig:
    """Apply a `--jdk` value (named profile, JDK home directory, or version tag) onto `cfg.jdk`."""
    choice = value.strip()
    if not choice:
        raise ValueError("jdk value must not be empty")
    if choice in cfg.jdk.profiles:
        cfg.jdk.active = choice
        cfg.jdk.home = None
        cfg.jdk.version = choice
        return cfg
    expanded = Path(choice).expanduser()
    if "/" in choice or "\\" in choice or expanded.exists():
        cfg.jdk.home = str(normalize_jdk_home(expanded))
        cfg.jdk.active = None
        return cfg
    cfg.jdk.version = choice
    cfg.jdk.active = None
    return cfg


def discover_local_jdks() -> dict[str, Path]:
    """Scan common macOS / Linux / SDKMAN / jenv / Homebrew JDK locations (best-effort)."""
    roots = (
        Path("/Library/Java/JavaVirtualMachines"),
        Path.home() / "Library" / "Java" / "JavaVirtualMachines",
        Path("/usr/lib/jvm"),
        Path.home() / ".sdkman" / "candidates" / "java",
        Path.home() / ".jenv" / "versions",
        Path.home() / ".asdf" / "installs" / "java",
        Path.home() / ".mise" / "installs" / "java",
    )
    found: dict[str, Path] = {}
    seen_resolved: set[Path] = set()

    def _add(label: str, raw_path: Path) -> None:
        try:
            candidate = normalize_jdk_home(raw_path)
            java_bin = candidate / "bin" / "java"
            if not java_bin.is_file():
                return
            resolved = candidate.resolve()
            if resolved in seen_resolved:
                return
            seen_resolved.add(resolved)
            key = label if label not in found else f"{label}-{len(found) + 1}"
            found[key] = resolved
        except OSError:
            return

    for root in roots:
        try:
            if not root.is_dir():
                continue
            entries = sorted(root.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.name in ("current", "system"):
                continue
            _add(entry.name, entry)

    for brew_root in (Path("/opt/homebrew/opt"), Path("/usr/local/opt")):
        try:
            if not brew_root.is_dir():
                continue
            for entry in sorted(brew_root.glob("openjdk*")):
                _add(entry.name, entry / "libexec" / "openjdk.jdk")
        except OSError:
            continue
    return found


def find_jdk_min_major(min_major: int = 17) -> tuple[Path, int] | None:
    """Return `(jdk_home, major_version)` for the highest local JDK with major >= `min_major`."""
    best: tuple[int, Path] | None = None
    for _, home in discover_local_jdks().items():
        ver = detect_jdk_version(str(home / "bin" / "java"), home=home)
        major = parse_java_major_version(ver)
        if major is not None and major >= min_major:
            if best is None or major > best[0]:
                best = (major, home)
    return (best[1], best[0]) if best is not None else None


@dataclass(frozen=True)
class ResolvedMaven:
    bin: str
    home: Path | None
    settings: Path | None
    local_repo: Path
    gradle_cache: Path
    mode: str
    max_auto_jars: int
    source: str


_MAVEN_VERSION_RE = re.compile(r"Apache Maven\s+([0-9][^\s(]*)")


def normalize_maven_bin(raw: str | Path) -> tuple[str, Path | None]:
    """Resolve a Maven executable path or MAVEN_HOME directory to `(mvn_bin, maven_home)`."""
    text = str(raw).strip()
    path = Path(text).expanduser()
    suffix = ".cmd" if os.name == "nt" else ""
    if path.is_dir():
        candidate = path / "bin" / f"mvn{suffix}"
        if not candidate.is_file() and os.name == "nt":
            candidate = path / "bin" / "mvn.bat"
        return str(candidate), path
    if path.is_file() or "/" in text or "\\" in text:
        home = path.parent.parent if path.parent.name == "bin" else None
        return str(path), home
    return text, None


def detect_maven_version(mvn_bin: str, *, java_home: Path | str | None = None) -> str | None:
    """Run `<mvn> -v` and return the Apache Maven version string (or None when unavailable)."""
    executable = mvn_bin if Path(mvn_bin).is_file() else shutil.which(mvn_bin)
    if not executable:
        return None
    try:
        proc = subprocess.run(
            [executable, "-v"], capture_output=True, text=True, timeout=10, env=jdk_env(java_home),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if match := _MAVEN_VERSION_RE.search(output):
        return match.group(1)
    first = next((line.strip() for line in output.splitlines() if line.strip()), "")
    return first or None


def resolve_maven(
    config: CorvusConfig | None = None,
    *,
    override: str | None = None,
) -> ResolvedMaven:
    """Resolve active Maven executable, settings.xml, local M2 repository, and Gradle cache.

    Precedence mirrors `resolve_jdk`:
      1. explicit `override` (named profile, mvn executable path, or MAVEN_HOME dir)
      2. `config.maven.bin` / `config.maven.home`
      3. `config.maven.profiles[config.maven.active]`
      4. `CORVUS_MVN` / `MAVEN_HOME` / `M2_HOME` environment variables
      5. `PATH` (`mvn`)
    """
    mcfg = config.maven if config is not None else MavenConfig()
    profiles = mcfg.profiles or {}
    mode = (mcfg.mode or "download").strip().lower()
    if mode not in MAVEN_MODES:
        raise ValueError(f"invalid maven.mode {mcfg.mode!r} (expected one of {', '.join(MAVEN_MODES)})")
    max_auto_jars = max(0, int(mcfg.max_auto_jars if mcfg.max_auto_jars is not None else 5))

    mvn_bin = "mvn"
    home: Path | None = None
    settings: Path | None = None
    local_repo: Path | None = None
    gradle_cache: Path | None = None
    source = "PATH"

    def _apply_profile(entry: Any, label: str) -> None:
        nonlocal mvn_bin, home, settings, local_repo, gradle_cache, source
        if isinstance(entry, dict):
            raw_bin = entry.get("bin") or entry.get("home")
            if raw_bin:
                mvn_bin, home = normalize_maven_bin(str(raw_bin))
            if entry.get("settings"):
                settings = Path(str(entry["settings"])).expanduser()
            if entry.get("local_repo"):
                local_repo = Path(str(entry["local_repo"])).expanduser()
            if entry.get("gradle_cache"):
                gradle_cache = Path(str(entry["gradle_cache"])).expanduser()
            source = label
        elif isinstance(entry, str) and entry.strip():
            mvn_bin, home = normalize_maven_bin(entry)
            source = label

    if override:
        if override in profiles:
            _apply_profile(profiles[override], f"cli --mvn (profile:{override})")
        else:
            mvn_bin, home = normalize_maven_bin(override)
            source = "cli --mvn"
    elif mcfg.bin:
        mvn_bin, home = normalize_maven_bin(mcfg.bin)
        source = "config.maven.bin"
    elif mcfg.home:
        mvn_bin, home = normalize_maven_bin(mcfg.home)
        source = "config.maven.home"
    elif mcfg.active:
        if mcfg.active in profiles:
            _apply_profile(profiles[mcfg.active], f"config.maven.profiles[{mcfg.active}]")
        elif "/" in mcfg.active or "\\" in mcfg.active or Path(mcfg.active).expanduser().exists():
            mvn_bin, home = normalize_maven_bin(mcfg.active)
            source = "config.maven.active"
        else:
            raise ValueError(
                f"unknown maven profile {mcfg.active!r} (configured: {', '.join(sorted(profiles)) or 'none'})"
            )
    elif env_mvn := os.environ.get("CORVUS_MVN"):
        mvn_bin, home = normalize_maven_bin(env_mvn)
        source = "env:CORVUS_MVN"
    elif env_home := (os.environ.get("MAVEN_HOME") or os.environ.get("M2_HOME")):
        mvn_bin, home = normalize_maven_bin(env_home)
        source = "env:MAVEN_HOME"

    # Explicit top-level settings / cache overrides always take priority if set.
    if mcfg.settings:
        settings = Path(mcfg.settings).expanduser()
    elif settings is None and (env_settings := os.environ.get("CORVUS_MVN_SETTINGS")):
        settings = Path(env_settings).expanduser()
    elif settings is None:
        default_settings = Path.home() / ".m2" / "settings.xml"
        try:
            if default_settings.is_file():
                settings = default_settings
        except OSError:
            pass

    if mcfg.local_repo:
        local_repo = Path(mcfg.local_repo).expanduser()
    elif local_repo is None and (env_repo := os.environ.get("CORVUS_M2_REPO")):
        local_repo = Path(env_repo).expanduser()
    elif local_repo is None:
        local_repo = Path.home() / ".m2" / "repository"

    if mcfg.gradle_cache:
        gradle_cache = Path(mcfg.gradle_cache).expanduser()
    elif gradle_cache is None and (env_gradle := os.environ.get("CORVUS_GRADLE_CACHE")):
        gradle_cache = Path(env_gradle).expanduser()
    elif gradle_cache is None:
        gradle_home = Path(os.environ.get("GRADLE_USER_HOME") or (Path.home() / ".gradle")).expanduser()
        gradle_cache = gradle_home / "caches" / "modules-2" / "files-2.1"

    return ResolvedMaven(
        bin=mvn_bin,
        home=home,
        settings=settings,
        local_repo=local_repo,
        gradle_cache=gradle_cache,
        mode=mode,
        max_auto_jars=max_auto_jars,
        source=source,
    )


def apply_maven_choice(cfg: CorvusConfig, value: str) -> CorvusConfig:
    """Apply a `--mvn` value (named profile, mvn binary path, or MAVEN_HOME dir) onto `cfg.maven`."""
    choice = value.strip()
    if not choice:
        raise ValueError("maven value must not be empty")
    if choice in cfg.maven.profiles:
        cfg.maven.active = choice
        cfg.maven.bin = None
        cfg.maven.home = None
        return cfg
    mvn_bin, home = normalize_maven_bin(choice)
    cfg.maven.bin = mvn_bin
    cfg.maven.home = str(home) if home is not None else None
    cfg.maven.active = None
    return cfg


def discover_local_mavens() -> dict[str, Path]:
    """Scan common macOS / Linux / SDKMAN Maven locations (best-effort)."""
    found: dict[str, Path] = {}
    if on_path := shutil.which("mvn"):
        found["PATH"] = Path(on_path).resolve()
    candidates = (
        ("homebrew", Path("/opt/homebrew/bin/mvn")),
        ("usr-local", Path("/usr/local/bin/mvn")),
        ("usr-share-maven", Path("/usr/share/maven/bin/mvn")),
    )
    for label, path in candidates:
        try:
            if path.is_file() and path.resolve() not in found.values():
                found[label] = path.resolve()
        except OSError:
            continue
    sdkman_root = Path.home() / ".sdkman" / "candidates" / "maven"
    try:
        if sdkman_root.is_dir():
            for entry in sorted(sdkman_root.iterdir()):
                if entry.name == "current":
                    continue
                cand = entry / "bin" / "mvn"
                if cand.is_file() and cand.resolve() not in found.values():
                    found[f"sdkman-{entry.name}"] = cand.resolve()
    except OSError:
        pass
    return found


@dataclass(frozen=True)
class ResolvedYasa:
    mode: str
    bin: str
    home: Path
    tools_dir: Path
    auto_install: bool
    include_decompiled: bool
    init_timeout_s: int
    call_timeout_s: int
    source: str


_YASA_VERSION_RE = re.compile(r"\bv?(\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z._-]+)?)\b")


def project_root_dir() -> Path | None:
    """Return Corvus source project root when running from a checkout containing `pyproject.toml`."""
    candidate = Path(__file__).resolve().parents[2]
    try:
        if (candidate / "pyproject.toml").is_file():
            return candidate
    except OSError:
        return None
    return None


def _dir_writable(path: Path) -> bool:
    probe = path if path.exists() else path.parent
    try:
        return os.access(probe, os.W_OK)
    except OSError:
        return False


def _yasa_cli_bin(home: Path) -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    return home / "yasamcp-cli" / f"yasamcp{suffix}"


def default_yasa_home(home: str | Path | None = None) -> Path:
    """Resolve default YASA installation directory (prefers `<project_root>/.yasamcp`)."""
    if home is not None and str(home).strip():
        return Path(home).expanduser()
    if env_home := os.environ.get("CORVUS_YASA_HOME"):
        return Path(env_home).expanduser()
    if env_home := os.environ.get("YASA_MCP_HOME"):
        return Path(env_home).expanduser()
    if (root := project_root_dir()) is not None and _dir_writable(root):
        return root / ".yasamcp"
    cwd = Path.cwd()
    if _dir_writable(cwd):
        return cwd / ".yasamcp"
    return Path.home() / ".yasamcp"


def detect_yasa_version(yasa_bin: str, *, env: dict[str, str] | None = None) -> str | None:
    """Run `<yasamcp> --version` and return the parsed version string (or None when unavailable)."""
    executable = yasa_bin if Path(yasa_bin).is_file() else shutil.which(yasa_bin)
    if not executable:
        return None
    try:
        proc = subprocess.run([executable, "--version"], capture_output=True, text=True, timeout=5, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if match := _YASA_VERSION_RE.search(output):
        return match.group(1)
    first = next((line.strip() for line in output.splitlines() if line.strip()), "")
    return first or None


def resolve_yasa(
    config: CorvusConfig | None = None,
    *,
    override_mode: str | None = None,
    override_bin: str | Path | None = None,
    override_home: str | Path | None = None,
) -> ResolvedYasa:
    """Resolve YASA-MCP mode, binary, installation home (`.yasamcp/`), tools dir, and timeouts.

    Binary auto-discovery precedence:
      1. `override_bin` / `config.yasa.bin` / `tools.yasa.bin` / `env:CORVUS_YASA_BIN`
      2. `<resolved_home>/yasamcp-cli/yasamcp` (default `<project_root>/.yasamcp/yasamcp-cli/yasamcp`)
      3. `<cwd>/.yasamcp/yasamcp-cli/yasamcp`
      4. `~/.yasamcp/yasamcp-cli/yasamcp`
      5. `shutil.which("yasamcp")`
    """
    ycfg = config.yasa if config is not None else YasaConfig()
    raw_legacy = config.tools.get("yasa") if config is not None else None
    legacy: dict[str, Any] = raw_legacy if isinstance(raw_legacy, dict) else {}

    def _pick_field(name: str, default: Any) -> Any:
        if name in ycfg.model_fields_set:
            return getattr(ycfg, name)
        if name in legacy and legacy[name] is not None:
            return legacy[name]
        return default

    raw_mode = override_mode if override_mode is not None else _pick_field("mode", ycfg.mode)
    mode = str(raw_mode or "auto").strip().lower()
    if mode not in YASA_MODES:
        raise ValueError(f"invalid yasa.mode {raw_mode!r} (expected one of {', '.join(YASA_MODES)})")

    explicit_home = False
    if override_home is not None and str(override_home).strip():
        home = Path(override_home).expanduser()
        home_source = "cli"
        explicit_home = True
    elif ycfg.home:
        home = Path(ycfg.home).expanduser()
        home_source = "config"
        explicit_home = True
    elif legacy.get("home"):
        home = Path(str(legacy["home"])).expanduser()
        home_source = "config"
        explicit_home = True
    elif env_home := os.environ.get("CORVUS_YASA_HOME"):
        home = Path(env_home).expanduser()
        home_source = "env"
        explicit_home = True
    elif env_home := os.environ.get("YASA_MCP_HOME"):
        home = Path(env_home).expanduser()
        home_source = "env"
        explicit_home = True
    else:
        home = default_yasa_home()
        proj = project_root_dir()
        if proj is not None and home == proj / ".yasamcp":
            home_source = "project_hidden"
        elif home == Path.cwd() / ".yasamcp":
            home_source = "cwd_hidden"
        else:
            home_source = "home_hidden"

    yasa_bin = "yasamcp"
    source = "PATH"

    if override_bin is not None and str(override_bin).strip():
        yasa_bin = str(Path(override_bin).expanduser())
        source = "cli"
    elif ycfg.bin:
        yasa_bin = str(Path(ycfg.bin).expanduser())
        source = "config"
    elif legacy.get("bin"):
        yasa_bin = str(Path(str(legacy["bin"])).expanduser())
        source = "config"
    elif env_bin := os.environ.get("CORVUS_YASA_BIN"):
        yasa_bin = str(Path(env_bin).expanduser())
        source = "env"
    else:
        cwd_home = Path.cwd() / ".yasamcp"
        user_home = Path.home() / ".yasamcp"
        probes: list[tuple[Path, str, bool]] = [
            (home, home_source, False),
            (cwd_home, "cwd_hidden", True),
            (user_home, "home_hidden", True),
        ]
        found_local = False
        seen_homes: set[Path] = set()
        for cand_home, cand_source, update_home in probes:
            try:
                resolved_cand_home = cand_home.resolve()
            except OSError:
                resolved_cand_home = cand_home
            if resolved_cand_home in seen_homes:
                continue
            seen_homes.add(resolved_cand_home)
            cand_bin = _yasa_cli_bin(cand_home)
            try:
                if cand_bin.is_file():
                    yasa_bin = str(cand_bin)
                    source = cand_source
                    if update_home and not explicit_home:
                        home = cand_home
                    found_local = True
                    break
            except OSError:
                continue
        if not found_local:
            if on_path := shutil.which("yasamcp"):
                yasa_bin = str(on_path)
            source = "PATH"

    if ycfg.tools_dir:
        tools_dir = Path(ycfg.tools_dir).expanduser()
    elif legacy.get("tools_dir"):
        tools_dir = Path(str(legacy["tools_dir"])).expanduser()
    elif env_tools := os.environ.get("YASA_MCP_BIN_DIR"):
        tools_dir = Path(env_tools).expanduser()
    else:
        tools_dir = home / "tools"

    auto_install = bool(_pick_field("auto_install", ycfg.auto_install))
    include_decompiled = bool(_pick_field("include_decompiled", ycfg.include_decompiled))
    init_timeout_s = max(1, int(_pick_field("init_timeout_s", ycfg.init_timeout_s)))
    call_timeout_s = max(1, int(_pick_field("call_timeout_s", ycfg.call_timeout_s)))

    return ResolvedYasa(
        mode=mode,
        bin=yasa_bin,
        home=home,
        tools_dir=tools_dir,
        auto_install=auto_install,
        include_decompiled=include_decompiled,
        init_timeout_s=init_timeout_s,
        call_timeout_s=call_timeout_s,
        source=source,
    )


def apply_yasa_choice(
    cfg: CorvusConfig,
    *,
    mode: str | None = None,
    bin_path: str | Path | None = None,
    home: str | Path | None = None,
    auto_install: bool | None = None,
) -> CorvusConfig:
    """Apply explicit YASA choices onto `cfg.yasa`."""
    if mode is not None:
        norm = mode.strip().lower()
        if norm not in YASA_MODES:
            raise ValueError(f"invalid yasa.mode {mode!r} (expected one of {', '.join(YASA_MODES)})")
        cfg.yasa.mode = norm
    if bin_path is not None:
        text = str(bin_path).strip()
        if not text:
            raise ValueError("yasa bin_path must not be empty")
        cfg.yasa.bin = str(Path(text).expanduser())
    if home is not None:
        text = str(home).strip()
        if not text:
            raise ValueError("yasa home must not be empty")
        cfg.yasa.home = str(Path(text).expanduser())
    if auto_install is not None:
        cfg.yasa.auto_install = bool(auto_install)
    return cfg


def discover_local_yasa() -> dict[str, Path]:
    """Scan project `.yasamcp/`, cwd `.yasamcp/`, `~/.yasamcp/`, and `PATH` for `yasamcp`."""
    found: dict[str, Path] = {}
    seen: set[Path] = set()

    def _add(label: str, path: Path) -> None:
        try:
            if not path.is_file():
                return
            resolved = path.resolve()
            if resolved in seen:
                return
            seen.add(resolved)
            found[label] = resolved
        except OSError:
            return

    if (proj := project_root_dir()) is not None:
        _add("project_hidden", _yasa_cli_bin(proj / ".yasamcp"))
    _add("cwd_hidden", _yasa_cli_bin(Path.cwd() / ".yasamcp"))
    _add("home_hidden", _yasa_cli_bin(Path.home() / ".yasamcp"))
    if on_path := shutil.which("yasamcp"):
        _add("PATH", Path(on_path))
    return found


def default_config(
    repo: str = ".",
    commit: str = "",
    skills: list[str] | None = None,
    base_run: str | None = None,
    jdk: str | None = None,
    maven: str | None = None,
    yasa_mode: str | None = None,
    yasa_home: str | None = None,
    goal_id: str | None = None,
    goal_exposure: str | None = None,
    goal_impact_skills: list[str] | None = None,
) -> CorvusConfig:
    cfg = CorvusConfig(
        source=SourceConfig(repo=repo, commit=commit),
        skills=SkillsConfig(enabled=list(skills or [])),
        base_run=base_run,
    )
    if jdk:
        apply_jdk_choice(cfg, jdk)
    if maven:
        apply_maven_choice(cfg, maven)
    if yasa_mode is not None or yasa_home is not None:
        apply_yasa_choice(cfg, mode=yasa_mode, home=yasa_home)
    if goal_id is not None or goal_exposure is not None or goal_impact_skills is not None:
        from .goals import apply_goal_choice

        apply_goal_choice(
            cfg,
            goal_id=goal_id,
            entry_exposure=goal_exposure,
            impact_skills=goal_impact_skills,
        )
    return cfg
