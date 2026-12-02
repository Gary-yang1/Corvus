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
            "**/application*.yml",
            "**/application*.properties",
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
    """Scan common macOS / Linux / SDKMAN JDK locations for user convenience (best-effort)."""
    roots = (
        Path("/Library/Java/JavaVirtualMachines"),
        Path.home() / "Library" / "Java" / "JavaVirtualMachines",
        Path("/usr/lib/jvm"),
        Path.home() / ".sdkman" / "candidates" / "java",
    )
    found: dict[str, Path] = {}
    for root in roots:
        try:
            if not root.is_dir():
                continue
            entries = sorted(root.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.name == "current":
                continue
            candidate = normalize_jdk_home(entry)
            if (candidate / "bin" / "java").is_file():
                found[entry.name] = candidate
    return found


def default_config(
    repo: str = ".",
    commit: str = "",
    skills: list[str] | None = None,
    base_run: str | None = None,
    jdk: str | None = None,
) -> CorvusConfig:
    cfg = CorvusConfig(
        source=SourceConfig(repo=repo, commit=commit),
        skills=SkillsConfig(enabled=list(skills or [])),
        base_run=base_run,
    )
    if jdk:
        apply_jdk_choice(cfg, jdk)
    return cfg
