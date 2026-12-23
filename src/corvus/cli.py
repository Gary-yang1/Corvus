"""`corvus` command line: thin typer/rich wiring over the blackboard modules (docs/cli-and-config.md).

Workspace layout written by `init`::

    <workspace>/                      default ./.corvus
      current                         name of the active run directory
      run_001/
        corvus.yaml  run.db  src/ (read-only snapshot)  skills/ (frozen SKILL.md)
        reports/report-rNNNN.md|json  reports/graph-rNNNN.html  toolcalls/

Every command resolves the run directory from `--workspace` (a run dir, or a workspace holding
`current`), falling back to the current directory and then `./.corvus/current`.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import sys
import threading
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Column, Table

from . import __version__
from .agents import AgentRequest, MockAgentAdapter, make_adapter
from .agents.base import compact_single_line, effective_cli_model, format_tool_call_brief
from .config import (MAVEN_MODES, YASA_MODES, ArtifactConfig, CorvusConfig, apply_jdk_choice, apply_maven_choice,
                     apply_yasa_choice, default_config, default_yasa_home, detect_jdk_version, detect_maven_version,
                     discover_local_jdks, discover_local_mavens, discover_local_yasa, load_config, normalize_jdk_home,
                     normalize_maven_bin, resolve_jdk, resolve_maven, resolve_yasa, save_config)
from .models import AuditRun, Convention, Project, RunStatus, UnitStatus
from .skills import builtin_skills_dir
from .store import BlackboardStore

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BUILTIN_SKILLS = builtin_skills_dir()
FIXTURES = PROJECT_ROOT / "fixtures"
DEFAULT_WORKSPACE = Path(".corvus")

app = typer.Typer(help="corvus — evidence-checked multi-agent Java security audit", no_args_is_help=True,
                  add_completion=False)
skills_app = typer.Typer(help="Audit skills (skills/*/SKILL.md)", no_args_is_help=True)
goals_app = typer.Typer(help="Goal-driven composite audit chains (e.g. unauth-rce)", no_args_is_help=True)
targets_app = typer.Typer(help="Indexed and custom audit targets (entry / sink / config)", no_args_is_help=True)
tools_app = typer.Typer(help="External tool health", no_args_is_help=True)
yasa_app = typer.Typer(help="YASA-MCP codegraph & call-graph assistant (installed in project .yasamcp/)",
                       add_completion=False)
app.add_typer(skills_app, name="skills")
app.add_typer(goals_app, name="goals")
app.add_typer(targets_app, name="targets")
app.add_typer(tools_app, name="tools")
tools_app.add_typer(yasa_app, name="yasa")

console = Console(width=140)
WorkspaceOpt = typer.Option(None, "--workspace", "-w", help="Run directory or workspace holding `current`")


# ---------------------------------------------------------------- workspace helpers

def _fail(message: str, code: int = 1):
    console.print(f"[red]✗ {escape(message)}[/red]", soft_wrap=True)
    raise typer.Exit(code)


def _archive_project_id(archive_path: Path) -> str:
    """Stable project id for versioned JAR/WAR filenames (e.g. app-1.0.jar & app-2.0.jar -> P-app)."""
    stem = re.sub(r"-(?:v?\d[0-9A-Za-z._-]*|SNAPSHOT)$", "", archive_path.stem, flags=re.I)
    return f"P-{stem or archive_path.stem}"


def _rmtree_readonly(path: Path) -> None:
    if not path.exists():
        return

    def _on_error(func, target, _exc_info):
        try:
            os.chmod(target, stat.S_IRWXU)
            func(target)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_on_error)


def resolve_run_dir(workspace: Path | None) -> Path:
    candidates = [workspace] if workspace else [Path.cwd(), DEFAULT_WORKSPACE]
    for base in candidates:
        base = Path(base)
        if (base / "run.db").is_file():
            return base.resolve()
        if (base / "current").is_file():
            run_dir = base / (base / "current").read_text(encoding="utf-8").strip()
            if (run_dir / "run.db").is_file():
                return run_dir.resolve()
    _fail(f"no corvus run found (looked in {', '.join(str(c) for c in candidates)}); run `corvus init` first")


class Workspace:
    """Opened run directory: store + run id + config + snapshot root."""

    def __init__(self, run_dir: Path):
        self.run_dir = run_dir
        self.src = run_dir / "src"
        self.config: CorvusConfig = load_config(run_dir / "corvus.yaml")
        self.store = BlackboardStore(run_dir / "run.db")
        self.run_id = run_dir.name
        self.reports_dir = run_dir / "reports"        # incremental baselines look for exported reports here
        self._brokers: list[Any] = []

    def __enter__(self) -> "Workspace":
        return self

    def __exit__(self, *exc) -> None:
        for broker in self._brokers:
            try:
                broker.close()
            except Exception:
                pass
        self._brokers.clear()
        self.store.close()

    def skills(self):
        from .review import load_skills
        return load_skills(self.store, self.run_id)

    def broker(self, store: BlackboardStore | None = None):
        from .mcp_broker import ToolBroker, default_adapters
        from .tools import RunContext
        per_attempt = self.config.tools.get("per_attempt", {})
        max_calls = int(per_attempt.get("max_calls", 60))
        max_tool_seconds = float(per_attempt.get("max_tool_seconds", 300))
        db = store or self.store
        broker = ToolBroker(
            RunContext(db, self.run_id, self.src, self.run_dir),
            adapters=default_adapters(self.config, store=db, run_dir=self.run_dir),
            max_calls=max_calls,
            max_tool_seconds=max_tool_seconds,
        )
        self._brokers.append(broker)
        return broker


def _open(workspace: Path | None) -> Workspace:
    return Workspace(resolve_run_dir(workspace))


def _skills_source(custom_dir: str | None = None, enabled: list[str] | None = None):
    from .skills import discover_skills
    return discover_skills(BUILTIN_SKILLS, Path(custom_dir) if custom_dir else None, enabled=enabled)


def _next_run_dir(workspace: Path) -> Path:
    nums = [int(p.name.split("_")[1]) for p in workspace.glob("run_*") if p.name.split("_")[1].isdigit()]
    return workspace / f"run_{max(nums, default=0) + 1:03d}"


def _json(data: Any) -> str:
    if hasattr(data, "model_dump"):
        data = data.model_dump(mode="json")
    elif isinstance(data, list):
        data = [d.model_dump(mode="json") if hasattr(d, "model_dump") else d for d in data]
    return json.dumps(data, ensure_ascii=False, indent=2, default=str)


def _print_goal_funnel(funnel: dict[str, Any] | None) -> None:
    if not funnel:
        return
    impacts = ", ".join(funnel.get("impact_skills") or [])
    console.print(
        f"  goal funnel [{funnel.get('goal_id', '-')} · "
        f"exposure={funnel.get('entry_exposure', '-')} · "
        f"impacts={impacts}]: "
        f"sinks {funnel.get('total_sink_targets', 0)} → "
        f"reachable {funnel.get('reachable_sink_candidates', 0)} · "
        f"entries {funnel.get('distinct_candidate_entries', 0)} → "
        f"direct_unauth={funnel.get('retained_direct_units', 0)} · "
        f"bypass_join={funnel.get('retained_bypass_units', 0)} · "
        f"pending_verify={funnel.get('retained_unknown_units', 0)} · "
        f"pruned_auth={funnel.get('pruned_authenticated_units', 0)} · "
        f"route_blocked={funnel.get('pruned_route_incompatible_joins', 0)}",
        markup=False,
        soft_wrap=True,
    )


# ---------------------------------------------------------------- skills

_SKILLS_HELP = (
    "Skill IDs, tiers (critical|high|medium|low), presets (fast|rce|injection|auth|config), "
    "'all', or '-exclude' (repeatable or comma-separated, e.g. critical,-deserialization)"
)


@skills_app.command("list")
def skills_list(
    group: Optional[list[str]] = typer.Option(
        None, "--group", "-g", "--skills",
        help="Filter by tier/preset/skill selector (e.g. critical, fast, all,-auth)",
    ),
    custom_dir: Optional[Path] = typer.Option(None, help="Extra custom SKILL.md directory"),
):
    """List available audit skills with batching tiers and preset tags."""
    from .skills import effective_skill_tags, effective_skill_tier, select_skills

    all_skills = _skills_source(str(custom_dir) if custom_dir else None)
    try:
        shown = select_skills(all_skills, group) if group else all_skills
    except (KeyError, ValueError) as exc:
        _fail(str(exc))

    table = Table("id", "tier", "tags", "version", "mode", "severity", "steps", "references", title="corvus skills")
    for s in shown.values():
        table.add_row(
            s.id,
            effective_skill_tier(s),
            ", ".join(effective_skill_tags(s)) or "-",
            s.version,
            str(s.unit_mode),
            s.severity_default,
            str(len(s.required_steps)),
            ", ".join(s.references) or "-",
        )
    console.print(table)


@skills_app.command("show")
def skills_show(skill_id: str, custom_dir: Optional[Path] = typer.Option(None)):
    """Show one skill: steps, criteria and references."""
    from .skills import effective_skill_tags, effective_skill_tier

    skills = _skills_source(str(custom_dir) if custom_dir else None)
    if skill_id not in skills:
        _fail(f"unknown skill {skill_id} (available: {', '.join(skills)})")
    s = skills[skill_id]
    tags_str = ", ".join(effective_skill_tags(s)) or "-"
    console.print(
        f"[bold]{s.id}@{s.version}[/bold] · {s.title} · tier={effective_skill_tier(s)} · "
        f"tags={tags_str} · unit_mode={s.unit_mode} · {s.skill_path}"
    )
    table = Table("step", "title", "ask", "accepts")
    for st in s.required_steps:
        table.add_row(st.id, st.title, st.ask, ", ".join(st.accepts))
    console.print(table)
    console.print(f"[green]确认条件[/green] {s.confirm_when}\n[yellow]排除条件[/yellow] {s.dismiss_when}")
    console.print("references: " + (", ".join(s.references) or "-"))


# ---------------------------------------------------------------- goals

@goals_app.command("list")
def goals_list():
    """List all built-in Goal-Driven Chain Mode presets."""
    from .goals import list_builtin_goals

    table = Table(
        "ID",
        "Severity",
        "Default Exposure",
        "Impact Skills",
        "Title",
        title="corvus goals",
    )
    for preset in list_builtin_goals():
        table.add_row(
            preset.id,
            preset.severity_default,
            preset.default_exposure,
            ", ".join(preset.impact_skills),
            preset.title,
        )
    console.print(table)


@goals_app.command("show")
def goals_show(
    goal_id: str = typer.Argument(..., help="Built-in goal preset ID (e.g. unauth-rce, unauth-sqli)"),
    exposure: Optional[str] = typer.Option(
        None, "--exposure", help="Preview with overridden entry exposure (unauthenticated_or_bypass | public_only | any)"
    ),
    impact: Optional[list[str]] = typer.Option(
        None, "--impact", help="Preview with overridden underlying sink skills (comma-separated or repeatable)"
    ),
    custom_dir: Optional[Path] = typer.Option(None, help="Extra custom SKILL.md directory"),
):
    """Show goal preset details, 4-column chain graph layout, 5 required steps, and merged references."""
    from .goals import build_goal_skill_spec, resolve_goal

    all_skills = _skills_source(str(custom_dir) if custom_dir else None)
    try:
        resolved = resolve_goal(
            available_skills=all_skills,
            override_goal=goal_id,
            override_exposure=exposure,
            override_impact_skills=impact,
        )
        assert resolved is not None
        spec = build_goal_skill_spec(resolved, all_skills)
    except ValueError as exc:
        _fail(str(exc))

    console.print(
        f"[bold]{escape(resolved.id)}[/bold] ({escape(spec.id)}@{escape(spec.version)}) · "
        f"{escape(resolved.title)} · severity={resolved.severity_default} · "
        f"exposure={resolved.entry_exposure} · allow_bypass_join={resolved.allow_bypass_join}",
        soft_wrap=True,
    )
    console.print(f"description: {escape(resolved.description)}", soft_wrap=True)
    console.print(
        f"impact skills ({len(resolved.impact_skills)}): {', '.join(resolved.impact_skills)} · "
        f"auth reference skill: {resolved.auth_skill}",
        soft_wrap=True,
    )

    col_table = Table("col", "title", "subtitle", title="4-column chain layout")
    for idx, col in enumerate(spec.graph_columns, 1):
        col_table.add_row(f"{idx:02d}", col.title, col.sub)
    console.print(col_table)

    step_table = Table("step", "title", "ask", "accepts", title="5 required steps")
    for st in spec.required_steps:
        step_table.add_row(st.id, st.title, st.ask, ", ".join(st.accepts))
    console.print(step_table)

    console.print(f"[green]确认条件[/green] {escape(spec.confirm_when)}\n[yellow]排除条件[/yellow] {escape(spec.dismiss_when)}")
    console.print(f"references ({len(spec.references)}): " + (", ".join(spec.references) or "-"), soft_wrap=True)


# ---------------------------------------------------------------- init

@app.command()
def init(
    repo: Path = typer.Argument(..., exists=True, file_okay=True, dir_okay=True,
                                help="Source repository directory or standalone .jar/.war archive to audit"),
    commit: Optional[str] = typer.Option(None, help="Git ref to archive (git work trees only)"),
    skills: Optional[list[str]] = typer.Option(None, "--skills", help=_SKILLS_HELP),
    goal: Optional[str] = typer.Option(
        None, "--goal", help="Enable Goal-Driven Chain Mode (e.g. unauth-rce, unauth-sqli, unauth-ssrf, unauth-file)"
    ),
    goal_exposure: Optional[str] = typer.Option(
        None, "--goal-exposure", help="Override goal entry exposure: unauthenticated_or_bypass | public_only | any"
    ),
    goal_impact: Optional[list[str]] = typer.Option(
        None, "--goal-impact", help="Override or define underlying sink skills (comma-separated or repeatable)"
    ),
    no_bypass_join: bool = typer.Option(
        False, "--no-bypass-join", help="Disable joining global auth-bypass primitives with protected entries"
    ),
    artifacts: Optional[list[Path]] = typer.Option(None, "--artifact", "-a", exists=True, dir_okay=False,
                                                   help="JAR/WAR artifact to freeze (repo mode: first=app, rest=dependency; archive mode: all=dependency)"),
    decompiler: Optional[Path] = typer.Option(None, "--decompiler", exists=True, dir_okay=False,
                                              help="Path to Vineflower or CFR decompiler .jar (or set CORVUS_VINEFLOWER_JAR / CORVUS_CFR_JAR)"),
    decompiler_engine: Optional[str] = typer.Option(None, "--decompiler-engine",
                                                    help="Decompiler engine (vineflower or cfr; auto-detected from --decompiler filename when omitted)"),
    packages: Optional[list[str]] = typer.Option(None, "--package", "-p",
                                                 help="Archive mode: only decompile classes under this Java package prefix (repeatable, e.g. -p com.acme)"),
    include_libs: Optional[list[str]] = typer.Option(None, "--include-lib",
                                                     help="Archive mode: also decompile nested BOOT-INF/lib or WEB-INF/lib jars matching glob (repeatable)"),
    jdk: Optional[str] = typer.Option(None, "--jdk", help="Target JDK home path, named profile, or version (e.g. 8, 17, /path/to/jdk)"),
    mvn: Optional[str] = typer.Option(None, "--mvn", help="Local Maven binary path, MAVEN_HOME dir, or named profile"),
    maven_settings: Optional[Path] = typer.Option(None, "--maven-settings", exists=True, dir_okay=False,
                                                  help="Optional Maven settings.xml path (private repos / mirrors)"),
    maven_mode: Optional[str] = typer.Option(None, "--maven-mode",
                                             help="Dependency JAR materialization mode: download | local_only | disabled"),
    yasa: Optional[bool] = typer.Option(
        None, "--yasa/--no-yasa",
        help="Enable or disable YASA-MCP codegraph indexing (default: auto when installed)",
    ),
    yasa_install: bool = typer.Option(
        False, "--yasa-install",
        help="Auto-install YASA-MCP into project .yasamcp/ if missing",
    ),
    yasa_home: Optional[Path] = typer.Option(
        None, "--yasa-home",
        help="Custom YASA-MCP installation directory (default: <project_root>/.yasamcp/)",
    ),
    base: Optional[str] = typer.Option(None, help="Baseline run dir (or 'latest') for incremental audit"),
    workspace: Optional[Path] = typer.Option(None, "--workspace", "-w", help="Workspace dir (default ./.corvus)"),
    custom_dir: Optional[Path] = typer.Option(None, help="Custom SKILL.md directory"),
    config_file: Optional[Path] = typer.Option(None, "--config", "-c", exists=True, dir_okay=False,
                                               help="Optional corvus.yaml template (e.g. for targets.include)"),
):
    """Freeze snapshot (from a repo or a standalone .jar/.war), load skills, build index, prefilter, write corvus.yaml."""
    from .artifacts import (ARCHIVE_SUFFIXES, _class_path, _class_roots, freeze_archive_snapshot,
                            frozen_artifact_path, register_artifact)
    from .discovery import apply_user_targets
    from .goal_composer import compose_goal_chain_units
    from .goals import apply_goal_choice, build_goal_skill_spec, is_goal_skill_id, resolve_goal
    from .indexer.query import build_index
    from .prefilter import generate_and_prefilter_units
    from .snapshot import freeze_skills_snapshot, freeze_source_snapshot
    from .tools import DecompilerAdapter, RunContext, YasaMcpAdapter, ensure_yasa_ready
    from .tools.decompiler import (
        SOURCE_ENGINES,
        discover_cached_decompiler,
        ensure_decompiler_ready,
        infer_decompiler_engine,
    )

    target_path = repo.resolve()
    is_archive = target_path.is_file()
    if is_archive:
        if target_path.suffix.lower() not in ARCHIVE_SUFFIXES:
            _fail(f"unsupported file target: {target_path.name} (expected a source directory or a .jar/.war archive)")
        if not zipfile.is_zipfile(target_path):
            _fail(f"invalid archive (not a valid ZIP/JAR/WAR file): {target_path}")
        if commit:
            _fail("--commit is only supported for git repositories, not .jar/.war archives")
    elif packages or include_libs:
        _fail("--package and --include-lib are only supported when auditing a .jar/.war archive")
    if yasa is False and yasa_install:
        _fail("cannot combine --no-yasa with --yasa-install")

    normalized_engine: str | None = None
    if decompiler_engine is not None:
        normalized_engine = decompiler_engine.strip().lower()
        if normalized_engine not in SOURCE_ENGINES:
            _fail(f"unknown --decompiler-engine {decompiler_engine!r} (expected one of {', '.join(SOURCE_ENGINES)})")

    ws = Path(workspace or DEFAULT_WORKSPACE)
    ws.mkdir(parents=True, exist_ok=True)
    base_dir = None
    if base:
        base_dir = resolve_run_dir(ws) if base == "latest" else resolve_run_dir(Path(base))
    run_dir = _next_run_dir(ws)
    run_id = run_dir.name
    all_available_skills = _skills_source(str(custom_dir) if custom_dir else None)
    try:
        selected = (
            list(_skills_source(str(custom_dir) if custom_dir else None, enabled=skills).values())
            if skills
            else list(all_available_skills.values())
        )
    except (KeyError, ValueError) as exc:
        _fail(str(exc))

    cfg = default_config(repo=str(target_path), commit=commit or "", skills=[f"{s.id}@{s.version}" for s in selected],
                         base_run=str(base_dir) if base_dir else None, jdk=jdk, maven=mvn)
    if custom_dir:
        cfg.skills.custom_dir = str(custom_dir)
    seed_cfg_path = config_file or (target_path / "corvus.yaml" if not is_archive and (target_path / "corvus.yaml").is_file() else None)
    if seed_cfg_path is not None:
        seed_cfg = load_config(seed_cfg_path)
        if seed_cfg.targets.include:
            cfg.targets.include = list(seed_cfg.targets.include)
        if seed_cfg.goal.id:
            cfg.goal = seed_cfg.goal.model_copy(deep=True)
        if jdk is None and (seed_cfg.jdk.home or seed_cfg.jdk.active or seed_cfg.jdk.version or seed_cfg.jdk.profiles):
            cfg.jdk = seed_cfg.jdk.model_copy(deep=True)
        if (
            seed_cfg.maven.bin or seed_cfg.maven.home or seed_cfg.maven.settings
            or seed_cfg.maven.local_repo or seed_cfg.maven.gradle_cache
            or seed_cfg.maven.active or seed_cfg.maven.profiles
            or seed_cfg.maven.mode != "download" or seed_cfg.maven.max_auto_jars != 5
        ):
            cfg.maven = seed_cfg.maven.model_copy(deep=True)
            if mvn:
                apply_maven_choice(cfg, mvn)
        if "decompiler" in seed_cfg.tools and "decompiler" not in cfg.tools:
            cfg.tools["decompiler"] = dict(seed_cfg.tools["decompiler"])
        if seed_cfg.yasa.model_fields_set or "yasa" in seed_cfg.tools:
            cfg.yasa = seed_cfg.yasa.model_copy(deep=True)
            if "yasa" in seed_cfg.tools and "yasa" not in cfg.tools:
                cfg.tools["yasa"] = dict(seed_cfg.tools["yasa"])

    if (goal_exposure is not None or goal_impact is not None or no_bypass_join) and not (goal or cfg.goal.id):
        _fail("--goal-exposure, --goal-impact, and --no-bypass-join require --goal <goal_id>")

    resolved_goal = None
    if goal is not None or cfg.goal.id:
        try:
            apply_goal_choice(
                cfg,
                goal_id=goal,
                entry_exposure=goal_exposure,
                impact_skills=goal_impact,
                allow_bypass_join=False if no_bypass_join else None,
            )
            resolved_goal = resolve_goal(cfg, available_skills=all_available_skills)
            assert resolved_goal is not None
            goal_spec = build_goal_skill_spec(resolved_goal, all_available_skills)
        except ValueError as exc:
            _fail(str(exc))
        if skills:
            selected = [goal_spec, *[s for s in selected if s.id != goal_spec.id]]
        else:
            selected = [goal_spec]
        cfg.skills.enabled = [f"{s.id}@{s.version}" for s in selected]
    if maven_settings is not None:
        cfg.maven.settings = str(maven_settings.resolve())
    if maven_mode is not None:
        norm_mode = maven_mode.strip().lower()
        if norm_mode not in MAVEN_MODES:
            _fail(f"invalid --maven-mode {maven_mode!r} (expected one of {', '.join(MAVEN_MODES)})")
        cfg.maven.mode = norm_mode
    yasa_mode_choice: str | None = None
    if yasa is True:
        yasa_mode_choice = "on"
    elif yasa is False:
        yasa_mode_choice = "off"
    elif yasa_install:
        yasa_mode_choice = "on"
    if yasa_mode_choice is not None or yasa_home is not None or yasa_install:
        try:
            apply_yasa_choice(
                cfg,
                mode=yasa_mode_choice,
                home=yasa_home.expanduser().resolve() if yasa_home is not None else None,
                auto_install=True if yasa_install else None,
            )
        except ValueError as exc:
            _fail(str(exc))

    decompiler_cfg = dict(cfg.tools.get("decompiler", {}))
    if decompiler is not None:
        chosen = normalized_engine or infer_decompiler_engine(decompiler)
        decompiler_cfg["engines"] = [chosen] + [e for e in SOURCE_ENGINES if e != chosen]
        decompiler_cfg[f"{chosen}_jar"] = str(decompiler.resolve())
        normalized_engine = chosen
    else:
        env_jars = {
            eng: str(Path(val).resolve())
            for eng in SOURCE_ENGINES
            if (val := os.environ.get(f"CORVUS_{eng.upper()}_JAR"))
        }
        cached_jars = {
            eng: str(cached.resolve())
            for eng in SOURCE_ENGINES
            if eng not in env_jars and f"{eng}_jar" not in decompiler_cfg
            and (cached := discover_cached_decompiler(eng)) is not None
        }
        if normalized_engine is not None:
            decompiler_cfg["engines"] = [normalized_engine]
        for eng, jar_path in env_jars.items():
            decompiler_cfg.setdefault(f"{eng}_jar", jar_path)
        for eng, jar_path in cached_jars.items():
            decompiler_cfg.setdefault(f"{eng}_jar", jar_path)
        if env_jars and "engines" not in decompiler_cfg:
            decompiler_cfg["engines"] = [eng for eng in SOURCE_ENGINES if eng in env_jars]
    if decompiler_cfg:
        cfg.tools["decompiler"] = decompiler_cfg

    if is_archive:
        cfg.source.scope = {"include": ["**"], "exclude": []}
        cfg.artifacts = [ArtifactConfig(path=str(target_path), role="app", in_scope=True)] + [
            ArtifactConfig(path=str(p.resolve()), role="dependency", in_scope=True)
            for p in (artifacts or [])
        ]
    elif artifacts:
        cfg.artifacts = [
            ArtifactConfig(path=str(p.resolve()), role="app" if idx == 0 else "dependency", in_scope=True)
            for idx, p in enumerate(artifacts)
        ]

    try:
        resolved_jdk = resolve_jdk(cfg)
        resolved_maven = resolve_maven(cfg)
        resolved_yasa = resolve_yasa(cfg)
    except ValueError as exc:
        _fail(str(exc))

    decompiler_adapter = DecompilerAdapter.from_config(cfg)
    auto_decompiler_note: str | None = None
    if is_archive:
        with zipfile.ZipFile(target_path) as probe_archive:
            probe_names = probe_archive.namelist()
            probe_roots = _class_roots(probe_names)
            has_classes = any(_class_path(name, probe_roots) is not None for name in probe_names) or bool(include_libs)
        if has_classes:
            try:
                decompiler_adapter, auto_decompiler_note = ensure_decompiler_ready(
                    cfg,
                    preferred_engine=normalized_engine,
                    allow_download=(resolved_maven.mode == "download"),
                )
            except (ValueError, RuntimeError) as exc:
                _fail(
                    f"auditing a .jar/.war archive requires a Java decompiler (Vineflower or CFR) and `java`: {exc}. "
                    "Pass --decompiler /path/to/vineflower.jar (or cfr.jar), or set CORVUS_VINEFLOWER_JAR / CORVUS_CFR_JAR."
                )

    archive_stats = None
    registered_artifacts = []
    decompile_note = ""
    yasa_install_note: str | None = None
    yasa_note = ""
    yasa_warning = ""
    failed_incremental: Exception | None = None
    try:
        run_dir.mkdir(parents=True)
        save_config(cfg, run_dir / "corvus.yaml")
        lock = freeze_skills_snapshot(selected, run_dir / "skills")
        frozen = list(_frozen_skills(lock).values())

        if not is_archive:
            manifest, files = freeze_source_snapshot(target_path, run_dir / "src", commit=commit,
                                                     include=cfg.source.scope.get("include"),
                                                     exclude=cfg.source.scope.get("exclude"))
        else:
            manifest, files = "", []

        with BlackboardStore(run_dir / "run.db") as store:
            store.init_schema()
            project_id = _archive_project_id(target_path) if is_archive else f"P-{target_path.name}"
            store.create_project(Project(id=project_id, repo_identity=str(target_path),
                                         created_at=datetime.now(timezone.utc).isoformat(timespec="seconds")))
            store.create_run(AuditRun(id=run_id, project_id=project_id, base_run_id=base_dir.name if base_dir else None,
                                      commit_oid=commit or "", manifest_sha256=manifest, skills_lock=lock,
                                      agents={k: v.model_dump() for k, v in cfg.agents.items()}, budget=dict(cfg.budget)))
            if is_archive:
                app_art = register_artifact(store, run_id, target_path, run_dir / "artifacts", role="app",
                                            in_scope=True, src_root=None, javap=resolved_jdk.javap)
                registered_artifacts.append(app_art)
                for dep_jar in artifacts or []:
                    dep_art = register_artifact(store, run_id, dep_jar, run_dir / "artifacts", role="dependency",
                                                in_scope=True, src_root=None, javap=resolved_jdk.javap)
                    registered_artifacts.append(dep_art)
                extra_deps = [
                    {**coord, "path": coord.get("path") or dep_art.filename}
                    for dep_art in registered_artifacts[1:]
                    for coord in dep_art.dependencies
                ]
                manifest, files, archive_stats = freeze_archive_snapshot(
                    frozen_artifact_path(run_dir / "artifacts", app_art),
                    run_dir / "src",
                    decompiler_adapter,
                    artifact=app_art,
                    engine=normalized_engine,
                    packages=packages,
                    include_libs=include_libs,
                    extra_dependencies=extra_deps,
                )
                store.upsert_files(files)
                store.update_run_manifest(run_id, manifest, commit_oid=f"sha256:{app_art.sha256[:16]}")
                decompile_note = (
                    f"{archive_stats.layout} · {archive_stats.engine or 'none'}: "
                    f"{archive_stats.decompiled_files} class file(s) decompiled, "
                    f"{archive_stats.resource_files} resource(s), {archive_stats.dependency_count} dep(s)"
                )
                if archive_stats.included_lib_jars:
                    decompile_note += f", {archive_stats.included_lib_jars} nested lib jar(s) included"
            else:
                store.upsert_files(files)
                for idx, jar in enumerate(artifacts or []):
                    role = "app" if idx == 0 else "dependency"
                    art = register_artifact(store, run_id, jar, run_dir / "artifacts", role=role,
                                            in_scope=True, src_root=run_dir / "src" if role == "app" else None,
                                            javap=resolved_jdk.javap)
                    registered_artifacts.append(art)
                if registered_artifacts:
                    from .deps_fetcher import decompile_artifact_into_run, load_materialized_deps, save_materialized_deps
                    engine_ready = False
                    try:
                        decompiler_adapter, auto_note = ensure_decompiler_ready(
                            cfg,
                            preferred_engine=normalized_engine,
                            allow_download=(resolved_maven.mode == "download"),
                            run_dir=run_dir,
                        )
                        if auto_note:
                            auto_decompiler_note = auto_note
                        engine_ready = True
                    except (ValueError, RuntimeError):
                        engine_ready = False
                    if engine_ready:
                        total_java = 0
                        total_res = 0
                        failed_decompile = 0
                        mat_records = load_materialized_deps(run_dir)
                        for art in registered_artifacts:
                            try:
                                coord = art.dependencies[0] if art.dependencies else {}
                                info = decompile_artifact_into_run(
                                    store,
                                    run_dir,
                                    art,
                                    decompiler_adapter,
                                    engine=normalized_engine,
                                    group_id=str(coord.get("group_id") or coord.get("groupId") or ""),
                                    artifact_id=str(
                                        coord.get("artifact_id") or coord.get("artifactId") or Path(art.filename).stem
                                    ),
                                    version=str(coord.get("version") or ""),
                                    source="manual_artifact",
                                    reason="provided via init --artifact",
                                )
                                total_java += info.decompiled_java_files
                                total_res += info.resource_files
                                mat_records.append(info.to_dict())
                            except Exception:
                                failed_decompile += 1
                        if mat_records:
                            save_materialized_deps(run_dir, mat_records)
                        if total_java or total_res:
                            decompile_note = f"{total_java} class file(s) decompiled, {total_res} resource(s)"
                            if failed_decompile:
                                decompile_note += f" ({failed_decompile} artifact(s) fallback)"
                        else:
                            prep = decompiler_adapter.prepare(RunContext(store, run_id, run_dir / "src", run_dir))
                            decompile_note = prep.detail
                    else:
                        prep = decompiler_adapter.prepare(RunContext(store, run_id, run_dir / "src", run_dir))
                        decompile_note = prep.detail

            summary = build_index(store, run_id, run_dir / "src", run_dir=run_dir)
            if cfg.targets.include:
                apply_user_targets(store, cfg.targets.include, {s.id: s for s in frozen})
            init_goal_funnel: dict[str, Any] | None = None
            if resolved_goal is not None:
                frozen_by_id = {s.id: s for s in frozen}
                frozen_goal_spec = frozen_by_id[resolved_goal.skill_id]
                impact_specs = {sid: all_available_skills[sid] for sid in resolved_goal.impact_skills}
                goal_units, funnel_stats = compose_goal_chain_units(
                    store,
                    run_id,
                    resolved_goal,
                    frozen_goal_spec,
                    impact_specs,
                    closure_depth=cfg.prefilter.closure_depth,
                    src_root=run_dir / "src",
                    run_dir=run_dir,
                )
                init_goal_funnel = funnel_stats.to_dict()
                regular_frozen = [s for s in frozen if not is_goal_skill_id(s.id)]
                reg_units = (
                    generate_and_prefilter_units(
                        store, run_id, regular_frozen, closure_depth=cfg.prefilter.closure_depth, src_root=run_dir / "src",
                    )
                    if regular_frozen
                    else []
                )
                units = [*goal_units, *reg_units]
            else:
                units = generate_and_prefilter_units(
                    store, run_id, frozen, closure_depth=cfg.prefilter.closure_depth, src_root=run_dir / "src",
                )
            if resolved_yasa.mode == "off":
                yasa_note = "disabled (mode=off)"
            elif resolved_yasa.mode == "on" or yasa_install:
                try:
                    updated_yasa, yasa_install_note = ensure_yasa_ready(
                        cfg,
                        allow_install=bool(yasa_install or yasa is True or resolved_yasa.auto_install),
                        home_override=yasa_home.expanduser().resolve() if yasa_home is not None else None,
                        on_progress=lambda msg: console.print(f"  [dim]{escape(msg)}[/dim]", soft_wrap=True),
                    )
                    if yasa_install_note and str(updated_yasa.home) != (cfg.yasa.home or ""):
                        cfg.yasa.home = str(updated_yasa.home)
                        save_config(cfg, run_dir / "corvus.yaml")
                    yasa_adapter = YasaMcpAdapter.from_config(cfg)
                    try:
                        yasa_prep = yasa_adapter.prepare(RunContext(store, run_id, run_dir / "src", run_dir))
                    finally:
                        yasa_adapter.close()
                    yasa_note = f"ready ({yasa_prep.files} files indexed)"
                except Exception as exc:
                    _fail(f"YASA-MCP preparation failed: {exc}")
            else:
                yasa_adapter = YasaMcpAdapter.from_config(cfg)
                try:
                    if yasa_adapter.doctor().available:
                        try:
                            yasa_prep = yasa_adapter.prepare(RunContext(store, run_id, run_dir / "src", run_dir))
                            yasa_note = f"ready ({yasa_prep.files} files indexed)"
                        except Exception as exc:
                            yasa_warning = f"YASA auto-prepare failed (skipped): {exc}"
                            yasa_note = "not ready (auto-prepare failed)"
                    else:
                        yasa_note = "not installed (run `corvus tools yasa install` to enable)"
                finally:
                    yasa_adapter.close()
            thin_repo_starters: list[str] = []
            if not is_archive and not registered_artifacts:
                from .deps_fetcher import is_generic_framework_group
                from .indexer.query import q_deps
                java_file_count = sum(1 for f in files if f.in_scope and f.path.endswith(".java"))
                if java_file_count <= 25:
                    for dep_sym in q_deps(store):
                        g = str(dep_sym.details.get("group_id") or "")
                        a = str(dep_sym.details.get("artifact_id") or "")
                        if not g or not a or is_generic_framework_group(g):
                            continue
                        low_a = a.lower()
                        if any(tok in low_a for tok in ("starter", "core", "sdk", "module", "plugin", "engine", "bi")):
                            thin_repo_starters.append(dep_sym.signature)
                # Thin wrapper repo detected: pre-provision JDK-compatible decompiler on demand (non-fatal if offline)
                if thin_repo_starters and resolved_maven.mode == "download":
                    try:
                        decompiler_adapter, auto_note = ensure_decompiler_ready(
                            cfg,
                            preferred_engine=normalized_engine,
                            allow_download=True,
                            run_dir=run_dir,
                        )
                        if auto_note:
                            auto_decompiler_note = auto_note
                    except Exception:
                        pass
            inherited = None
            if base_dir:
                from .incremental import apply_incremental_inheritance
                try:
                    with BlackboardStore(base_dir / "run.db") as base_store:
                        inherited = apply_incremental_inheritance(store, run_id, base_store, base_dir.name, frozen,
                                                                  cur_config=cfg)
                except ValueError as exc:
                    failed_incremental = exc
    except typer.Exit:
        _rmtree_readonly(run_dir)
        raise
    except Exception as exc:
        _rmtree_readonly(run_dir)
        _fail(f"init failed: {exc}")

    if base_dir and failed_incremental is not None:
        _rmtree_readonly(run_dir)
        _fail(f"incremental init against {base_dir.name} refused: {failed_incremental} (export its report first)")
    (ws / "current").write_text(run_id, encoding="utf-8")

    retained = sum(1 for u in units if u.applicable and u.status != UnitStatus.not_applicable)
    console.print(f"[green]✓[/green] {run_id} initialised at {run_dir}", soft_wrap=True)
    console.print(f"  snapshot: {len(files)} files · manifest {manifest[:12]}")
    console.print(f"  skills: {', '.join(f'{s.id}@{s.version}' for s in frozen)}")
    if jdk or resolved_jdk.home is not None:
        jdk_ver = detect_jdk_version(resolved_jdk.java, home=resolved_jdk.home) or resolved_jdk.version or "unknown"
        console.print(f"  jdk: {jdk_ver} · {resolved_jdk.home or resolved_jdk.java} ({resolved_jdk.source})")
    if mvn or maven_settings or maven_mode or cfg.maven.bin or cfg.maven.home or cfg.maven.active:
        mvn_ver = detect_maven_version(resolved_maven.bin, java_home=resolved_jdk.home) or "unknown"
        console.print(f"  maven: {mvn_ver} · {resolved_maven.bin} · mode={resolved_maven.mode} ({resolved_maven.source})")
    if auto_decompiler_note:
        console.print(f"  decompiler: {auto_decompiler_note}")
    if registered_artifacts:
        console.print(f"  artifacts: {len(registered_artifacts)} registered · {decompile_note}")
    if archive_stats is not None and archive_stats.own_classes == 0 and archive_stats.included_lib_jars == 0:
        console.print(
            "  [yellow]warning:[/yellow] 0 own classes found in archive class roots; "
            "if business classes live in BOOT-INF/lib or WEB-INF/lib, re-run with --include-lib '<pattern>.jar'"
        )
    if thin_repo_starters:
        sample_deps = ", ".join(thin_repo_starters[:4])
        if len(thin_repo_starters) > 4:
            sample_deps += f" (+{len(thin_repo_starters) - 4} more)"
        console.print(
            f"  [yellow]tip:[/yellow] thin wrapper repo detected with business/starter dep(s): {sample_deps}; "
            "run `corvus recon` (auto-fetches/decompiles via maven.mode="
            f"{resolved_maven.mode}) or pass `--artifact <jar>`",
            soft_wrap=True,
        )
    console.print(f"  index: {summary.symbols} symbols · {summary.edges} edges · {summary.targets} targets")
    console.print(f"  prefilter: {len(units)} units · {retained} retained · {len(units) - retained} excluded")
    if resolved_goal is not None:
        console.print(
            f"  goal: {escape(resolved_goal.id)} ({escape(resolved_goal.skill_id)}) · "
            f"exposure={resolved_goal.entry_exposure} · "
            f"allow_bypass_join={resolved_goal.allow_bypass_join} · "
            f"impacts={', '.join(resolved_goal.impact_skills)}",
            soft_wrap=True,
        )
        _print_goal_funnel(init_goal_funnel)
    if yasa_install_note:
        console.print(f"  yasa install: {escape(yasa_install_note)}", soft_wrap=True)
    if yasa_note:
        console.print(f"  yasa: {escape(yasa_note)}", soft_wrap=True)
    if yasa_warning:
        console.print(f"  [yellow]warning:[/yellow] {escape(yasa_warning)}", soft_wrap=True)
    if inherited is not None:
        console.print(f"  incremental: base {base_dir.name} · {_json(inherited)[:400]}", markup=False)
    if resolved_goal is not None:
        console.print("next: corvus recon → corvus plan → corvus run")
    else:
        console.print("next: corvus plan → corvus conventions --confirm-all → corvus run")


def _frozen_skills(lock: dict):
    from .skills import parse_skill_file
    return {sid: parse_skill_file(Path(entry["skill_path"])) for sid, entry in lock.items()}


# ---------------------------------------------------------------- plan / units

@app.command()
def plan(
    skills: Optional[list[str]] = typer.Option(None, "--skills", help=_SKILLS_HELP),
    no_summaries: bool = typer.Option(False, "--no-summaries", help="Estimate plan with hot-method summaries disabled"),
    max_tokens: Optional[int] = typer.Option(
        None, "--max-tokens", min=0, help="Override budget.max_tokens for this estimate (0 = unlimited)",
    ),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """Per-role token p50/p90 and cost estimate (supports --skills batch/group filtering)."""
    from .planner import build_plan, format_plan_table
    from .skills import select_skills

    with _open(workspace) as ws:
        all_skills = ws.skills()
        try:
            chosen = select_skills(all_skills, skills) if skills else all_skills
        except (KeyError, ValueError) as exc:
            _fail(str(exc))
        cfg = ws.config.model_copy(deep=True)
        if no_summaries:
            cfg.summaries.enabled = False
        if max_tokens is not None:
            cfg.budget["max_tokens"] = max(0, int(max_tokens))
        estimate = build_plan(ws.store, ws.run_id, cfg, list(chosen.values()),
                              hot_threshold=cfg.summaries.hot_threshold)
        console.print(format_plan_table(estimate), markup=False, highlight=False)
        from .goal_composer import load_goal_funnel
        _print_goal_funnel(load_goal_funnel(ws.run_dir))


@app.command()
def units(
    skill: Optional[str] = typer.Option(None, "--skill"),
    status: Optional[str] = typer.Option(None, "--status"),
    include_excluded: Optional[str] = typer.Option(None, "--include-excluded", metavar="UNIT_ID",
                                                   help="Put a prefilter-excluded unit back into the queue"),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """List units with their prefilter verdict."""
    from .prefilter import include_excluded_unit
    with _open(workspace) as ws:
        if include_excluded:
            unit = include_excluded_unit(ws.store, ws.run_id, include_excluded)
            console.print(f"[green]✓[/green] {unit.id} re-admitted ({unit.status})")
            return
        table = Table("unit", "skill", "mode", "status", "verdict", "entry / target", "reason", title=ws.run_id)
        table.columns[0].no_wrap = True
        for u in ws.store.list_units(skill_id=skill, status=status):
            table.add_row(u.id, u.skill_id, str(u.unit_mode), str(u.status) + (f"/{u.conclusion}" if u.conclusion else ""),
                          str(u.prefilter.get("verdict", "")), _label(u.prefilter.get("entry_symbol", u.target_id)),
                          u.reason[:70])
        console.print(table)


def _label(symbol: str) -> str:
    from .review import symbol_label
    return symbol_label(str(symbol))


# ---------------------------------------------------------------- targets

@targets_app.command("list")
def targets_list(
    kind: Optional[str] = typer.Option(None, "--kind", help="Filter by kind: entry | sink | config"),
    source: Optional[str] = typer.Option(None, "--source", help="Filter by source: index | recon_rule | recon_audit | recon | fallback | user | prefilter"),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """List indexed and discovered targets (entries, sinks, controls)."""
    from .indexer.query import _details

    if kind is not None and kind not in ("entry", "sink", "config"):
        _fail(f"invalid --kind {kind!r} (expected entry, sink, or config)")
    with _open(workspace) as ws:
        rows = ws.store.list_targets(target_kind=kind)
        if source is not None:
            rows = [t for t in rows if t.source == source]
        details = _details(ws.store, rows)
        table = Table("kind", "source", "skill", "category", "symbol", "pattern / reason", title=f"{ws.run_id} targets ({len(rows)})")
        table.columns[4].overflow = "fold"
        table.columns[5].overflow = "fold"
        for t in rows:
            det = details.get(t.id, {})
            skill_label = str(det.get("skill_id") or "-")
            table.add_row(str(t.target_kind), t.source, skill_label, t.protocol_or_category, t.symbol_id, t.path_or_pattern[:80])
        console.print(table)


@targets_app.command("add")
def targets_add(
    symbol: str = typer.Argument(..., help="Indexed Java symbol (e.g. com.acme.Foo#bar or java:com.acme.Foo#bar)"),
    kind: str = typer.Option("sink", "--kind", help="Target kind: sink | entry | config"),
    skill: Optional[str] = typer.Option(None, "--skill", help="Bind target to a specific enabled skill_id"),
    reason: str = typer.Option("", "--reason", help="Reason / note for manual inclusion"),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """Manually add an entry/sink/config target, persist it to corvus.yaml, and incrementally prefilter."""
    from .discovery import apply_user_targets, resolve_target_symbols
    from .prefilter import generate_and_prefilter_units

    norm_kind = kind.strip().lower()
    if norm_kind not in ("entry", "sink", "config"):
        _fail(f"invalid --kind {kind!r} (expected entry, sink, or config)")
    with _open(workspace) as ws:
        enabled_skills = ws.skills()
        if skill is not None and skill not in enabled_skills:
            _fail(f"unknown or disabled skill {skill!r} (enabled: {', '.join(enabled_skills)})")
        matches = resolve_target_symbols(ws.store, symbol)
        if not matches:
            _fail(f"symbol not found in snapshot index: {symbol}")

        entry_spec: dict[str, Any] = {"symbol": matches[0].id if len(matches) == 1 else symbol, "kind": norm_kind}
        if skill:
            entry_spec["skill"] = skill
        if reason:
            entry_spec["reason"] = reason

        added_targets = apply_user_targets(ws.store, [entry_spec], enabled_skills)
        if not added_targets:
            _fail(f"no targets were added for symbol: {symbol}")

        if entry_spec not in ws.config.targets.include:
            ws.config.targets.include.append(entry_spec)
            save_config(ws.config, ws.run_dir / "corvus.yaml")

        before_ids = {u.id for u in ws.store.list_units()}
        generate_and_prefilter_units(
            ws.store,
            ws.run_id,
            list(enabled_skills.values()),
            closure_depth=ws.config.prefilter.closure_depth,
            src_root=ws.src,
        )
        after_units = ws.store.list_units()
        new_units = [u for u in after_units if u.id not in before_ids]
        console.print(
            f"[green]✓[/green] added {len(added_targets)} user target(s) "
            f"({', '.join(t.symbol_id for t in added_targets[:5])}); "
            f"{len(new_units)} new unit(s) generated"
        )
        for u in new_units[:10]:
            console.print(f"  + {u.id} · {u.skill_id} · {u.status} · {u.prefilter.get('verdict', '')}")


# ---------------------------------------------------------------- recon / conventions

class _ReconRollingState:
    """Thread-safe single-line rolling status aggregator for `corvus recon`."""

    def __init__(self, initial_phase: str):
        self._lock = threading.Lock()
        self._phase = compact_single_line(initial_phase, 96)
        self._detail = ""
        self._calls = 0

    def set_phase(self, phase: str) -> str:
        with self._lock:
            self._phase = compact_single_line(phase, 96)
            self._detail = ""
            return self._render_unlocked()

    def set_detail(self, text: str) -> str:
        snippet = compact_single_line(text, 160)
        with self._lock:
            if snippet:
                self._detail = snippet
            return self._render_unlocked()

    def record_tool_calls(self, count_delta: int, latest_brief: str) -> str:
        snippet = compact_single_line(latest_brief, 160)
        with self._lock:
            self._calls += count_delta
            if snippet:
                self._detail = snippet
            return self._render_unlocked()

    def render(self) -> str:
        with self._lock:
            return self._render_unlocked()

    def _render_unlocked(self) -> str:
        parts = [self._phase]
        if self._calls > 0:
            parts.append(f"calls={self._calls}")
        parts.append(self._detail or "等待模型响应…")
        return compact_single_line(" · ".join(parts), 240)


@app.command()
def recon(
    adapter: str = typer.Option("mock", help="mock | claude | codex"),
    model: Optional[str] = typer.Option(None, "--model", help="Override model for --adapter (empty = CLI default)"),
    no_audit: bool = typer.Option(False, "--no-audit", help="Skip Phase 3 coverage anomaly audit"),
    maven_mode: Optional[str] = typer.Option(
        None,
        "--maven-mode",
        help="Override maven.mode for missing business dependency JARs: download | local_only | disabled",
    ),
    no_fetch_deps: bool = typer.Option(
        False,
        "--no-fetch-deps",
        help="Disable automatic dependency JAR resolution/download during recon (same as --maven-mode disabled)",
    ),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """Run the 3-stage Recon agent: tech stack & discovery rules -> re-index -> coverage audit."""
    eff_maven_mode: str | None = None
    if no_fetch_deps:
        eff_maven_mode = "disabled"
    elif maven_mode is not None:
        norm = maven_mode.strip().lower()
        if norm not in MAVEN_MODES:
            _fail(f"invalid --maven-mode {maven_mode!r} (expected one of {', '.join(MAVEN_MODES)})")
        eff_maven_mode = norm
    with _open(workspace) as ws:
        sched = _scheduler(ws, adapter, "mock", model=model, challenge=False)
        baseline_row = ws.store.conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM tool_calls").fetchone()
        last_rowid = int(baseline_row[0]) if baseline_row else 0
        state = _ReconRollingState(f"Phase 1/3 · Recon 启动 ({adapter})")
        live_console = Console() if sys.stdout.isatty() else console
        stop = threading.Event()
        started_at = time.monotonic()

        with Progress(
            SpinnerColumn(),
            TimeElapsedColumn(),
            TextColumn("{task.description}", markup=False, table_column=Column(no_wrap=True, overflow="ellipsis", ratio=1)),
            console=live_console,
            transient=True,
            refresh_per_second=10,
        ) as progress:
            bar = progress.add_task(state.render(), total=None)

            def _on_progress(msg: str) -> None:
                progress.update(bar, description=state.set_phase(msg))

            def _on_stream(snippet: str) -> None:
                progress.update(bar, description=state.set_detail(snippet))

            def _watch_tool_calls() -> None:
                nonlocal last_rowid
                with BlackboardStore(ws.run_dir / "run.db") as watcher:
                    while not stop.is_set():
                        try:
                            rows = watcher.conn.execute(
                                "SELECT rowid, op, args_norm, duration_ms FROM tool_calls "
                                "WHERE rowid > ? ORDER BY rowid",
                                (last_rowid,),
                            ).fetchall()
                            if rows:
                                last_rowid = int(rows[-1]["rowid"])
                                latest = rows[-1]
                                brief = format_tool_call_brief(latest["op"], latest["args_norm"])
                                if latest["duration_ms"] is not None:
                                    brief = f"{brief} ({latest['duration_ms']}ms)"
                                progress.update(bar, description=state.record_tool_calls(len(rows), brief))
                        except Exception:
                            pass
                        stop.wait(0.2)

            watcher_thread = threading.Thread(target=_watch_tool_calls, daemon=True)
            watcher_thread.start()
            try:
                out = sched.run_recon(
                    audit_coverage=not no_audit,
                    maven_mode=eff_maven_mode,
                    on_progress=_on_progress,
                    on_stream=_on_stream,
                )
            finally:
                stop.set()
                watcher_thread.join(timeout=1.0)

        elapsed_s = time.monotonic() - started_at
        console.print(f"[green]✓[/green] recon ({elapsed_s:.1f}s): {len(out.conventions)} convention candidate(s); "
                      f"run status {ws.store.get_run(ws.run_id).status}")
        summary = sched.last_recon_summary
        if summary is not None:
            applied_total = sum(summary.rules_applied.values())
            console.print(
                f"  discovery: {applied_total} rule(s) applied "
                f"(entry_ann={summary.rules_applied.get('entry_annotations', 0)}, "
                f"entry_base={summary.rules_applied.get('entry_base_classes', 0)}, "
                f"sinks={summary.rules_applied.get('extra_sinks', 0)}, "
                f"controls={summary.rules_applied.get('extra_controls', 0)}, "
                f"keywords={summary.rules_applied.get('fallback_keywords', 0)}) · "
                f"reindexed={'yes' if summary.reindexed else 'no'} · "
                f"phase3_audit={'yes' if summary.audit_executed else 'no'}"
            )
            console.print(
                f"  impact: targets {summary.targets_before} → {summary.targets_after} · "
                f"units {summary.units_before} → {summary.units_after} "
                f"(retained {summary.retained_before} → {summary.retained_after})"
            )
            if summary.materialized_jar_details:
                items = [
                    f"{d['group_id']}:{d['artifact_id']}:{d['version']} "
                    f"({d['source']}, {d['decompiled_java_files']} classes)"
                    for d in summary.materialized_jar_details
                ]
                console.print(
                    f"  deps materialized ({len(items)}): {'; '.join(items)}",
                    soft_wrap=True,
                )
            if summary.rejected_dependency_jars:
                console.print(
                    f"  [yellow]deps guardrail rejected {len(summary.rejected_dependency_jars)} request(s)[/yellow]"
                )
            if summary.failed_dependency_jars:
                console.print(
                    f"  [yellow]deps warning ({len(summary.failed_dependency_jars)} failed → "
                    f"{len(summary.dependency_gaps)} missing_artifact gap(s)):[/yellow] "
                    f"{'; '.join(summary.failed_dependency_jars[:3])}",
                    soft_wrap=True,
                )
            if summary.rules_path:
                console.print(f"  rules saved: {summary.rules_path}", soft_wrap=True)
            if summary.added_extra_targets:
                console.print(f"  extra targets added: {len(summary.added_extra_targets)}")
            if summary.rejected_rules:
                console.print(f"  [yellow]guardrail rejected {len(summary.rejected_rules)} rule(s)[/yellow]")
            if summary.goal_id or summary.goal_funnel:
                console.print(
                    f"  goal phase4: goal={escape(summary.goal_id or '-')} · "
                    f"auth_recon={'yes' if summary.auth_recon_executed else 'no'}"
                )
                _print_goal_funnel(summary.goal_funnel)
        _print_conventions(ws)


@app.command()
def conventions(
    set_: Optional[list[str]] = typer.Option(None, "--set", help="key=value, recorded as a user convention"),
    confirm_all: bool = typer.Option(False, "--confirm-all", help="Confirm every proposed convention"),
    accept_inherited: bool = typer.Option(False, "--accept-inherited", help="Confirm unchanged inherited conventions"),
    refs: Optional[list[str]] = typer.Option(None, "--ref", help="skill_id:references/x.md to mount"),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """Review / confirm project conventions and active references; moves the run to `ready`."""
    with _open(workspace) as ws:
        store = ws.store
        active = [r.split(":", 1)[1] for r in refs or []]
        for item in set_ or []:
            key, _, value = item.partition("=")
            if not key or not value:
                _fail(f"--set expects key=value, got {item!r}")
            store.upsert_convention(Convention(key=key.strip(), value=value.strip(), source="user",
                                               status="proposed", active_refs=active))
        if accept_inherited:
            from .incremental import accept_inherited_conventions
            accepted = accept_inherited_conventions(store, ws.run_id)
            console.print(f"accepted {len(accepted)} inherited convention(s)")
        if confirm_all:
            for conv in store.list_conventions(status="proposed"):
                store.upsert_convention(conv.model_copy(update={
                    "status": "confirmed", "active_refs": list(dict.fromkeys([*conv.active_refs, *active]))}))
        confirmed = {c.key for c in store.list_conventions(status="confirmed")}
        missing = sorted({k for s in ws.skills().values() for k in s.requires_conventions} - confirmed)
        if confirm_all or accept_inherited:
            status = RunStatus.recon_pending if missing else RunStatus.ready
            store.update_run_status(ws.run_id, status)
        _print_conventions(ws)
        if missing:
            console.print(f"[yellow]⚠ required conventions still unconfirmed: {', '.join(missing)}[/yellow] "
                          "(use --set key=value --confirm-all)")
        console.print(f"run status: {store.get_run(ws.run_id).status}")


def _print_conventions(ws: Workspace) -> None:
    table = Table("key", "value", "source", "status", "active references", title="conventions")
    for c in ws.store.list_conventions():
        table.add_row(c.key, c.value, c.source, c.status, ", ".join(c.active_refs) or "-")
    console.print(table)


# ---------------------------------------------------------------- summaries

@app.command()
def summaries(
    hot: bool = typer.Option(False, "--hot", help="Show hot-method candidates (inverse topological order)"),
    superseded: bool = typer.Option(False, "--superseded", help="Include superseded / disputed summaries"),
    invalidate: Optional[str] = typer.Option(None, "--invalidate", metavar="SUM_ID"),
    reason: str = typer.Option("manual invalidation", "--reason"),
    actor: str = typer.Option("cli", "--actor"),
    force: bool = typer.Option(False, "--force", help="Skip the large-impact confirmation threshold"),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """Method summaries, reuse counts and cascading invalidation."""
    from .summaries import find_hot_methods_topo, invalidate_summary
    with _open(workspace) as ws:
        if invalidate:
            rep = invalidate_summary(ws.store, ws.run_id, invalidate, reason, actor, force=force,
                                     confirm_over=ws.config.summaries.invalidation_confirm_over)
            if rep.needs_confirm:
                console.print(f"[yellow]⚠ {len(rep.affected_units)} units affected (> threshold); "
                              "re-run with --force to execute[/yellow]")
            else:
                console.print(f"[green]✓[/green] {invalidate} superseded · {len(rep.affected_units)} unit(s), "
                              f"{len(rep.affected_hypotheses)} hypothesis(es) stale, "
                              f"{len(rep.reenqueued_tasks)} task(s) re-enqueued")
            return
        if hot:
            table = Table("skill", "order", "symbol", title="hot methods (bottom-up)")
            for skill in ws.skills().values():
                for i, sym in enumerate(find_hot_methods_topo(ws.store, ws.run_id, skill.id,
                                                              hot_threshold=ws.config.summaries.hot_threshold), 1):
                    table.add_row(skill.id, str(i), sym)
            console.print(table)
        uses: dict[str, int] = {}
        for use in ws.store.list_summary_uses():
            uses[use.summary_id] = uses.get(use.summary_id, 0) + 1
        table = Table("summary", "skill", "symbol", "status", "uses", "facts", title="method summaries")
        for s in ws.store.list_summaries():
            if s.status != "valid" and not superseded:
                continue
            table.add_row(s.id, s.skill_id, _label(s.symbol_id), s.status, str(uses.get(s.id, 0)),
                          json.dumps(s.facts, ensure_ascii=False)[:60])
        console.print(table)


# ---------------------------------------------------------------- run

def _demo_mock() -> MockAgentAdapter:
    """Zero-cost demo agent for `--adapter mock`.

    Analyze quotes the snapshot source along the unit's prefilter chain (verified by the real
    validator like any agent output) and proposes one hypothesis per fully reachable unit; units
    whose closure is open (`no_reach_open`) report an out-of-scope Gap instead. Summarize quotes the
    hot method. This exercises the whole pipeline; it is NOT a security analysis.
    """
    def evidence(store: BlackboardStore, src: Path, symbols: list[str]) -> list[dict]:
        out = []
        for sid in dict.fromkeys(symbols):
            sym = store.get_symbol(sid)
            if sym is None or not sym.path or not sym.start_line or not sym.end_line:
                continue
            if sym.end_line - sym.start_line >= 80:
                continue
            lines = (src / sym.path).read_text(encoding="utf-8").splitlines()[sym.start_line - 1:sym.end_line]
            out.append({"key": f"e{len(out) + 1}", "kind": "code", "path": sym.path, "start_line": sym.start_line,
                        "end_line": sym.end_line, "quote": "\n".join(lines), "role": "path",
                        "observation": f"mock demo: source of {sid}"})
        return out

    def analyze(req: AgentRequest) -> dict:
        ctx = req.context
        with BlackboardStore(Path(req.run_dir) / "run.db") as store:
            unit = store.get_unit(ctx["unit_id"])
            chain = [s for s in unit.prefilter.get("chain", []) if isinstance(s, str)]
            evs = evidence(store, Path(req.run_dir) / "src", chain)
            cited = [s.id for s in store.list_summaries(skill_id=ctx["skill_id"], status="valid") if s.symbol_id in chain]
        keys = [e["key"] for e in evs]
        steps = {sid: {"answer": "mock demo answer", "evidence": keys, "summaries": cited} for sid in ctx["step_ids"]}
        if not evs:
            return {"steps": {}, "conclusion": "incomplete", "evidence": [], "hypotheses": [],
                    "gaps": [{"key": "g1", "step": ctx["step_ids"][0], "type": "out_of_scope",
                              "need": f"no snapshot source for {unit.target_id}"}]}
        sink = unit.prefilter.get("sink_caller") or chain[-1]
        hyp = {"chain": chain, "sink": sink, "missing_control": "mock demo: control not verified",
               "claim": f"mock demo hypothesis for {_label(chain[0])} → {_label(sink)}",
               "stances": {k: "support" for k in keys}, "confidence": "medium"}
        if unit.prefilter.get("verdict") == "no_reach_open":
            # suspected path whose implementation lies outside the snapshot: hypothesis stays gap-blocked
            first = ctx["step_ids"][0]
            steps[first] = {"answer": "implementation outside the snapshot", "gap": "g1"}
            return {"steps": steps, "conclusion": "incomplete", "evidence": evs, "hypotheses": [hyp],
                    "gaps": [{"key": "g1", "step": first, "type": "out_of_scope", "need": f"implementation of {sink}"}]}
        return {"steps": steps, "conclusion": "has_hypothesis", "evidence": evs, "gaps": [], "hypotheses": [hyp]}

    def summarize(req: AgentRequest) -> dict:
        with BlackboardStore(Path(req.run_dir) / "run.db") as store:
            evs = evidence(store, Path(req.run_dir) / "src", [req.context["symbol_id"]])
        return {"facts": {"control_status": "unknown"}, "taint_flows": [], "evidence": evs, "uses": []}

    class DemoMock(MockAgentAdapter):
        def run(self, request: AgentRequest):
            handler = {"analyze": analyze, "summarize": summarize}.get(request.role)
            if handler and not self.script[request.role]:
                self.add(request.role, handler)
            return super().run(request)

    return DemoMock()


def _mcp_command() -> str:
    sibling = Path(sys.executable).with_name("corvus-mcp")
    return str(sibling) if sibling.is_file() else "corvus-mcp"


def _agent(name: str, *, binary: str | None = None):
    if name == "mock":
        return _demo_mock()
    kwargs: dict[str, Any] = {"mcp_command": _mcp_command()}
    if binary:
        kwargs["binary"] = binary
    try:
        return make_adapter(name, **kwargs)
    except KeyError:
        _fail(f"unknown adapter {name!r} (expected: mock | claude | codex)")


def _runtime_config(
    ws: Workspace,
    adapter: str,
    challenge_adapter: str,
    *,
    model: str | None = None,
    challenge_model: str | None = None,
) -> CorvusConfig:
    cfg = ws.config.model_copy(deep=True)
    for role, agent_cfg in cfg.agents.items():
        if role == "challenge":
            if challenge_model is not None:
                agent_cfg.model = challenge_model.strip()
            elif challenge_adapter != "mock":
                agent_cfg.model = effective_cli_model(agent_cfg.model)
        else:
            if model is not None:
                agent_cfg.model = model.strip()
            elif adapter != "mock":
                agent_cfg.model = effective_cli_model(agent_cfg.model)
    return cfg


def _scheduler(
    ws: Workspace,
    adapter: str,
    challenge_adapter: str,
    *,
    model: str | None = None,
    challenge_model: str | None = None,
    challenge_binary: str | None = None,
    challenge: bool = True,
    selected_skills: dict[str, Any] | None = None,
    summaries_enabled: bool | None = None,
    concurrency: int | None = None,
    max_tokens: int | None = None,
):
    from .challenge import make_challenge_handler, make_ranker_handler
    from .scheduler import BlackboardScheduler
    from .summaries import make_dispute_handler, make_summary_handler

    main = _agent(adapter)
    adapters = {"default": main, "challenge": _agent(challenge_adapter, binary=challenge_binary)}
    skills = dict(selected_skills) if selected_skills is not None else ws.skills()
    cfg = _runtime_config(ws, adapter, challenge_adapter, model=model, challenge_model=challenge_model)
    if summaries_enabled is not None:
        cfg.summaries.enabled = summaries_enabled
    if concurrency is not None:
        cfg.concurrency["agents"] = max(1, int(concurrency))
    if max_tokens is not None:
        cfg.budget["max_tokens"] = max(0, int(max_tokens))
    ranker_model = cfg.agents["ranker"].model if "ranker" in cfg.agents else ""
    summary_model = cfg.agents["summarize"].model if "summarize" in cfg.agents else ""
    challenge_cfg = cfg.agents.get("challenge")
    challenge_eff_model = challenge_cfg.model if challenge_cfg else ""
    challenge_timeout = challenge_cfg.timeout_s if challenge_cfg else 600
    ranker = make_ranker_handler(skills, ws.src, model=ranker_model) if cfg.prefilter.ranker.get("enabled") else None
    return BlackboardScheduler(
        ws.store, ws.run_dir, cfg, skills, adapters, ws.broker(), run_id=ws.run_id,
        summary_handler=make_summary_handler(
            ws.src,
            challenge_threshold=cfg.summaries.challenge_threshold,
            model=summary_model,
            closure_depth=cfg.prefilter.closure_depth,
            confirm_over=cfg.summaries.invalidation_confirm_over,
        )
        if cfg.summaries.enabled else None,
        dispute_handler=make_dispute_handler() if cfg.summaries.enabled else None,
        challenge_handler=make_challenge_handler(ws.src, confirm_over=cfg.summaries.invalidation_confirm_over,
                                                 model=challenge_eff_model, timeout_s=challenge_timeout)
        if challenge else None,
        ranker_handler=ranker,
    )


@app.command()
def run(
    adapter: str = typer.Option("mock", help="mock | claude | codex (analyze/summarize/followup/recon)"),
    challenge_adapter: str = typer.Option("mock", help="mock | codex | claude (blind challenge)"),
    model: Optional[str] = typer.Option(None, "--model", help="Override model for --adapter (empty = CLI default)"),
    challenge_model: Optional[str] = typer.Option(None, "--challenge-model",
                                                  help="Override model for --challenge-adapter (empty = CLI default)"),
    skills: Optional[list[str]] = typer.Option(None, "--skills", help=_SKILLS_HELP),
    no_summaries: bool = typer.Option(False, "--no-summaries", help="Skip hot-method summaries and go straight to analyze"),
    concurrency: Optional[int] = typer.Option(None, "--concurrency", "-j", min=1, help="Parallel agent worker count"),
    max_tokens: Optional[int] = typer.Option(
        None, "--max-tokens", min=0, help="Override runtime budget.max_tokens for this run (0 = unlimited)",
    ),
    retry_skipped: bool = typer.Option(
        False, "--retry-skipped", help="Re-queue skipped_budget units and cancelled tasks for selected skills",
    ),
    accept_plan: bool = typer.Option(False, "--accept-plan", help="Accept an over-budget plan"),
    resume: bool = typer.Option(False, "--resume", help="Recover stale attempts and continue"),
    no_challenge: bool = typer.Option(False, "--no-challenge", help="Skip the blind Challenge stage"),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """Run the multi-agent blackboard scheduler (supports --skills batch/group filtering)."""
    from .scheduler import GateBlockedError
    from .skills import select_skills
    from .summaries import enqueue_hot_summary_tasks
    with _open(workspace) as ws:
        all_skills = ws.skills()
        try:
            chosen_skills = select_skills(all_skills, skills) if skills else all_skills
        except (KeyError, ValueError) as exc:
            _fail(str(exc))

        eff_summaries = False if no_summaries else ws.config.summaries.enabled
        if skills:
            console.print(
                f"  skills batch ({len(chosen_skills)}/{len(all_skills)}): {', '.join(chosen_skills)}",
                soft_wrap=True,
            )
        if max_tokens is not None:
            budget_label = "unlimited" if max_tokens == 0 else f"{max_tokens:,} tokens"
            console.print(f"  budget override: max_tokens={budget_label}")
        if adapter == "mock":
            console.print("[dim]mock demo agent: quotes snapshot code along each chain; not a real analysis[/dim]")
        if eff_summaries:
            enqueue_hot_summary_tasks(ws.store, ws.run_id, list(chosen_skills.values()),
                                      hot_threshold=ws.config.summaries.hot_threshold,
                                      closure_depth=ws.config.prefilter.closure_depth)
        sched = _scheduler(
            ws, adapter, challenge_adapter,
            model=model, challenge_model=challenge_model,
            challenge=not no_challenge,
            selected_skills=chosen_skills,
            summaries_enabled=eff_summaries,
            concurrency=concurrency,
            max_tokens=max_tokens,
        )
        if retry_skipped:
            revived_units, revived_tasks = sched.requeue_skipped_budget()
            console.print(
                f"retry-skipped: {revived_units} skipped_budget unit(s) and {revived_tasks} cancelled task(s) re-queued"
            )
        if resume:
            recovered = sched.recover_stale_attempts()
            console.print(f"resume: {len(recovered)} stale attempt(s) recovered")
        stop = threading.Event()
        active_skill_ids = set(chosen_skills) if skills else None

        def watch(progress: Progress, bar) -> None:
            with BlackboardStore(ws.run_dir / "run.db") as watcher:
                while not stop.is_set():
                    _update_progress(progress, bar, watcher, skill_ids=active_skill_ids, include_summaries=eff_summaries)
                    stop.wait(0.2)
                _update_progress(progress, bar, watcher, skill_ids=active_skill_ids, include_summaries=eff_summaries)

        with Progress(TextColumn("{task.description}"), BarColumn(), TextColumn("{task.completed}/{task.total}"),
                      console=console, transient=True) as progress:
            bar = progress.add_task("tasks", total=1)
            watcher = threading.Thread(target=watch, args=(progress, bar), daemon=True)
            watcher.start()
            try:
                summary = sched.run(accept_plan=accept_plan)
            except GateBlockedError as exc:
                summary = exc
            finally:
                stop.set()
                watcher.join()
        if isinstance(summary, GateBlockedError):
            _fail(str(summary), code=2)
        if summary.budget_wind_down or summary.budget_exhausted:
            phase = "100% exhausted" if summary.budget_exhausted else "80% wind-down"
            eff_max = sched._budget_max_tokens(ws.store)
            console.print(f"[yellow]⚠[/yellow] run finished (budget {phase}): {_summary_text(summary)}")
            budget_detail = (
                f"{summary.tokens_used:,} / {eff_max:,} tokens"
                if eff_max > 0 else f"{summary.tokens_used:,} tokens / time limit"
            )
            console.print(
                f"[yellow]budget limit reached ({budget_detail}):[/yellow] "
                f"{summary.units_skipped_budget} unit(s) marked skipped_budget. "
                "Re-run with `--retry-skipped --max-tokens 0` (or a higher `--max-tokens`) to continue.",
                soft_wrap=True,
            )
        else:
            console.print(f"[green]✓[/green] run finished: {_summary_text(summary)}")
        _print_status(ws)


@app.command()
def challenge(
    adapter: str = typer.Option("codex", "--adapter", help="codex | claude | mock (blind challenge engine)"),
    model: Optional[str] = typer.Option(None, "--model", help="Custom model for --adapter (empty = CLI default)"),
    binary: Optional[str] = typer.Option(None, "--binary", help="Custom CLI binary path for --adapter"),
    hyp: Optional[list[str]] = typer.Option(None, "--hyp", help="Specific hypothesis ID(s) to challenge (repeatable)"),
    rerun: bool = typer.Option(False, "--rerun", help="Re-challenge hypotheses that already have a challenge record"),
    auto_dismiss: bool = typer.Option(False, "--auto-dismiss",
                                      help="Auto-dismiss hypotheses refuted with verified counter-evidence"),
    auto_confirm: bool = typer.Option(False, "--auto-confirm",
                                      help="Auto-confirm unrefuted (not_found) gap-free hypotheses >= --min-score"),
    min_score: float = typer.Option(0.70, "--min-score", min=0.0, max=1.0,
                                    help="Minimum hypothesis score for --auto-confirm"),
    actor: Optional[str] = typer.Option(None, "--actor", help="Reviewer identity recorded on auto-reviews"),
    concurrency: Optional[int] = typer.Option(None, "--concurrency", "-j", min=1, help="Parallel challenge workers"),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """Run context-isolated blind Challenge on existing hypotheses with a custom adapter/model."""
    from .review import GapBlockedError, latest_reviews, submit_review
    with _open(workspace) as ws:
        sched = _scheduler(
            ws, "mock", adapter, challenge_model=model, challenge_binary=binary, challenge=True,
        )
        stop = threading.Event()

        def watch(progress: Progress, bar) -> None:
            with BlackboardStore(ws.run_dir / "run.db") as watcher:
                while not stop.is_set():
                    _update_progress(progress, bar, watcher)
                    stop.wait(0.2)
                _update_progress(progress, bar, watcher)

        with Progress(TextColumn("{task.description}"), BarColumn(), TextColumn("{task.completed}/{task.total}"),
                      console=console, transient=True) as progress:
            bar = progress.add_task("challenge", total=1)
            watcher = threading.Thread(target=watch, args=(progress, bar), daemon=True)
            watcher.start()
            try:
                summary = sched.run_challenges(hyp, rerun=rerun, concurrency=concurrency)
            except KeyError as exc:
                summary = exc
            finally:
                stop.set()
                watcher.join()
        if isinstance(summary, KeyError):
            _fail(str(summary))

        console.print(
            f"[green]✓[/green] challenge finished: enqueued={summary.enqueued}, succeeded={summary.succeeded}, "
            f"failed={summary.failed}, refuted={summary.refuted}, not_found={summary.not_found}, "
            f"undetermined={summary.undetermined}, tokens_used={summary.tokens_used}"
        )

        latest_ch: dict[str, Any] = {}
        for ch in ws.store.list_challenges():
            if ch.target_type == "hypothesis":
                latest_ch[ch.target_id] = ch

        if summary.target_hyp_ids:
            table = Table("hyp", "verdict", "score", "model", "counter_claim", title=f"{ws.run_id} · challenge")
            table.columns[0].no_wrap = True
            for hid in summary.target_hyp_ids:
                h = ws.store.get_hypothesis(hid)
                ch = latest_ch.get(hid)
                table.add_row(
                    hid,
                    str(ch.verdict) if ch else "-",
                    f"{h.score:.2f}",
                    (ch.model or "-") if ch else "-",
                    ((ch.counter_claim or "")[:72]) if ch else "-",
                )
            console.print(table)

        if auto_dismiss or auto_confirm:
            eff_actor = (actor or "").strip() or f"ai-challenge:{(model or '').strip() or adapter}"
            existing_reviews = latest_reviews(ws.store)
            n_confirmed = n_dismissed = n_gap_blocked = n_skipped = 0
            for hid in summary.target_hyp_ids:
                if hid in existing_reviews:
                    n_skipped += 1
                    continue
                ch = latest_ch.get(hid)
                if ch is None:
                    continue
                h = ws.store.get_hypothesis(hid)
                if auto_dismiss and str(ch.verdict) == "refuted":
                    submit_review(
                        ws.store, ws.run_id, hid, "dismissed",
                        f"[challenge {ch.id}] {ch.counter_claim}", eff_actor, expected_prev_review_id=0,
                    )
                    n_dismissed += 1
                elif auto_confirm and str(ch.verdict) == "not_found" and h.score >= min_score:
                    try:
                        submit_review(
                            ws.store, ws.run_id, hid, "confirmed",
                            f"[challenge {ch.id} not_found, score={h.score:.2f}] {ch.counter_claim}",
                            eff_actor, expected_prev_review_id=0,
                        )
                        n_confirmed += 1
                    except GapBlockedError:
                        n_gap_blocked += 1
            console.print(
                f"auto-review ({eff_actor}): confirmed={n_confirmed} · dismissed={n_dismissed} · "
                f"gap_blocked={n_gap_blocked} · skipped_reviewed={n_skipped}"
            )

        _print_status(ws)


def _summary_text(summary: Any) -> str:
    data = summary.__dict__ if hasattr(summary, "__dict__") else summary
    return ", ".join(f"{k}={v}" for k, v in data.items() if not isinstance(v, (list, dict)) or v)


def _update_progress(
    progress: Progress,
    bar,
    store: BlackboardStore,
    *,
    skill_ids: set[str] | None = None,
    include_summaries: bool = True,
) -> None:
    tasks = store.list_tasks()
    if not include_summaries:
        tasks = [t for t in tasks if t.type != "summarize"]
    if skill_ids is not None:
        unit_skills = {u.id: u.skill_id for u in store.list_units()}
        filtered = []
        for t in tasks:
            if t.type == "recon":
                continue
            if t.unit_id:
                if unit_skills.get(t.unit_id) in skill_ids:
                    filtered.append(t)
            elif t.type == "summarize":
                if t.question in skill_ids or any(t.dedup_key.startswith(f"summarize:{sid}:") for sid in skill_ids):
                    filtered.append(t)
        tasks = filtered
    done = sum(1 for t in tasks if t.status in ("succeeded", "failed", "cancelled", "blocked"))
    running = [t.type for t in tasks if t.status == "running"]
    progress.update(bar, total=max(1, len(tasks)), completed=done,
                    description=f"tasks · running: {', '.join(running) or '-'}")


# ---------------------------------------------------------------- status / show / review

@app.command()
def status(workspace: Optional[Path] = WorkspaceOpt):
    """Coverage, unit status counts, review queue and findings."""
    with _open(workspace) as ws:
        _print_status(ws)


def _print_status(ws: Workspace) -> None:
    from .goal_composer import load_goal_funnel
    from .review import get_review_queue, sync_findings
    store, run = ws.store, ws.store.get_run(ws.run_id)
    all_units = store.list_units()
    applicable = [u for u in all_units if u.applicable and u.status != UnitStatus.not_applicable]
    done = [u for u in applicable if u.status in (UnitStatus.complete, UnitStatus.inherited)]
    skipped_total = sum(1 for u in applicable if u.status == UnitStatus.skipped_budget)
    cols = ["skill", "units", "retained", "complete", "partial", "pending"]
    if skipped_total > 0:
        cols.append("skipped")
    cols.extend(["verified_safe", "has_hypothesis"])
    table = Table(*cols, title=f"{ws.run_id} · status {run.status}")
    for sid in sorted({u.skill_id for u in all_units}):
        us = [u for u in all_units if u.skill_id == sid]
        count = lambda pred: str(sum(1 for u in us if pred(u)))          # noqa: E731
        row = [
            sid, str(len(us)), count(lambda u: u.applicable and u.status != UnitStatus.not_applicable),
            count(lambda u: u.status == UnitStatus.complete), count(lambda u: u.status == UnitStatus.partial),
            count(lambda u: u.status in (UnitStatus.pending, UnitStatus.in_progress)),
        ]
        if skipped_total > 0:
            row.append(count(lambda u: u.status == UnitStatus.skipped_budget))
        row.extend([
            count(lambda u: u.conclusion == "verified_safe"),
            count(lambda u: u.conclusion == "has_hypothesis"),
        ])
        table.add_row(*row)
    console.print(table)
    _print_goal_funnel(load_goal_funnel(ws.run_dir))
    queue = get_review_queue(store, ws.run_id)
    findings = sync_findings(store, ws.run_id) if store.list_reviews() else []
    coverage = len(done) / len(applicable) if applicable else 1.0
    skipped_suffix = f" · skipped_budget {skipped_total}" if skipped_total > 0 else ""
    console.print(f"coverage {coverage:.0%} ({len(done)}/{len(applicable)} retained units complete{skipped_suffix}) · "
                  f"hypotheses {len(store.list_hypotheses())} · pending review {len(queue)} · "
                  f"effective findings {len(findings)} · review revision {store.current_revision()}")
    for f in findings:
        console.print(escape(f"  ⚑ {f.id} [{f.severity}] {f.title} · {f.impact}"))


def _review_item(ws: Workspace, hyp_id: str):
    from .review import build_review_item
    run = ws.store.get_run(ws.run_id)
    try:
        hyp = ws.store.get_hypothesis(hyp_id)
    except KeyError:
        _fail(f"hypothesis not found: {hyp_id}")
    targets = {t.id: t.symbol_id for t in ws.store.list_targets()}
    return build_review_item(ws.store, run, hyp, targets=targets, uses=ws.store.list_summary_uses())


@app.command()
def show(hyp_id: str, workspace: Optional[Path] = WorkspaceOpt):
    """Hypothesis path, multi-agent trail, evidence and verdict history."""
    from .tui_review import render_item
    with _open(workspace) as ws:
        render_item(console, ws.store, _review_item(ws, hyp_id), ws.src, run_dir=ws.run_dir)


@app.command()
def review(
    hyp_id: Optional[str] = typer.Argument(None),
    confirm: bool = typer.Option(False, "--confirm"),
    dismiss: bool = typer.Option(False, "--dismiss"),
    inconclusive: bool = typer.Option(False, "--inconclusive"),
    reason: Optional[str] = typer.Option(None, "--reason"),
    need: Optional[str] = typer.Option(None, "--need", help="Missing evidence (for --inconclusive)"),
    severity: Optional[str] = typer.Option(None, "--severity"),
    actor: str = typer.Option("cli", "--actor"),
    interactive: bool = typer.Option(False, "--interactive", "-i", help="Keyboard-driven review loop"),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """Judge hypotheses (single command) or open the interactive review loop."""
    from .review import GapBlockedError, ReviewConflict, get_review_queue, submit_review
    from .tui_review import review_loop
    with _open(workspace) as ws:
        verdicts = [v for v, on in (("confirmed", confirm), ("dismissed", dismiss), ("inconclusive", inconclusive)) if on]
        if interactive:
            review_loop(console, ws.store, ws.run_id, ws.src, reviewer=actor,
                        confirm_over=ws.config.summaries.invalidation_confirm_over, start=hyp_id,
                        run_dir=ws.run_dir)
            return
        if not hyp_id:
            table = Table("hyp", "score", "skill", "unit status", "path", "claim", title="review queue")
            for item in get_review_queue(ws.store, ws.run_id):
                table.add_row(item.hyp.id, f"{item.score:.2f}", item.unit.skill_id, str(item.unit.status),
                              " → ".join(_label(s) for s in item.path), item.hyp.claim[:60])
            console.print(table)
            return
        if len(verdicts) != 1:
            _fail("choose exactly one of --confirm / --dismiss / --inconclusive (or --interactive)")
        text = " · ".join(p for p in (reason, f"need: {need}" if need else None) if p)
        if not text:
            _fail("--reason (or --need) is required: reviews are append-only")
        item = _review_item(ws, hyp_id)
        prev = item.reviews[-1].id if item.reviews else 0
        try:
            rec = submit_review(ws.store, ws.run_id, hyp_id, verdicts[0], text, actor,
                                expected_prev_review_id=prev, severity=severity)
        except GapBlockedError as exc:
            _fail(f"confirmation blocked by gap: {exc}", code=3)
        except ReviewConflict as exc:
            _fail(f"concurrent review: {exc}", code=4)
        console.print(f"[green]✓[/green] {hyp_id} → {verdicts[0]} (review r{rec.id:04d})")


@app.command()
def gaps(
    resolve: Optional[list[str]] = typer.Option(None, "--resolve", metavar="GAP_ID",
                                                help="Resolve/waive specific gap ID(s) (repeatable)"),
    resolve_all: bool = typer.Option(False, "--resolve-all",
                                     help="Resolve all open gaps (or all under --unit / --hyp)"),
    unit: Optional[str] = typer.Option(None, "--unit", help="Filter or resolve gaps for one unit"),
    hyp: Optional[str] = typer.Option(None, "--hyp", help="Filter or resolve gaps for one hypothesis"),
    reason: Optional[str] = typer.Option(None, "--reason", help="Audit reason required when resolving gaps"),
    actor: str = typer.Option("cli", "--actor", help="Reviewer identity recorded in gap_resolutions"),
    all_history: bool = typer.Option(False, "--all", help="Include already-resolved gaps in listing"),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """List unresolved gaps, or explicitly resolve/waive them with a signed reason."""
    from .review import open_gaps, resolve_gaps
    with _open(workspace) as ws:
        if resolve or resolve_all:
            if not (reason and reason.strip()):
                _fail("--reason is required when resolving gaps")
            try:
                rep = resolve_gaps(
                    ws.store, ws.run_id, resolve,
                    unit_id=unit, hyp_id=hyp, resolve_all=resolve_all,
                    reviewer=actor, reason=reason,
                )
            except (KeyError, ValueError) as exc:
                _fail(str(exc))
            console.print(
                f"[green]✓[/green] resolved {len(rep.resolved_gap_ids)} gap(s) · "
                f"re-derived {len(rep.updated_units)} unit(s) · "
                f"re-scored {len(rep.updated_hypotheses)} hypothesis(es)"
            )
            for hid, old_s, new_s in rep.updated_hypotheses:
                if new_s != old_s:
                    console.print(f"  {hid}: score {old_s:.2f} → {new_s:.2f}")
            _print_status(ws)
            return

        resolutions = ws.store.list_gap_resolutions()
        if hyp and not all_history:
            rows = open_gaps(ws.store, ws.store.get_hypothesis(hyp))
        else:
            rows = ws.store.list_gaps(unit_id=unit, hyp_id=hyp, include_resolved=all_history)
        table = Table("gap", "unit / hyp", "step", "type", "status", "need", title=f"{ws.run_id} · gaps")
        table.columns[0].no_wrap = True
        for g in rows:
            res = resolutions.get(g.id)
            st = f"resolved ({res['resolved_by']})" if res else "open"
            owner = g.unit_id or g.hyp_id or "-"
            table.add_row(g.id, owner, g.step_id or "-", g.type, st, (g.need or "")[:72])
        console.print(table)


# ---------------------------------------------------------------- report / graph

@app.command()
def report(fmt: str = typer.Option("md", "--format", help="md | json"), workspace: Optional[Path] = WorkspaceOpt):
    """Export report-rNNNN.md / .json for the current review revision."""
    from .report import export_report
    with _open(workspace) as ws:
        path = export_report(ws.store, ws.run_id, ws.reports_dir, fmt=fmt, src_root=ws.src, run_dir=ws.run_dir)
        console.print(f"[green]✓[/green] report written: {path}", soft_wrap=True)


@app.command()
def graph(workspace: Optional[Path] = WorkspaceOpt):
    """Export the offline single-file 4-view workbench graph-rNNNN.html."""
    from .web.exporter import export_graph_html
    with _open(workspace) as ws:
        out = ws.reports_dir / f"graph-r{ws.store.current_revision():04d}.html"
        path = export_graph_html(ws.store, ws.run_id, out)
        console.print(f"[green]✓[/green] graph written: {path}", soft_wrap=True)


@app.command("export-html")
def export_html_cmd(
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Optional output HTML path"),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """Export the offline single-file 4-view HTML workbench (alias for `corvus graph`)."""
    from .web.exporter import export_graph_html
    with _open(workspace) as ws:
        target = Path(out).resolve() if out is not None else (
            ws.reports_dir / f"graph-r{ws.store.current_revision():04d}.html"
        )
        path = export_graph_html(ws.store, ws.run_id, target)
        console.print(f"[green]✓[/green] graph written: {path}", soft_wrap=True)


# ---------------------------------------------------------------- q / tool

_Q_ARGS = {"symbol": ["symbol"], "callers": ["symbol", "depth"], "callees": ["symbol", "depth"], "impls": ["symbol"],
           "entries": ["kind"], "sinks": ["category"], "mapper": ["symbol"], "filters": ["category"],
           "deps": ["pattern"], "config": ["key"]}


@app.command()
def q(op: str = typer.Argument(..., help=" | ".join(_Q_ARGS)), args: Optional[list[str]] = typer.Argument(None),
      workspace: Optional[Path] = WorkspaceOpt):
    """Query the built-in index directly (not recorded)."""
    from .indexer import query
    if op not in _Q_ARGS:
        _fail(f"unknown query op {op!r} (choose from {', '.join(_Q_ARGS)})")
    values = list(args or [])
    if len(values) > len(_Q_ARGS[op]):
        _fail(f"q {op} takes at most: {' '.join(_Q_ARGS[op])}")
    kwargs = {name: int(v) if name == "depth" else v for name, v in zip(_Q_ARGS[op], values)}
    with _open(workspace) as ws:
        console.print_json(_json(getattr(query, f"q_{op}")(ws.store, **kwargs)))


def _parse_kv(items: list[str]) -> dict[str, Any]:
    out = {}
    for item in items:
        key, sep, value = item.partition("=")
        if not sep:
            _fail(f"tool arguments are key=value, got {item!r}")
        try:
            out[key] = json.loads(value)
        except json.JSONDecodeError:
            out[key] = value
    return out


@app.command()
def tool(name_op: str = typer.Argument(..., metavar="NAME.OP"), args: Optional[list[str]] = typer.Argument(None),
         workspace: Optional[Path] = WorkspaceOpt):
    """Call a tool through the ToolBroker (same policy as agents; recorded as attempt_ref=human)."""
    with _open(workspace) as ws:
        with ws.broker() as broker:
            result = broker.invoke(name_op, _parse_kv(args or []), attempt_ref="human")
        console.print(f"tool_call {result.tool_call_id} · policy {result.policy_decision}"
                      + (f" · {result.policy_reason}" if result.policy_reason else ""))
        if result.error:
            _fail(result.error)
        console.print(result.text, markup=False, highlight=False)


# ---------------------------------------------------------------- eval / serve / doctor

@app.command("eval")
def eval_cmd(
    skill: str = typer.Argument("all", help="skill id, comma list, or all"),
    adapter: str = typer.Option("mock", help="mock | claude | codex"),
    no_summaries: bool = typer.Option(False, "--no-summaries"),
    compare: bool = typer.Option(False, "--compare", help="Also run without summaries and report token saving"),
    fixtures: Path = typer.Option(FIXTURES, help="Fixtures root"),
    skills_dir: Path = typer.Option(BUILTIN_SKILLS, help="Skills directory"),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Write the JSON report here"),
):
    """Benchmark the skills on the labelled fixtures."""
    from .evaluator import format_eval_report, report_json, run_evaluation
    rep = run_evaluation(fixtures, skills_dir, skill_filter=skill, adapter_name=adapter, no_summaries=no_summaries)
    baseline = None
    if compare and not no_summaries:
        baseline = run_evaluation(fixtures, skills_dir, skill_filter=skill, adapter_name=adapter, no_summaries=True)
    console.print(format_eval_report(rep, baseline=baseline), markup=False, highlight=False)
    if json_out:
        json_out.write_text(report_json(rep), encoding="utf-8")


@app.command()
def serve(port: int = typer.Option(8765), workspace: Optional[Path] = WorkspaceOpt):
    """Start the local live workbench (127.0.0.1)."""
    run_dir = resolve_run_dir(workspace)
    try:
        from .web import server
    except ImportError as exc:
        _fail(f"live workbench server is not available: {exc}")
    server.serve(run_dir=run_dir, port=port)


@tools_app.command("jdk")
def tools_jdk(
    target: Optional[str] = typer.Argument(None, help="JDK home path, named profile, or version to activate"),
    add_profile: Optional[list[str]] = typer.Option(None, "--add-profile", metavar="NAME=PATH",
                                                    help="Register a named JDK profile into corvus.yaml"),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """Inspect, register, or switch JDK profiles for a run."""
    cfg_path: Path | None = None
    if workspace is not None:
        cfg_path = resolve_run_dir(workspace) / "corvus.yaml"
    elif (Path.cwd() / "corvus.yaml").is_file():
        cfg_path = Path.cwd() / "corvus.yaml"
    elif (DEFAULT_WORKSPACE / "current").is_file():
        cfg_path = resolve_run_dir(DEFAULT_WORKSPACE) / "corvus.yaml"

    cfg = load_config(cfg_path) if cfg_path is not None else CorvusConfig()
    dirty = False
    for item in add_profile or []:
        name, sep, raw_path = item.partition("=")
        if not sep or not name.strip() or not raw_path.strip():
            _fail(f"--add-profile expects NAME=PATH, got {item!r}")
        cfg.jdk.profiles[name.strip()] = str(normalize_jdk_home(raw_path.strip()))
        dirty = True
    if target is not None:
        try:
            apply_jdk_choice(cfg, target)
        except ValueError as exc:
            _fail(str(exc))
        dirty = True

    if dirty:
        if cfg_path is None:
            _fail("no corvus.yaml found to save JDK config; pass --workspace or run `corvus init` first")
        save_config(cfg, cfg_path)

    try:
        resolved = resolve_jdk(cfg)
    except ValueError as exc:
        _fail(str(exc))

    java_path = shutil.which(resolved.java)
    detected = detect_jdk_version(java_path, home=resolved.home) if java_path else None
    table = Table("field", "value", title="corvus JDK")
    table.columns[1].overflow = "fold"
    table.add_row("source", resolved.source)
    table.add_row("home", str(resolved.home or "(from PATH)"))
    table.add_row("version", detected or resolved.version or "not detected")
    table.add_row("java", java_path or f"not found ({resolved.java})")
    table.add_row("javap", shutil.which(resolved.javap) or f"not found ({resolved.javap})")
    console.print(table)

    if cfg.jdk.profiles:
        ptab = Table("profile", "home", "active", title="configured jdk.profiles")
        ptab.columns[1].overflow = "fold"
        for name, home in sorted(cfg.jdk.profiles.items()):
            ptab.add_row(name, home, "✓" if cfg.jdk.active == name else "")
        console.print(ptab)

    discovered = discover_local_jdks()
    if discovered:
        dtab = Table("name", "home", title="discovered local JDKs")
        dtab.columns[1].overflow = "fold"
        for name, home in discovered.items():
            dtab.add_row(name, str(home))
        console.print(dtab)


@tools_app.command("mvn")
def tools_mvn(
    target: Optional[str] = typer.Argument(None, help="Maven binary path, MAVEN_HOME dir, or named profile to activate"),
    add_profile: Optional[list[str]] = typer.Option(None, "--add-profile", metavar="NAME=PATH",
                                                    help="Register a named Maven profile into corvus.yaml"),
    settings: Optional[Path] = typer.Option(None, "--settings", dir_okay=False,
                                            help="Set Maven settings.xml path in corvus.yaml"),
    local_repo: Optional[Path] = typer.Option(None, "--local-repo",
                                              help="Set local Maven repository path (default ~/.m2/repository)"),
    gradle_cache: Optional[Path] = typer.Option(None, "--gradle-cache",
                                                help="Set local Gradle modules cache path"),
    mode: Optional[str] = typer.Option(None, "--mode",
                                       help="Set dependency JAR materialization mode: download | local_only | disabled"),
    max_auto_jars: Optional[int] = typer.Option(None, "--max-auto-jars", min=0,
                                                help="Max dependency JARs auto-materialized during recon"),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """Inspect, register, or switch Maven & local dependency cache settings for a run."""
    cfg_path: Path | None = None
    if workspace is not None:
        cfg_path = resolve_run_dir(workspace) / "corvus.yaml"
    elif (Path.cwd() / "corvus.yaml").is_file():
        cfg_path = Path.cwd() / "corvus.yaml"
    elif (DEFAULT_WORKSPACE / "current").is_file():
        cfg_path = resolve_run_dir(DEFAULT_WORKSPACE) / "corvus.yaml"

    cfg = load_config(cfg_path) if cfg_path is not None else CorvusConfig()
    dirty = False
    for item in add_profile or []:
        name, sep, raw_path = item.partition("=")
        if not sep or not name.strip() or not raw_path.strip():
            _fail(f"--add-profile expects NAME=PATH, got {item!r}")
        mvn_bin, _ = normalize_maven_bin(raw_path.strip())
        cfg.maven.profiles[name.strip()] = mvn_bin
        dirty = True
    if target is not None:
        try:
            apply_maven_choice(cfg, target)
        except ValueError as exc:
            _fail(str(exc))
        dirty = True
    if settings is not None:
        cfg.maven.settings = str(settings.expanduser().resolve())
        dirty = True
    if local_repo is not None:
        cfg.maven.local_repo = str(local_repo.expanduser().resolve())
        dirty = True
    if gradle_cache is not None:
        cfg.maven.gradle_cache = str(gradle_cache.expanduser().resolve())
        dirty = True
    if mode is not None:
        norm_mode = mode.strip().lower()
        if norm_mode not in MAVEN_MODES:
            _fail(f"invalid --mode {mode!r} (expected one of {', '.join(MAVEN_MODES)})")
        cfg.maven.mode = norm_mode
        dirty = True
    if max_auto_jars is not None:
        cfg.maven.max_auto_jars = int(max_auto_jars)
        dirty = True

    if dirty:
        if cfg_path is None:
            _fail("no corvus.yaml found to save Maven config; pass --workspace or run `corvus init` first")
        save_config(cfg, cfg_path)

    try:
        resolved = resolve_maven(cfg)
        jdk_res = resolve_jdk(cfg)
    except ValueError as exc:
        _fail(str(exc))

    def _dir_status(p: Path) -> str:
        try:
            return "exists" if p.is_dir() else "missing"
        except OSError:
            return "unreadable"

    mvn_exec = resolved.bin if Path(resolved.bin).is_file() else shutil.which(resolved.bin)
    detected = detect_maven_version(mvn_exec, java_home=jdk_res.home) if mvn_exec else None
    table = Table("field", "value", title="corvus Maven / Dependency Cache")
    table.columns[1].overflow = "fold"
    table.add_row("source", escape(resolved.source))
    table.add_row("bin", escape(mvn_exec or f"not found ({resolved.bin})"))
    table.add_row("version", escape(detected or "not detected"))
    table.add_row("mode", f"{resolved.mode} (max_auto_jars={resolved.max_auto_jars})")
    table.add_row("settings", escape(str(resolved.settings)) if resolved.settings else "(none)")
    table.add_row("local_repo", escape(f"{resolved.local_repo} ({_dir_status(resolved.local_repo)})"))
    table.add_row("gradle_cache", escape(f"{resolved.gradle_cache} ({_dir_status(resolved.gradle_cache)})"))
    console.print(table)

    if cfg.maven.profiles:
        ptab = Table("profile", "config", "active", title="configured maven.profiles")
        ptab.columns[1].overflow = "fold"
        for name, val in sorted(cfg.maven.profiles.items()):
            ptab.add_row(name, str(val), "✓" if cfg.maven.active == name else "")
        console.print(ptab)

    discovered = discover_local_mavens()
    if discovered:
        dtab = Table("name", "bin", title="discovered local Maven binaries")
        dtab.columns[1].overflow = "fold"
        for name, path in discovered.items():
            dtab.add_row(name, str(path))
        console.print(dtab)


def _optional_workspace_config(workspace: Path | None) -> tuple[Path | None, Path | None, CorvusConfig]:
    """Resolve optional `(run_dir, cfg_path, cfg)` without failing when no workspace exists."""
    if workspace is not None:
        run_dir = resolve_run_dir(workspace)
        cfg_path = run_dir / "corvus.yaml"
        return run_dir, cfg_path, load_config(cfg_path)
    cwd = Path.cwd()
    if (cwd / "run.db").is_file() and (cwd / "corvus.yaml").is_file():
        return cwd.resolve(), (cwd / "corvus.yaml").resolve(), load_config(cwd / "corvus.yaml")
    if (cwd / "corvus.yaml").is_file():
        return None, (cwd / "corvus.yaml").resolve(), load_config(cwd / "corvus.yaml")
    if (DEFAULT_WORKSPACE / "current").is_file():
        cur_name = (DEFAULT_WORKSPACE / "current").read_text(encoding="utf-8").strip()
        cand = DEFAULT_WORKSPACE / cur_name
        if (cand / "run.db").is_file() and (cand / "corvus.yaml").is_file():
            run_dir = cand.resolve()
            return run_dir, run_dir / "corvus.yaml", load_config(run_dir / "corvus.yaml")
    return None, None, CorvusConfig()


def _yasa_health(resolved):
    from .tools.yasa_install import check_yasa_installation

    default_bin = resolved.home / "yasamcp-cli" / ("yasamcp.exe" if os.name == "nt" else "yasamcp")
    bin_override = (
        resolved.bin
        if resolved.source in ("cli", "config", "env", "PATH") and resolved.bin != str(default_bin)
        else None
    )
    tools_override = resolved.tools_dir if resolved.tools_dir != resolved.home / "tools" else None
    return check_yasa_installation(
        resolved.home,
        bin_override=bin_override,
        tools_dir_override=tools_override,
    )


def _render_yasa_status(workspace: Path | None = None) -> None:
    from .tools.yasa_install import REQUIRED_NATIVE_TOOLS
    from .tools.yasa_mcp import yasa_cache_status

    run_dir, _cfg_path, cfg = _optional_workspace_config(workspace)
    try:
        resolved = resolve_yasa(cfg)
    except ValueError as exc:
        _fail(str(exc))

    health = _yasa_health(resolved)

    table = Table("field", "value", title="corvus YASA-MCP")
    table.columns[1].overflow = "fold"
    table.add_row("source", escape(resolved.source))
    table.add_row(
        "mode",
        f"{resolved.mode} (auto_install={resolved.auto_install}, include_decompiled={resolved.include_decompiled})",
    )
    table.add_row("home", escape(str(resolved.home)))
    default_home = default_yasa_home()
    if default_home.resolve() != resolved.home.resolve():
        table.add_row("default_home", escape(str(default_home)))
    table.add_row("binary", escape(str(health.bin_path) if health.bin_path else f"not found ({resolved.bin})"))
    table.add_row("version", escape(health.version or "not detected"))
    table.add_row(
        "status",
        "[green]✓ installed[/green]" if health.installed else f"[yellow]– not ready[/yellow] ({escape(health.detail)})",
    )
    engines_str = " · ".join(
        f"{tool}:{'✓' if tool in health.present_tools else '✗'}" for tool in REQUIRED_NATIVE_TOOLS
    )
    table.add_row("engines", f"{engines_str} ({escape(str(health.tools_dir))})")

    if run_dir is not None:
        cache = yasa_cache_status(run_dir)
        cache_state = "not prepared" if cache["status"] == "not_prepared" else str(cache["status"])
        table.add_row("run", escape(f"{run_dir.name} ({run_dir})"))
        table.add_row(
            "run_cache",
            escape(
                f"{cache_state} · files_count={cache['files_count']} · decompiled_count={cache['decompiled_count']}"
                + (f" · prepared_at={cache['prepared_at']}" if cache["prepared_at"] else "")
                + (f" · {cache['detail']}" if cache["detail"] else "")
            ),
        )
        table.add_row("cache_workspace", escape(str(cache["workspace"])))
    console.print(table)

    discovered = discover_local_yasa()
    if discovered:
        dtab = Table("name", "bin", title="discovered local YASA-MCP")
        dtab.columns[1].overflow = "fold"
        for name, path in discovered.items():
            dtab.add_row(name, str(path))
        console.print(dtab)
    elif not health.installed:
        console.print("[dim]tip: run `corvus tools yasa install` to install into .yasamcp/[/dim]")


@yasa_app.callback(invoke_without_command=True)
def tools_yasa_default(ctx: typer.Context, workspace: Optional[Path] = WorkspaceOpt):
    """Inspect and manage YASA-MCP installation and run-local cache (defaults to `status`)."""
    if ctx.invoked_subcommand is None:
        _render_yasa_status(workspace)


@yasa_app.command("status")
def tools_yasa_status(workspace: Optional[Path] = WorkspaceOpt):
    """Show YASA-MCP configuration, installation health, native engines, and run cache status."""
    _render_yasa_status(workspace)


@yasa_app.command("install")
def tools_yasa_install(
    home: Optional[Path] = typer.Option(None, "--home", help="Target install dir (default <project_root>/.yasamcp/)"),
    force: bool = typer.Option(False, "--force", help="Reinstall even if already installed"),
    script_url: Optional[str] = typer.Option(None, "--script-url", help="Override official install.sh URL"),
    local_script: Optional[Path] = typer.Option(None, "--local-script", exists=True, dir_okay=False,
                                                help="Execute a local install.sh script (offline/testing)"),
):
    """Install YASA-MCP into project hidden `.yasamcp/` directory (with `--skip-path`)."""
    from .tools.yasa_install import REQUIRED_NATIVE_TOOLS, check_yasa_installation, install_yasa

    try:
        res = install_yasa(
            home=home,
            force=force,
            skip_path=True,
            script_url=script_url,
            local_script=local_script,
            on_progress=lambda msg: console.print(f"  [dim]{escape(msg)}[/dim]", soft_wrap=True),
        )
    except (RuntimeError, ValueError, FileNotFoundError, OSError) as exc:
        _fail(str(exc))

    health = check_yasa_installation(res.home)
    verb = "already installed" if res.already_installed else "installed"
    console.print(f"[green]✓[/green] YASA-MCP {verb} at {escape(str(res.home))}", soft_wrap=True)
    console.print(f"  binary: {escape(str(res.bin_path))}", soft_wrap=True)
    console.print(f"  version: {escape(res.version or 'unknown')}")
    engines_str = " · ".join(
        f"{tool}:{'✓' if tool in health.present_tools else '✗'}" for tool in REQUIRED_NATIVE_TOOLS
    )
    console.print(f"  engines: {engines_str} ({escape(str(res.tools_dir))})", soft_wrap=True)
    console.print(f"  source: {res.source}")


@yasa_app.command("prepare")
def tools_yasa_prepare(
    workspace: Optional[Path] = WorkspaceOpt,
    force: bool = typer.Option(False, "--force", help="Force rebuild of <run_dir>/.yasa/ cache"),
    auto_install: bool = typer.Option(False, "--auto-install", help="Install YASA-MCP into .yasamcp/ if missing"),
):
    """Build or refresh `<run_dir>/.yasa/` isolated cache (src + decompiled) for an existing workspace."""
    from .tools import RunContext, YasaMcpAdapter, ensure_yasa_ready, yasa_cache_status

    with _open(workspace) as ws:
        cfg = ws.config
        try:
            current = resolve_yasa(cfg)
        except ValueError as exc:
            _fail(str(exc))

        if current.mode == "off":
            apply_yasa_choice(cfg, mode="auto")
            save_config(cfg, ws.run_dir / "corvus.yaml")
            console.print(
                "  [yellow]note:[/yellow] corvus.yaml had yasa.mode=off; updated to mode=auto",
                soft_wrap=True,
            )

        try:
            updated_yasa, install_note = ensure_yasa_ready(
                cfg,
                allow_install=auto_install,
                on_progress=lambda msg: console.print(f"  [dim]{escape(msg)}[/dim]", soft_wrap=True),
            )
            if install_note:
                console.print(f"  [green]✓[/green] {escape(install_note)}", soft_wrap=True)
                if str(updated_yasa.home) != (cfg.yasa.home or ""):
                    cfg.yasa.home = str(updated_yasa.home)
                    save_config(cfg, ws.run_dir / "corvus.yaml")
            adapter = YasaMcpAdapter(updated_yasa)
            try:
                prep = adapter.prepare(RunContext(ws.store, ws.run_id, ws.src, ws.run_dir), force=force)
            finally:
                adapter.close()
        except Exception as exc:
            _fail(str(exc))

        status = yasa_cache_status(ws.run_dir)
        console.print(
            f"[green]✓[/green] YASA cache ready for {ws.run_id}: "
            f"{prep.files} files indexed ({status['decompiled_count']} decompiled)",
            soft_wrap=True,
        )
        console.print(f"  detail: {escape(prep.detail)}")
        console.print(f"  workspace: {escape(str(status['workspace']))}", soft_wrap=True)


@yasa_app.command("config")
def tools_yasa_config(
    mode: Optional[str] = typer.Option(None, "--mode", help="Set YASA mode: auto | on | off"),
    bin_path: Optional[str] = typer.Option(None, "--bin", help="Set explicit yasamcp binary path"),
    home: Optional[Path] = typer.Option(None, "--home", help="Set YASA installation home directory"),
    auto_install: Optional[bool] = typer.Option(
        None, "--auto-install/--no-auto-install", help="Enable or disable YASA auto-install",
    ),
    workspace: Optional[Path] = WorkspaceOpt,
):
    """Inspect or persist `yasa` settings in `corvus.yaml`."""
    _run_dir, cfg_path, cfg = _optional_workspace_config(workspace)
    dirty = any(v is not None for v in (mode, bin_path, home, auto_install))
    if dirty:
        if cfg_path is None:
            _fail("no corvus.yaml found to save YASA config; pass --workspace or run `corvus init` first")
        try:
            apply_yasa_choice(
                cfg,
                mode=mode,
                bin_path=bin_path,
                home=home.expanduser().resolve() if home is not None else None,
                auto_install=auto_install,
            )
        except ValueError as exc:
            _fail(str(exc))
        save_config(cfg, cfg_path)
        console.print(f"[green]✓[/green] updated YASA config in {escape(str(cfg_path))}", soft_wrap=True)
    _render_yasa_status(workspace)


@yasa_app.command("uninstall")
def tools_yasa_uninstall(
    home: Optional[Path] = typer.Option(None, "--home", help="YASA installation directory to remove (default .yasamcp/)"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Confirm removal without interactive prompt"),
):
    """Safely remove the `.yasamcp/` YASA-MCP installation directory."""
    from .tools.yasa_install import uninstall_yasa

    target = default_yasa_home(home).expanduser().resolve()
    if not target.exists():
        console.print(f"[dim]YASA-MCP is not installed at {escape(str(target))}[/dim]", soft_wrap=True)
        return
    if not yes:
        if not typer.confirm(f"Remove YASA-MCP installation at {target}?", default=False):
            console.print("cancelled")
            return
    try:
        removed = uninstall_yasa(home=target)
    except (ValueError, OSError) as exc:
        _fail(str(exc))
    if removed:
        console.print(f"[green]✓[/green] removed YASA-MCP installation at {escape(str(target))}", soft_wrap=True)
    else:
        console.print(f"[dim]nothing removed at {escape(str(target))}[/dim]", soft_wrap=True)


@tools_app.command("doctor")
def tools_doctor(workspace: Optional[Path] = WorkspaceOpt):
    """Check external tools (git, claude, codex, configured JDK, Maven, decompilers, yasa-mcp)."""
    from .tools import DecompilerAdapter
    from .tools.yasa_install import REQUIRED_NATIVE_TOOLS
    _run_dir, _cfg_path, cfg = _optional_workspace_config(workspace)
    try:
        resolved = resolve_jdk(cfg)
        jdk_err = None
    except ValueError as exc:
        resolved = None
        jdk_err = str(exc)

    try:
        resolved_mvn = resolve_maven(cfg)
        mvn_err = None
    except ValueError as exc:
        resolved_mvn = None
        mvn_err = str(exc)

    try:
        resolved_yasa = resolve_yasa(cfg)
        yasa_err = None
    except ValueError as exc:
        resolved_yasa = None
        yasa_err = str(exc)

    decompiler = DecompilerAdapter.from_config(cfg).doctor() if jdk_err is None else None

    table = Table("tool", "status", "path / detail", title="corvus tools doctor")
    table.columns[2].overflow = "fold"
    table.add_row("corvus", "✓", __version__)
    table.add_row("builtin index", "✓", "tree-sitter-java + lxml")
    if jdk_err is not None:
        table.add_row("jdk", "✗ invalid", jdk_err)
    else:
        assert resolved is not None
        java_path = shutil.which(resolved.java)
        detected = detect_jdk_version(java_path, home=resolved.home) if java_path else None
        jdk_detail = f"{resolved.home or java_path or 'not found'}" + (f" · version {detected}" if detected else "") + f" ({resolved.source})"
        table.add_row("jdk", "✓" if java_path else "– optional", jdk_detail)
    if mvn_err is not None:
        table.add_row("maven", "✗ invalid", mvn_err)
    else:
        assert resolved_mvn is not None
        mvn_exec = resolved_mvn.bin if Path(resolved_mvn.bin).is_file() else shutil.which(resolved_mvn.bin)
        mvn_ver = detect_maven_version(mvn_exec, java_home=resolved.home if resolved else None) if mvn_exec else None
        mvn_detail = (
            f"{mvn_exec or 'not found'}"
            + (f" · version {mvn_ver}" if mvn_ver else "")
            + f" · mode={resolved_mvn.mode} · m2={resolved_mvn.local_repo}"
            + (f" · settings={resolved_mvn.settings}" if resolved_mvn.settings else "")
            + f" ({resolved_mvn.source})"
        )
        table.add_row("maven", "✓" if mvn_exec else "– optional", escape(mvn_detail))
    if decompiler is not None:
        table.add_row("decompiler", "✓" if decompiler.available else "– optional", decompiler.detail)
    if yasa_err is not None:
        table.add_row("yasa-mcp", "✗ invalid", escape(yasa_err))
    else:
        assert resolved_yasa is not None
        if resolved_yasa.mode == "off":
            table.add_row(
                "yasa-mcp",
                "– disabled",
                escape(f"mode=off · home={resolved_yasa.home} ({resolved_yasa.source})"),
            )
        else:
            yhealth = _yasa_health(resolved_yasa)
            if yhealth.installed and yhealth.bin_path is not None:
                engines = f"{len(yhealth.present_tools)}/{len(REQUIRED_NATIVE_TOOLS)} ({', '.join(yhealth.present_tools)})"
                yasa_detail = (
                    f"{yhealth.bin_path}"
                    + (f" · version {yhealth.version}" if yhealth.version else "")
                    + f" · engines {engines} · home={yhealth.home} ({resolved_yasa.source})"
                )
                table.add_row("yasa-mcp", "✓", escape(yasa_detail))
            else:
                yasa_detail = (
                    f"not installed ({yhealth.detail}); "
                    "run 'corvus tools yasa install' to install into .yasamcp/"
                )
                table.add_row("yasa-mcp", "– optional", escape(yasa_detail))
    for name, required in (("git", True), ("claude", False), ("codex", False)):
        path = shutil.which(name)
        mark = "✓" if path else ("✗ required" if required else "– optional")
        table.add_row(name, mark, path or "not on PATH")
    console.print(table)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
