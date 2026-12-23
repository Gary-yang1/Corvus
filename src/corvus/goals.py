"""Goal-driven chain mode contracts, built-in goal presets, and composite SKILL.md materializer."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
from pathlib import Path, PurePosixPath
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
import yaml

from .config import GOAL_EXPOSURES, CorvusConfig, GoalConfig
from .models import GraphColumn, PrefilterRule, ReferenceDoc, RequiredStep, SkillSpec, UnitMode
from .skills import SKILL_TIERS, effective_skill_tags, parse_skill_file, split_sections
from .snapshot import freeze_skills_snapshot

GOAL_SKILL_PREFIX = "goal-"

AUTH_FACT_KINDS: tuple[str, ...] = (
    "auth.routing_semantics",
    "auth.entry_surface",
    "auth.bypass_primitive",
)

GOAL_REQUIRED_STEP_IDS: tuple[str, ...] = (
    "prove_unauth_or_bypass",
    "verify_route_compatibility",
    "trace_taint_to_sink",
    "check_sanitization",
    "locate_impact_sink",
)

_GOAL_SLUG_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]*\Z")
_H1_RE = re.compile(r"^#[ \t]+(.+?)[ \t]*$", re.M)
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


@dataclass(frozen=True)
class GoalPreset:
    id: str
    title: str
    description: str
    default_exposure: str
    impact_skills: tuple[str, ...]
    auth_skill: str = "auth-bypass-bfla"
    severity_default: str = "critical"


BUILTIN_GOALS: dict[str, GoalPreset] = {
    "unauth-rce": GoalPreset(
        id="unauth-rce",
        title="未授权 / 鉴权绕过 → 远程代码执行 (Unauth-to-RCE)",
        description="挖掘匿名直达或结合全局过滤器/网关鉴权绕过原语触发命令执行、表达式注入、JNDI/JDBC 注入、反序列化的端到端代码链路。",
        default_exposure="unauthenticated_or_bypass",
        impact_skills=("cmd-injection", "expression-injection", "jndi-jdbc-injection", "deserialization"),
        severity_default="critical",
    ),
    "unauth-sqli": GoalPreset(
        id="unauth-sqli",
        title="未授权 / 鉴权绕过 → SQL 注入 (Unauth-to-SQLi)",
        description="挖掘匿名直达或结合鉴权绕过原语触发 SQL 拼接注入的端到端代码链路。",
        default_exposure="unauthenticated_or_bypass",
        impact_skills=("sql-injection",),
        severity_default="critical",
    ),
    "unauth-ssrf": GoalPreset(
        id="unauth-ssrf",
        title="未授权 / 鉴权绕过 → 服务端请求伪造 (Unauth-to-SSRF)",
        description="挖掘匿名直达或结合鉴权绕过原语触发高危出网 SSRF 的端到端代码链路。",
        default_exposure="unauthenticated_or_bypass",
        impact_skills=("ssrf",),
        severity_default="high",
    ),
    "unauth-file": GoalPreset(
        id="unauth-file",
        title="未授权 / 鉴权绕过 → 任意文件读写/穿越 (Unauth-to-File)",
        description="挖掘匿名直达或结合鉴权绕过原语触发任意文件读取、上传覆盖或目录穿越的端到端代码链路。",
        default_exposure="unauthenticated_or_bypass",
        impact_skills=("path-traversal-file",),
        severity_default="high",
    ),
}


@dataclass(frozen=True)
class ResolvedGoal:
    id: str
    skill_id: str
    title: str
    description: str
    entry_exposure: str
    impact_skills: tuple[str, ...]
    auth_skill: str
    allow_bypass_join: bool
    prune_authenticated: bool
    severity_default: str


# ---------------------------------------------------------------- shared auth-surface models

class RoutingSemantics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    framework: str = "unknown"
    spring_boot_version: str = ""
    matcher_type: Literal["PathPatternParser", "AntPathMatcher", "Regex", "Servlet", "Unknown"] = "Unknown"
    rejects_semicolon: bool = False
    suffix_pattern_enabled: bool = False
    trailing_slash_match_enabled: bool = True
    context_path_or_prefix: str = ""
    notes: str = ""
    evidence: list[str] = Field(default_factory=list)


class AuthBypassPrimitive(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    mechanism: Literal[
        "prefix_permit",
        "trailing_slash",
        "semicolon_matrix",
        "path_traversal_norm",
        "path_suffix",
        "method_mismatch",
        "header_or_forward_spoof",
        "jwt_or_token_flaw",
        "custom_filter_fallthrough",
    ]
    control_symbol_or_path: str
    applies_to_patterns: list[str] = Field(default_factory=list)
    allowed_http_methods: list[str] = Field(default_factory=list)
    requires_semicolon: bool = False
    requires_suffix_match: bool = False
    requires_trailing_slash_match: bool = False
    summary: str
    confidence: Literal["low", "medium", "high"] = "medium"
    evidence: list[str] = Field(default_factory=list)


class EntryAuthVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entry_symbol: str
    route_pattern: str = ""
    http_methods: list[str] = Field(default_factory=list)
    auth_status: Literal["public", "authenticated", "unknown"]
    enforcing_controls: list[str] = Field(default_factory=list)
    reason: str = ""
    evidence: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------- helpers & resolution

def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _dedup_ordered(items: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def is_goal_skill_id(skill_id: str) -> bool:
    """Return True when `skill_id` denotes a composite goal skill (`goal-<id>`)."""
    if not isinstance(skill_id, str):
        return False
    base = skill_id.strip().split("@", 1)[0]
    return base.startswith(GOAL_SKILL_PREFIX) and len(base) > len(GOAL_SKILL_PREFIX)


def normalize_goal_id(raw_id: str) -> str:
    """Normalize a goal identifier, stripping any leading `goal-` prefix and validating slug syntax."""
    text = str(raw_id).strip().lower()
    while text.startswith(GOAL_SKILL_PREFIX):
        text = text[len(GOAL_SKILL_PREFIX):]
    if not text or not _GOAL_SLUG_RE.match(text):
        raise ValueError(
            f"invalid goal id {raw_id!r} (expected lowercase alphanumeric slug such as 'unauth-rce')"
        )
    return text


def _normalize_impact_skill_ids(raw_skills: Sequence[str] | None) -> tuple[str, ...]:
    if not raw_skills:
        return ()
    tokens: list[str] = []
    for entry in raw_skills:
        for part in str(entry).split(","):
            tok = part.strip()
            if not tok:
                continue
            sid = tok.split("@", 1)[0].strip()
            if not sid:
                continue
            if is_goal_skill_id(sid):
                raise ValueError(f"impact_skills cannot reference another composite goal skill: {sid!r}")
            if sid not in tokens:
                tokens.append(sid)
    return tuple(tokens)


def _validate_exposure(raw_exposure: str) -> str:
    norm = str(raw_exposure).strip().lower()
    if norm not in GOAL_EXPOSURES:
        raise ValueError(
            f"invalid goal entry_exposure {raw_exposure!r} (expected one of {', '.join(GOAL_EXPOSURES)})"
        )
    return norm


def _validate_impact_skills(
    goal_id: str,
    impact_skills: Sequence[str],
    available_skills: Mapping[str, SkillSpec],
) -> None:
    for sid in impact_skills:
        if sid not in available_skills:
            raise ValueError(
                f"goal {goal_id!r} references unknown impact skill {sid!r} "
                f"(available: {', '.join(sorted(available_skills))})"
            )
        spec = available_skills[sid]
        if str(spec.unit_mode) != str(UnitMode.sink):
            raise ValueError(
                f"goal {goal_id!r} impact skill {sid!r} must have unit_mode='sink', "
                f"got {str(spec.unit_mode)!r}"
            )


def list_builtin_goals() -> list[GoalPreset]:
    """Return all built-in goal presets in registration order."""
    return list(BUILTIN_GOALS.values())


def apply_goal_choice(
    cfg: CorvusConfig,
    *,
    goal_id: str | None = None,
    entry_exposure: str | None = None,
    impact_skills: Sequence[str] | None = None,
    allow_bypass_join: bool | None = None,
    prune_authenticated: bool | None = None,
) -> CorvusConfig:
    """Validate and persist goal choices onto `cfg.goal`."""
    if goal_id is not None:
        norm_id = normalize_goal_id(goal_id)
        cfg.goal.id = norm_id
        preset = BUILTIN_GOALS.get(norm_id)
        if (
            preset is not None
            and entry_exposure is None
            and "entry_exposure" not in cfg.goal.model_fields_set
        ):
            cfg.goal.entry_exposure = preset.default_exposure
    if entry_exposure is not None:
        cfg.goal.entry_exposure = _validate_exposure(entry_exposure)
    if impact_skills is not None:
        norm_impacts = _normalize_impact_skill_ids(impact_skills)
        if not norm_impacts:
            raise ValueError("goal impact_skills must not be empty when explicitly specified")
        cfg.goal.impact_skills = list(norm_impacts)
    if allow_bypass_join is not None:
        cfg.goal.allow_bypass_join = bool(allow_bypass_join)
    if prune_authenticated is not None:
        cfg.goal.prune_authenticated = bool(prune_authenticated)
    return cfg


def resolve_goal(
    config: CorvusConfig | None = None,
    *,
    available_skills: Mapping[str, SkillSpec] | None = None,
    override_goal: str | None = None,
    override_exposure: str | None = None,
    override_impact_skills: Sequence[str] | None = None,
) -> ResolvedGoal | None:
    """Resolve active Goal configuration (returning None when goal mode is not enabled)."""
    gcfg = config.goal if config is not None else GoalConfig()
    raw_id = override_goal if override_goal is not None else gcfg.id
    if raw_id is None or not str(raw_id).strip():
        return None

    goal_id = normalize_goal_id(str(raw_id))
    preset = BUILTIN_GOALS.get(goal_id)

    if override_impact_skills is not None:
        impact_skills = _normalize_impact_skill_ids(override_impact_skills)
        if not impact_skills:
            raise ValueError(f"goal {goal_id!r} requires at least one impact skill")
    elif gcfg.impact_skills:
        impact_skills = _normalize_impact_skill_ids(gcfg.impact_skills)
    elif preset is not None:
        impact_skills = preset.impact_skills
    else:
        raise ValueError(
            f"unknown goal preset {goal_id!r} "
            f"(built-in goals: {', '.join(BUILTIN_GOALS)}; specify impact_skills for a custom goal)"
        )

    if not impact_skills:
        raise ValueError(f"goal {goal_id!r} requires at least one impact skill")

    if override_exposure is not None:
        entry_exposure = _validate_exposure(override_exposure)
    elif "entry_exposure" in gcfg.model_fields_set or preset is None:
        entry_exposure = _validate_exposure(gcfg.entry_exposure)
    else:
        entry_exposure = _validate_exposure(preset.default_exposure)

    if available_skills is not None:
        _validate_impact_skills(goal_id, impact_skills, available_skills)

    if preset is not None:
        title = preset.title
        description = preset.description
        auth_skill = preset.auth_skill
        severity_default = preset.severity_default
    else:
        auth_skill = "auth-bypass-bfla"
        severity_default = "critical"
        if available_skills is not None:
            ranked = [
                available_skills[sid].severity_default.strip().lower()
                for sid in impact_skills
                if sid in available_skills
            ]
            if ranked:
                severity_default = max(ranked, key=lambda s: _SEVERITY_RANK.get(s, 0))
        title = f"目标链路审计 ({goal_id}: {entry_exposure} -> {', '.join(impact_skills)})"
        description = (
            f"挖掘满足前置暴露条件 {entry_exposure} 并可达 {', '.join(impact_skills)} "
            "高危汇聚点的端到端静态代码链路。"
        )

    return ResolvedGoal(
        id=goal_id,
        skill_id=f"{GOAL_SKILL_PREFIX}{goal_id}",
        title=title,
        description=description,
        entry_exposure=entry_exposure,
        impact_skills=impact_skills,
        auth_skill=auth_skill,
        allow_bypass_join=bool(gcfg.allow_bypass_join),
        prune_authenticated=bool(gcfg.prune_authenticated),
        severity_default=severity_default,
    )


# ---------------------------------------------------------------- composite SKILL.md builder

_GOAL_GRAPH_COLUMNS: tuple[dict[str, str], ...] = (
    {"title": "匿名请求 / 鉴权绕过面", "sub": "permitAll 白名单 · Filter/Shiro/JWT 绕过点"},
    {"title": "可达入口与路由匹配", "sub": "Controller/Servlet/Handler · 路由语义一致性"},
    {"title": "跨层调用与污点净化", "sub": "Service/Helper 参数传递 · 类型/白名单校验"},
    {"title": "终端高危汇聚点 (Sink)", "sub": "命令/表达式/JNDI/反序列化等危险原语"},
)

_GOAL_REQUIRED_STEPS: tuple[dict[str, Any], ...] = (
    {
        "id": "prove_unauth_or_bypass",
        "title": "证实匿名直达或鉴权绕过前置条件",
        "ask": (
            "目标入口为何可在满足目标暴露条件的前提下触达？是显式公开路由（permitAll / anon / 零鉴权拦截覆盖），"
            "还是存在静态源码/配置可证的全局 Filter / HandlerInterceptor / Shiro / JWT 鉴权绕过原语？"
        ),
        "accepts": ["code", "config", "summary", "convention", "negative_index_proof"],
    },
    {
        "id": "verify_route_compatibility",
        "title": "核验容器与控制器路由匹配一致性",
        "ask": (
            "匿名请求或鉴权绕过路径与 HTTP Method，在当前 Web 框架路由语义（如 PathPatternParser vs AntPathMatcher、"
            "StrictHttpFirewall 分号策略、后缀匹配与尾部斜杠开关）下能否真实命中目标控制器方法而非被拦截或 404？"
        ),
        "accepts": ["code", "config", "summary", "convention"],
    },
    {
        "id": "trace_taint_to_sink",
        "title": "追踪外部可控输入至高危汇聚点",
        "ask": (
            "从该可达入口接收的外部请求参数（Query / Body / Path / Header / Cookie）如何跨层传递并到达终端高危 Sink 的关键参数？"
        ),
        "accepts": ["code", "summary"],
    },
    {
        "id": "check_sanitization",
        "title": "核查跨层参数净化、类型约束与沙箱控制",
        "ask": (
            "污点传递路径或全局配置中是否存在足以阻断风险的强类型转换、严格白名单、参数化绑定、"
            "受限求值上下文（如 SimpleEvaluationContext）或反序列化类白名单（ObjectInputFilter / SafeMode）？"
        ),
        "accepts": ["code", "config", "summary", "convention", "negative_index_proof"],
    },
    {
        "id": "locate_impact_sink",
        "title": "定位终端高危汇聚点与依赖利用面",
        "ask": (
            "最终触发了哪个具体高危汇聚点 API？结合调用方式与项目构建依赖（pom.xml / Gradle / 配置文件），"
            "该汇聚点在静态代码层面是否满足触发条件？"
        ),
        "accepts": ["code", "config", "summary", "tool"],
    },
)


def _merge_goal_references(
    goal: ResolvedGoal,
    available_skills: Mapping[str, SkillSpec],
) -> dict[str, ReferenceDoc]:
    source_ids: list[str] = []
    if goal.auth_skill and goal.auth_skill in available_skills:
        source_ids.append(goal.auth_skill)
    for sid in goal.impact_skills:
        if sid not in source_ids:
            source_ids.append(sid)

    merged: dict[str, ReferenceDoc] = {}
    for sid in source_ids:
        spec = available_skills[sid]
        for rel_path, ref in sorted(spec.references.items()):
            filename = PurePosixPath(rel_path.replace("\\", "/")).name
            if not filename.endswith(".md"):
                continue
            flat_rel = f"references/{sid}--{filename}"
            raw_bytes = ref.content.encode("utf-8")
            h1 = _H1_RE.search(ref.content)
            title = h1.group(1) if h1 else Path(flat_rel).stem
            merged[flat_rel] = ReferenceDoc(
                path=flat_rel,
                title=title,
                sha256=_sha256_bytes(raw_bytes),
                content=ref.content,
            )
    return dict(sorted(merged.items()))


def _render_goal_markdown_body(
    goal: ResolvedGoal,
    impact_specs: Sequence[SkillSpec],
    merged_refs: Mapping[str, ReferenceDoc],
) -> str:
    impact_summary = "、".join(f"`{s.id}`（{s.title}）" for s in impact_specs)
    ref_lines = (
        "\n".join(f"  - `{rel}`：{doc.title}" for rel, doc in merged_refs.items())
        if merged_refs
        else "  - （当前组合技能无附加参考卡片）"
    )
    exposure_desc = {
        "unauthenticated_or_bypass": "入口必须为匿名公开路由（public），或存在静态代码可证且与控制器路由语义兼容的鉴权绕过原语（bypass_join）",
        "public_only": "入口必须为天然匿名公开路由（public），不接受鉴权绕过拼接",
        "any": "不限制入口鉴权等级，聚焦从任意可达外部入口到终端高危汇聚点的完整静态链路",
    }[goal.entry_exposure]

    return (
        "## 侦察 (Recon)\n"
        f"- **审计目标**：`{goal.id}` — {goal.description}\n"
        f"- **前置暴露约束（`{goal.entry_exposure}`）**：{exposure_desc}。\n"
        f"- **聚合终端危害技能**：{impact_summary}。\n"
        "- 使用 `q.filters`、`q.config`、`q.deps` 识别项目的全局安全框架（Spring Security / Shiro / Sa-Token / 自定义 Filter / HandlerInterceptor / AOP 鉴权切面）与 Web 路由框架版本，识别非标入口注解与自定义高危封装。\n"
        "- 可按需挂载的扁平化细分参考卡片：\n"
        f"{ref_lines}\n\n"
        "## 单元分析 (Analyze)\n"
        "- 本技能为**端到端复合目标链路审计**，必须同时在静态源码层面闭合「前置暴露/绕过 + 路由匹配一致性」与「外部可控污点未净化直达高危汇聚点」两环，严禁生成任何武器化攻击载荷：\n"
        "  1. **`prove_unauth_or_bypass`**：核对全局安全配置、Filter/Interceptor 注册顺序及控制器类/方法级权限注解；也可直接引用提示词中已校验的 `auth.*` 共享事实并补充源码/配置证据。\n"
        "  2. **`verify_route_compatibility`**：若依赖路径绕过原语（如前缀放行、尾部斜杠、分号矩阵参数、静态后缀或 HTTP Method 差异），必须结合框架路由语义（如 Spring Boot `PathPatternParser` vs `AntPathMatcher`、`StrictHttpFirewall`、控制器 `@GetMapping`/`@PostMapping`）核实变形请求能否真实命中目标控制器方法；若在容器或路由层必然被拒或 404，必须直接排除。\n"
        "  3. **`trace_taint_to_sink`**：从可达入口方法参数一路追踪数据流至终端高危 Sink 调用点，逐跳给出真实源码行号证据或有效方法摘要。\n"
        "  4. **`check_sanitization`**：核查整条调用链与全局配置是否存在有效的白名单校验、强类型转换（如 `Long`/`UUID`/`Enum`）、参数化绑定、受限求值沙箱或严格反序列化类白名单。\n"
        "  5. **`locate_impact_sink`**：核实终端高危 API 的具体调用形态及 `pom.xml`/配置文件中的相关组件版本约束；若上述任一环被确定性安全控制阻断且无未决缺口，结论应标为 `verified_safe`。\n\n"
        "## 方法摘要 (Summarize)\n"
        "- 对高频共用的安全过滤辅助方法、参数校验器或底层危险 API 封装方法，提取结构化 `taint_flows`（标注参数到下游/返回值的数据流变换及 `sanitized` 布尔状态）与控制生效事实，供多条候选链路复用。\n\n"
        "## 对抗盲审 (Challenge)\n"
        "- 独立从快照源码与配置文件中检索反证，只要在以下**双环**中的任意一环找到经 SHA-256 核验的真实反证即可裁定 `refuted`：\n"
        "  - **环 A（鉴权覆盖与路由可达性反证）**：控制器类级/父类注解、全局 `SecurityFilterChain`/Shiro/Filter 实际上已强制拦截该路径，或假设依赖的绕过变形因 `StrictHttpFirewall`、`PathPatternParser`、后缀匹配关闭、HTTP Method 不匹配而根本无法抵达目标控制器方法（404 / 400 / 403）。\n"
        "  - **环 B（污点阻断与汇聚点安全反证）**：传入汇聚点的参数实为常量/服务端只读配置，或在跨层传递中已被严格白名单、强类型转换、参数化预编译、只读 `SimpleEvaluationContext` 或严格类白名单有效净化。\n\n"
        "## 动态验证 (Verify)\n"
        "- 仅在取得明确授权的隔离测试环境中，以只读观测与无害状态码对比方式核验目标路由在未携带凭据请求下的可达性与方法调用轨迹；严禁构造或发送任何破坏性、武器化利用载荷。\n"
    )


def build_goal_skill_spec(
    goal: ResolvedGoal,
    available_skills: Mapping[str, SkillSpec],
) -> SkillSpec:
    """Synthesize an in-memory composite `SkillSpec` (`goal-<id>`) ready for `freeze_skills_snapshot()`."""
    _validate_impact_skills(goal.id, goal.impact_skills, available_skills)
    impact_specs = [available_skills[sid] for sid in goal.impact_skills]
    auth_spec = available_skills.get(goal.auth_skill) if goal.auth_skill else None
    all_source_specs = ([auth_spec] if auth_spec is not None else []) + impact_specs

    sink_patterns = _dedup_ordered(
        pat for spec in impact_specs for pat in spec.prefilter.sink_patterns
    )
    fallback_patterns = _dedup_ordered(
        pat for spec in impact_specs for pat in spec.prefilter.fallback_patterns
    )
    config_patterns = _dedup_ordered(
        pat for spec in all_source_specs for pat in spec.prefilter.config_patterns
    )
    requires_conventions = _dedup_ordered(
        conv for spec in impact_specs for conv in spec.requires_conventions
    )
    optional_conventions = _dedup_ordered(
        conv for spec in all_source_specs for conv in spec.optional_conventions
    )
    global_sensitive = _dedup_ordered(
        pat for spec in all_source_specs for pat in spec.incremental_global_sensitive
    )

    slice_depths = [
        int(spec.prefilter.model_extra.get("slice_depth", 12))
        for spec in impact_specs
        if isinstance(spec.prefilter.model_extra, dict)
    ]
    slice_depth = max(slice_depths, default=12)
    max_followup_depth = max((spec.max_followup_depth for spec in impact_specs), default=2)

    tier = goal.severity_default.lower() if goal.severity_default.lower() in SKILL_TIERS else "critical"
    tags = _dedup_ordered(
        ["goal", *(tag for spec in impact_specs for tag in effective_skill_tags(spec))]
    )

    prefilter_dict: dict[str, Any] = {
        "mode": "backward_slicing",
        "sink_patterns": sink_patterns,
        "exclude_when": "all_sink_args_compile_time_constants",
        "slice_depth": slice_depth,
    }
    if fallback_patterns:
        prefilter_dict["fallback_patterns"] = fallback_patterns
    if config_patterns:
        prefilter_dict["config_patterns"] = config_patterns

    if goal.entry_exposure == "public_only":
        confirm_lead = "目标入口经源码或配置证实为匿名直达公开路由"
    elif goal.entry_exposure == "any":
        confirm_lead = "目标入口经源码或配置证实在当前 Web 容器路由规则下外部真实可达"
    else:
        confirm_lead = (
            "目标入口经源码或配置证实为匿名直达公开路由，或存在与当前 Web 容器/控制器路由语义兼容的鉴权绕过原语可未授权抵达该入口"
        )
    confirm_when = (
        f"{confirm_lead}；且外部可控输入在无有效白名单、强类型、参数化或安全沙箱隔离的情况下直达终端高危汇聚点（{', '.join(goal.impact_skills)}）"
    )
    dismiss_when = (
        "目标入口受全局过滤器、安全配置或类/方法级权限注解强制保护且不存在路由兼容的绕过路径（例如绕过变形在 PathPatternParser / StrictHttpFirewall / Method 约束下返回 400/403/404）；"
        "或传入终端汇聚点的数据全部源于编译期常量/受信任配置，或已在跨层传递中被严格白名单、强类型转换、安全上下文或类白名单有效净化"
    )

    summary_schema: dict[str, Any] = {
        "taint_flows": "list[{from: string, to: string, transform: string, sanitized: bool}]",
        "auth_enforcement": "enum[none, enforced, bypassable, unknown]",
    }
    cost_defaults: dict[str, dict[str, int]] = {
        "recon": {"p50": 60, "p90": 120},
        "analyze": {"p50": 130, "p90": 250},
        "followup": {"p50": 60, "p90": 120},
        "summarize": {"p50": 65, "p90": 130},
        "challenge": {"p50": 95, "p90": 180},
    }

    frontmatter_obj: dict[str, Any] = {
        "id": goal.skill_id,
        "version": "1.0.0",
        "title": goal.title,
        "severity_default": goal.severity_default,
        "tier": tier,
        "tags": tags,
        "unit_mode": str(UnitMode.sink),
        "graph_columns": [dict(col) for col in _GOAL_GRAPH_COLUMNS],
        "requires_conventions": requires_conventions,
        "optional_conventions": optional_conventions,
        "prefilter": prefilter_dict,
        "required_steps": [dict(step) for step in _GOAL_REQUIRED_STEPS],
        "confirm_when": confirm_when,
        "dismiss_when": dismiss_when,
        "summary_schema": summary_schema,
        "incremental": {"global_sensitive": global_sensitive},
        "cost_defaults": cost_defaults,
        "max_followup_depth": max_followup_depth,
    }

    merged_refs = _merge_goal_references(goal, available_skills)
    yaml_header = yaml.safe_dump(frontmatter_obj, allow_unicode=True, sort_keys=False).strip()
    body = _render_goal_markdown_body(goal, impact_specs, merged_refs)
    raw_markdown = f"---\n{yaml_header}\n---\n\n{body}"
    raw_bytes = raw_markdown.encode("utf-8")

    return SkillSpec(
        id=goal.skill_id,
        version="1.0.0",
        title=goal.title,
        severity_default=goal.severity_default,
        tier=tier,
        tags=tags,
        unit_mode=UnitMode.sink,
        skill_path=f"<generated:{goal.skill_id}/SKILL.md>",
        sha256=_sha256_bytes(raw_bytes),
        raw_markdown=raw_markdown,
        graph_columns=[GraphColumn(**col) for col in _GOAL_GRAPH_COLUMNS],
        requires_conventions=requires_conventions,
        optional_conventions=optional_conventions,
        prefilter=PrefilterRule.model_validate(prefilter_dict),
        required_steps=[RequiredStep(**step) for step in _GOAL_REQUIRED_STEPS],
        confirm_when=confirm_when,
        dismiss_when=dismiss_when,
        summary_schema=summary_schema,
        incremental_global_sensitive=global_sensitive,
        cost_defaults=cost_defaults,
        max_followup_depth=max_followup_depth,
        sections=split_sections(body),
        references=merged_refs,
    )


def materialize_goal_skill(
    goal: ResolvedGoal,
    available_skills: Mapping[str, SkillSpec],
    dst_skills_dir: Path | None = None,
) -> SkillSpec:
    """Build composite goal `SkillSpec`, optionally freezing read-only files under `dst_skills_dir`."""
    spec = build_goal_skill_spec(goal, available_skills)
    if dst_skills_dir is None:
        return spec
    dst = Path(dst_skills_dir)
    freeze_skills_snapshot([spec], dst)
    return parse_skill_file(dst / spec.id / "SKILL.md")


def resolve_goal_reference_path(
    goal_spec: SkillSpec,
    source_skill_id: str,
    ref_path: str,
) -> str | None:
    """Map an underlying or composite skill reference path onto a real key in `goal_spec.references`."""
    if not ref_path or not isinstance(ref_path, str):
        return None
    norm_ref = ref_path.strip().replace("\\", "/")
    parts = [p for p in norm_ref.split("/") if p and p != "."]
    if not parts or ".." in parts:
        return None
    filename = parts[-1]
    candidates = [filename] if filename.endswith(".md") else [f"{filename}.md", filename]

    src_id = (source_skill_id or "").strip().split("@", 1)[0]

    for fname in candidates:
        # 1. Exact match (already flattened `references/<skill>--<file>.md` or `<skill>--<file>.md`)
        direct = f"references/{fname}"
        if direct in goal_spec.references:
            return direct

        # 2. Explicit source skill id prefix (`("cmd-injection", "references/processbuilder.md")`)
        if src_id and not is_goal_skill_id(src_id):
            prefixed = f"references/{src_id}--{fname}"
            if prefixed in goal_spec.references:
                return prefixed

        # 3. Goal skill id (or omitted source skill) + unprefixed filename (`("goal-unauth-rce", "references/processbuilder.md")`)
        if not src_id or is_goal_skill_id(src_id) or src_id == goal_spec.id:
            suffix = f"--{fname}"
            matches = [key for key in goal_spec.references if key.endswith(suffix)]
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                return sorted(matches)[0]

    return None
