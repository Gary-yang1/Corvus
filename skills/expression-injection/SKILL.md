---
id: expression-injection
version: 1.0.0
title: 表达式 / 脚本 / 模板注入 (SpEL / OGNL / MVEL / Groovy / SSTI)
severity_default: critical
tier: critical
tags: [rce, injection, fast]
unit_mode: sink

graph_columns:
  - {title: "触发入口 (Source)", sub: "Controller / Validator / MQ"}
  - {title: "表达式或模板拼接", sub: "Service / RuleEngine"}
  - {title: "求值上下文与沙箱", sub: "SimpleEvaluationContext / Sandbox"}
  - {title: "求值引擎汇聚点 (Sink)", sub: "SpEL / OGNL / ScriptEngine / SSTI"}

requires_conventions: []
optional_conventions: [expr.sandbox_policy]

prefilter:
  mode: backward_slicing
  sink_patterns:
    - "javax.script.ScriptEngine#eval"
    - "org.springframework.expression.spel.standard.SpelExpressionParser#parseExpression"
    - "org.springframework.expression.ExpressionParser#parseExpression"
    - "ognl.Ognl#getValue"
    - "ognl.Ognl#setValue"
    - "ognl.Ognl#parseExpression"
    - "org.mvel2.MVEL#eval"
    - "org.mvel2.MVEL#evalToString"
    - "org.mvel2.MVEL#evalToBoolean"
    - "org.mvel2.MVEL#compileExpression"
    - "groovy.lang.GroovyShell#evaluate"
    - "groovy.lang.GroovyShell#parse"
    - "groovy.lang.GroovyClassLoader#parseClass"
    - "org.apache.velocity.app.Velocity#evaluate"
    - "org.apache.velocity.app.VelocityEngine#evaluate"
    - "freemarker.template.Template#<init>"
    - "javax.validation.ConstraintValidatorContext#buildConstraintViolationWithTemplate"
    - "jakarta.validation.ConstraintValidatorContext#buildConstraintViolationWithTemplate"
    - "org.apache.commons.jexl3.JexlEngine#createExpression"
    - "org.apache.commons.jexl3.JexlEngine#createScript"
    - "org.apache.commons.text.StringSubstitutor#replace"
  fallback_patterns:
    - '\bAviatorEvaluator(?:Instance)?\s*\.\s*(?:execute|compile)\s*\('
    - '\bExpressRunner\b.*\.\s*execute\s*\('
    - '\b(?:QLExpress|Beetl|GroupTemplate|JexlExpression|SpelExpression)\b'
    - '\b(?:OgnlUtil|MVEL2|GroovyScriptEngine|FelEngine|Janino)\b'
  exclude_when: all_sink_args_compile_time_constants
  slice_depth: 12

required_steps:
  - id: locate_eval_sink
    title: 定位表达式 / 脚本 / 模板执行点
    ask: 使用了哪种求值或模板引擎（SpEL / OGNL / MVEL / Groovy / ScriptEngine / FreeMarker / Velocity / EL / StringSubstitutor）？
    accepts: [code, summary]
  - id: trace_expr_source
    title: 回溯表达式或模板输入源
    ask: 传入解析/求值 API 的表达式字符串、模板内容或错误消息模板是否来自外部请求、规则配置接口或不可信数据？
    accepts: [code, summary]
  - id: check_sandbox_context
    title: 核查求值上下文与沙箱隔离
    ask: SpEL 是否使用 `SimpleEvaluationContext`（而非 `StandardEvaluationContext` 或无参 `getValue()`）？模板引擎是否禁用危险内置对象（如 FreeMarker `TemplateClassResolver.SAFER_RESOLVER`）？脚本引擎是否有严格 AST/ClassFilter 沙箱？
    accepts: [code, config, summary]
  - id: caller_exposure
    title: 入口暴露面与权限等级
    ask: 触发该表达式/模板求值的入口是未认证接口、普通业务用户还是受限的后台规则管理角色？
    accepts: [code, config, convention]

confirm_when: 外部可控字符串进入表达式/脚本/模板求值 API（或 Bean Validation 违规消息模板），且求值上下文允许任意类型/方法/构造器调用（如 SpEL `StandardEvaluationContext` 或默认 `getValue()`、OGNL/MVEL/Groovy/ScriptEngine/Velocity/FreeMarker 默认配置、Commons Text `createInterpolator()`）
dismiss_when: 表达式或模板完全为编译期常量/受信本地模板文件且外部输入仅作为数据模型变量传入，或 SpEL 严格使用 `SimpleEvaluationContext.forReadOnlyDataBinding()` 且禁止类型引用与危险方法调用，或具备严格不可绕过的 AST 白名单沙箱

summary_schema:
  taint_flows: "list[{from: string, to: string, transform: enum[raw_expr, template_concat, data_variable_only, sandboxed_context, constant], sanitized: bool}]"
  eval_context: "enum[standard_unrestricted, simple_readonly, custom_sandbox, unknown]"

incremental:
  global_sensitive:
    - "**/*Expression*.java"
    - "**/*RuleEngine*.java"
    - "**/*Template*.java"
    - "**/*Validator*.java"

cost_defaults:
  recon: {p50: 40, p90: 80}
  analyze: {p50: 100, p90: 200}
  followup: {p50: 50, p90: 100}
  summarize: {p50: 60, p90: 120}
  challenge: {p50: 80, p90: 160}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.sinks("script_eval")` 扫描全库 SpEL、OGNL、MVEL、Groovy、`ScriptEngine`、Velocity、FreeMarker、Bean Validation EL 模板、JEXL 与 `StringSubstitutor` 调用点。
2. 检查 Spring MVC Controller 返回视图名是否直接拼接用户参数（Thymeleaf SSTI：`return "prefix/" + viewName`），以及 `pom.xml` 中 `commons-text`（`1.5~1.9` Text4Shell）、`freemarker`、`groovy`、`ognl`、`mvel2` 版本。

## 必答步骤与取证指南 (Analyze)
- **`locate_eval_sink`**：
  - **SpEL**：区分 `StandardEvaluationContext` / 无参 `expr.getValue()`（均允许 `T(java.lang.Runtime).getRuntime().exec(...)` 直接 RCE）与 `SimpleEvaluationContext.forReadOnlyDataBinding().build()`（禁止 `T(...)` 类型引用和构造器调用）。
  - **Bean Validation EL 注入**：`ConstraintValidatorContext#buildConstraintViolationWithTemplate(msg)` 若把用户提交的字段值直接拼入 `msg`（而非通过 `addMessageParameter` 绑定），Hibernate Validator 会对其执行 `${...}` EL 求值导致 RCE！
  - **FreeMarker / Velocity**：区分“外部输入仅作为 data model 传入固定模板文件”（安全）与“模板字符串本身由外部可控内容构造”（SSTI：`<#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}`）。
  - **Commons Text (`StringSubstitutor`)**：核查是否使用 `StringSubstitutor.createInterpolator()`（启用 `script:`/`dns:`/`url:` lookup，版本 `1.5~1.9` 直接 RCE）还是仅自定义了安全的 `Map` 键值替换。
- **`trace_expr_source`**：向上追溯可控表达式、模板名或违规消息字符串的入口。
- **`check_sandbox_context`**：
  - 核查是否仅依赖黑名单关键字过滤（如拦截 `Runtime`/`ProcessBuilder`/`exec`）：在 SpEL/OGNL/Groovy/JS 引擎中极易通过反射、`ScriptEngineManager`、字符串拼接、Unicode/Base64 绕过，**一律视为无效防护**。
  - 若使用 `GroovyClassLoader` / `GroovyShell` 且配置了 `SecureASTCustomizer`，需核查是否限制了 `@ASTTest`/`@Grab` 编译期注解绕过。
- **`caller_exposure`**：说明入口权限级别；即使是后台规则引擎接口，任意 RCE 仍属于高危/严重问题（需在报告中明确标注前提权限）。

## 方法摘要提取指南 (Summarize)
- 对规则引擎/模板渲染封装方法（如 `SpelEvaluator#eval(String expr, Map ctx)`）：
  - 摘要记录所使用的 `EvaluationContext` 类型、是否限制 `TypeLocator`/`MethodResolver`（`eval_context`）以及输入是否进入表达式模板位置。

## 对抗反驳指南 (Challenge)
1. 核查可控参数是否仅作为求值上下文变量（`context.setVariable("x", userInput)` 或模板渲染的数据 Model），而表达式/模板字符串本身是写死的常量。
2. 核查 SpEL 是否确实使用了 `SimpleEvaluationContext`（且未手动开启 `TypeLocator`）或仅解析属性路径。
3. 核查 `StringSubstitutor` 是否通过 `new StringSubstitutor(map)` 构造（默认仅做 Map 查找，不启用 `script:` 危险插值器）。

## 动态验证方案 (Verify)
- 使用无害算术探针（如 `${7*7}`、`#{7*7}`、`T(java.lang.Math).abs(-42)`）验证服务端是否执行了表达式求值，严禁使用反弹 Shell 或破坏性命令载荷。
