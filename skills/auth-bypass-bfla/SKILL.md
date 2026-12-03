---
id: auth-bypass-bfla
version: 1.0.0
title: 认证绕过与垂直越权 (Broken Function Level Authorization / JWT / Filter Bypass)
severity_default: high
tier: high
tags: [auth]
unit_mode: entry

graph_columns:
  - {title: "暴露接口入口 (Entry)", sub: "Controller / Servlet / RPC"}
  - {title: "全局认证与路径匹配", sub: "Security / Shiro / Filter"}
  - {title: "角色与功能权限校验", sub: "@PreAuthorize / RoleCheck"}
  - {title: "敏感业务操作 (Action)", sub: "Admin / Write / Export"}

requires_conventions: []
optional_conventions: [auth.public_routes, auth.admin_role, auth.mechanism]

prefilter:
  mode: entry_exposure
  entry_kinds: ["web", "jaxrs", "servlet", "rpc"]
  config_patterns: ["**/application*.yml", "**/application*.yaml", "**/application*.properties", "**/web.xml", "**/pom.xml"]
  closure_depth: 6

required_steps:
  - id: classify_endpoint_sensitivity
    title: 识别接口功能与敏感级别
    ask: 该暴露接口的路由、HTTP 方法与业务行为是什么？属于公开功能、普通登录功能还是管理/运维/高危写操作（用户管理、角色变更、配置修改、全量导出）？
    accepts: [code, summary]
  - id: check_global_auth_enforcement
    title: 核查全局认证拦截与路径绕过风险
    ask: Spring Security / Shiro / 自定义 Filter / HandlerInterceptor / web.xml 是否对该路由强制要求认证？白名单放行规则是否存在路径匹配绕过（`contains`/`startsWith`、尾部 `/`、`;` 分号、`ignoring()`）或 JWT 验签缺陷？
    accepts: [code, config, negative_index_proof]
  - id: check_function_level_authz
    title: 核查功能级角色/权限控制 (BFLA)
    ask: 对管理类或高权限接口，方法/类或安全配置上是否明确校验了管理员角色或细粒度权限（`@PreAuthorize`、`@Secured`、`@RequiresPermissions`、`hasRole`、显式角色判断）？
    accepts: [code, config, summary, negative_index_proof]
  - id: assess_bypass_impact
    title: 评估越权或绕过影响面
    ask: 未认证攻击者或普通低权限账号调用该接口能造成什么具体后果（未授权访问管理功能、修改任意账号权限、触发内部 RPC）？
    accepts: [code, config, convention]

confirm_when: 敏感/管理/非公开接口未受全局认证覆盖（或可被白名单路径匹配/JWT 缺陷绕过），或高权限管理操作仅校验“已登录”却缺失管理员角色/功能权限校验（普通用户可直接调用，构成 BFLA）
dismiss_when: 接口本身设计为公开能力（如登录、注册、健康探针、公开静态展示）且不泄露敏感数据/不修改特权状态；或同时受严格的全局认证保护（无路径/JWT 绕过）及明确的角色/权限注解或配置约束

summary_schema:
  auth_required: "enum[none, authenticated_only, role_or_permission_checked, unknown]"
  bypass_vectors: "list[enum[permit_all_overbroad, path_matching_mismatch, filter_contains_bypass, jwt_unverified_or_weak, missing_role_check, rpc_unauthenticated]]"

incremental:
  global_sensitive:
    - "**/*Security*Config*.java"
    - "**/*Shiro*Config*.java"
    - "**/*Auth*Filter*.java"
    - "**/*Interceptor*.java"
    - "**/*Jwt*.java"
    - "**/web.xml"

cost_defaults:
  recon: {p50: 50, p90: 100}
  analyze: {p50: 100, p90: 190}
  followup: {p50: 50, p90: 100}
  summarize: {p50: 60, p90: 120}
  challenge: {p50: 80, p90: 150}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.filters` 列出所有 `spring_security`、`shiro`、`filter`、`interceptor`、`aspect` 控制类，用 `q.config` 查 `web.xml` 的 `filter-mapping` 与 `servlet-mapping`。
2. 用 `q.deps` 确认鉴权框架与版本（`spring-security`、`shiro-core`、`sa-token`、`jjwt`/`java-jwt`）。
3. 挂载 `references/spring-shiro-jwt-bypass.md` 以核对 Spring Security / Shiro / 自定义 Filter / JWT 常见绕过模式。

## 必答步骤与取证指南 (Analyze)
- **`classify_endpoint_sensitivity`**：通过路由前缀（如 `/admin/**`、`/api/sys/**`、`/internal/**`、`/manage/**`、`/actuator/**`）、方法名与下游 Service 写操作，准确判断接口应有的最低权限等级。对显式公开的登录、验证码、健康检查接口可直接定性为合法公开并排除。
- **`check_global_auth_enforcement`**：阅读全局安全配置、自定义 `Filter#doFilter` / `HandlerInterceptor#preHandle` 及 JWT 工具类：
  - 重点排查 **Filter 白名单误用**：如 `uri.contains("/login")`（可被 `/admin/users?x=/login` 或 `/admin/..;/login` 绕过）、`uri.endsWith(".js")`（可被 `/admin/users;.js` 绕过）、`request.getRequestURI()` 未规范化直接与白名单比较；
  - 重点排查 **Spring Security 配置缺失**：`anyRequest().permitAll()` 兜底、忘记启用 `@EnableGlobalMethodSecurity(prePostEnabled = true)` / `@EnableMethodSecurity`（导致 Controller 上的 `@PreAuthorize` **完全不生效**！）、`antMatchers("/admin/*")` 漏配二级路径或尾部斜杠；
  - 重点排查 **JWT 验签缺陷**：调用 `Jwts.parser().parse(token)`（未用 `parseClaimsJws` 跳过签名校验）、允许 `alg=none`、使用弱/硬编码密钥或直接从可控 Header（如 `X-User-Id`、`X-Role`）信任身份。
  - 若仓库本身未包含外部 API 网关的鉴权配置，以应用源码自身防护为准定性，将“是否存在前置网关鉴权”写入前提说明，**不要**登记阻断性 `Gap`。
- **`check_function_level_authz`**：检查管理/敏感接口是否真的校验了**角色或权限**（而不仅仅是 `anyRequest().authenticated()`）：
  - 注意检查 Controller 类级别注解（`@PreAuthorize("hasRole('ADMIN')")`、`@RequiresRoles`）以及 `SecurityFilterChain` 中对该路由前缀的 `hasRole`/`hasAuthority` 规则；
  - 注意 `@DubboService` / `HessianServiceExporter` 等 RPC 接口是否完全裸奔无鉴权拦截器。
- **`assess_bypass_impact`**：写明攻击者以什么身份（匿名 / 普通用户）可通过什么具体请求路径越权执行敏感操作。

## 方法摘要提取指南 (Summarize)
- 对全局认证 Filter / Interceptor / JWT 校验工具（如 `JwtAuthFilter#doFilterInternal`、`TokenUtil#verify`）：
  - 在摘要中明确记录白名单匹配逻辑、是否存在 `contains`/`endsWith`/未规范化 URI 绕过、以及 JWT 验签是否强制校验签名算法。

## 对抗反驳指南 (Challenge)
1. 核查 Controller **类级别**（而非仅方法级别）或父类是否声明了 `@PreAuthorize` / `@Secured` / `@RequiresRoles` / 自定义 `@AdminOnly` AOP 切面。
2. 核查 `SecurityFilterChain` / `ShiroFilterFactoryBean` 是否在路由规则层（如 `.requestMatchers("/admin/**").hasRole("ADMIN")`）已强制校验了管理员角色。
3. 核查接口是否为刻意公开的只读业务（如商品详情、公开文档、登录、OAuth 回调）且不涉及任何特权变更或敏感数据泄露。

## 动态验证方案 (Verify)
- 使用未携带凭证的请求与普通低权限测试账号 Cookie/Token 分别访问目标敏感接口（及路径变形如尾部 `/`、`;.css`），对比 HTTP 状态码与响应体，确认是否返回 401/403，严禁修改线上真实管理员数据。
