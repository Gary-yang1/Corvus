---
id: spring-config-exposure
version: 1.0.0
title: 框架安全配置与敏感管理面暴露 (Actuator / Druid / H2 / CORS / web.xml)
severity_default: high
tier: high
tags: [config, fast]
unit_mode: config

graph_columns:
  - {title: "配置 / 控制类 (Config)", sub: "application.yml / web.xml"}
  - {title: "暴露端点或策略", sub: "Actuator / CORS / H2 / Druid"}
  - {title: "认证与访问约束", sub: "Security / Filter / Network"}
  - {title: "安全影响评估", sub: "Heapdump / RCE / InfoLeak"}

requires_conventions: []
optional_conventions: [ops.management_port_internal, auth.public_routes]

prefilter:
  mode: global_config
  group_by_file: true
  config_keys:
    - "management.endpoints*"
    - "management.endpoint*"
    - "management.server*"
    - "spring.h2.console*"
    - "spring.cloud.gateway*"
    - "*druid*"
    - "*swagger*"
    - "*springdoc*"
    - "*knife4j*"
    - "*cors*"
    - "*csrf*"
    - "server.servlet.session.cookie*"
    - "server.error.include*"
    - "spring.devtools*"
    - "servlet.*"
    - "filter.*"
    - "context-param.*"
  filter_categories:
    - "spring_security"
    - "shiro"
    - "cors"
    - "web_mvc_config"
  config_patterns: []

required_steps:
  - id: locate_exposed_config
    title: 定位敏感配置项或安全控制类
    ask: 配置文件或安全配置类中启用了哪些高危管理端点、开发控制台、网关动态路由、宽松 CORS/CSRF 或不安全 Cookie 属性？
    accepts: [config, code]
  - id: verify_auth_protection
    title: 核查管理面鉴权与端口隔离
    ask: 暴露的 Actuator / Druid / H2 Console / Swagger / Gateway 端点是否受到独立认证、管理员角色限制或独立管理端口绑定（`management.server.address=127.0.0.1`）保护？
    accepts: [code, config, negative_index_proof]
  - id: check_dangerous_combinations
    title: 核查高危组合利用链
    ask: 是否存在可升级为 RCE 或凭证全量泄漏的组合配置（如 Actuator `env`+`refresh`/`jolokia`/`gateway`/`heapdump`、`cors` `*`+`allowCredentials=true`、H2 Console 开启且可远程访问、`druid` 默认弱口令）？
    accepts: [config, code, tool]

confirm_when: "配置文件或安全配置类暴露了未鉴权的高危管理端点（Actuator `heapdump`/`env`/`jolokia`/`gateway`/`*`、H2 Console、Druid 监控页无密码）、或配置了反射任意 Origin 且允许携带凭证的 CORS（`allowedOriginPatterns(\"*\")` / `allowedOrigins(\"*\")` + `allowCredentials(true)`），或 `web.xml`/Security 配置缺失必要保护"
dismiss_when: "仅暴露了只读低敏健康探针（如仅 `management.endpoints.web.exposure.include: health,info` 且 `show-details: never`）、管理面已绑定独立内网地址/强制管理员认证、或 CORS 严格限定可信源白名单且未误开危险端点"

summary_schema:
  exposed_surfaces: "list[enum[actuator_wildcard, actuator_heapdump, actuator_env_or_gateway, h2_console, druid_stat, swagger_unauth, cors_wildcard_credentials, cookie_missing_flags, error_stacktrace]]"
  protected_by_auth: "enum[yes, no, partial, unknown]"

incremental:
  global_sensitive:
    - "**/application*.yml"
    - "**/application*.yaml"
    - "**/application*.properties"
    - "**/bootstrap*.yml"
    - "**/bootstrap*.properties"
    - "**/web.xml"
    - "**/*Security*Config*.java"
    - "**/*Cors*.java"

cost_defaults:
  recon: {p50: 30, p90: 60}
  analyze: {p50: 80, p90: 150}
  followup: {p50: 40, p90: 80}
  summarize: {p50: 50, p90: 100}
  challenge: {p50: 70, p90: 130}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.config` 扫描 `management.*`、`spring.h2.*`、`spring.cloud.gateway.*`、`*druid*`、`*swagger*`、`*cors*`、`server.servlet.session.cookie*` 以及 `web.xml` 中的 `servlet.*`/`filter.*`。
2. 用 `q.filters` 检查 `spring_security`、`shiro`、`cors`、`web_mvc_config` 控制类，并用 `q.deps` 核对是否引入了 `spring-boot-starter-actuator`、`spring-cloud-starter-gateway`、`jolokia-core`、`druid-spring-boot-starter`、`h2`。

## 必答步骤与取证指南 (Analyze)
- **`locate_exposed_config`**：精确引用 `application*.yml` / `application*.properties` / `web.xml` 或配置类的行号，明确列出所有高危项：
  - **Spring Boot Actuator**：`management.endpoints.web.exposure.include: "*"` 或显式包含 `heapdump`（直接下载 JVM 内存快照提取全部密钥/Session）、`env`、`beans`、`mappings`、`jolokia`（JMX MBean RCE）、`gateway`（Spring Cloud Gateway SpEL 路由 RCE）、`shutdown`、`restart`；
  - **H2 Console**：`spring.h2.console.enabled: true`（特别是同时设置 `settings.web-allow-others: true` 可直接通过 JDBC `INIT=RUNSCRIPT` 远程 RCE！）；
  - **Druid 监控**：启用 `StatViewServlet` 且未设 `loginUsername`/`loginPassword` 或使用弱口令（泄露全部 SQL 与 Session）；
  - **CORS 误配**：`WebMvcConfigurer#addCorsMappings` 或 `CorsConfiguration` 同时配置 `allowedOriginPatterns("*")`（或反射请求 `Origin` 头）且 `allowCredentials(true)`，导致跨站窃取认证接口数据；
  - **错误栈/Cookie**：`server.error.include-stacktrace: always`、Session Cookie 关闭 `http-only` 或 `secure`。
- **`verify_auth_protection`**：结合 `q.filters` 查看 `SecurityFilterChain` / `ShiroFilterFactoryBean` 是否放行了 `/actuator/**`、`/druid/**`、`/h2-console/**`、`/v3/api-docs/**`；若源码未配置认证且无内网地址绑定，按源码默认暴露定性，**不要**因为仓库不含外部 Nginx/防火墙规则而登记阻断性 `Gap`。
- **`check_dangerous_combinations`**：特别检查 `pom.xml` 中是否同时存在 `spring-cloud-starter-gateway` + `management.endpoint.gateway.enabled: true`（CVE-2022-22947），或 `spring-cloud-starter` + `env`/`refresh` + `h2`/`hikari`/`eureka`（Actuator RCE 链）。

## 方法摘要提取指南 (Summarize)
- 对 `WebMvcConfigurer` / `CorsConfigurationSource` / `SecurityFilterChain` 配置类：
  - 在摘要中记录被放行的敏感管理路径、CORS Origin 策略与 `allowCredentials` 状态。

## 对抗反驳指南 (Challenge)
1. 核查配置文件名是否为仅测试环境生效的 `application-dev.yml` / `application-local.yml`（需明确区分默认 `application.yml` / `application-prod.yml` 与开发 profile，但若默认激活或未隔离仍应报告并注明 profile 条件）。
2. 核查 `pom.xml` 是否实际引入了对应 starter（例如配置文件写了 `management.*` 但项目并未引入 `spring-boot-starter-actuator`，此时端点不会生效）。
3. 核查 `SecurityFilterChain` 是否已对 `/actuator/**` 强制要求 `hasRole("ADMIN")` 且仅暴露了 `health` 端点。

## 动态验证方案 (Verify)
- 使用只读无害 GET 请求验证 `/actuator`、`/actuator/env`、`/h2-console`、`/druid/index.html` 的 HTTP 状态码，或发送带第三方 `Origin: https://attacker.example` 的预检请求检查 `Access-Control-Allow-Origin` 与 `Access-Control-Allow-Credentials` 响应头。
