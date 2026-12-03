---
id: tenant-idor
version: 1.2.0
title: 租户隔离 / 水平越权读取
severity_default: high
tier: medium
tags: [auth]
unit_mode: entry

graph_columns:
  - {title: "入口方法", sub: "Controller / Query"}
  - {title: "Mapper / 接口", sub: "MyBatis / SPI"}
  - {title: "SQL / 实现", sub: "XML / 外部组件"}
  - {title: "数据表", sub: "共享数据存储"}

requires_conventions: [tenant.identity_source, tenant.column]
optional_conventions: [tenant.tables, tenant.global_filter]

prefilter:
  mode: forward_reachability
  entry_annotations: [GetMapping, PostMapping, PutMapping, DeleteMapping, RequestMapping, PatchMapping]
  sink: mybatis_statement
  sink_filter: 'reads_tables_with_column("$tenant.column")'
  closure_depth: 12

required_steps:
  - id: resolve_sink
    title: 定位数据读取
    ask: 入口最终执行了哪些数据读取语句或外部接口？
    accepts: [code, summary]
  - id: tenant_in_query
    title: 查询中的租户条件
    ask: 每条读取语句是否带有租户过滤条件？该租户值是否严格来自当前登录身份？
    accepts: [code, summary, convention]
  - id: global_filter
    title: 全局过滤控制
    ask: 是否有全局 MyBatis 拦截器、行级策略或 AOP 对该查询追加了租户条件？
    accepts: [code, config, convention, negative_index_proof]
  - id: caller_restriction
    title: 调用方限制
    ask: 入口上层的鉴权切面或调用方是否已限制只能访问本租户的数据标识？
    accepts: [code, convention, negative_index_proof]

confirm_when: 存在可达分支，其数据读取语句未受当前登录身份的租户值约束，且确认无生效的全局过滤或上层校验
dismiss_when: 每条读取语句均绑定了来自当前登录身份的租户值，或存在经代码证实对该表生效的全局租户拦截器

summary_schema:
  sinks_reached: "list[{sink: symbol, via: list[symbol], control_status: enum[applied, absent, delegated, unknown], control_param: optional[string]}]"
  tenant_value_source: "enum[current_identity, param, constant, unknown, none]"

incremental:
  global_sensitive:
    - "**/mybatis-config.xml"
    - "**/*TenantInterceptor*.java"
    - "**/*MybatisPlusConfig*.java"
    - "**/application*.yml"

cost_defaults:
  recon: {p50: 60, p90: 120}
  analyze: {p50: 120, p90: 250}
  followup: {p50: 60, p90: 120}
  summarize: {p50: 80, p90: 150}
  challenge: {p50: 90, p90: 170}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.filters` 与 `q.deps` 定位当前用户身份获取类（如 `TenantContext`、`SecurityContextHolder`、`MemberContext`），生成 `tenant.identity_source` 约定候选。
2. 在 DDL 或 Mapper XML 中定位租户列（如 `tenant_id`、`org_id`），生成 `tenant.column` 约定候选。
3. **按需挂载 `references/`**：
   - 若 `q.deps` 包含 `mybatis-plus`，挂载 `references/mybatis-plus-tenant.md`（重点检查 `TenantLineInnerInterceptor` 的 `ignoreTable` 列表）。

## 必答步骤与取证指南 (Analyze)
- **`resolve_sink`**：从入口方法往下追到 MyBatis Mapper 接口及对应的 XML `<select>`（注意展开 `<include refid="..."/>`）。若路径断在未随附实现的接口处，必须登记 `Gap`。
- **`tenant_in_query`**：核对 `WHERE` 子句中是否有 `tenant_id = #{...}`，并反向追踪该参数在入口处是否取自登录上下文（如 `member.tenantId()`）。**警惕**：如果入口接收了 `MemberContext` 却只把业务主键 `cardCode` 传给 Mapper，属于典型的丢参越权。
- **`global_filter`**：用 `q.filters` 检查是否存在租户插件；若不存在且约定已确认无底层行级策略，引用 `Convention` 或 `ToolCall` 完成步骤。
- **`caller_restriction`**：检查入口上的鉴权注解、切面或前置归属校验（如 `assertOwnedByTenant(cardCode)`）；找不到时引用 `q.filters` 穷尽查询记录作为消极证据。

## 方法摘要提取指南 (Summarize)
- 对被多个入口调用的热点 Service 或 Mapper 方法：
  - 若方法内部已经从登录上下文取出 `tenantId` 并传入查询，标为 `control_status: applied`；
  - 若方法要求调用方通过参数传入 `tenantId`，标为 `control_status: delegated` 并注明参数名；
  - 若方法只接收业务 ID 且直接查询无租户条件的 SQL，标为 `control_status: absent`。

## 对抗反驳指南 (Challenge)
你只看假设与证据，专门寻找以下三类反证来推翻越权假设：
1. 检查 XML 语句是否通过 `<include>` 隐式引入了 `tenant_id` 条件；
2. 用 `q.filters` 和 `decompile.find("Tenant")` 检查依赖 JAR 中是否存在统一改写 SQL 的 MyBatis `Interceptor`；
3. 检查业务主键本身是否在入口前置校验中已与当前租户做过归属绑定。

## 动态验证方案 (Verify)
- 在已授权测试环境准备两个租户账号 A/B：以 A 身份请求 B 租户的数据标识作为实验组，以 A 请求自身数据作为对照组。
- 用 Arthas `watch <Mapper>#<method> '{params, returnObj}'` 观察实际下发的 SQL 参数是否缺少租户值。
