---
id: sql-injection
version: 1.0.0
title: SQL 注入 (MyBatis / JDBC / JPA / MyBatis-Plus)
severity_default: critical
tier: critical
tags: [injection, fast]
unit_mode: sink

graph_columns:
  - {title: "触发入口 (Source)", sub: "Controller / RPC / MQ"}
  - {title: "业务拼接与校验", sub: "Service / Validator"}
  - {title: "DAO / Wrapper 构造", sub: "Mapper / QueryWrapper"}
  - {title: "SQL 执行汇聚点 (Sink)", sub: "MyBatis ${} / JDBC / JPA"}

requires_conventions: []
optional_conventions: [sql.sort_whitelist, sql.dialect]

prefilter:
  mode: backward_slicing
  sink_patterns:
    - "sqli_dynamic_concat"
    - "java.sql.Statement#execute"
    - "java.sql.Statement#executeQuery"
    - "java.sql.Statement#executeUpdate"
    - "java.sql.Statement#executeLargeUpdate"
    - "java.sql.Statement#addBatch"
    - "java.sql.Connection#prepareStatement"
    - "java.sql.Connection#prepareCall"
    - "org.springframework.jdbc.core.JdbcTemplate#query"
    - "org.springframework.jdbc.core.JdbcTemplate#queryForObject"
    - "org.springframework.jdbc.core.JdbcTemplate#queryForList"
    - "org.springframework.jdbc.core.JdbcTemplate#queryForMap"
    - "org.springframework.jdbc.core.JdbcTemplate#execute"
    - "org.springframework.jdbc.core.JdbcTemplate#update"
    - "org.springframework.jdbc.core.JdbcTemplate#batchUpdate"
    - "org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate#query"
    - "org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate#queryForObject"
    - "org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate#queryForList"
    - "org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate#execute"
    - "org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate#update"
    - "javax.persistence.EntityManager#createNativeQuery"
    - "javax.persistence.EntityManager#createQuery"
    - "jakarta.persistence.EntityManager#createNativeQuery"
    - "jakarta.persistence.EntityManager#createQuery"
    - "org.hibernate.Session#createSQLQuery"
    - "org.hibernate.Session#createNativeQuery"
    - "org.hibernate.Session#createQuery"
    - "com.baomidou.mybatisplus.core.conditions.query.QueryWrapper#apply"
    - "com.baomidou.mybatisplus.core.conditions.query.QueryWrapper#last"
    - "com.baomidou.mybatisplus.core.conditions.query.QueryWrapper#inSql"
    - "com.baomidou.mybatisplus.core.conditions.query.QueryWrapper#notInSql"
    - "com.baomidou.mybatisplus.core.conditions.query.QueryWrapper#exists"
    - "com.baomidou.mybatisplus.core.conditions.query.QueryWrapper#notExists"
    - "com.baomidou.mybatisplus.core.conditions.query.QueryWrapper#having"
    - "com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper#apply"
    - "com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper#last"
    - "com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper#inSql"
    - "com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper#notInSql"
    - "com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper#exists"
    - "com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper#notExists"
    - "com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper#having"
    - "com.baomidou.mybatisplus.core.conditions.update.UpdateWrapper#apply"
    - "com.baomidou.mybatisplus.core.conditions.update.UpdateWrapper#last"
    - "com.baomidou.mybatisplus.core.conditions.update.UpdateWrapper#setSql"
  exclude_when: all_sink_args_compile_time_constants
  slice_depth: 12

required_steps:
  - id: locate_sql_sink
    title: 定位动态 SQL 构造点
    ask: 最终 SQL 是如何构造和执行的？是否使用了 MyBatis `${}`、字符串拼接进入 Statement/JdbcTemplate/JPA，或 MyBatis-Plus `apply`/`last`/`inSql` 拼接？
    accepts: [code, summary]
  - id: trace_taint_source
    title: 回溯可控输入来源
    ask: 进入动态 SQL 片段的参数能否向上回溯到 HTTP 参数、路径变量、请求体、Header、MQ 或不可信存储？
    accepts: [code, summary]
  - id: check_parameterization_or_whitelist
    title: 核查参数化与白名单约束
    ask: 动态片段是否全部通过 `?`/`#{}`/`{0}` 绑定参数传递，或经过严格的列名/表名枚举映射、固定白名单集合、数值/UUID 强类型校验？
    accepts: [code, summary, convention]
  - id: caller_exposure
    title: 入口暴露面与鉴权级别
    ask: 触发该 SQL 汇聚点的入口是未认证公开接口、普通登录用户接口还是受限的内部管理接口？
    accepts: [code, config, convention]

confirm_when: 外部可控输入未经严格白名单/枚举映射或数值强类型转换，直接拼接进入 SQL 语句（含 MyBatis `${}`、JDBC/JdbcTemplate/JPA 字符串拼接、`ORDER BY`/`GROUP BY`/`LIKE`/`IN` 动态子句、MyBatis-Plus `apply`/`last`/`inSql`）
dismiss_when: SQL 字符串本身为编译期常量且所有外部输入均通过预编译占位符（`?`、`#{}`、`:param`、MyBatis-Plus `{0}` 参数数组）绑定，或动态标识符经过严格的枚举/固定白名单映射、或强类型为基本数值/UUID

summary_schema:
  taint_flows: "list[{from: string, to: string, transform: enum[raw_concat, mybatis_dollar, parameterized_bind, whitelist_mapped, numeric_cast, constant], sanitized: bool}]"
  sql_construction: "enum[parameterized, dynamic_concat, wrapper_raw_sql, unknown]"

incremental:
  global_sensitive:
    - "**/*Mapper.xml"
    - "**/*SqlUtils*.java"
    - "**/*OrderBy*.java"

cost_defaults:
  recon: {p50: 40, p90: 80}
  analyze: {p50: 100, p90: 200}
  followup: {p50: 50, p90: 100}
  summarize: {p50: 60, p90: 120}
  challenge: {p50: 80, p90: 160}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.sinks("sqli_dynamic_concat")` 和 `q.sinks("sql_injection")` 扫描全库 MyBatis `${}`、JDBC `Statement`/`Connection#prepareStatement`、`JdbcTemplate`、JPA `createNativeQuery`/`createQuery` 与 MyBatis-Plus 原始 SQL 片段调用点。
2. 用 `q.deps` 识别数据访问技术栈（`mybatis`、`mybatis-plus`、`spring-boot-starter-jdbc`、`hibernate`、`pagehelper`），并检查是否存在统一的排序字段白名单工具类或 SQL 关键词拦截器。
3. **按需挂载 `references/`**：
   - 发现 MyBatis XML / `@Select` `${}` 或 MyBatis-Plus `QueryWrapper` → 挂载 `references/mybatis-sqli.md`。

## 必答步骤与取证指南 (Analyze)
- **`locate_sql_sink`**：
  - 对 MyBatis XML/注解，必须用 `q.mapper` 和 `fs.read_lines` 精确引用 `${...}` 所在行；特别注意 `<sql id="...">` 片段经 `<include>` 展开后的 `${}`。
  - 对 `JdbcTemplate.query(sql, args...)` / `Connection.prepareStatement(sql)` / `EntityManager.createNativeQuery(sql)`，关键是检查 **SQL 模板参数本身**是否由字符串拼接（`+`、`StringBuilder`、`String.format`）构造；若 SQL 模板是常量字符串且用户输入仅作为 `?` 或 `:name` 的绑定值，属于安全参数化，应直接排除。
  - 对 MyBatis-Plus `apply(sql, params...)` / `last(sql)` / `inSql(col, sql)`，区分安全写法 `apply("date_format(create_time,'%Y-%m-%d') = {0}", date)` 与危险拼接 `apply("name = '" + name + "'")` / `last("ORDER BY " + sort)`。
- **`trace_taint_source`**：从 Mapper 方法或 DAO 调用点通过 `q.callers` 向上追踪到具体 Controller / Servlet / RPC 入口，确认可控字段（如 `sortField`、`orderDir`、`tableName`、`keyword`、DTO 属性）一路传入的路径。
- **`check_parameterization_or_whitelist`**：
  - 列名/排序字段（`ORDER BY ${sort}`）无法用 `#{}` 绑定，**唯一安全方式是枚举或 `Map`/`Set` 固定白名单映射**；仅用黑名单替换 `'` / `--` / `union` / `select`（或依赖正则过滤不严，如 `find()` 允许换行）一律视为**无效净化**。
  - `LIKE '%${kw}%'` 与 `IN (${ids})` 均存在注入风险，需核查是否已改用 `CONCAT('%', #{kw}, '%')` / `<foreach>` 或做了逐项整数转换。
- **`caller_exposure`**：说明入口路由及鉴权要求；若源码本身无全局 WAF 或外部网关证据，无需登记阻断性 `Gap`，在结论中注明即可。

## 方法摘要提取指南 (Summarize)
- 对公共 DAO / Helper / 排序构造工具（如 `SortUtils#buildOrderBy(String field, String dir)`、`BaseDao#queryRaw(String sql)`）：
  - 若存在固定白名单映射（如 `ALLOWED_COLUMNS.getOrDefault(field, "id")`），记录 `transform: "whitelist_mapped", sanitized: true`；
  - 若直接返回拼接字符串或仅做弱黑名单过滤，记录 `transform: "raw_concat", sanitized: false`。

## 对抗反驳指南 (Challenge)
1. 核查 `JdbcTemplate#query(sql, args)` / `NamedParameterJdbcTemplate` 中 SQL 字符串是否其实为硬编码常量（仅后半部分绑定参数是动态的，导致预筛未常量剪枝但实际完全参数化）。
2. 核查传入 `${}` 或 `apply()`/`last()` 的字段是否在 DTO 反序列化、Controller 参数或 Service 层已被强制转换为 `Long`/`Integer`/`BigDecimal`/`Enum`/`UUID`，或被 `ALLOWED_FIELDS.contains(...)` / `Map.get(...)` 严格收敛。
3. 核查 MyBatis `<if>` / `<choose>` 分支中 `${}` 的值是否仅来自后端写死的常量分支而非用户入参。

## 动态验证方案 (Verify)
- 数值/条件位使用布尔差异探针（如 `1 AND 1=1` vs `1 AND 1=2`），`ORDER BY` 位使用合法列名与非法表达式（如 `id` vs `IF(1=1,id,name)`）对比返回排序差异，禁止执行写库/删表或重型延时载荷。
