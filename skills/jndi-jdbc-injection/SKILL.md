---
id: jndi-jdbc-injection
version: 1.0.0
title: JNDI 注入与恶意 JDBC URL 注入 (RCE / 任意文件读取)
severity_default: critical
tier: critical
tags: [rce, injection, fast]
unit_mode: sink

graph_columns:
  - {title: "触发入口 (Source)", sub: "Controller / DataSource Mgmt"}
  - {title: "连接串 / 名称构造", sub: "Service / ConfigBuilder"}
  - {title: "协议与参数白名单", sub: "Validator / Driver Check"}
  - {title: "JNDI / JDBC 汇聚点 (Sink)", sub: "InitialContext / DriverManager"}

requires_conventions: []
optional_conventions: [jdbc.allowed_hosts, jndi.allowed_prefixes]

prefilter:
  mode: backward_slicing
  sink_patterns:
    - "javax.naming.InitialContext#lookup"
    - "javax.naming.InitialContext#doLookup"
    - "javax.naming.Context#lookup"
    - "org.springframework.jndi.JndiTemplate#lookup"
    - "com.sun.rowset.JdbcRowSetImpl#setDataSourceName"
    - "java.sql.DriverManager#getConnection"
    - "org.springframework.jdbc.datasource.DriverManagerDataSource#setUrl"
    - "org.springframework.jdbc.datasource.DriverManagerDataSource#<init>"
    - "com.zaxxer.hikari.HikariConfig#setJdbcUrl"
    - "com.alibaba.druid.pool.DruidDataSource#setUrl"
  fallback_patterns:
    - 'jdbc:(?:mysql|mariadb|postgresql|h2|derby|db2|oracle|sqlserver|sqlite|clickhouse):'
    - '\b(?:ldap|ldaps|rmi|iiop|corbaname)://'
    - '\b(?:BasicDataSource|ComboPooledDataSource|SimpleDriverDataSource|HikariDataSource)\b'
  config_patterns: ["**/pom.xml", "**/build.gradle", "**/build.gradle.kts", "**/application*.yml", "**/application*.properties"]
  exclude_when: all_sink_args_compile_time_constants
  slice_depth: 12

required_steps:
  - id: locate_jndi_or_jdbc_sink
    title: 定位 JNDI Lookup 或动态 JDBC 连接点
    ask: 调用了哪个 JNDI `lookup` 或 JDBC `getConnection`/`setUrl` API？连接名/URL 是如何拼接构造的？
    accepts: [code, summary]
  - id: trace_uri_source
    title: 回溯名称或连接参数输入源
    ask: JNDI 名称、完整 JDBC URL，或拼入 JDBC URL 的 host/port/database/extraParams 参数是否受外部输入控制？
    accepts: [code, summary]
  - id: check_protocol_and_param_filter
    title: 核查协议白名单与危险连接参数拦截
    ask: JNDI 名称是否限定固定 `java:comp/env/...` 前缀且禁止 `ldap://`/`rmi://`/`iiop://`？JDBC URL 是否限制驱动类型、禁用自由查询参数，并隔离 Host/DB 名中的 `?`/`&`/`#` 注入？
    accepts: [code, summary, config]
  - id: verify_driver_and_jdk_surface
    title: 核对驱动依赖与利用面
    ask: 项目 `pom.xml` / Classpath 中存在哪些数据库驱动（MySQL Connector/J、H2、PostgreSQL、Derby、DB2）及版本？结合驱动特性评估可触发的 RCE/反序列化/本地文件读取面。
    accepts: [config, code, tool]

confirm_when: 外部可控输入进入 JNDI `lookup()`（允许 `ldap://`/`rmi://`/`iiop://` 外部协议）或进入 JDBC URL 构造（可直接控制驱动协议或通过未过滤的 `?`/`&`/参数透传注入危险 JDBC 属性如 MySQL `autoDeserialize`/`allowLoadLocalInfile`、H2 `INIT=RUNSCRIPT`、PostgreSQL `socketFactory`）
dismiss_when: JNDI 名称或 JDBC URL 完全来自受控本地常量/服务端固定枚举配置，或 JNDI 严格限制为 `java:comp/env/` 本地名称且不含协议前缀，或 JDBC 仅允许受控白名单驱动、严格校验 host/port/db 字符集（禁止 `?`/`&`/`;`/`/`）且不接受用户自定义 JDBC 附加参数

summary_schema:
  taint_flows: "list[{from: string, to: string, transform: enum[raw_jndi_name, full_jdbc_url, jdbc_param_concat, host_db_whitelisted, constant], sanitized: bool}]"
  sink_family: "enum[jndi_lookup, jdbc_connection, unknown]"

incremental:
  global_sensitive:
    - "**/pom.xml"
    - "**/*DataSource*.java"
    - "**/*Jdbc*.java"
    - "**/*Jndi*.java"

cost_defaults:
  recon: {p50: 40, p90: 80}
  analyze: {p50: 110, p90: 220}
  followup: {p50: 50, p90: 100}
  summarize: {p50: 60, p90: 120}
  challenge: {p50: 80, p90: 160}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.sinks("jndi")` 和 `q.sinks("jdbc_url")` 扫描全库 `InitialContext#lookup`、`JndiTemplate#lookup`、`DriverManager#getConnection`、`HikariConfig#setJdbcUrl`、`DruidDataSource#setUrl` 等调用点（常见于 BI/报表/数据集成/多数据源测试连接功能）。
2. 用 `q.deps` 检查依赖中的数据库驱动与版本（`mysql-connector-java`/`mysql-connector-j`、`h2`、`postgresql`、`derby`、`db2jcc`、`sqlite-jdbc`、`commons-collections`/`tomcat-embed-core`）。
3. 发现动态 JDBC URL 构造时挂载 `references/jdbc-rce-drivers.md`。

## 必答步骤与取证指南 (Analyze)
- **`locate_jndi_or_jdbc_sink`**：明确区分 JNDI Lookup（`InitialContext#lookup(name)`）与动态 JDBC 连接（`DriverManager.getConnection(url, ...)` / 动态创建 `DataSource`）。
- **`trace_uri_source`**：重点留意以下隐蔽注入点：
  - 表面上只让用户填 `host` / `port` / `database` / `extraProps`，但代码拼接 `"jdbc:mysql://" + host + ":" + port + "/" + db` 时，如果 `db` 或 `host` 未禁止 `?` 和 `&`，攻击者可直接通过 `db = "test?autoDeserialize=true&queryInterceptors=com.mysql.cj.jdbc.interceptors.ServerStatusDiffInterceptor"` 注入恶意参数！
  - 多数据源“测试连接”接口常常允许直接传入完整 `jdbcUrl` 或 `properties` Map（`DriverManager.getConnection(url, props)` 中 `props` 同样可注入危险驱动属性！）。
- **`check_protocol_and_param_filter`**：
  - JNDI：只有强制前缀为 `java:comp/env/` 且禁止 `:`（防止 `ldap:`/`rmi:`/`dns:`/`iiop:`）才算安全；仅黑名单过滤 `ldap://` 仍可用 `rmi://`、`ldaps://`、`iiop://`、`corbaname:` 绕过。
  - JDBC：仅做参数黑名单（如只拦 `autoDeserialize` 却漏掉 `allowLoadLocalInfile`、`detectCustomCollations`、`ServerStatusDiffInterceptor`、大小写变形或 URL 编码 `%61utoDeserialize`）一律视为**无效防护**！
- **`verify_driver_and_jdk_surface`**：对照 `references/jdbc-rce-drivers.md` 与 `pom.xml`/制品依赖列出具体可利用的驱动；若快照不含生产 JDK 小版本（高版本 JDK 虽禁用远程 codebase，但仍可通过本地 Tomcat `BeanFactory`/反序列化 gadget 利用），将其写入利用前提说明，**不要**登记阻断性 `Gap`。

## 方法摘要提取指南 (Summarize)
- 对动态数据源测试连接/连接串构造器（如 `DataSourceFactory#build(DbConfig cfg)`）：
  - 记录是否校验了驱动白名单、是否允许任意附加属性、以及 `host`/`db` 拼接是否存在参数注入。

## 对抗反驳指南 (Challenge)
1. 核查动态 JDBC 连接是否仅读取服务端本地配置文件（`application.yml`）中写死的只读 URL，外部请求无法控制任何连接片段。
2. 核查 `host`/`port`/`db` 是否全部经过严格字符白名单校验（如 `^[a-zA-Z0-9._-]+$`，port 为 `int`）且驱动层强制覆盖固定安全参数（如 `allowLoadLocalInfile=false&autoDeserialize=false`）且禁止传入任意 `extraParams`。
3. 核查目标依赖中是否确实不存在可触发 RCE 的驱动（注意即使无 RCE 驱动，MySQL `allowLoadLocalInfile=true` 仍可能导致任意本地文件读取，需准确评估危害等级）。

## 动态验证方案 (Verify)
- 使用本地受控监听端（禁止连向未授权外网）验证 JNDI 名称是否触发出站查询，或向测试连接接口传入无害参数探测连接串参数是否被原样解析，严禁执行恶意反序列化或 `RUNSCRIPT` 命令。
