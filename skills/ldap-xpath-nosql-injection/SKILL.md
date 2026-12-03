---
id: ldap-xpath-nosql-injection
version: 1.0.0
title: LDAP / XPath / NoSQL / Redis Lua 注入
severity_default: high
tier: high
tags: [injection]
unit_mode: sink

graph_columns:
  - {title: "触发入口 (Source)", sub: "Controller / Auth / Search"}
  - {title: "查询 / 脚本构造", sub: "Service / FilterBuilder"}
  - {title: "转义与参数化边界", sub: "LdapEncoder / Variable / KEYS"}
  - {title: "查询执行汇聚点 (Sink)", sub: "DirContext / XPath / Mongo / Redis"}

requires_conventions: []
optional_conventions: [ldap.dn_escaping]

prefilter:
  mode: backward_slicing
  sink_patterns:
    - "javax.naming.directory.DirContext#search"
    - "javax.naming.directory.InitialDirContext#search"
    - "org.springframework.ldap.core.LdapTemplate#search"
    - "org.springframework.ldap.core.LdapTemplate#authenticate"
    - "javax.xml.xpath.XPath#evaluate"
    - "javax.xml.xpath.XPath#compile"
    - "org.bson.Document#parse"
    - "com.mongodb.BasicDBObject#parse"
    - "org.springframework.data.mongodb.core.query.BasicQuery#<init>"
    - "org.springframework.data.redis.core.RedisTemplate#execute"
    - "org.springframework.data.redis.core.StringRedisTemplate#execute"
    - "redis.clients.jedis.Jedis#eval"
    - "redis.clients.jedis.Jedis#evalsha"
  exclude_when: all_sink_args_compile_time_constants
  slice_depth: 12

required_steps:
  - id: locate_query_sink
    title: 定位 LDAP / XPath / NoSQL / Lua 执行点
    ask: 使用了哪类非 SQL 查询或脚本执行 API？过滤条件、XPath 表达式、BSON/JSON 字符串或 Lua 脚本是如何构造的？
    accepts: [code, summary]
  - id: trace_input_source
    title: 回溯外部可控输入源
    ask: 拼入 LDAP Filter/DN、XPath 表达式、Mongo JSON 查询或 Redis Lua 脚本文本的变量是否受外部请求控制？
    accepts: [code, summary]
  - id: check_escaping_or_parameterization
    title: 核查专用转义与参数化机制
    ask: LDAP 是否使用 `SearchControls` 参数化占位 `{0}` 或 `LdapEncoder.filterEncode`/`nameEncode`？XPath 是否使用 `XPathVariableResolver`？MongoDB 是否使用强类型 `Criteria`/Document 对象而非字符串拼接 `Document.parse`？Redis Lua 是否把脚本固定为常量并通过 `KEYS`/`ARGV` 传参？
    accepts: [code, summary, convention]
  - id: assess_impact_and_exposure
    title: 评估利用影响与入口暴露面
    ask: 注入可导致 LDAP 登录认证绕过/目录信息泄露、XPath 敏感 XML 数据提取、MongoDB 认证绕过/`$where` 注入，还是 Redis 任意键读写与 Lua 沙箱滥用？
    accepts: [code, config, convention]

confirm_when: 外部可控字符串未经专用转义或参数化，直接拼接进入 LDAP Filter/DN（如 `"(uid=" + user + ")"`）、XPath 表达式（`xpath.evaluate("//user[name='" + u + "']")`）、MongoDB `Document.parse`/`BasicQuery` JSON 串，或直接拼入 Redis Lua 脚本源码（而非通过 `KEYS`/`ARGV` 传递）
dismiss_when: 查询模板或 Lua 脚本文本为编译期常量，且全部外部输入均通过参数化机制（LDAP `filterArgs`、`LdapQueryBuilder#where(...).is(...)`、`XPathVariableResolver`、MongoDB `Criteria` 对象、Redis `KEYS`/`ARGV`）或严格的专用编码器/白名单正则传递

summary_schema:
  taint_flows: "list[{from: string, to: string, transform: enum[raw_concat, parameterized, ldap_encoded, criteria_object, lua_argv_only, constant], sanitized: bool}]"
  query_family: "enum[ldap, xpath, mongodb, redis_lua, unknown]"

incremental:
  global_sensitive:
    - "**/*Ldap*.java"
    - "**/*XPath*.java"
    - "**/*Mongo*.java"
    - "**/*Redis*Lua*.java"

cost_defaults:
  recon: {p50: 35, p90: 70}
  analyze: {p50: 95, p90: 190}
  followup: {p50: 45, p90: 90}
  summarize: {p50: 55, p90: 110}
  challenge: {p50: 75, p90: 150}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.sinks("ldap_injection")`、`q.sinks("xpath_injection")` 和 `q.sinks("nosql_injection")` 扫描全库 LDAP、XPath、MongoDB 动态 JSON 查询与 Redis Lua `execute`/`eval` 调用点。
2. 特别注意 `RedisTemplate#execute(RedisScript, List keys, Object... args)`：若 `RedisScript` 是写死的常量（或静态 `.lua` 文件），用户输入仅作为 `keys`/`args` 传入，属于安全写法；仅当**脚本文本本身**动态拼接了用户输入时才构成 Lua 注入！

## 必答步骤与取证指南 (Analyze)
- **`locate_query_sink`**：明确具体 API 及构造方式：
  - **LDAP**：`DirContext#search(baseDn, filter, ...)` 或 `LdapTemplate#search`/`authenticate` 中，DN 拼接（需转义 `, + " \ < > ; =`）与 Filter 拼接（需转义 `* ( ) \ NUL`）规则不同，均需分别检查；
  - **XPath**：`xpath.evaluate(expr, doc)` / `xpath.compile(expr)` 若直接拼接用户输入到引号内，攻击者可用 `' or '1'='1` 绕过认证或遍历整个 XML 文档；
  - **MongoDB**：`Document.parse("{user: '" + u + "'}")`、`BasicQuery` 拼接 JSON 或直接把前端任意 JSON Map 交给 `$where` / 操作符（如 `$ne`/`$gt`/`$regex`）会导致认证绕过或数据泄露；
  - **Redis Lua**：`new DefaultRedisScript<>("return redis.call('get', '" + key + "')")` 或 `jedis.eval("..." + input)` 把外部输入拼入 Lua 代码体，构成任意 Redis 命令执行。
- **`trace_input_source`**：向上追溯可控参数来源（登录用户名、搜索关键字、JSON 查询条件、缓存键等）。
- **`check_escaping_or_parameterization`**：
  - 核查是否使用了框架原生安全接口：`DirContext#search(name, filterExpr, Object[] filterArgs, cons)`、`Spring LdapQueryBuilder` / `EqualsFilter`、`XPathVariableResolver`、MongoDB `Criteria.where("user").is(val)`、静态 `DefaultRedisScript` + `KEYS`/`ARGV`。
- **`assess_impact_and_exposure`**：说明缺陷位于登录鉴权路径还是普通业务查询路径，给出准确严重级别。

## 方法摘要提取指南 (Summarize)
- 对公共目录查询、XML 检索或 Redis 脚本执行封装方法：
  - 在摘要中明确记录模板/脚本是否为常量以及外部输入是否仅通过参数绑定传递。

## 对抗反驳指南 (Challenge)
1. 核查 `RedisTemplate#execute` 传入的是否是 `RedisCallback`/`SessionCallback`（普通连接操作而非 Lua 脚本）或静态常量 `RedisScript`（输入仅进入 `keys`/`args` 参数），若是则必须排除！
2. 核查 LDAP 是否使用 `DirContext#search(dn, "(uid={0})", new Object[]{user}, sc)` 或 `Spring LdapEncoder.filterEncode(user)` / `EqualsFilter`（自动完成 RFC 4515 转义）。
3. 核查输入是否已转为纯数字、UUID 或严格字母数字白名单（`^[a-zA-Z0-9._-]+$`）。

## 动态验证方案 (Verify)
- LDAP 使用无害过滤符探针（如 `*)(uid=*))(|(uid=*`）对比正常用户名响应；XPath 使用 `' or '1'='1` vs `' and '1'='2`；Mongo/Lua 使用只读差异探针，严禁执行 `FLUSHALL` 或破坏性修改。
