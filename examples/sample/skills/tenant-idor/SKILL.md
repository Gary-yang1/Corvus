---
id: tenant-idor
version: 1.2.0
title: 租户隔离 / 水平越权读取
severity_default: high
unit_mode: entry
graph_columns:
  - {title: "入口方法", sub: "Controller / Query"}
  - {title: "Mapper / 接口", sub: "MyBatis / SPI"}
  - {title: "SQL / 实现", sub: "XML / 外部组件"}
  - {title: "数据表", sub: "共享数据存储"}
requires_conventions: [C-1, C-2, C-3]
optional_conventions: [C-4, C-5]
prefilter:
  mode: forward_reachability
  sink: mybatis_statement
  closure_depth: 12
required_steps:
  - {id: resolve_sink, title: "定位数据读取", accepts: [code, summary]}
  - {id: tenant_in_query, title: "查询中的租户条件", accepts: [code, summary, convention]}
  - {id: global_filter, title: "全局过滤控制", accepts: [code, config, convention, negative_index_proof]}
  - {id: caller_restriction, title: "调用方限制", accepts: [code, convention, negative_index_proof]}
---

## 侦察与技术栈挂载 (Recon)
1. 识别当前租户上下文来源（如 `MemberContext.tenantId`），登记约定 `C-1..C-5`。
2. 扫描 `pom.xml` 与 MyBatis 拦截器：若未引入 `TenantLineInnerInterceptor`，挂载本地 SQL 边界规则。

## 必答步骤与取证指南 (Analyze)
- `resolve_sink`：从入口向下追踪到 Mapper 接口与 XML 语句；停在外部接口时登记 `Gap`。
- `tenant_in_query`：核对 `WHERE` 子句是否包含 `tenant_id = #{tenantId}` 且值来自登录上下文。

## 方法摘要提取指南 (Summarize)
- 对被多个查询入口共用的热点 Mapper 方法（如 `CardMapper#previewTitle`），自底向上生成 `control_status`（`applied` / `absent` / `delegated`）。

## 对抗反驳指南 (Challenge)
- 使用异构模型（`codex-high`）独立检索 XML `<include>` 片段与全局 `Interceptor`，验证是否存在隐式租户过滤。
