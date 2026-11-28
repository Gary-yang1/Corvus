# MyBatis-Plus 多租户插件（TenantLineInnerInterceptor）审计参考

- **生效前提**：`MybatisPlusInterceptor` 中注册了 `TenantLineInnerInterceptor`，并通过 `TenantLineHandler#getTenantId()` 从登录上下文取租户值。只在依赖中引入 `mybatis-plus` 而未注册拦截器，等于没有全局租户控制。
- **豁免表陷阱**：`TenantLineHandler#ignoreTable(String tableName)` 返回 `true` 的表不会追加租户条件。必须逐一核对被审 SQL 涉及的表是否落在忽略列表（常见为字典表，但也常被误加业务表）。
- **注解豁免**：Mapper 方法或接口上的 `@InterceptorIgnore(tenantLine = "true")` 会关闭该语句的租户改写，视同局部控制缺失。
- **手写 SQL 覆盖范围**：插件基于 JSqlParser 改写，XML 与注解 SQL 都会被改写；但 `${}` 拼接的整段 SQL、存储过程调用和解析失败的复杂语句可能被跳过，需结合日志或 Arthas 核实。
- **租户值来源**：`getTenantId()` 若读取请求头或请求参数（而非服务端会话/令牌中的身份），攻击者可直接伪造租户值，应判为控制无效。
- **有效防护判定**：拦截器已注册 + 被审表不在 `ignoreTable` + 语句无 `@InterceptorIgnore` + 租户值来自服务端身份，四者同时成立时可作为 `global_filter` 步骤的反驳证据。
