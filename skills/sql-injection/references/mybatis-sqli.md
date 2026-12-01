# MyBatis 与 MyBatis-Plus SQL 注入速查手册

## 1. MyBatis `${}` vs `#{}`

| 写法 | 底层机制 | 安全性 | 典型场景 |
|---|---|---|---|
| `WHERE id = #{id}` | `PreparedStatement` 占位符 `?` | 安全 | 值比较（等值、范围、INSERT/UPDATE 值） |
| `WHERE name LIKE CONCAT('%', #{kw}, '%')` | 预编译绑定参数 | 安全 | 模糊查询 |
| `WHERE id IN <foreach ...>#{item}</foreach>` | 动态生成 `?, ?, ?` | 安全 | 集合查询 |
| `WHERE name LIKE '%${kw}%'` | 原样字符串拼接 | **高危注入** | 开发者误以为 `#{}` 不能加 `%` |
| `ORDER BY ${sortField} ${sortOrder}` | 原样字符串拼接 | **高危注入** | 动态排序；必须用枚举/`Map` 白名单映射，不能仅校验正则子串 |
| `FROM ${tableName}` | 原样字符串拼接 | **高危注入** | 分表/多租户表名；必须严格白名单校验 |
| `IN (${ids})` | 原样字符串拼接 | **高危注入** | 逗号分隔 ID；需拆分校验为数字集合或改用 `<foreach>` |

## 2. MyBatis-Plus Wrapper 常见注入陷阱

1. **`apply(String applySql, Object... values)`**：
   - 安全：`wrapper.apply("date_format(create_time, '%Y-%m-%d') = {0}", date)`（使用 `{0}` 参数占位符）
   - **危险**：`wrapper.apply("name = '" + name + "'")`（未用 `{0}` 直接拼接）
2. **`last(String lastSql)`**：直接拼到 SQL 末尾，无参数化保护。`wrapper.last("LIMIT " + limit)` 或 `wrapper.last("ORDER BY " + sort)` 若入参可控即存在注入。
3. **`inSql` / `notInSql` / `exists` / `notExists` / `having` / `setSql`**：第二个参数（或 SQL 字符串）原样拼接进 SQL，任何可控字符串直连均构成 SQL 注入。
4. **`orderBy(boolean, boolean, String... columns)`**：列名参数直接进入 `ORDER BY`，若直接透传前端 `orderBy` 字段而非 `LambdaQueryWrapper` 方法引用，同样存在注入风险。

## 3. 常见无效防护（不可据此排除）
- 只替换单引号 `replace("'", "")`：在数值型注入、`ORDER BY`、反斜杠转义、宽字节或无引号子查询场景下仍可直接绕过。
- 仅拦截 `union` / `select`（大小写、内联注释 `/*!SELECT*/`、报错/盲注函数绕过）。
- `SqlInjectionUtils.check()` 或自研正则拦截器仅用 `Matcher.find()` 未锚定整串或漏过滤空白/换行/括号。
