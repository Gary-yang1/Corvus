# Spring Security / Shiro / Filter / JWT 认证绕过速查手册

## 1. Spring Security 常见缺陷
1. **注解失效**：Controller 写了 `@PreAuthorize("hasRole('ADMIN')")`，但配置类漏加 `@EnableGlobalMethodSecurity(prePostEnabled = true)`（Spring Security 5）或 `@EnableMethodSecurity`（Spring Security 6），导致权限注解**静默不生效**！
2. **兜底策略错误**：`authorizeHttpRequests` 末尾写成 `.anyRequest().permitAll()`，漏写规则的新接口默认全部裸奔。
3. **路径匹配不一致**：
   - `antMatchers("/admin/*")` 只匹配单层 `/admin/a`，不匹配 `/admin/a/b`；
   - Spring MVC（老版本 `useTrailingSlashMatch=true` 或 `useSuffixPatternMatch=true`）将 `/admin/users/` 或 `/admin/users.json` 路由到 `/admin/users`，但安全规则仅配了精确路径 `/admin/users`。
4. **误用 `web.ignoring()`**：把 API 路径放入 `WebSecurity#ignoring()` 会彻底跳过全部安全过滤器（包括 CSRF/认证上下文）。

## 2. Apache Shiro 常见路径绕过
- `shiro-core` `< 1.7.1` / `< 1.10.0` 在 Spring Boot 环境下存在多起经典路径解析差异（CVE-2020-1957 `/xxx/..;/admin`、CVE-2020-11989 双重 URL 编码 `%252f`、CVE-2020-13933 `/admin/;page`、CVE-2022-32532 正则跨行绕过）。
- `ShiroFilterFactoryBean` 中规则顺序错误（如 `/** = anon` 写在 `/admin/** = roles[admin]` 前面）会导致后续鉴权规则永不命中。

## 3. 自定义 Filter / HandlerInterceptor 白名单绕过
- **高危写法**：
  - `request.getRequestURI().contains("/public")` → `/admin/delete?a=/public` 或 `/admin/..;/public` 绕过
  - `request.getRequestURI().endsWith(".css")` → `/admin/users;.css` 绕过（Tomcat 会忽略 `;` 后的矩阵参数！）
  - `request.getRequestURI().startsWith("/static")` → `/static/../admin/users` 在部分容器或路径规范化前绕过
- **自定义可信 Header 欺骗**：直接读取 `request.getHeader("X-User-Id")` / `X-Admin` 作为已认证身份而未校验来源签名。

## 4. JWT 常见实现缺陷
- `io.jsonwebtoken` 调用 `Jwts.parser().parse(token)`（解析未签名 JWT）而非 `parseClaimsJws(token)`；
- `auth0/java-jwt` 使用 `JWT.decode(token)` 直接取 Claims 而未经过 `JWTVerifier#verify(token)`；
- 允许 `alg: none` 或将 RSA 公钥当作 HMAC 密钥验签；
- 使用硬编码弱密钥（如 `"secret"`、`"123456"`）导致任意伪造管理员 Token。
