---
id: xss-open-redirect
version: 1.0.0
title: 跨站脚本 (XSS) / 开放重定向 / CRLF 响应头注入
severity_default: medium
tier: medium
tags: []
unit_mode: sink

graph_columns:
  - {title: "触发入口 (Source)", sub: "Controller / Servlet"}
  - {title: "数据处理与编码", sub: "Service / Encoder"}
  - {title: "内容类型与白名单", sub: "Content-Type / Host Check"}
  - {title: "HTTP 响应汇聚点 (Sink)", sub: "getWriter / sendRedirect / Header"}

requires_conventions: []
optional_conventions: [web.allowed_redirect_hosts]

prefilter:
  mode: backward_slicing
  sink_patterns:
    - "javax.servlet.http.HttpServletResponse#sendRedirect"
    - "jakarta.servlet.http.HttpServletResponse#sendRedirect"
    - "javax.servlet.http.HttpServletResponse#addHeader"
    - "jakarta.servlet.http.HttpServletResponse#addHeader"
    - "javax.servlet.http.HttpServletResponse#setHeader"
    - "jakarta.servlet.http.HttpServletResponse#setHeader"
    - "javax.servlet.http.HttpServletResponse#getWriter"
    - "jakarta.servlet.http.HttpServletResponse#getWriter"
    - "org.springframework.web.servlet.view.RedirectView#<init>"
    - "org.springframework.http.HttpHeaders#setLocation"
  slice_depth: 10

required_steps:
  - id: locate_response_sink
    title: 定位响应输出 / 重定向 / 响应头写入点
    ask: 响应是通过 `getWriter().write/print` 直接输出内容、通过 `sendRedirect`/`RedirectView`/`setLocation` 重定向，还是通过 `addHeader`/`setHeader` 设置响应头？
    accepts: [code, summary]
  - id: trace_untrusted_input
    title: 回溯可控输入源
    ask: 写入响应体、跳转 URL 或响应头值的数据是否来自外部请求参数（如 `redirect`/`next`/`callback`/`msg`）、路径或可控 Header？
    accepts: [code, summary]
  - id: check_encoding_or_host_validation
    title: 核查输出编码、Content-Type 与域名白名单
    ask: 响应输出是否强制设为 `application/json`/`text/plain` 或做 HTML 上下文转义？重定向是否严格校验仅允许站内相对路径（且禁止 `//evil.com`、`\evil.com`、`javascript:`）或固定域名白名单？响应头是否过滤 `\r`/`\n`？
    accepts: [code, summary, config]
  - id: assess_browser_impact
    title: 评估客户端利用条件与影响
    ask: 该缺陷导致同源反射型 XSS（可窃取非 HttpOnly Cookie/执行敏感接口）、钓鱼开放重定向还是响应拆分/头注入？
    accepts: [code, config, convention]

confirm_when: 外部可控输入未经 HTML 编码直接写入 `text/html`（或默认未设安全 Content-Type）响应流导致 XSS；或未校验域名白名单/相对路径直接进入 `sendRedirect`/`RedirectView`/`Location` 导致开放重定向（含 `//evil.com` 或 `javascript:` 绕过）；或未过滤 `\r`/`\n` 拼入自定义响应头导致 CRLF 注入
dismiss_when: 响应体强制输出 `application/json` 且经 JSON 序列化器编码、或已使用 `HtmlUtils.htmlEscape`/OWASP Java Encoder 转义；重定向仅允许以单斜杠 `/` 开头且第二字符非 `/`、非 `\` 的相对路径或严格匹配允许域名白名单；写入值全为服务端常量

summary_schema:
  taint_flows: "list[{from: string, to: string, transform: enum[raw_html_write, raw_redirect, raw_header, html_escaped, json_serialized, relative_or_whitelisted_url, constant], sanitized: bool}]"
  vuln_subtype: "enum[xss, open_redirect, crlf_header_injection, safe]"

incremental:
  global_sensitive:
    - "**/*Redirect*.java"
    - "**/*Xss*Filter*.java"
    - "**/*WebMvc*.java"

cost_defaults:
  recon: {p50: 35, p90: 70}
  analyze: {p50: 85, p90: 170}
  followup: {p50: 45, p90: 90}
  summarize: {p50: 55, p90: 110}
  challenge: {p50: 70, p90: 140}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.sinks("redirect_header")` 和 `q.sinks("xss_output")` 扫描全库 `HttpServletResponse#sendRedirect`/`addHeader`/`setHeader`/`getWriter`、`RedirectView` 和 `HttpHeaders#setLocation`。
2. 用 `fs.grep` 辅助排查 Spring MVC 中的 `"redirect:" +` 视图拼接、JSP `<%=` 未转义输出及 Thymeleaf `th:utext`。
3. 检查项目是否存在全局 XSS 过滤 `Filter` 或统一重定向 URL 校验工具类。

## 必答步骤与取证指南 (Analyze)
- **`locate_response_sink`**：
  - 对 `response.getWriter()`：查看紧随其后的 `.write(...)` / `.print(...)` / `.println(...)` 写入的内容以及 `response.setContentType(...)`（注意 JSONP `callback + "(" + json + ")"` 即使 Content-Type 为 `application/javascript` 也可能存在反射 XSS！）；
  - 对 `sendRedirect(url)` / `RedirectView(url)` / `setLocation(uri)`：查看目标 URL 的构造方式；
  - 对 `addHeader` / `setHeader`：重点检查 `Content-Disposition`、`Location`、`Set-Cookie` 等头值中是否拼入了未过滤 CR/LF 或引号的用户输入。
- **`trace_untrusted_input`**：确认重定向参数（常见 `redirectUrl`、`returnUrl`、`next`、`target`、`back`）、错误信息或下载文件名是否来自 HTTP 请求。
- **`check_encoding_or_host_validation`**：重点核查 4 类常见绕过：
  1. **开放重定向只检查 `startsWith("/")`**：`//evil.com`、`/\evil.com` 均以 `/` 开头但浏览器会跳转至外部站点！
  2. **开放重定向只检查 `contains("example.com")` 或 `endsWith("example.com")`**：可被 `https://example.com.evil.com` 或 `https://evil.com/?a=example.com` 绕过；
  3. **协议未限制为 `http`/`https`**：允许 `javascript:alert(1)` 进入前端跳转或 `Location`；
  4. **XSS 仅做 JSON 输出却忘了 `Content-Type`**：`Servlet` 直接 `getWriter().write(str)` 默认可能是 `text/html` 或被浏览器 MIME 嗅探（无 `X-Content-Type-Options: nosniff`）。
- **`assess_browser_impact`**：区分严重程度（同源反射型 XSS 尤其在含认证会话域下通常为 `medium`~`high`；开放重定向在 OAuth `redirect_uri` 场景可升级为 Token 窃取 `high`，普通页面跳转通常为 `medium`）。

## 方法摘要提取指南 (Summarize)
- 对公共重定向校验或响应输出封装方法（如 `ResponseUtil#writeJson`、`UrlGuard#isSafeRedirect`）：
  - 摘要中记录 `Content-Type` 设置、是否做 HTML/JSON 编码、以及重定向 URL 是否校验了协议 + 精确 Host 白名单或单斜杠相对路径。

## 对抗反驳指南 (Challenge)
1. 核查 `response.getWriter().write(...)` 是否仅输出 `objectMapper.writeValueAsString(obj)` 且前面显式设置了 `response.setContentType("application/json;charset=UTF-8")`（纯 JSON API 响应不是反射型 XSS，除非存在 JSONP 或 `text/html` 误配）。
2. 核查 `sendRedirect` / `addHeader` 的入参是否完全为服务端常量或从固定路由枚举映射。
3. 核查重定向校验是否解析 `URI.create(url)` 后严格校验 `uri.getHost() == null && url.startsWith("/") && !url.startsWith("//") && !url.startsWith("/\\")` 或精确匹配白名单 Host。

## 动态验证方案 (Verify)
- 使用无害标记探针（如 `corvus-xss-probe` 观察是否原样出现在 `text/html` 响应中，或 `https://example.invalid` / `//example.invalid` 观察 `302 Location` 头）验证，严禁注入真实恶意脚本。
