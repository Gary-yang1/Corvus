---
id: ssrf
version: 1.0.0
title: 服务端请求伪造 (SSRF)
severity_default: high
tier: high
tags: [fast]
unit_mode: sink

graph_columns:
  - {title: "触发入口 (Source)", sub: "Controller / Webhook / Import"}
  - {title: "URL 构造与解析", sub: "Service / URI Builder"}
  - {title: "协议与内网拦截", sub: "Whitelist / IP Guard"}
  - {title: "网络请求汇聚点 (Sink)", sub: "URL / HttpClient / RestTemplate"}

requires_conventions: []
optional_conventions: [ssrf.allowed_domains, ssrf.egress_proxy]

prefilter:
  mode: backward_slicing
  sink_patterns:
    - "java.net.URL#openConnection"
    - "java.net.URL#openStream"
    - "java.net.http.HttpClient#send"
    - "java.net.http.HttpClient#sendAsync"
    - "org.apache.http.client.HttpClient#execute"
    - "org.apache.http.impl.client.CloseableHttpClient#execute"
    - "org.apache.hc.client5.http.impl.classic.CloseableHttpClient#execute"
    - "okhttp3.OkHttpClient#newCall"
    - "org.springframework.web.client.RestTemplate#getForObject"
    - "org.springframework.web.client.RestTemplate#getForEntity"
    - "org.springframework.web.client.RestTemplate#postForObject"
    - "org.springframework.web.client.RestTemplate#postForEntity"
    - "org.springframework.web.client.RestTemplate#exchange"
    - "org.springframework.web.client.RestTemplate#execute"
    - "org.springframework.web.reactive.function.client.WebClient#get"
    - "org.springframework.web.reactive.function.client.WebClient#post"
    - "org.springframework.web.reactive.function.client.WebClient#method"
    - "org.jsoup.Jsoup#connect"
    - "cn.hutool.http.HttpUtil#get"
    - "cn.hutool.http.HttpUtil#post"
    - "cn.hutool.http.HttpUtil#createGet"
    - "cn.hutool.http.HttpUtil#createPost"
    - "cn.hutool.http.HttpUtil#downloadBytes"
  exclude_when: all_sink_args_compile_time_constants
  slice_depth: 12

required_steps:
  - id: locate_http_sink
    title: 定位出站网络请求点
    ask: 使用了哪个 HTTP/URL 客户端？目标 URL 的协议、Host、端口和路径中哪些部分是动态的？
    accepts: [code, summary]
  - id: trace_url_source
    title: 回溯 URL 或 Host 输入源
    ask: 动态 URL（或 Host/Path 片段）是否来自外部请求参数、Webhook 配置、头像/导入链接或不可信数据？
    accepts: [code, summary]
  - id: check_ssrf_controls
    title: 核查协议、内网 IP 与重定向防护
    ask: 是否限制协议仅限 http/https、校验解析后的真实 IP 非内网/回环/云元数据网段（169.254.169.254），并禁用或复检 HTTP 30x 自动重定向？
    accepts: [code, summary, config, convention]
  - id: response_exposure
    title: 评估回显能力与暴露面
    ask: 目标服务响应体/状态码是否回显给调用方（全回显 vs 盲打）？入口鉴权级别如何？
    accepts: [code, config, convention]

confirm_when: 外部可控的完整 URL 或 Host/协议进入服务端网络请求 API，缺少严格的域名白名单或缺少“协议限制 + 解析后内网/元数据 IP 校验 + 重定向禁止/复检”完整防护
dismiss_when: 目标域名与协议完全固定为服务端常量/可信配置且仅路径/查询参数动态（且无 `@`/路径穿越改写 Host 风险），或存在严格的域名白名单，或完整校验了解析后 IP 禁止私有/回环/链路本地网段并关闭自动重定向

summary_schema:
  taint_flows: "list[{from: string, to: string, transform: enum[full_url_controlled, host_controlled, path_only, domain_whitelisted, ip_validated_no_redirect, constant], sanitized: bool}]"
  follows_redirects: "enum[enabled, disabled, revalidated, unknown]"

incremental:
  global_sensitive:
    - "**/*HttpClient*.java"
    - "**/*UrlValidator*.java"
    - "**/*Ssrf*.java"

cost_defaults:
  recon: {p50: 40, p90: 80}
  analyze: {p50: 100, p90: 200}
  followup: {p50: 50, p90: 100}
  summarize: {p50: 60, p90: 120}
  challenge: {p50: 80, p90: 160}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.sinks("network")` 扫描全库出站 HTTP/URL 请求调用点（`URL`、`HttpClient`、`OkHttpClient`、`RestTemplate`、`WebClient`、`Jsoup`、`HttpUtil`），并留意 `ImageIO.read(new URL(...))`、PDF/HTML 渲染器等间接出网场景。
2. 检查项目是否存在统一的 SSRF 校验工具类或自定义 `DnsResolver` / `RedirectStrategy`。

## 必答步骤与取证指南 (Analyze)
- **`locate_http_sink`**：明确客户端类型及 URL 构造方式：
  - `new URL(userUrl).openConnection()` / `openStream()` 默认支持 **`file://`、`jar://`、`ftp://`、`netdoc://`**，无协议限制可直接读取本地文件！
  - `RestTemplate`、`OkHttp`、`HttpClient`、`Jsoup`、`HttpUtil` 默认**跟随 HTTP 301/302 重定向**；若只在请求前校验初始 URL 而未关闭重定向，攻击者可用公网域名 302 跳转至 `http://169.254.169.254/latest/meta-data/` 或内网服务绕过。
- **`trace_url_source`**：区分“完整 URL 可控”、“Host/端口可控”与“固定可信域名 + 仅拼接 path/query”。注意如果代码写 `"https://" + userInput + "/api"` 或 `"https://api.example.com" + path`（当 `path` 可以 `@evil.com` 或 `.evil.com` 开头时），Host 仍可能被劫持！
- **`check_ssrf_controls`**：
  - 检查黑名单绕过：仅判断 `startsWith("http://127.")` 或 `contains("localhost")` 可被 `0.0.0.0`、`[::1]`、`2130706433`（十进制 IP）、`0x7f000001`、DNS 解析到 `127.0.0.1` 的域名或 `169.254.169.254` 轻松绕过；
  - 有效 IP 防护必须解析全部 `InetAddress.getAllByName(host)` 并拒绝 `isLoopbackAddress()`、`isSiteLocalAddress()`、`isLinkLocalAddress()`、`isAnyLocalAddress()`、`isMulticastAddress()` 以及 IPv6 映射地址，同时禁用自动重定向或在自定义 `DnsResolver`/`RedirectStrategy` 中复检。
  - 若源码本身无外网出口防火墙/代理证据，**不要**登记阻断性 `Gap`，在结论前提中说明即可。
- **`response_exposure`**：说明接口是否把远端响应体直接返回（可读取云元数据/内网管理页）还是仅返回状态/耗时（盲 SSRF）。

## 方法摘要提取指南 (Summarize)
- 对公共 HTTP 封装方法（如 `HttpHelper#fetch(String url)`、`SsrfGuard#validate(String url)`）：
  - 明确记录协议限制、IP 段校验覆盖面、以及是否禁用重定向（`follows_redirects`）。

## 对抗反驳指南 (Challenge)
1. 核查目标 URL 的 scheme + authority（host:port）是否完全来自服务端固定配置（如 `@Value("${partner.base-url}")`），用户输入仅作为 `UriComponentsBuilder#queryParam` 或经过 URL 编码的路径段。
2. 核查客户端是否在创建时显式配置了 `setInstanceFollowRedirects(false)` / `disableRedirectHandling()` / `followRedirects(false)` 且校验了解析后的 IP。
3. 核查输入是否被严格限制在固定域名白名单集合（精确匹配 `uri.getHost()`，非 `endsWith("example.com")` 或 `contains("example.com")`）。

## 动态验证方案 (Verify)
- 使用可控的测试接收端（如本地回环测试服务或受控 OOB 域名）验证服务端是否发起出站请求，以及 302 跳转是否被跟随；严禁探测未经授权的生产云元数据或内网资产。
