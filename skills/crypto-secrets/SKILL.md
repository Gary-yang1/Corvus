---
id: crypto-secrets
version: 1.0.0
title: 硬编码密钥 / 弱加密算法 / 不安全 TLS 校验 / JWT 弱密钥
severity_default: high
tier: low
tags: [config]
unit_mode: sink

graph_columns:
  - {title: "触发位置 / 配置 (Source)", sub: "application.yml / Auth / Client"}
  - {title: "密钥与算法构造", sub: "SecretKeySpec / Cipher / JWT"}
  - {title: "安全属性核查", sub: "Mode / KeySource / CertVerify"}
  - {title: "密码学汇聚点 (Sink)", sub: "Hardcoded Secret / Cipher / SSL"}

requires_conventions: []
optional_conventions: [crypto.secret_manager, crypto.legacy_compat]

prefilter:
  mode: backward_slicing
  sink_patterns:
    - "config:hardcoded_secret"
    - "javax.crypto.Cipher#getInstance"
    - "java.security.MessageDigest#getInstance"
    - "javax.net.ssl.SSLContext#init"
    - "javax.net.ssl.HttpsURLConnection#setDefaultHostnameVerifier"
    - "javax.net.ssl.HttpsURLConnection#setHostnameVerifier"
    - "javax.net.ssl.HttpsURLConnection#setDefaultSSLSocketFactory"
    - "javax.crypto.spec.SecretKeySpec#<init>"
    - "io.jsonwebtoken.JwtBuilder#signWith"
    - "io.jsonwebtoken.JwtParser#setSigningKey"
    - "io.jsonwebtoken.JwtParserBuilder#setSigningKey"
  config_patterns: ["**/application*.yml", "**/application*.yaml", "**/application*.properties", "**/bootstrap*.yml", "**/bootstrap*.properties"]
  slice_depth: 8

required_steps:
  - id: locate_crypto_or_secret_sink
    title: 定位硬编码凭据、弱算法或 TLS 绕过点
    ask: 具体问题属于配置文件/源码中的硬编码密钥口令、弱对称/哈希算法、JWT 硬编码弱密钥，还是自定义空 `X509TrustManager` / 恒真 `HostnameVerifier` 禁用证书校验？
    accepts: [code, config, summary]
  - id: verify_secret_or_algorithm_strength
    title: 核实密钥来源与算法安全性
    ask: 凭据/密钥是明文硬编码的真实/默认密钥（如 Shiro 默认 Key、JWT 固定串、云 AK/SK、数据库密码）还是运行时占位符 `${ENV}`？加密算法是否使用了 `DES`/`3DES`/`RC4`/`AES/ECB`/无盐 `MD5`/`SHA-1` 用于敏感数据或口令？
    accepts: [code, config, summary]
  - id: assess_security_impact
    title: 评估业务场景与可利用性
    ask: 该弱加密/硬编码密钥/TLS 绕过应用于何种安全边界（用户登录 Token 伪造、反序列化 RememberMe RCE、数据库/云凭据泄露、支付/认证接口 MITM 劫持，还是仅非安全校验如文件 ETag/缓存键 MD5）？
    accepts: [code, config, convention]

confirm_when: 源码或配置文件存在明文硬编码的真实/默认敏感凭据（JWT 签名密钥、Shiro CipherKey、云 AK/SK、非测试环境数据库口令）、或敏感数据/口令使用 `DES`/`AES/ECB`/无盐 `MD5`/`SHA-1`、或在生产出站 HTTPS 客户端中通过空 `X509TrustManager` 或 `(h, s) -> true` 全局禁用 TLS 证书/主机名校验
dismiss_when: 密钥通过 `${ENV_VAR}` / KMS / 密钥管理服务外部注入；`MD5`/`SHA-1` 仅用于非安全场景（如缓存键、文件去重校验和、ETag）；对称加密使用 `AES/GCM/NoPadding`（或带认证标签与随机 IV 的 `AES/CBC` + HMAC）且密钥安全管理；或明确位于非生产单元测试代码

summary_schema:
  issue_kind: "enum[hardcoded_secret, weak_cipher_or_hash, weak_jwt_key, tls_cert_bypass, safe_usage]"
  secret_or_algo: "string"

incremental:
  global_sensitive:
    - "**/application*.yml"
    - "**/application*.yaml"
    - "**/application*.properties"
    - "**/*Crypto*.java"
    - "**/*Cipher*.java"
    - "**/*Ssl*.java"
    - "**/*Jwt*.java"

cost_defaults:
  recon: {p50: 35, p90: 70}
  analyze: {p50: 85, p90: 165}
  followup: {p50: 40, p90: 80}
  summarize: {p50: 55, p90: 110}
  challenge: {p50: 70, p90: 130}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.sinks("hardcoded_secret")` 和 `q.sinks("crypto")` 扫描配置文件中的明文敏感键以及源码中的 `Cipher`、`MessageDigest`、`SSLContext`、`HostnameVerifier`、`SecretKeySpec` 与 JWT 签名点。
2. 用 `q.filters` 检查是否存在自定义 `tls_trust_manager`（`X509TrustManager`）或 `tls_hostname_verifier`（`HostnameVerifier`）实现类。

## 必答步骤与取证指南 (Analyze)
- **`locate_crypto_or_secret_sink`**：精确定位配置行或密码学 API 调用行：
  - **硬编码密钥/口令**：重点关注 JWT 签名密钥（可离线任意伪造管理员 Token）、Shiro `CookieRememberMeManager` 默认或硬编码 AES 密钥（如 `kPH+bIxk5D2deZiIxcaaaA==`，直接导致反序列化 RCE！）、云厂商 AK/SK、数据库/Redis 明文口令、第三方支付私钥；
  - **弱加密/哈希**：`Cipher.getInstance("AES")`（在 SunJCE 中默认等于 **`AES/ECB/PKCS5Padding`**！）、`DES`/`DESede`/`RC4`、`RSA/ECB/PKCS1Padding`、使用 `MD5`/`SHA-1`（无盐或固定盐）存储用户密码而非 `BCrypt`/`PBKDF2`/`Argon2`；
  - **TLS 证书校验禁用**：`X509TrustManager#checkServerTrusted` 为空实现且注入 `SSLContext.init(null, trustAll, ...)`，或 `HostnameVerifier` 恒返回 `true`（特别是调用 `HttpsURLConnection.setDefaultSSLSocketFactory` / `setDefaultHostnameVerifier` 会**污染整个 JVM 所有 HTTPS 请求**！）。
- **`verify_secret_or_algorithm_strength`**：
  - 对 `SecretKeySpec(keyBytes, ...)` 与 JWT `signWith`/`setSigningKey`，向上回溯 `keyBytes` 是否来自代码字符串常量或配置明文；
  - 对配置中的明文口令，区分默认/生产配置（`application.yml` / `application-prod.yml`）与纯本地示例占位（如 `your-password-here` 仅作低风险提示或排除，避免误报，但 `root`/`123456`/`admin123` 等真实弱默认密码必须报告）。
- **`assess_security_impact`**：严格区分安全敏感用途与非安全用途！
  - `MessageDigest.getInstance("MD5")` 若仅用于生成缓存 Key、文件分片校验或去重 Hash（不涉及密码存储、签名或令牌防伪），**必须排除**（`verified_safe`），避免无意义刷屏！

## 方法摘要提取指南 (Summarize)
- 对公共加解密工具类（如 `AesUtil#encrypt`、`JwtUtil#createToken`、`HttpSslFactory#build`）：
  - 在摘要中注明算法与模式（如 `AES/ECB` vs `AES/GCM`）、密钥是否硬编码以及是否跳过了证书校验。

## 对抗反驳指南 (Challenge)
1. 核查 `MessageDigest.getInstance("MD5")` / `"SHA-1"` 是否仅用于非密码学用途（缓存键、日志脱敏 ID、文件去重校验），若是则必须反驳排除。
2. 核查配置中的密钥是否通过 `${...}` 环境变量引用、Jasypt `ENC(...)` 或启动期 KMS 加载，或仅存在于明确标注的本地开发配置且不打包入生产。
3. 核查 `Cipher.getInstance("AES/GCM/NoPadding")` 是否使用每次随机生成的 `SecureRandom` IV 且密钥非硬编码。

## 动态验证方案 (Verify)
- 静态核验密钥熵值、算法模式及证书校验行为即可；对硬编码 JWT 密钥可用离线标准库验证能否签发合法签名结构（仅限本地测试环境），严禁使用发现的真实生产凭据访问外部系统。
