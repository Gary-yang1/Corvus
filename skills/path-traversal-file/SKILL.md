---
id: path-traversal-file
version: 1.0.0
title: 任意文件读写 / 路径穿越 / 任意文件上传 / ZipSlip
severity_default: high
tier: high
tags: [fast]
unit_mode: sink

graph_columns:
  - {title: "触发入口 (Source)", sub: "Controller / Servlet"}
  - {title: "路径拼接与校验", sub: "Service / FileValidator"}
  - {title: "目录规范化边界", sub: "normalize / startsWith"}
  - {title: "文件 I/O 汇聚点 (Sink)", sub: "Files / FileStream / Upload"}

requires_conventions: []
optional_conventions: [file.storage_root, file.allowed_extensions]

prefilter:
  mode: backward_slicing
  sink_patterns:
    - "java.nio.file.Files#readAllBytes"
    - "java.nio.file.Files#readString"
    - "java.nio.file.Files#readAllLines"
    - "java.nio.file.Files#lines"
    - "java.nio.file.Files#newInputStream"
    - "java.nio.file.Files#newBufferedReader"
    - "java.nio.file.Files#copy"
    - "java.nio.file.Files#move"
    - "java.nio.file.Files#write"
    - "java.nio.file.Files#writeString"
    - "java.nio.file.Files#newOutputStream"
    - "java.nio.file.Files#newBufferedWriter"
    - "java.nio.file.Files#delete"
    - "java.nio.file.Files#deleteIfExists"
    - "java.io.FileInputStream#<init>"
    - "java.io.FileOutputStream#<init>"
    - "java.io.FileReader#<init>"
    - "java.io.FileWriter#<init>"
    - "java.io.RandomAccessFile#<init>"
    - "org.apache.commons.io.FileUtils#readFileToString"
    - "org.apache.commons.io.FileUtils#readFileToByteArray"
    - "org.apache.commons.io.FileUtils#writeStringToFile"
    - "org.apache.commons.io.FileUtils#writeByteArrayToFile"
    - "org.apache.commons.io.FileUtils#copyInputStreamToFile"
    - "org.apache.commons.io.FileUtils#forceDelete"
    - "org.springframework.core.io.ResourceLoader#getResource"
    - "org.springframework.web.multipart.MultipartFile#transferTo"
    - "java.util.zip.ZipInputStream#getNextEntry"
  exclude_when: all_sink_args_compile_time_constants
  slice_depth: 12

required_steps:
  - id: locate_file_sink
    title: 定位文件读写 / 上传 / 解压点
    ask: 最终执行了哪类文件操作（读、写、删、上传落盘、ZIP 解压）？路径或文件名是如何构造的？
    accepts: [code, summary]
  - id: trace_path_source
    title: 回溯路径或文件名输入源
    ask: 目标路径、子目录、文件名或压缩包条目名（`entry.getName()`）是否受外部请求参数或上传文件控制？
    accepts: [code, summary]
  - id: check_path_confinement
    title: 核查目录边界与上传约束
    ask: 路径是否先做规范化（`toRealPath` / `normalize` / `getCanonicalPath`）再校验严格位于根目录内？文件上传是否校验扩展名白名单并重命名存储？
    accepts: [code, summary, convention]
  - id: assess_impact_and_exposure
    title: 评估暴露面与危害等级
    ask: 入口是否需要鉴权？缺陷导致敏感文件读取（如配置/密钥）、任意文件覆盖/删除还是可执行文件（JSP/类/脚本）上传？
    accepts: [code, config, convention]

confirm_when: 外部可控路径、文件名或压缩包条目名进入文件读/写/删/上传/解压 API，缺少规范化后的严格根目录前缀校验（存在 `../` 穿越、前缀边界绕过或 ZipSlip），或上传直接按原始扩展名落盘到 Web 可访问/可执行目录
dismiss_when: 目标路径由服务端固定 ID/UUID/常量映射生成，或先调用 `normalize()`/`getCanonicalPath()` 后按 `Path#startsWith(baseDir)`（含目录分隔符边界）严格校验；文件上传使用随机文件名 + 严格扩展名白名单 + 非可执行存储目录

summary_schema:
  taint_flows: "list[{from: string, to: string, transform: enum[raw_path_concat, filename_only, canonical_confined, weak_replace, zip_entry, constant], sanitized: bool}]"
  operation_kind: "enum[read, write, delete, upload, unzip, unknown]"

incremental:
  global_sensitive:
    - "**/*FileUtils*.java"
    - "**/*Upload*.java"
    - "**/*Storage*.java"

cost_defaults:
  recon: {p50: 40, p90: 80}
  analyze: {p50: 100, p90: 200}
  followup: {p50: 50, p90: 100}
  summarize: {p50: 60, p90: 120}
  challenge: {p50: 80, p90: 160}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.sinks("file_read")`、`q.sinks("file_io")`、`q.sinks("file_upload")` 和 `q.sinks("zip_slip")` 扫描全库文件下载、读取、写入、删除、上传与压缩包解压点。
2. 用 `q.config` 检查文件存储根目录、Spring `spring.web.resources.static-locations` 与上传大小/路径配置。

## 必答步骤与取证指南 (Analyze)
- **`locate_file_sink`**：明确操作类型（读 / 写 / 删 / `MultipartFile#transferTo` / `ZipInputStream` 解压），以及目标 `Path`/`File` 是由 `Paths.get(base, userPath)`、`new File(base, name)` 还是直接拼接字符串构成。
- **`trace_path_source`**：
  - 对下载/查看接口，追溯 `fileName`/`path`/`key` 参数来源；
  - 对 `MultipartFile`，注意 `file.getOriginalFilename()` 可由攻击者任意伪造（包含 `../`、双扩展名、`.jsp` 等）；
  - 对 `ZipInputStream#getNextEntry()` / `ZipFile#entries()`，压缩包内 `entry.getName()` 本身即为不可信外部输入（ZipSlip）。
- **`check_path_confinement`**：重点核查 5 类常见绕过：
  1. **只替换一次 `../`**（`replace("../", "")`）：可用 `....//` 绕过；
  2. **仅做字符串 `startsWith(baseDir)` 未带尾斜杠**：`/var/uploads` 会错误放行 `/var/uploads_secret/a.txt`（需使用 `Path#normalize().startsWith(basePath.normalize())` 或 `canonicalPath.startsWith(baseCanonical + File.separator)`）；
  3. **未处理绝对路径或反斜杠**：`Paths.get("/data", "/etc/passwd")` 在 Java 中会直接丢弃 `/data` 返回 `/etc/passwd`！
  4. **文件上传仅校验 `Content-Type` 或黑名单扩展名**：`Content-Type` 客户端完全可控，黑名单易漏 `.jspx`/`.jspf`/`.svg`/`.html`/大小写；
  5. **符号链接跟随**：解压或读取未检查 `toRealPath()` 边界。
- **`assess_impact_and_exposure`**：结合路由鉴权与存储目录性质定级（任意写 Web 目录/定时任务/覆盖配置或读取 `application.yml`/私钥通常为 `high`~`critical`）。

## 方法摘要提取指南 (Summarize)
- 对公共文件存储/校验工具（如 `StorageService#resolveSafe(String rel)`、`ZipHelper#unzip(InputStream, Path)`）：
  - 若明确完成 `normalize()`/`getCanonicalPath()` + 严格目录边界判断并在越界时抛出异常，记录 `transform: "canonical_confined", sanitized: true`；
  - 若仅调用 `FilenameUtils.getName()` 但仍保留用户原始后缀用于可执行目录落盘，在摘要中明确标出是否重命名后缀。

## 对抗反驳指南 (Challenge)
1. 核查路径是否只使用数据库查出的内部存储 Key（服务端生成的 UUID，未信任用户传入的文件名）。
2. 核查 `Paths.get(baseDir).resolve(input).normalize().startsWith(basePath)` 是否已正确使用 `java.nio.file.Path#startsWith`（注意 `Path#startsWith` 按路径段匹配，不会被 `/data2` 绕过，但 `String#startsWith` 会！）。
3. 核查 `MultipartFile#getOriginalFilename()` 是否仅用于提取白名单扩展名，且落盘使用 `UUID.randomUUID()` 并存放在非 Web 根路径。

## 动态验证方案 (Verify)
- 文件读取使用无害穿越探针（如 `../pom.xml` 或 `....//application.yml`）对比合法文件名响应；上传使用 `.txt` 与双扩展名/目录名探针验证实际落盘路径与响应头，严禁写入真实 Webshell 或破坏系统文件。
