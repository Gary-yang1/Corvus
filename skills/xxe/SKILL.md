---
id: xxe
version: 1.0.0
title: XML 外部实体注入 (XXE)
severity_default: high
tier: high
tags: [injection, fast]
unit_mode: sink

graph_columns:
  - {title: "XML 输入入口 (Source)", sub: "Controller / Webhook / Upload"}
  - {title: "解析器工厂配置", sub: "Factory / setFeature"}
  - {title: "外部实体安全约束", sub: "disallow-doctype / EXTERNAL_DTD"}
  - {title: "XML 解析汇聚点 (Sink)", sub: "DOM / SAX / StAX / dom4j / JAXB"}

requires_conventions: []
optional_conventions: [xml.secure_parser_factory]

prefilter:
  mode: backward_slicing
  sink_patterns:
    - "javax.xml.parsers.DocumentBuilder#parse"
    - "javax.xml.parsers.SAXParser#parse"
    - "javax.xml.stream.XMLInputFactory#createXMLStreamReader"
    - "javax.xml.stream.XMLInputFactory#createXMLEventReader"
    - "javax.xml.transform.Transformer#transform"
    - "javax.xml.validation.Validator#validate"
    - "org.dom4j.io.SAXReader#read"
    - "org.dom4j.DocumentHelper#parseText"
    - "org.jdom2.input.SAXBuilder#build"
    - "org.jdom.input.SAXBuilder#build"
    - "javax.xml.bind.Unmarshaller#unmarshal"
    - "jakarta.xml.bind.Unmarshaller#unmarshal"
    - "org.xml.sax.XMLReader#parse"
  fallback_patterns:
    - '\b(?:SAXBuilder|SAXReader|XMLReaderFactory|StAXSource|SAXSource)\b'
    - '\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory)\s*\.\s*new(?:Instance|Factory)\s*\('
    - '\b(?:XmlSlurper|XmlParser|Digester)\b'
  exclude_when: all_sink_args_compile_time_constants
  slice_depth: 12

required_steps:
  - id: locate_xml_parser
    title: 定位 XML 解析器类型与实例来源
    ask: 使用了哪种 Java XML 解析器（DOM / SAX / StAX / Transformer / dom4j / JDOM / JAXB / XMLReader）？解析器实例是在哪里创建的？
    accepts: [code, summary]
  - id: trace_xml_source
    title: 回溯 XML 内容输入源
    ask: 传入解析器的 XML 字符串、字节流、文件或文档（含 DOCX/XLSX/SVG/SOAP/微信支付回调等）是否受外部输入控制？
    accepts: [code, summary]
  - id: check_xxe_features
    title: 核查 DTD 与外部实体禁用配置
    ask: 创建解析器工厂时是否显式禁用了 DOCTYPE（`disallow-doctype-decl=true`）或同时禁用外部通用实体、参数实体与外部 DTD？
    accepts: [code, summary, config, negative_index_proof]
  - id: assess_exfil_and_exposure
    title: 评估回显 / OOB 外带面与暴露等级
    ask: 解析后的节点文本是否回显给调用方，或存在 Blind XXE（外部 DTD / SSRF / 拒绝服务）？接口是否公开可访问？
    accepts: [code, config, convention]

confirm_when: 外部可控 XML 内容（或含 XML 的上传文件）进入默认未禁用 DTD/外部实体的 Java XML 解析器，导致本地文件读取、SSRF 或 Blind XXE
dismiss_when: XML 输入完全来自服务端受控本地常量/资源，或解析器工厂已正确配置 `disallow-doctype-decl=true`（或对应解析器的完整外部实体 + 外部 DTD 禁用组合），或底层 XML 库/版本已默认禁用且源码中确认有效防护

summary_schema:
  taint_flows: "list[{from: string, to: string, transform: enum[raw_xml, file_stream, sanitized_xml, constant], sanitized: bool}]"
  xxe_hardening: "enum[disallow_doctype, external_entities_disabled, incomplete_hardening, default_vulnerable, unknown]"

incremental:
  global_sensitive:
    - "**/*XmlUtils*.java"
    - "**/*XmlParser*.java"
    - "**/pom.xml"

cost_defaults:
  recon: {p50: 40, p90: 80}
  analyze: {p50: 100, p90: 200}
  followup: {p50: 50, p90: 100}
  summarize: {p50: 60, p90: 120}
  challenge: {p50: 80, p90: 160}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.sinks("xxe")` 扫描全库 DOM、SAX、StAX、`Transformer`、`Validator`、dom4j、JDOM、JAXB 和 `XMLReader` 调用点。
2. 检查项目是否存在公共 `XmlUtils` 工具类，并通过 `q.deps` 查看 `dom4j`、`jdom`、`xercesImpl`、`woodstox`、`poi` 等依赖版本。
3. 挂载 `references/java-xml-parsers.md` 以核对各解析器精确的安全属性组合。

## 必答步骤与取证指南 (Analyze)
- **`locate_xml_parser`**：明确解析器类型以及工厂实例构造位置（特别注意 `DocumentHelper.parseText(xml)` 在 dom4j `< 2.1.3` 中内部直接 `new SAXReader()` 且**无法传入安全配置**，默认高危！）。
- **`trace_xml_source`**：不仅关注 `application/xml` 接口，还要注意支付/第三方 Webhook 回调、SOAP/SAML 接口、以及用户上传的 `.svg` / `.xlsx` / `.docx` / `.xml` 文件解析。
- **`check_xxe_features`**：对照 `references/java-xml-parsers.md` 逐项检查工厂配置：
  - `DocumentBuilderFactory` / `SAXParserFactory` / `SAXReader`：推荐设置 `http://apache.org/xml/features/disallow-doctype-decl = true`；若未设该项，必须同时禁用 `external-general-entities`、`external-parameter-entities` 与 `load-external-dtd`！
  - `XMLInputFactory`（StAX）：必须设置 `SUPPORT_DTD = false` 且 `IS_SUPPORTING_EXTERNAL_ENTITIES = false`；
  - `TransformerFactory` / `SchemaFactory`：必须设置 `XMLConstants.ACCESS_EXTERNAL_DTD = ""` 与 `ACCESS_EXTERNAL_STYLESHEET = ""`（`ACCESS_EXTERNAL_SCHEMA = ""`）；
  - `JAXB Unmarshaller`：若直接传 `InputStream`/`Reader`（而非由安全 `XMLInputFactory` 包装的 `XMLStreamReader`）在老版本 JDK/JAXB 中默认存在 XXE。
  - **常见误区**：仅设置 `dbf.setExpandEntityReferences(false)` 或 `setFeature(FEATURE_SECURE_PROCESSING, true)` **不足以**彻底阻止所有外部 DTD/SSRF，必须核查是否真正禁用了 DTD/外部实体。
- **`assess_exfil_and_exposure`**：说明节点内容是否回显（直接读文件）或无回显但可外带/内网探测（Blind XXE / SSRF）。

## 方法摘要提取指南 (Summarize)
- 对公共 XML 解析封装工具（如 `XmlUtils#parse(String xml)`）：
  - 摘要中记录 `xxe_hardening`（`disallow_doctype` / `external_entities_disabled` / `incomplete_hardening` / `default_vulnerable`），并附带工厂配置行作为证据。

## 对抗反驳指南 (Challenge)
1. 核查解析器工厂是否通过 Spring Bean / 静态工具方法统一创建并在工厂创建处（非 `parse()` 调用处）已配置 `disallow-doctype-decl=true`。
2. 核查 `Unmarshaller#unmarshal` 传入的是否是由已关闭 `SUPPORT_DTD` 的 `XMLInputFactory` 创建的 `XMLStreamReader` / `SAXSource`。
3. 核查 XML 输入是否仅来自 classpath 内部只读配置文件（如 `getResourceAsStream("templates/...")`）。

## 动态验证方案 (Verify)
- 使用本地测试接收端发送最小化无害 DTD 探针（`<!DOCTYPE a [<!ENTITY x SYSTEM "http://127.0.0.1:<port>/xxe-probe">]><a>&x;</a>`），确认服务端是否发起外部实体请求，严禁读取生产敏感文件或发起 Billion Laughs 拒绝服务测试。
