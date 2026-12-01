# Java 主流 XML 解析器 XXE 安全配置对照表

| 解析器 | 默认是否易受 XXE | 推荐安全配置（满足其一即可彻底阻断） | 常见不足/坑点 |
|---|---|---|---|
| `DocumentBuilderFactory` (DOM) | **是** | `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`；或同时关闭 `external-general-entities` + `external-parameter-entities` + `load-external-dtd` + `setXIncludeAware(false)` + `setExpandEntityReferences(false)` | 仅 `setExpandEntityReferences(false)` 或仅 `FEATURE_SECURE_PROCESSING` 不够 |
| `SAXParserFactory` / `XMLReader` | **是** | `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` 或同时关闭 `external-general-entities` + `external-parameter-entities` + `load-external-dtd` | 需在 `SAXParserFactory` 或 `XMLReader` 上设置，缺一项仍可能触发外部 DTD 请求 |
| `XMLInputFactory` (StAX) | **是** | `setProperty(XMLInputFactory.SUPPORT_DTD, false)` 且 `setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false)` | 仅设置 `IS_SUPPORTING_EXTERNAL_ENTITIES=false` 在部分实现下仍允许外部 DTD |
| `TransformerFactory` | **是** | `setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")` 且 `setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "")` | 未限制 `ACCESS_EXTERNAL_STYLESHEET` 时 XSLT 仍可触发 SSRF/RCE |
| `SchemaFactory` / `Validator` | **是** | `setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "")` 且 `setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")` | 校验 XSD 场景常被漏查 |
| `org.dom4j.io.SAXReader` | **是** | `reader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` | `DocumentHelper.parseText(xml)` 在 dom4j `< 2.1.3` 内部无安全配置，高危 |
| `org.jdom2.input.SAXBuilder` | **是** | `builder.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` 或 `setProperty(ACCESS_EXTERNAL_DTD, "")` + `ACCESS_EXTERNAL_SCHEMA = ""` | `setExpandEntities(false)` 仍会解析外部 DTD 导致 Blind XXE/SSRF |
| `JAXB Unmarshaller` | JDK 8/老实现易受 | 先用已禁用 DTD 的 `XMLInputFactory` 包装为 `XMLStreamReader` 再传给 `unmarshal(xmlStreamReader)` | 直接 `unmarshal(InputStream)` 依赖底层默认配置，不安全 |
