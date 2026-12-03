---
id: deserialization
version: 1.2.0
title: 不安全的反序列化 (Java / JSON / YAML / XML / Hessian / XStream / Kryo)
severity_default: critical
tier: critical
tags: [rce]
unit_mode: sink

graph_columns:
  - {title: "流量 / 过滤器入口", sub: "Filter / Controller / RPC"}
  - {title: "反序列化调用点", sub: "ObjectInputStream / JSON / XStream"}
  - {title: "类型控制与白名单", sub: "ObjectInputFilter / AutoType"}
  - {title: "依赖组件与 Gadget 面", sub: "pom.xml / Classpath"}

requires_conventions: []
optional_conventions: [serial.global_jdk_filter, serial.network_trust_boundary]

prefilter:
  mode: backward_slicing
  sink_patterns:
    - "java.io.ObjectInputStream#readObject"
    - "java.io.ObjectInputStream#readUnshared"
    - "java.beans.XMLDecoder#readObject"
    - "com.alibaba.fastjson.JSON#parse"
    - "com.alibaba.fastjson.JSON#parseObject"
    - "com.alibaba.fastjson2.JSON#parse"
    - "com.alibaba.fastjson2.JSON#parseObject"
    - "com.fasterxml.jackson.databind.ObjectMapper#readValue"
    - "com.fasterxml.jackson.databind.ObjectMapper#enableDefaultTyping"
    - "com.fasterxml.jackson.databind.ObjectMapper#activateDefaultTyping"
    - "org.yaml.snakeyaml.Yaml#load"
    - "org.yaml.snakeyaml.Yaml#loadAll"
    - "org.yaml.snakeyaml.Yaml#loadAs"
    - "com.caucho.hessian.io.HessianInput#readObject"
    - "com.caucho.hessian.io.Hessian2Input#readObject"
    - "com.thoughtworks.xstream.XStream#fromXML"
    - "com.esotericsoftware.kryo.Kryo#readObject"
    - "com.esotericsoftware.kryo.Kryo#readClassAndObject"
    - "org.springframework.util.SerializationUtils#deserialize"
    - "org.apache.commons.lang3.SerializationUtils#deserialize"
  fallback_patterns:
    - '\b(?:Hessian2?Input|BurlapInput|XMLDecoder|Kryo|FSTConfiguration)\b'
    - '\bObjectInputStream\b.*\.\s*read(?:Object|Unshared)\s*\('
    - '\b(?:XStream|Yaml|ObjectMapper)\b.*\.\s*(?:fromXML|load|loadAs|readValue|enableDefaultTyping|activateDefaultTyping)\s*\('
    - '\bJSON\s*\.\s*(?:parseObject|parse)\s*\('
  config_patterns: ["**/pom.xml", "**/build.gradle", "**/build.gradle.kts", "**/application*.yml", "**/application*.properties"]
  slice_depth: 10

required_steps:
  - id: locate_deser_sink
    title: 定位反序列化 API 与多态模式
    ask: 使用了哪种反序列化器？是否开启或默认允许任意多态类型实例化？
    accepts: [code, summary]
  - id: trace_payload_source
    title: 回溯字节流 / 文本输入源
    ask: 传入反序列化器的数据流是否来自 HTTP Body、Cookie、Header、消息队列或未认证 RPC？
    accepts: [code, summary, convention]
  - id: check_type_whitelist
    title: 检查类型白名单与 SafeMode
    ask: 是否配置了严格的 resolveClass 白名单、ObjectInputFilter、SafeConstructor 或 Fastjson SafeMode？
    accepts: [code, config, convention, negative_index_proof]
  - id: verify_dep_and_gadget
    title: 核对依赖组件版本与利用链面
    ask: pom.xml / 制品中的反序列化库版本是否存在已知绕过？Classpath 中是否存在可触发的危险依赖？
    accepts: [config, code, tool]

confirm_when: 外部可控字节流或字符串进入允许多态实例化的反序列化器（如原生 readObject、Yaml.load、未锁死类型的 JSON.parseObject / enableDefaultTyping），无严格类白名单，且组件版本未免疫
dismiss_when: 仅反序列化固定且不可多态扩展的 POJO（如 Jackson 未开启 DefaultTyping 且无 Object/Serializable 字段）、启用了 SafeMode / SafeConstructor，或配有严格受限的 resolveClass / ObjectInputFilter 白名单

summary_schema:
  taint_flows: "list[{from: string, to: string, transform: enum[raw_bytes, base64_decode, gzip_decode, string_to_json, typed_pojo], sanitized: bool}]"
  type_control: "enum[strict_whitelist, blacklist_only, safemode, none, unknown]"

incremental:
  global_sensitive:
    - "**/pom.xml"
    - "**/build.gradle"
    - "**/build.gradle.kts"
    - "**/application*.yml"
    - "**/application*.properties"
    - "**/*ObjectInputStream*.java"

cost_defaults:
  recon: {p50: 50, p90: 100}
  analyze: {p50: 110, p90: 220}
  followup: {p50: 50, p90: 100}
  summarize: {p50: 60, p90: 120}
  challenge: {p50: 90, p90: 160}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.deps` 扫描 `pom.xml` / `build.gradle` / `artifacts` 中的序列化组件与版本（`fastjson`、`jackson-databind`、`snakeyaml`、`hessian`、`shiro-core`、`commons-collections`）。
2. 用 `q.filters` 检查是否存在全局 `ObjectInputFilter`（`jdk.serialFilter`）或自定义 `ObjectInputStream` 子类。
3. **按需挂载 `references/`**：
   - 发现 `com.alibaba:fastjson` → 挂载 `references/fastjson-autotype.md`（核对版本是否 `< 1.2.83` 及是否配置 `fastjson.parser.safeMode=true`）；
   - 发现 `ObjectInputStream#readObject` → 挂载 `references/jdk-readobject.md`（核对 `resolveClass` 重写与 `serialFilter`）。

## 必答步骤与取证指南 (Analyze)
- **`locate_deser_sink`**：
  - 原生 `ObjectInputStream#readObject()`、`XMLDecoder#readObject()`、SnakeYAML 1.x `new Yaml().load()` **默认即允许任意类实例化**；
  - `JSON.parse(str)` 或 `JSON.parseObject(str)`（未指定具体非多态目标 Class，或传入 `Feature.SupportAutoType`）允许 `@type` 指定任意类。
- **`trace_payload_source`**：特别注意 `Filter#doFilter`、`Cookie` 解码（Base64 → GZIP → `byte[]` → `ObjectInputStream`）和自定义 `HttpMessageConverter`，不要只看 `@RestController`。
- **`check_type_whitelist`**：检查是否继承 `ObjectInputStream` 重写了 `resolveClass` 或显式设置了 `ObjectInputFilter`（黑名单极易被新 Gadget 绕过，只有严格包名/类名白名单才算有效控制）。若代码默认未设白名单，可直接基于默认源码定性；**不要**因为仓库里缺少“生产部署侧自定义 XML / JVM `-Djdk.serialFilter` / 网络防火墙策略”而登记阻断性 `Gap`，将其写入回答的前提说明即可。
- **`verify_dep_and_gadget`**：在 `pom.xml` / `build.gradle` 或依赖清单中提取组件版本作为 `config` 证据（例如 `fastjson 1.2.47`、`commons-collections 3.2.1`）。
  - 仅当**漏洞本身依赖具体三方库版本判定**（如 Fastjson/Jackson 特定历史绕过）且父 POM/版本号在快照中确实缺失时，才登记 `Gap`；
  - 对原生 `ObjectInputStream#readObject` 等默认不限类型的反序列化缺陷，源码已确认存在无白名单反序列化时，部署侧运行期是否额外引入第三方 gadget 类库属于利用前提说明，写入 `answer` / `claim` 即可，**无需**登记阻断性 `Gap`。

## 方法摘要提取指南 (Summarize)
- 对公共解码/反序列化工具方法（如 `SerialUtils#decode(String)`）：记录入参到反序列化器的变换链（`base64_decode → gzip_decode → raw_bytes`）以及是否设置了类型控制（`type_control`）。

## 对抗反驳指南 (Challenge)
1. 若是 `JSON.parseObject(text, UserDTO.class)`，检查 `UserDTO` 的所有字段是否均为确定性的基本类型/final 类（没有 `Object`、接口类型字段或 `AutoType` 开启），若是则可安全反驳；
2. 检查 `application.yml` 或 JVM 启动配置中是否全局开启了 `fastjson.parser.safeMode=true` 或严格的 `jdk.serialFilter` 白名单；
3. 检查调用点在 `readObject()` 前是否通过 `setObjectInputFilter` 或 `resolveClass` 设置了严格的类白名单（如 `demo.serial.CardProfile;!*`）。

## 动态验证方案 (Verify)
- 仅使用无害探针：JDK 原生链用 `URLDNS` 指向授权的 DNS 日志域名；Fastjson 用 `{"@type":"java.net.Inet4Address","val":"<dnslog>"}` 观察 DNS 回连。
- 用 Arthas `watch java.io.ObjectInputStream resolveClass '{params[0].getName()}'` 观察实际被解析的类名。
