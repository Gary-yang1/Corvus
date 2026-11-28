---
id: deserialization
version: 1.1.0
title: 不安全的反序列化 (JDK / Fastjson)
severity_default: critical
unit_mode: sink
graph_columns:
  - {title: "流量 / 过滤器入口", sub: "Filter / Webhook"}
  - {title: "反序列化调用点", sub: "readObject / JSON.parse"}
  - {title: "类型控制与白名单", sub: "ObjectInputFilter / AutoType"}
  - {title: "依赖组件与 Gadget 面", sub: "pom.xml / Classpath"}
requires_conventions: []
prefilter:
  mode: backward_slicing
  sink_patterns: ["java.io.ObjectInputStream#readObject", "com.alibaba.fastjson.JSON#parseObject"]
required_steps:
  - {id: locate_deser_sink, title: "定位反序列化 API 与多态模式", accepts: [code, summary]}
  - {id: trace_payload_source, title: "回溯字节流 / 文本输入源", accepts: [code, summary]}
  - {id: check_type_whitelist, title: "检查类型白名单与 SafeMode", accepts: [code, config, convention, negative_index_proof]}
  - {id: verify_dep_and_gadget, title: "核对依赖版本与 Gadget 利用链", accepts: [config, code, tool]}
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.deps` 扫描 `pom.xml`：发现 `fastjson 1.2.47` 与 `commons-collections 3.2.1`。
2. 自动激活 `references/fastjson-autotype.md` 与 `references/jdk-readobject.md` 细分知识库。

## 必答步骤与取证指南 (Analyze)
- `locate_deser_sink`：检查 `ObjectInputStream#readObject()` 与未指定固定非多态类型的 `JSON.parseObject(String)`。
- `verify_dep_and_gadget`：必须引用 `pom.xml` 中的组件版本作为 `config` 证据。

## 对抗反驳指南 (Challenge)
- 检查调用点在 `readObject()` 前是否通过 `setObjectInputFilter` 或 `resolveClass` 设置了严格的类白名单（如 `demo.serial.CardProfile;!*`）。
