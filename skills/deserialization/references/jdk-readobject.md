# JDK 原生反序列化（ObjectInputStream#readObject）审计参考

- **默认危险**：`new ObjectInputStream(in).readObject()` 会实例化字节流中声明的任意 `Serializable` 类，并触发其 `readObject` / `readResolve` 等回调。只要输入可控且 Classpath 中存在 Gadget（如 `commons-collections 3.1–3.2.1`、`commons-beanutils`、`spring-core` 旧版本组合），即可远程代码执行。
- **常见输入通道**：Cookie 或 Header 中的 Base64 串（常叠加 GZIP）、HTTP Body 的 `application/x-java-serialized-object`、RMI/JMX、自定义 TCP 协议、消息队列中的 `byte[]` 消息体。
- **有效白名单控制**：
  - 重写 `ObjectInputStream#resolveClass`，只放行明确列出的业务类全名，其余一律抛 `InvalidClassException`；
  - JDK 9+（或 8u121+）设置 `ObjectInputFilter`：`ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("demo.serial.CardProfile;!*"))`，或全局 `-Djdk.serialFilter=...`，过滤串以 `!*` 结尾才是白名单。
- **无效控制（视为控制缺失）**：只拒绝少量已知 Gadget 类名的黑名单；先 `readObject()` 再做 `instanceof` 类型检查（回调已在反序列化过程中执行）；仅校验字节流长度或魔数。
- **Gadget 面核对**：用 `q.deps` 提取 `commons-collections`、`commons-beanutils`、`groovy`、`c3p0` 等版本，作为 `verify_dep_and_gadget` 的 `config` 证据；Gadget 不存在不等于安全，只能降低严重度。
