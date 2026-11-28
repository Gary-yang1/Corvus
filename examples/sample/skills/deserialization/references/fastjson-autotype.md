# Fastjson AutoType 与版本分水岭审计参考

- **高危版本区间**：`com.alibaba:fastjson <= 1.2.68` 存在多条无需开启 `autoTypeSupport` 即可绕过黑名单的通用利用链（如 `1.2.47` 的 `java.lang.Class` 缓存投毒链）。
- **危险调用模式**：`JSON.parse(String)` 与单参数 `JSON.parseObject(String)` 默认解析 `@type` 指定的任意目标类。
- **有效防护判定**：升级至 `1.2.83+` 且在配置或代码中显式开启 `ParserConfig.getGlobalInstance().setSafeMode(true)`。
