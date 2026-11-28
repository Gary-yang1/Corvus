---
id: cmd-injection
version: 1.0.0
title: 系统命令注入 / 远程命令执行 (RCE)
severity_default: critical
unit_mode: sink
graph_columns:
  - {title: "触发入口 (Source)", sub: "Controller / 诊断接口"}
  - {title: "业务校验与净化", sub: "Regex / 类型约束"}
  - {title: "命令构造封装", sub: "ShellRunner / 热点摘要"}
  - {title: "系统进程汇聚点 (Sink)", sub: "ProcessBuilder#start"}
requires_conventions: []
prefilter:
  mode: backward_slicing
  sink_patterns: ["java.lang.ProcessBuilder#start", "java.lang.Runtime#exec"]
  exclude_when: all_sink_args_compile_time_constants
required_steps:
  - {id: locate_exec_sink, title: "定位进程执行汇聚点", accepts: [code, summary]}
  - {id: trace_taint_source, title: "回溯外部可控输入源", accepts: [code, summary]}
  - {id: check_sanitization, title: "参数净化与 Shell 隔离", accepts: [code, summary, convention]}
  - {id: caller_exposure, title: "入口暴露面与权限边界", accepts: [code, convention]}
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.sinks("EXEC")` 逆向定位所有 `ProcessBuilder#start` 与 `Runtime#exec` 调用点。
2. 预筛自动排除所有实参均为硬编码常量的调用（如 `uname -r`）。

## 必答步骤与取证指南 (Analyze)
- `locate_exec_sink`：重点区分 `new ProcessBuilder("sh", "-c", cmdExpr)`（开启 Shell 解释器）与非 Shell 参数数组调用。
- `check_sanitization`：核对进入命令前是否有严格的 `^[a-zA-Z0-9.-]+$` 全匹配白名单。

## 方法摘要提取指南 (Summarize)
- 对热点命令封装方法（如 `ShellRunner#runShell`），提取污点流向 `param[0] -> ProcessBuilder("sh", "-c", cmdExpr)`（`sanitized: false`）。

## 对抗反驳指南 (Challenge)
- 核查上游是否存在正则白名单校验（如 `HOST_WHITELIST.matcher(host).matches()`）或非 Shell 参数数组隔离。
