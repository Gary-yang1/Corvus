---
id: cmd-injection
version: 1.0.0
title: 系统命令注入 / 远程命令执行 (RCE)
severity_default: critical
tier: critical
tags: [rce, injection, fast]
unit_mode: sink

graph_columns:
  - {title: "触发入口 (Source)", sub: "Controller / MQ / Task"}
  - {title: "业务处理与净化", sub: "Service / Validator"}
  - {title: "命令构造封装", sub: "Wrapper / ShellRunner"}
  - {title: "系统进程汇聚点 (Sink)", sub: "ProcessBuilder / Runtime"}

requires_conventions: []
optional_conventions: [cmd.trusted_hosts, cmd.sandbox_wrapper]

prefilter:
  mode: backward_slicing
  sink_patterns:
    - "java.lang.Runtime#exec"
    - "java.lang.ProcessBuilder#<init>"
    - "java.lang.ProcessBuilder#command"
    - "java.lang.ProcessBuilder#start"
    - "org.apache.commons.exec.CommandLine#parse"
  exclude_when: all_sink_args_compile_time_constants
  slice_depth: 12

required_steps:
  - id: locate_exec_sink
    title: 定位命令执行汇聚点
    ask: 最终调用了哪个系统进程 API？是否启用了 Shell 解释器（如 sh -c / cmd.exe /c）？
    accepts: [code, summary]
  - id: trace_taint_source
    title: 回溯外部可控输入源
    ask: 拼入命令行的动态变量能否一路向上回溯到 HTTP 参数、Header、消息体或数据库外部输入？
    accepts: [code, summary]
  - id: check_sanitization
    title: 参数净化与参数化分离
    ask: 路径上是否对动态参数做了严格的字符集白名单（如仅限 [a-zA-Z0-9._-]）、枚举映射或非 Shell 数组传参隔离？
    accepts: [code, summary, convention]
  - id: caller_exposure
    title: 入口暴露面与权限等级
    ask: 触发该链路的入口是公开接口、普通租户接口还是受控的本地运维接口？
    accepts: [code, config, convention]

confirm_when: 外部可控输入未经严格的字符白名单或枚举限制，直接拼入 sh -c / cmd /c 字符串或可控制命令程序名/危险选项（如 -oProxyCommand）
dismiss_when: 传入 Sink 的参数全部来自硬编码常量/枚举，或经过严格的正则白名单（如 ^[a-zA-Z0-9.-]+$）且作为独立数组元素传给非 Shell 进程

summary_schema:
  taint_flows: "list[{from: string, to: string, transform: enum[raw_concat, shell_c_concat, array_arg, whitelist_validated, constant], sanitized: bool}]"

incremental:
  global_sensitive:
    - "**/*ShellRunner*.java"
    - "**/*CommandUtils*.java"

cost_defaults:
  recon: {p50: 40, p90: 80}
  analyze: {p50: 100, p90: 200}
  followup: {p50: 50, p90: 100}
  summarize: {p50: 60, p90: 120}
  challenge: {p50: 80, p90: 150}

max_followup_depth: 2
---

## 侦察与技术栈挂载 (Recon)
1. 用 `q.sinks("cmd_injection")` 扫描全库所有的进程执行点及自定义命令封装工具类（如 `ShellUtils`、`CommandRunner`）。
2. 检查项目是否存在统一的命令参数校验器或主机名白名单配置。
3. 预筛自动排除所有实参均为硬编码常量的调用（如 `uname -r`）。

## 必答步骤与取证指南 (Analyze)
- **`locate_exec_sink`**：重点区分 **`new ProcessBuilder("sh", "-c", "ping " + host)`（极度危险，开启了 Shell 元字符解释 `; | & $()`）** 与 **`new ProcessBuilder("ping", "-c", "1", host)`（无 Shell 解释器，但仍需检查参数注入如 `-o`）**。
- **`trace_taint_source`**：从 Sink 向上用 `q.callers` 回溯每一个调用方（若有多个入口调用同一个 `ShellRunner#exec`，每个入口各对应一条路径，根因归并在该 Sink 或封装方法上）。
- **`check_sanitization`**：黑名单替换（如只过滤 `;` 和 `&` 却漏掉 `\n`、`$()`、反引号、`${IFS}`）一律视为**控制缺失（无效净化）**，必须用代码证据标出黑名单的遗漏。
- **`caller_exposure`**：确认入口的鉴权要求与网络暴露面（公开接口 / 登录用户 / 内网运维）。

## 方法摘要提取指南 (Summarize)
- 对公共命令执行封装方法（如 `ShellRunner#exec(String cmd)`）：
  - 若其直接把入参传给 `sh -c` 或 `Runtime.exec(String)`，摘要记录 `taint_flows: [{from: "param[0]", to: "sink_arg[0]", transform: "shell_c_concat", sanitized: false}]`；
  - 上层业务方法引用该摘要即可直接完成 `locate_exec_sink` 步骤。

## 对抗反驳指南 (Challenge)
1. 检查动态变量在进入命令构造前是否已被强制转型为 `Long` / `Integer` / `UUID` / `Enum`；
2. 检查是否存在严格的全匹配正则（注意区分 `matches("^[a-zA-Z0-9]+$")` 与可被换行绕过的 `find()`）；
3. 若未使用 `sh -c` 而采用参数数组传递，检查可控参数位置是否可能以 `-` 开头触发目标程序的危险选项（Argument Injection）。

## 动态验证方案 (Verify)
- 对照组传入合法值（如 `127.0.0.1`），实验组传入无害探针（如 `127.0.0.1;id` 或 `$(sleep 3)`），比较响应差异与耗时。
- 用 Arthas `watch java.lang.ProcessBuilder start '{target.command()}'` 观察实际执行的命令行，禁止使用破坏性载荷。
