# Corvus

**Corvus** 是一个**证据可校验、多 Agent 协同、技能可热插拔**的 Java 代码安全审计框架。

它以只读源码快照 + 追加写 SQLite 黑板（`run.db`）为核心，将静态多维索引、确定性预筛、Markdown 审计技能（`SKILL.md`）、受租约约束的 MCP 工具代理（`corvus-mcp`）、SHA-256 证据防幻觉校验、异构双模型盲审（`Challenge`）以及 4 视图双图交互工作台整合为一条完整闭环。

> **核心设计原则**：不让大模型直接拍板“安全/有漏洞”，而是由程序把关证据真实性（SHA-256 与逐字比对）、必答步骤完整度、缺口（Gap）阻断、预算刹车与增量复用。

---

## 实测表现（OWASP BenchmarkJava v1.2）

在 [OWASP BenchmarkJava v1.2](https://github.com/OWASP-Benchmark/BenchmarkJava)（2,740 个 Java 源文件，含 251 个 `cmdi` 命令注入真假混合用例）上使用 `corvus` + `claude` CLI（`--adapter claude --no-challenge`）进行实测：

### 1. 静态预筛与索引精度
- **全仓零编译索引**：直接解析源码树与调用图，无需执行 `mvn compile`；
- **1:1 精准单元对齐**：`cmd-injection` 逆向预筛自动折叠 Servlet `doGet → doPost` 委托链路，命中 **`251 / 251`**（静态召回率 **100%**，冗余率 **0%**，`open=0`）。

### 2. 漏洞检出表现（预算 80% 自动风控前已完成 88 单元）

| 统计范围 | 样本数 (N) | TP | FP | TN | FN | TPR | FPR | Precision | Youden Score (TPR − FPR) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Complete only | 77 | 37 | 0 | 40 | 0 | **100.0%** | **0.0%** | **100.0%** | **100.0%** |
| Complete + Partial | 88 | 42 | 0 | 46 | 0 | **100.0%** | **0.0%** | **100.0%** | **100.0%** |

- **Token 与成本控制**：89 次任务实耗 `16.4M tokens`（单单元约 `~184k tokens`，贴合 `corvus plan` 的 `100k–200k` 预估区间）；触及默认 20M 预算的 **80%** 时自动触发 `budget_wind_down`，优雅停止领取剩余 162 个单元并安全转入复核态；
- **防幻觉与故障自愈**：工具证据缺失 `tool_call_id` 或步骤引用不存在摘要时自动触发确定性拒收与重试；中断后可通过 `--resume` 自动回收陈旧租约续跑。

> 说明：上述实测数据覆盖 OWASP BenchmarkJava v1.2 `cmdi` 子集前 88 个已执行单元（单模型 `claude`，未开启异构 `Challenge` 阶段）；剩余 162 个单元因 80% 预算风控自动跳过。

### 3. 实测证据（Evidence）

**OWASP BenchmarkJava `cmdi` 评分脚本输出（88 / 88 全中，Youden Score 100.0%）：**

![OWASP BenchmarkJava cmdi 实测评分](assets/owasp-benchmark-score.jpg)

**交互式路径图与复核工作台（`corvus serve` 实时展示逆向汇聚路径、证据胶囊与按根因归并的正式发现）：**

![Corvus 交互式路径图与复核工作台](assets/owasp-workbench.jpg)

实测产出的正式发现示例（`F-001`）：
> **`F-001 [critical]`** 未认证的 HTTP 参数 `BenchmarkTest02249` 经 `doSomething` 原样传递后拼入 `Runtime.exec(cmd + bar)`。Windows 下 `cmd` 前缀为 `cmd.exe /c `，Shell 元字符（`; | & $()` 反引号）可直接注入；非 Windows 下 `cmd` 为空串，攻击者完全控制程序名与全部参数（例如传入 `sh -c <命令>`），可执行任意系统命令，构成远程命令执行。

---

## 核心能力

- **技能即文档（`skills/*/SKILL.md` + `references/`）**：通过 YAML frontmatter 声明 `unit_mode: entry | sink | config`、预筛规则、必答步骤与图谱列结构，按角色向 Agent 投喂专属审计指南。内置 `tenant-idor`（多租户越权）、`cmd-injection`（命令注入 / RCE）、`deserialization`（反序列化）三类技能。
- **多 Agent 黑板协同**：`Recon`（侦察与约定识别）、`Ranker`（可疑度排序）、`Summarize`（热点方法自底向上摘要复用）、`Analyze`（必答步骤取证）、`Followup`（缺口追问）、`Challenge`（异构盲审反驳）严格通过 SQLite WAL 黑板与租约令牌协同。
- **受控 MCP 工具代理（`corvus-mcp`）**：强制禁用 Agent 内置 Shell/Read 工具，所有代码读取与索引查询统一经 `corvus-mcp` 审计留痕；纯源码项目自动隐藏 `decompile.*` 工具，避免误调反编译。
- **程序化证据校验与完整度门禁**：逐字 + SHA-256 校验快照代码/配置证据，校验 `tool_call_id` 与引用摘要存在性；任一必答步骤存在未解决 `Gap` 时程序禁止人工确认（`confirmed`），杜绝“猜出来的高危”。
- **内置多维索引与反编译 / 多 JDK 支持**：纯 Python `tree-sitter-java` + `lxml` 解析 Java AST、调用图、Web/Servlet/MQ/RPC 入口、RCE/反序列化 Sink、MyBatis XML `${}`/`#{}`、`pom.xml`/`application.yml`；支持注册 JAR/WAR 制品（Vineflower / CFR / `javap`）与多 JDK 配置切换。
- **4 视图双图工作台（`corvus serve` & `corvus graph`）**：
  - `01 准备与门禁`：查看/调整技能、确认项目约定、配置预算；
  - `02 Agent 运行态`：Neo4j 风格实时探索与尝试演化图（重试、命中摘要、剪枝、缺口阻断、Challenge 反驳）；
  - `03 路径图与复核`：按技能自适应的 4 列路径图，支持实时裁决与共享摘要级联失效；
  - `04 交付报告`：按根因自动归并 Finding，一键导出离线 HTML 图谱及 Markdown / JSON 报告。

---

## 安装

环境要求：**Python 3.11+**

```bash
git clone https://github.com/Gary-yang1/Corvus.git
cd Corvus
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

如需调用真实大模型，请确保本机已安装并登录对应 CLI：
- **主分析 Agent**：[Claude Code CLI](https://docs.anthropic.com/en/docs/claude-code)（`claude` 命令可用）
- **异构盲审 Challenge（可选）**：[Codex CLI](https://github.com/openai/codex)（`codex` 命令可用）

---

## 快速开始

### 1. 零费用体验（内置示例 + Mock 模式）

```bash
# 初始化内置示例项目
corvus init examples/sample --workspace .corvus-demo

# 查看预筛结果与 Token 预算估算
corvus plan -w .corvus-demo

# 确认必需的项目约定（满足门禁）
corvus conventions \
  --set tenant.identity_source=MemberContext#tenantId \
  --set tenant.column=tenant_id \
  --confirm-all -w .corvus-demo

# 使用内置 mock 跑通全流程
corvus run --adapter mock -w .corvus-demo

# 启动本地 4 视图交互工作台（http://127.0.0.1:8765）
corvus serve --port 8765 -w .corvus-demo
```

### 2. 使用真实大模型审计 Java 仓库

```bash
# 1) 初始化目标仓库（可按需启用一个或多个技能）
corvus init /path/to/java-repo \
  --skills cmd-injection \
  --workspace .corvus-audit

# 2) 查看预筛单元数、热点方法与 Token 预估
corvus plan -w .corvus-audit

# 3) （可选）先跑 Recon 自动探测技术栈与项目约定，再人工确认门禁
corvus recon --adapter claude -w .corvus-audit
corvus conventions --confirm-all -w .corvus-audit

# 4) 启动真实模型审计
#    - 仅单模型（使用本机 claude CLI 默认模型，跳过盲审）：
corvus run --adapter claude --no-challenge -w .corvus-audit

#    - 指定具体模型 + 开启 Codex 异构盲审对抗：
corvus run \
  --adapter claude --model sonnet \
  --challenge-adapter codex --challenge-model gpt-5.4 \
  -w .corvus-audit

#    - 若预估超出预算上限或中断后继续，可加 --accept-plan / --resume：
corvus run --adapter claude --no-challenge --accept-plan --resume -w .corvus-audit
```

### 3. 复核、可视化与报告导出

```bash
# 查看运行进度、覆盖率与正式发现
corvus status -w .corvus-audit

# 查看预筛单元列表（可强行重新纳入被排除的单元）
corvus units -w .corvus-audit
corvus units --include-excluded <UNIT_ID> -w .corvus-audit

# 终端查看与交互式复核假设
corvus review -w .corvus-audit
corvus show <HYP_ID> -w .corvus-audit
corvus review <HYP_ID> --interactive -w .corvus-audit
corvus review <HYP_ID> --confirm --reason "入口参数未经净化直接拼入命令" -w .corvus-audit

# 启动 Web 工作台（远端服务器/Kali 可监听 0.0.0.0）
corvus serve --host 0.0.0.0 --port 8765 -w .corvus-audit

# 导出独立离线 HTML 图谱与 Markdown / JSON 报告
corvus graph -w .corvus-audit
corvus report -w .corvus-audit
corvus report --format json -w .corvus-audit
```

### 4. 增量审计与清理重跑

- **增量复审（复用未变更文件的摘要、证据与人工裁决）**：
  ```bash
  # 在基线批次产出报告后，基于最新批次增量初始化
  corvus init /path/to/java-repo --skills cmd-injection --base latest -w .corvus-audit
  ```
- **彻底清缓存重跑**：Corvus 无任何全局隐藏缓存，全部状态与缓存均位于 workspace 目录中，直接删除重建即可：
  ```bash
  rm -rf .corvus-audit
  ```

---

## 二进制制品反编译与多 JDK 配置

当目标代码依赖闭源 JAR/WAR 或需在不同 JDK 版本下运行反编译工具时：

```bash
# 查看本机自动探测到的 JDK
corvus tools jdk

# 初始化时绑定二进制制品与项目 JDK
corvus init ./my-legacy-app \
  --artifact ./build/app.jar \
  --jdk /path/to/jdk-8 \
  --workspace .corvus-legacy

# 注册多套 JDK Profile 并在不同版本间切换（自动兼容 macOS .jdk bundle）
corvus tools jdk \
  --add-profile 8=/path/to/jdk-8 \
  --add-profile 17=/path/to/jdk-17 \
  17 -w .corvus-legacy

# 检查反编译引擎（Vineflower / CFR / javap）与 JDK 就绪状态
corvus tools doctor -w .corvus-legacy
```

也可在 `<workspace>/run_001/corvus.yaml` 中为不同工具单独覆盖 JDK（例如目标应用用 JDK 8，反编译器用 JDK 17）：

```yaml
jdk:
  active: "8"
  profiles:
    "8": /path/to/jdk-8
    "17": /path/to/jdk-17
tools:
  decompiler:
    engines: [vineflower, cfr]
    jdk: "17"
```

---

## 自定义审计技能

所有内置技能位于 `skills/` 目录，可通过 `corvus skills list` 与 `corvus skills show <id>` 查看。新增自定义漏洞类型只需新建 `skills/<your-skill>/SKILL.md`（及可选 `references/*.md`）：
- 在 YAML frontmatter 中声明 `id`、`version`、`unit_mode`（`entry` / `sink` / `config`）、`prefilter`、`required_steps`、`confirm_when` / `dismiss_when`、`graph_columns`；
- 在正文按 `## Recon` / `## Summarize` / `## Analyze` / `## Challenge` 分节编写各角色指南；
- 在 `corvus.yaml` 配置 `skills.custom_dir` 或直接放入 `skills/` 目录即可生效。

---

## 常用 CLI 命令速查

| 命令 | 说明 |
|---|---|
| `corvus init <repo> -w <ws>` | 冻结只读快照、建索引、执行确定性预筛 |
| `corvus plan -w <ws>` | 展示预筛汇总、热点方法与分角色 Token/费用预估 |
| `corvus recon -w <ws>` | 运行 Recon Agent 自动识别技术栈与约定候选 |
| `corvus conventions --confirm-all -w <ws>` | 配置并确认项目约定，解锁运行门禁 |
| `corvus run --adapter claude -w <ws>` | 运行多 Agent 黑板调度器（支持 `--model`、`--challenge-adapter`、`--resume`、`--accept-plan`） |
| `corvus status -w <ws>` | 查看覆盖率、假设数量与按根因归并的正式发现 |
| `corvus review / show -w <ws>` | 终端查看证据链并提交人工裁决（含 `--interactive` TUI） |
| `corvus serve -w <ws>` | 启动 4 视图双图实时工作台 |
| `corvus graph / report -w <ws>` | 导出独立离线 HTML 图谱与 Markdown / JSON 报告 |
| `corvus tools jdk / doctor` | 多 JDK 管理与反编译/工具链体检 |
| `corvus eval all --adapter mock` | 运行内置 4 套基准靶场的自动化评测门禁 |

---

## 开发测试与回归门禁

```bash
# 运行完整单元测试与端到端回归测试
pytest -v

# 运行内置 4 套标注靶场的评测门禁（召回率、误报率、抗提示词注入、摘要省 Token 验证）
corvus eval all --adapter mock
```
