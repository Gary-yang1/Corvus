# Corvus

**Corvus** is an evidence-checked, multi-agent Java code security auditing framework built around a read-only source snapshot, an append-only SQLite WAL blackboard (`run.db`), hot-pluggable Markdown Audit Skills (`SKILL.md` + `references/`), lease-bound MCP tool brokering (`corvus-mcp`), heterogeneous blind challenge review, and a zero-build 4-view dual-graph workbench.

> **Core design principle**: LLMs never rubber-stamp security verdicts. Deterministic engine gates verify every code/config anchor (verbatim quote + SHA-256), `tool_call_id` provenance, required-step completeness, unresolved gap blocking, token budget wind-down, and incremental reuse.

---

## Real-World Evaluation (OWASP BenchmarkJava v1.2)

Evaluated on [OWASP BenchmarkJava v1.2](https://github.com/OWASP-Benchmark/BenchmarkJava) (2,740 Java source files, including 251 mixed true/false `cmdi` command-injection test cases) using `corvus` with Claude CLI (`--adapter claude --no-challenge`):

### 1. Static Indexing & Prefilter Precision
- **Zero-compilation indexing**: Parses the entire repository directly via built-in `tree-sitter-java` + `lxml` without running `mvn compile`.
- **1:1 unit alignment**: The `cmd-injection` backward-slice prefilter automatically collapses Servlet `doGet → doPost` delegation chains into a single unit per sink, matching **`251 / 251`** `cmdi` test cases (**100%** static recall, **0%** duplicate fan-out, `open=0`).

### 2. Detection Performance (88 Units Completed Before 80% Budget Wind-Down)

| Scope | Cases (N) | TP | FP | TN | FN | TPR | FPR | Precision | Youden Score (TPR − FPR) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Complete only | 77 | 37 | 0 | 40 | 0 | **100.0%** | **0.0%** | **100.0%** | **100.0%** |
| Complete + Partial | 88 | 42 | 0 | 46 | 0 | **100.0%** | **0.0%** | **100.0%** | **100.0%** |

- **Token efficiency & budget guard**: 89 tasks consumed `16.4M tokens` (~`184k tokens/unit`, matching `corvus plan`'s `100k–200k` cold-start estimate). Upon reaching **80%** of the default 20M token budget, `budget_wind_down` automatically stopped claiming the remaining 162 units and transitioned cleanly to `review_pending`.
- **Anti-hallucination & crash recovery**: Evidence missing a valid `tool_call_id` or referencing nonexistent summaries is rejected by the deterministic validator and automatically retried; interrupted runs recover stale leases cleanly with `--resume`.

> Note: These numbers cover the first 88 evaluated `cmdi` units in OWASP BenchmarkJava v1.2 under a single-model run (`claude`, with blind `Challenge` disabled); the remaining 162 units were gracefully skipped by the 80% budget wind-down guard.

### 3. Evaluation Evidence

**OWASP BenchmarkJava `cmdi` scoring output (88 / 88 exact match, 100.0% Youden Score):**

![OWASP BenchmarkJava cmdi evaluation score](assets/owasp-benchmark-score.jpg)

**Interactive Path Graph & Review Workbench (`corvus serve` displaying bottom-up sink paths, verified evidence capsules, and root-cause merged findings):**

![Corvus interactive path graph and review workbench](assets/owasp-workbench.jpg)

Sample verified finding produced during the run (`F-001`):
> **`F-001 [critical]`** Unauthenticated HTTP parameter `BenchmarkTest02249` flows unmodified through `doSomething` into `Runtime.exec(cmd + bar)`. On Windows, `cmd` prefixes `cmd.exe /c `, allowing direct shell metacharacter injection (`;`, `|`, `&`, `$()`, backticks); on non-Windows systems, `cmd` is empty, giving the attacker full control over the executable name and arguments (e.g., `sh -c <cmd>`) for arbitrary remote command execution.

---

## Key Capabilities

- **Skill-as-Markdown (`skills/*/SKILL.md` + `references/`)**: Define new vulnerability classes with YAML frontmatter contracts (`unit_mode: entry | sink | config`, `prefilter`, `required_steps`, `confirm_when`/`dismiss_when`, `graph_columns`) and role-scoped Markdown guides. Ships with **15 built-in skills** covering RCE, SQLi, deserialization, SSRF, XXE, file traversal/upload/ZipSlip, expression/SSTI, JNDI/JDBC URL injection, auth bypass/BFLA, tenant IDOR, XSS/open redirect/CRLF, weak crypto/hardcoded secrets, LDAP/XPath/NoSQL/Lua injection, framework config exposure, and dependency CVE reachability.
- **Multi-Agent Blackboard Coordination**: Isolated roles (`Recon`, `Ranker`, `Summarize`, `Analyze`, `Followup`, blind `Challenge`) collaborate exclusively through the append-only SQLite WAL blackboard (`run.db`) and lease-bound tokens.
- **Controlled MCP Tool Broker (`corvus-mcp`)**: Disables built-in shell/file tools on CLI agents so every code read and index query goes through `corvus-mcp` with audit logs and SHA-256 digests. Automatically hides `decompile.*` tools on source-only runs with no registered binary artifacts.
- **YASA-MCP Semantic Call Graph & Code Intelligence ([YASA-Engine](https://github.com/antgroup/YASA-Engine))**: Zero-compilation UAST + CodeGraph integration managed via `corvus tools yasa install` into project-local `.yasamcp/`. Stages an isolated hard-linked `<run_dir>/.yasa/` workspace over `src/` + `decompiled/`, proxies 9 read-only `yasa.*` tools through `corvus-mcp` (pinned `project_path`, path sanitization, audit log & per-generation cache, strictly observing ADR-002), auto-refreshes after `corvus recon` dependency materialization, and performs additive-only unresolved-edge enrichment during indexing.
- **Program-Verified Evidence & Completeness**: Verifies verbatim snapshot quotes via SHA-256, checks `tool_call_id` and method-summary references before persistence, derives unit status (`verified_safe` / `has_hypothesis` / `partial`) programmatically, and blocks confirmation whenever any required step carries an unresolved `Gap`.
- **Built-in Multi-Dimensional Indexer, 3-Stage Discovery, Direct JAR/WAR Auditing & Multi-JDK Support**: Pure-Python `tree-sitter-java` + `lxml` indexing (Java AST, call graph, Web/Servlet/Filter/WebSocket/Netty/GraphQL/Struts2/MQ/RPC entries, RCE/deserialization sinks, weak-match & keyword fallbacks, MyBatis XML `${}`/`#{}`, `pom.xml`/`application.yml`/`web.xml`), 3-stage `corvus recon` closed-loop discovery (agent-emitted project rules → deterministic guardrail validation & full re-indexing → coverage anomaly audit), direct auditing of standalone `.jar` and `.war` archives (plain JAR, Spring Boot fat JAR, Java EE WAR via Vineflower / CFR / `javap`), and per-project / per-tool JDK profile switching.
- **4-View Dual-Graph Workbench (`corvus serve` & `corvus graph`)**:
  - `01 Setup & Gate`: inspect/edit skills, confirm project conventions, tune token budgets;
  - `02 Agent Monitor`: live Neo4j-style Exploration & Attempt Graph showing retries, summary cache hits, pruning, gaps, and Challenge rays;
  - `03 Path Graph & Review`: 4-column adaptive code path graph with live verdicts and summary cascade invalidation;
  - `04 Report`: real-time root-cause merged findings with offline HTML / Markdown / JSON export.

---

## Installation

Requires **Python 3.11+**:

```bash
git clone https://github.com/Gary-yang1/Corvus.git
cd Corvus
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

For real LLM audits, install and authenticate the corresponding local CLI(s):
- **Primary analysis agent**: [Claude Code CLI](https://docs.anthropic.com/en/docs/claude-code) (`claude` in `PATH`)
- **Heterogeneous blind challenge (optional)**: [Codex CLI](https://github.com/openai/codex) (`codex` in `PATH`)

---

## Quick Start

### 1. Zero-Cost Demo (Bundled Sample + Mock Mode)

```bash
# Initialize a run on the bundled sample app
corvus init examples/sample --workspace .corvus-demo

# Inspect prefilter summary and p50/p90 token estimates
corvus plan -w .corvus-demo

# Confirm required project conventions to unlock the run gate
corvus conventions \
  --set tenant.identity_source=MemberContext#tenantId \
  --set tenant.column=tenant_id \
  --confirm-all -w .corvus-demo

# Run the full pipeline with the built-in mock adapter
corvus run --adapter mock -w .corvus-demo

# Launch the interactive 4-view local workbench (http://127.0.0.1:8765)
corvus serve --port 8765 -w .corvus-demo
```

### 2. Auditing a Real Java Repository with LLMs

```bash
# 1) Initialize the target repository with one or more skills
corvus init /path/to/java-repo \
  --skills cmd-injection \
  --workspace .corvus-audit

# 2) Review unit counts, hot methods, and token cost estimates
corvus plan -w .corvus-audit

# 3) (Optional) Run 3-stage Recon (stack conventions + project discovery_rules.json + re-index + coverage audit)
corvus recon --adapter claude -w .corvus-audit          # pass --no-audit to skip Phase 3 coverage audit
corvus targets list -w .corvus-audit                    # inspect indexed, recon_rule, recon_audit, fallback & user targets
corvus targets add com.acme.DbUtil#rawConnect --kind sink --skill jndi-jdbc-injection -w .corvus-audit
corvus conventions --confirm-all -w .corvus-audit

# 4) Execute the multi-agent scheduler
#    - Single model (uses your local Claude CLI default model, skips Challenge):
corvus run --adapter claude --no-challenge -w .corvus-audit

#    - Explicit models + heterogeneous Codex blind Challenge:
corvus run \
  --adapter claude --model sonnet \
  --challenge-adapter codex --challenge-model gpt-5.4 \
  -w .corvus-audit

#    - Override an over-budget plan or recover after interruption:
corvus run --adapter claude --no-challenge --accept-plan --resume -w .corvus-audit
```

### 3. Retroactive Blind Challenge, Review, Visualization & Report Export

```bash
# Run standalone blind Challenge on pending hypotheses with a custom adapter/model
corvus challenge --adapter codex --model gpt-5.4 -w .corvus-audit
corvus challenge --adapter claude --model opus --auto-dismiss -w .corvus-audit

# Blind Challenge + automated review (auto-dismiss refuted, auto-confirm gap-free not_found >= 0.75)
corvus challenge --adapter codex --model gpt-5.4 --auto-dismiss --auto-confirm --min-score 0.75 -w .corvus-audit

# Check coverage, hypotheses, and root-cause merged findings
corvus status -w .corvus-audit

# Inspect prefiltered units (or force re-admit an excluded unit)
corvus units -w .corvus-audit
corvus units --include-excluded <UNIT_ID> -w .corvus-audit

# Review hypotheses in the terminal (or interactive TUI)
corvus review -w .corvus-audit
corvus show <HYP_ID> -w .corvus-audit
corvus review <HYP_ID> --interactive -w .corvus-audit
corvus review <HYP_ID> --confirm --reason "Unvalidated HTTP param reaches Runtime.exec" -w .corvus-audit

# Inspect or explicitly resolve/waive open gaps with an audit trail (unlocks partial units & score cap)
corvus gaps -w .corvus-audit
corvus gaps --resolve-all --reason "Accepted default deployment configuration" -w .corvus-audit

# Launch the live web workbench (auto-syncs CLI changes every 5s; bind 0.0.0.0 for remote hosts)
corvus serve --host 0.0.0.0 --port 8765 -w .corvus-audit

# Export standalone offline HTML graph and Markdown / JSON reports
corvus graph -w .corvus-audit
corvus report -w .corvus-audit
corvus report --format json -w .corvus-audit
```

### 4. Incremental Audits & Resetting Cache

- **Incremental re-audit** (inherits verified summaries, evidence, and human verdicts for unchanged files):
  ```bash
  # After generating a report on the baseline run:
  corvus init /path/to/java-repo --skills cmd-injection --base latest -w .corvus-audit
  ```
- **Clean reset**: Corvus keeps zero global hidden caches; all index data, tool caches, and run state live inside the workspace directory:
  ```bash
  rm -rf .corvus-audit
  ```

---

## Direct JAR/WAR Auditing & Multi-JDK Configuration

Corvus can audit standalone compiled **`.jar`** and **`.war`** archives directly without a source repository — automatically recognizing **plain JARs**, **Spring Boot fat JARs** (`BOOT-INF/classes` + `BOOT-INF/lib`, skipping Spring Boot loader classes), and **Java EE WARs** (`WEB-INF/classes` + `WEB-INF/web.xml` + `WEB-INF/lib`):

```bash
# Audit a standalone Spring Boot fat JAR or plain JAR directly (auto-detects Vineflower or CFR from filename)
corvus init /path/to/app.jar \
  --decompiler /path/to/vineflower.jar \
  --workspace .corvus-jar

# Or set CORVUS_VINEFLOWER_JAR / CORVUS_CFR_JAR once (persisted into run_dir/corvus.yaml automatically)
export CORVUS_VINEFLOWER_JAR=/path/to/vineflower.jar
corvus init /path/to/legacy-portal.war --workspace .corvus-war

# Shaded / uber JAR: restrict decompilation to your own packages
corvus init /path/to/shaded.jar --package com.acme --package com.partner -w .corvus-shaded

# Multi-module Spring Boot JAR / WAR: also decompile internal modules bundled under BOOT-INF/lib or WEB-INF/lib
corvus init /path/to/portal.war --include-lib 'acme-*.jar' -w .corvus-portal

# Attach extra runtime dependency JARs (-a) or run an incremental JAR-to-JAR audit (--base latest)
corvus init /path/to/app-1.1.jar -a /path/to/extra-lib.jar --base latest -w .corvus-jar
```

During archive initialization, Corvus:
1. Freezes the original `.jar`/`.war` under `<run_dir>/artifacts/` so `decompile.class`, `decompile.find`, and `decompile.bytecode` (`javap`) remain available on demand for nested `BOOT-INF/lib` / `WEB-INF/lib` dependency classes.
2. Decompiles the application's own classes into the read-only `<run_dir>/src/src/main/java/` snapshot and extracts configuration/MyBatis/Maven/web descriptors (`application*.yml`, `*.properties`, `*.xml`, `WEB-INF/web.xml`, `*.jsp`, `META-INF/MANIFEST.MF`, `pom.xml`).
3. Synthesizes `META-INF/corvus-archive/pom.xml` from embedded `BOOT-INF/lib` / `WEB-INF/lib` / shaded coordinates so `q.deps`, `deserialization` prefiltering, and evidence verification see exact bundled library versions.
4. Runs the exact same indexing, prefiltering, `corvus plan`, `corvus run`, `corvus challenge`, `corvus serve`, and `corvus report` pipeline as a source repository.

When auditing source repositories alongside binary artifacts or pinning specific JDK versions:

```bash
# Auto-discover local JDK installations
corvus tools jdk

# Initialize a source repository with a binary artifact and pinned JDK
corvus init ./my-legacy-app \
  --artifact ./build/app.jar \
  --decompiler /path/to/vineflower.jar \
  --jdk /path/to/jdk-8 \
  --workspace .corvus-legacy

# Register named JDK profiles and switch versions (handles macOS .jdk bundles)
corvus tools jdk \
  --add-profile 8=/path/to/jdk-8 \
  --add-profile 17=/path/to/jdk-17 \
  17 -w .corvus-legacy

# Verify decompiler engines (Vineflower / CFR / javap) and active JDK
corvus tools doctor -w .corvus-legacy
```

Per-tool JDK override in `<workspace>/run_001/corvus.yaml` (e.g., target app on JDK 8, decompiler on JDK 17):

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

## YASA-MCP Integration (`antgroup/YASA-Engine`)

Corvus integrates Ant Group's [YASA-Engine (`yasamcp`)](https://github.com/antgroup/YASA-Engine) as a zero-compilation semantic symbol and call-graph engine managed directly through `corvus` commands:

```bash
# Install yasamcp + native engines (yasa, codegraph, ripgrep, scc) into project-local .yasamcp/
corvus tools yasa install

# Inspect installation health, native engines, and workspace cache status
corvus tools doctor
corvus tools yasa status -w .corvus-audit

# Initialize a run with YASA enabled (or pass --yasa-install to install on demand)
corvus init /path/to/java-repo --yasa -w .corvus-audit

# Retrofit an existing workspace (indexes both src/ and materialized decompiled/ files)
corvus tools yasa prepare -w .corvus-audit

# Query YASA directly through the audited ToolBroker
corvus tool yasa.search_symbol keyword=OrderController -w .corvus-audit
corvus tool yasa.call_graph target=OrderController.query depth=3 -w .corvus-audit
```

Key guarantees:
- **Project-local hidden storage**: Binaries install under `<project_root>/.yasamcp/` (git-ignored and excluded from source snapshots); per-run indexes and isolated `$HOME` live under `<run_dir>/.yasa/`, never modifying read-only `<run_dir>/src/`.
- **Single security perimeter (`corvus-mcp`)**: All 9 read-only tools (`yasa.search_symbol`, `yasa.class_info`, `yasa.function`, `yasa.file_search`, `yasa.api`, `yasa.callees`, `yasa.callers`, `yasa.call_graph`, `yasa.imports`) are proxied through `ToolBroker` with `project_path` pinned server-side, host paths stripped back to snapshot-relative paths, and outputs treated strictly as leads (excluded from `NEGATIVE_PROOF_OPS`, ADR-002).
- **Additive-only graph enrichment**: When a run's YASA cache is ready (`yasa.mode != off`), `build_index()` supplements unresolved Java call edges (`resolved=0`) from YASA's `codegraph.db` without ever deleting or mutating existing edges (ADR-007).
- **Optional config in `corvus.yaml`**:
  ```yaml
  yasa:
    mode: auto               # auto | on | off
    include_decompiled: true
    auto_install: false
  ```

---

## Built-in Audit Skills (15) & Authoring Custom Skills

Inspect built-in skills with `corvus skills list` and `corvus skills show <id>`:

| Skill ID | Mode | Coverage |
|---|---|---|
| `cmd-injection` | `sink` | OS command execution (`Runtime.exec`, `ProcessBuilder`, Commons Exec) |
| `deserialization` | `sink` | Java `ObjectInputStream`, `XMLDecoder`, Fastjson / Fastjson2, Jackson polymorphic typing, SnakeYAML, Hessian, XStream, Kryo, `SerializationUtils` |
| `sql-injection` | `sink` | MyBatis `${}`, JDBC `Statement` / dynamic `prepareStatement`, `JdbcTemplate`, JPA/Hibernate, MyBatis-Plus `apply`/`last`/`inSql` |
| `path-traversal-file` | `sink` | Arbitrary file read/write/delete, path traversal, `MultipartFile#transferTo` upload, ZipSlip |
| `ssrf` | `sink` | `URL`, `HttpClient`, `OkHttp`, `RestTemplate`, `WebClient`, `Jsoup`, Hutool `HttpUtil` (protocol, private IP/metadata, redirect bypass) |
| `expression-injection` | `sink` | SpEL, OGNL, MVEL, Groovy, `ScriptEngine`, Velocity, FreeMarker, Bean Validation EL, JEXL, Commons Text (`StringSubstitutor`) |
| `xxe` | `sink` | DOM, SAX, StAX, `Transformer`, `Validator`, dom4j, JDOM, JAXB `Unmarshaller`, `XMLReader` |
| `jndi-jdbc-injection` | `sink` | `InitialContext`/`JndiTemplate` lookup, dynamic JDBC URLs (MySQL, H2, PostgreSQL, Derby, DB2) |
| `auth-bypass-bfla` | `entry` | Broken function-level authorization, Spring Security/Shiro/Filter path bypass, JWT verification flaws |
| `tenant-idor` | `entry` | Multi-tenant horizontal privilege escalation and missing `tenant_id` isolation |
| `spring-config-exposure` | `config` | Actuator (`heapdump`/`env`/`jolokia`/`gateway`), H2 Console, Druid, Swagger, wildcard CORS+credentials, `web.xml` |
| `xss-open-redirect` | `sink` | Reflected XSS (`getWriter`), open redirect (`sendRedirect`/`RedirectView`), CRLF response header injection |
| `crypto-secrets` | `sink` | Hardcoded secrets in `application*.yml`/`.properties`, weak ciphers/hashes (`AES/ECB`, `DES`, `MD5`), JWT weak keys, TLS verification bypass |
| `ldap-xpath-nosql-injection` | `sink` | LDAP `DirContext`/`LdapTemplate`, XPath, MongoDB `Document.parse`/`BasicQuery`, Redis Lua injection |
| `dependency-cve-reachability` | `config` | High-risk dependency CVE verification correlated with actual code/config reachability (`pom.xml`, Gradle, JAR/WAR `BOOT-INF/lib` / `WEB-INF/lib`) |

To add a new vulnerability class, create `skills/<your-skill>/SKILL.md` (plus optional `references/*.md`):
- Declare `id`, `version`, `unit_mode` (`entry` / `sink` / `config`), `prefilter`, `required_steps`, `confirm_when`/`dismiss_when`, and `graph_columns` in YAML frontmatter;
- Write role-scoped guidance under `## Recon`, `## Summarize`, `## Analyze`, `## Challenge`, and `## Verify`;
- Place it under `skills/` or point `skills.custom_dir` in `corvus.yaml` to your custom directory.

---

## CLI Reference

| Command | Description |
|---|---|
| `corvus init <repo\|app.jar\|app.war> -w <ws>` | Freeze read-only snapshot (repo or decompiled `.jar`/`.war`), build index, prefilter, and prepare YASA (`--yasa`/`--no-yasa`) |
| `corvus plan -w <ws>` | Show prefilter breakdown, hot methods, and per-role token/cost estimates |
| `corvus recon [--no-audit] -w <ws>` | Run 3-stage Recon: detect stack conventions & project `discovery_rules.json`, re-index, and audit coverage blind spots |
| `corvus targets list / add -w <ws>` | List discovered targets (`--kind`, `--source`) or manually add custom entry/sink/config targets into `corvus.yaml` + prefilter |
| `corvus conventions --confirm-all -w <ws>` | Set and confirm project conventions to satisfy the run gate |
| `corvus run --adapter claude -w <ws>` | Run multi-agent scheduler (`--model`, `--challenge-adapter`, `--resume`, `--accept-plan`) |
| `corvus challenge --adapter codex --model ... -w <ws>` | Run blind Challenge on existing hypotheses with custom adapter/model (`--auto-dismiss`, `--auto-confirm`, `--rerun`) |
| `corvus status -w <ws>` | Show unit coverage, hypothesis queue, and root-cause merged findings |
| `corvus review / show -w <ws>` | Inspect evidence chains and record human verdicts (`--interactive` TUI supported) |
| `corvus gaps [--resolve-all --reason ...] -w <ws>` | List open gaps or explicitly waive/resolve them with signed audit trail |
| `corvus serve -w <ws>` | Launch the live 4-view dual-graph web workbench (with auto-sync) |
| `corvus graph / report -w <ws>` | Export standalone offline HTML graph and Markdown / JSON reports |
| `corvus tools jdk / mvn / yasa / doctor` | Manage multi-JDK profiles, Maven cache, YASA-MCP install/prepare, and check toolchain readiness |
| `corvus eval all --adapter mock` | Run automated benchmark gates across the 4 bundled fixture apps |

---

## Testing & Benchmark Gates

```bash
# Run full unit & end-to-end test suite
pytest -v

# Run automated benchmark evaluation across the 4 labelled fixture apps
corvus eval all --adapter mock
```
