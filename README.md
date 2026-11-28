# Corvus

**Corvus** is an evidence-checked, multi-agent Java code security auditing framework built around an append-only SQLite blackboard, hot-pluggable Markdown Audit Skills (`SKILL.md` + `references/`), heterogeneous blind challenge review, and a zero-build 4-view dual-graph workbench.

## Key Capabilities

- **Skill-as-Markdown (`skills/*/SKILL.md`)**: Extend vulnerability detection by editing YAML frontmatter contracts (`unit_mode: entry | sink | config`, `prefilter`, `required_steps`, `graph_columns`) and role-scoped Markdown guides. Ships with `tenant-idor`, `cmd-injection`, and `deserialization` skills.
- **Multi-Agent Blackboard Coordination**: Isolated roles (`Recon`, `Ranker`, `Summarize`, `Analyze`, `Followup`, blind `Challenge`) collaborate strictly through an append-only SQLite WAL blackboard (`run.db`) and a lease-bound MCP tool broker (`corvus-mcp`).
- **Program-Verified Evidence & Completeness**: Every code/config anchor is verified against the read-only snapshot via SHA-256; unit completion (`verified_safe` vs `has_hypothesis` vs `partial`) is derived strictly by the engine; unresolved gaps block confirmation.
- **Built-in Multi-Dimensional Indexer & Decompiler**: Pure-Python `tree-sitter-java` + `lxml` indexing (Java AST, call graph, Web/Filter/MQ/RPC entries, RCE/deserialization sinks, MyBatis XML `${}`/`#{}`, `pom.xml`/`application.yml`) plus JAR/WAR registration and Vineflower/CFR/`javap` support.
- **Multi-JDK Configuration**: Configure per-project and per-tool JDK homes or named profiles (`jdk.profiles`, `--jdk`, `corvus tools jdk`) with automatic macOS `.jdk` bundle resolution.
- **Dual-Graph 4-View Workbench (`corvus serve` & `corvus graph`)**:
  - `01 Setup & Gate`: inspect/edit skills, confirm conventions, adjust token budget;
  - `02 Agent Monitor`: live Neo4j-style Exploration & Attempt Graph showing retries, summary hits, pruning, gaps, and Challenge rays;
  - `03 Path Graph & Review`: 4-column adaptive code path graph with live verdicts and summary cascade invalidation;
  - `04 Report`: real-time root-cause merged findings and Markdown/JSON export.

## Installation

Requires Python 3.11+:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Quick Start

```bash
# 1. Initialize a run on the bundled sample app
corvus init examples/sample --workspace .corvus-demo

# 2. Review plan and confirm required project conventions
corvus plan -w .corvus-demo
corvus conventions \
  --set tenant.identity_source=MemberContext#tenantId \
  --set tenant.column=tenant_id \
  --confirm-all -w .corvus-demo

# 3. Run multi-agent pipeline (use `--adapter mock` for zero-cost demo, or `--adapter claude`)
corvus run --adapter mock -w .corvus-demo

# 4. Launch the interactive local workbench (http://127.0.0.1:8765)
corvus serve --port 8765 -w .corvus-demo

# Or export standalone offline HTML / Markdown report
corvus graph -w .corvus-demo
corvus report -w .corvus-demo
```

## Multi-JDK Configuration

```bash
# Discover local JDKs or switch active JDK profile
corvus tools jdk
corvus init ./my-legacy-app --jdk /path/to/jdk-8 --workspace .corvus-legacy
corvus tools jdk --add-profile 8=/path/to/jdk-8 --add-profile 17=/path/to/jdk-17 17 -w .corvus-legacy
corvus tools doctor -w .corvus-legacy
```

Per-tool override in `corvus.yaml` (e.g. target app on JDK 8, decompiler on JDK 17):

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

## Benchmark Evaluation & Testing

```bash
# Run full test suite
pytest -v

# Run benchmark evaluation across the 4 labelled fixture apps
corvus eval all --adapter mock
```
