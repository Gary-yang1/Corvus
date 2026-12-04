(() => {
  "use strict";

  // ==================== 1. 全局黑板状态与数据初始化 ====================
  const $ = (id) => document.getElementById(id);
  const batch = JSON.parse($("batch-data").textContent);
  const svg = $("network");
  const inspector = $("inspector");
  const inspectorSub = $("inspector-sub");

  const skills = (batch.skills || []).map((s) => ({ ...s, enabled: true }));
  const skillById = new Map(skills.map((s) => [s.id, s]));
  const summaries = {};
  for (const [k, v] of Object.entries(batch.summaries || {})) summaries[k] = { ...v };
  const symbols = batch.symbols;
  const allUnits = batch.units.map((u) => ({ ...u }));
  const allCases = allUnits.filter((u) => u.case_id);
  const caseById = new Map(allCases.map((u) => [u.case_id, u]));
  const conventions = new Map(batch.conventions.map((c) => [c.id, { ...c, confirmed: c.confirmed ?? true }]));
  const agentsMeta = batch.agents || [];
  const planMeta = batch.plan_estimates || { budget_tokens_default: 3000000, warn_ratio: 0.8, rows: [] };
  const timeline = batch.timeline || [];
  const baseToolCalls = batch.tool_calls || [];
  const exploreData = batch.explore_graph || { width: 1180, height: 580, clusters: [], nodes: [], edges: [], cursors: {} };
  const exploreNodeById = new Map((exploreData.nodes || []).map((n) => [n.id, n]));
  const exploreEdgeById = new Map((exploreData.edges || []).map((e) => [e.id, e]));

  const VERDICT = { confirmed: "已确认", dismissed: "已排除", inconclusive: "证据不足", pending: "待复核", stale: "待重核" };
  const STATE = {
    complete: "完整", partial: "部分完成", excluded: "预筛排除", pending: "待分析", in_progress: "分析中",
    failed: "失败", skipped_budget: "预算跳过", inherited: "增量继承",
  };
  const STANCE = { support: "支持", refute: "反驳", context: "背景" };
  const CONTROL = { missing: "缺失", present: "有效", unknown: "无法判断" };
  const KIND = {
    entry: "起点 / 入口", mapper: "映射 / 校验层", interface: "接口 / 拼接点",
    statement: "执行 / 控制点", unknown: "快照外实现", table: "汇聚点 / 依赖面",
  };
  const COLUMN = { entry: 0, mapper: 1, interface: 1, statement: 2, unknown: 2, table: 3 };
  const COLUMN_WIDTH = [228, 212, 224, 174];
  const GAP = 42;
  const H = 76;
  const STRIP_Y = 50;
  const PITCH = 108;
  const TOP = 76;

  // 可变黑板状态（支持页面内实时交互并联动全部 4 个视图）
  const liveReviews = batch.reviews.map((r) => ({ ...r }));
  let revision = batch.revision || liveReviews.length;
  const validSummaryKeys = new Set(
    Object.values(summaries)
      .filter((s) => s.status !== "superseded")
      .map((s) => s.skill + "|" + s.symbol)
  );
  const supersededSummaries = new Set(
    Object.values(summaries)
      .filter((s) => s.status === "superseded" && !validSummaryKeys.has(s.skill + "|" + s.symbol))
      .map((s) => s.id)
  );
  const staleCases = new Set(allCases.filter((u) => u.stale).map((u) => u.case_id));
  const lastStep = () => Math.max(0, timeline.length - 1);
  const agentModel = (role, fallback) => agentsMeta.find((a) => a.role === role)?.model || fallback;

  // live 模式（corvus serve / T16）：操作同时持久化到 run.db；offline 模式只在页面内演练
  const LIVE = batch.mode === "live";
  let knownServerSig = "";
  function stateFingerprint(data) {
    const unitSig = (data.units || []).map((u) => [
      u.id, u.state, u.conclusion || "", u.case_id || "", u.score ?? "",
      u.hyp_status || "", u.gap ? 1 : 0, u.challenge?.verdict || "",
    ].join(":")).join("|");
    const sumSig = Object.values(data.summaries || {}).map((s) => s.id + ":" + s.status).sort().join("|");
    return [
      data.status || "", data.revision || 0, (data.reviews || []).length,
      (data.findings || []).length, (data.tool_calls || []).length,
      (data.explore_graph?.edges || []).length, sumSig, unitSig,
    ].join("#");
  }
  if (LIVE) knownServerSig = stateFingerprint(batch);

  function persist(path, payload) {
    if (!LIVE) return Promise.resolve(null);
    const call = typeof window.__CORVUS_LIVE__ === "function"
      ? Promise.resolve(window.__CORVUS_LIVE__(path, payload))
      : fetch("/api/" + path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }).then((r) => (r.ok ? r.json() : r.text().then((t) => Promise.reject(new Error(t || r.statusText)))));
    return call.then((res) => {
      if (typeof window.__CORVUS_LIVE__ !== "function") {
        fetch("/api/state").then((r) => (r.ok ? r.json() : null)).then((st) => {
          if (st) knownServerSig = stateFingerprint(st);
        }).catch(() => {});
      }
      return res;
    }).catch((err) => {
      showToast("写入 run.db 失败：" + err.message);
      throw err;
    });
  }
  const forceIncludedUnits = new Set();
  const extraToolCalls = [];
  const invalidationLog = [];

  let activeView = "graph";
  let activeSkillId = skills[0]?.id || "";
  let editingSkillId = activeSkillId;
  let selection = null;
  let filter = "all";
  let budgetTokens = planMeta.budget_tokens_default || 3000000;
  let timelineStep = Math.max(0, timeline.length - 1);
  let playTimer = null;
  let lastActor = "本地复核者";

  // Neo4j 风格工作态探索图谱交互状态（跨步骤与拖拽持久保留）
  const neoPos = new Map();
  let neoCamera = { x: (exploreData.width || 1180) / 2, y: (exploreData.height || 580) / 2, zoom: 1 };
  let neoFilter = "all";
  let neoHidePruned = Boolean(exploreData.collapse_pruned);
  let neoSelection = null; // null | { type: "node", id } | { type: "edge", id }

  // 辅助 DOM 构造
  const shape = (tag, attrs = {}, text) => {
    const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    if (text !== undefined) el.textContent = text;
    return el;
  };
  const html = (tag, text, cls) => {
    const el = document.createElement(tag);
    if (text !== undefined && text !== null) el.textContent = text;
    if (cls) el.className = cls;
    return el;
  };

  let toastTimer = null;
  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
  }

  // 动态派生的裁决历史、根因归并 Findings 与视图过滤
  function reviewsFor(caseId) {
    return liveReviews.filter((r) => r.case_id === caseId);
  }
  function verdictOf(caseId) {
    if (staleCases.has(caseId)) return "stale";
    return reviewsFor(caseId).at(-1)?.verdict || "pending";
  }
  function computeFindings() {
    const groups = new Map();
    for (const u of allCases) {
      if (verdictOf(u.case_id) === "confirmed") {
        if (!groups.has(u.root)) groups.set(u.root, []);
        groups.get(u.root).push(u.case_id);
      }
    }
    const list = [];
    let num = 1;
    for (const [root, caseIds] of groups.entries()) {
      const info = (batch.roots || {})[root] || {};
      const firstCase = caseById.get(caseIds[0]);
      list.push({
        id: info.id || "F-" + String(num++).padStart(3, "0"),
        root,
        cases: caseIds,
        skill: info.skill || firstCase?.skill || "",
        sink: info.sink || root.split("|")[0],
        control: info.control || firstCase?.control?.label || "",
        title: info.title || firstCase?.title || root,
        impact: info.impact || "确认存在安全边界失效，影响上述受控入口。",
        fix: info.fix || "在公共根因位置补齐强制安全控制或参数白名单校验。",
      });
    }
    return list;
  }
  function findingOf(caseId) {
    return computeFindings().find((f) => f.cases.includes(caseId)) || null;
  }

  const activeSkill = () => skillById.get(activeSkillId) || skills[0];
  const skillUnits = () => allUnits.filter((u) => u.skill === activeSkillId);
  const skillCases = () => skillUnits().filter((u) => u.case_id);
  const skillExcluded = () => skillUnits().filter((u) => u.state === "excluded" && !forceIncludedUnits.has(u.id));
  const skillFindings = () => computeFindings().filter((f) => f.skill === activeSkillId);
  const skillSummaries = () => Object.values(summaries).filter((s) => s.skill === activeSkillId);

  // ==================== 2. 全局顶栏状态同步与视图路由 ====================
  function updateGlobalHeader() {
    const findings = computeFindings();
    const pendingCount = allCases.filter((u) => ["pending", "stale"].includes(verdictOf(u.case_id))).length;
    const unconfirmedConv = [...conventions.values()].filter((c) => !c.confirmed).length;

    $("revision").textContent = "r" + String(revision).padStart(4, "0");

    const badge = $("stage-badge");
    badge.classList.remove("is-pending", "is-running");
    if (playTimer || (timelineStep > 0 && timelineStep < timeline.length - 1)) {
      badge.textContent = "多 Agent 运行中 · 阶段 " + timelineStep + "/6";
      badge.classList.add("is-running");
    } else if (unconfirmedConv > 0) {
      badge.textContent = "门禁待确认 · " + unconfirmedConv + " 约定";
      badge.classList.add("is-pending");
    } else if (staleCases.size > 0) {
      badge.textContent = "摘要失效 · " + staleCases.size + " 待重核";
      badge.classList.add("is-pending");
    } else if (pendingCount > 0) {
      badge.textContent = "待复核 " + pendingCount + " · " + findings.length + " 发现";
      badge.classList.add("is-pending");
    } else {
      badge.textContent = "全批已复核 · " + findings.length + " 发现";
    }

    const navPending = $("nav-pending-badge");
    navPending.textContent = pendingCount > 0 ? String(pendingCount) : "";

    const dot = $("nav-agent-dot");
    dot.className = "live-dot" + (playTimer ? " running" : (supersededSummaries.size ? " warn" : ""));
  }

  function switchView(viewName) {
    if (!["setup", "monitor", "graph", "report"].includes(viewName)) return;
    activeView = viewName;
    document.querySelectorAll(".view-tab").forEach((b) => {
      const on = b.dataset.view === viewName;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
    });
    $("view-setup").hidden = viewName !== "setup";
    $("view-monitor").hidden = viewName !== "monitor";
    $("view-graph").hidden = viewName !== "graph";
    $("view-report").hidden = viewName !== "report";

    if (viewName === "setup") renderSetupView();
    else if (viewName === "monitor") renderMonitorView();
    else if (viewName === "graph") {
      syncGraphView();
      requestAnimationFrame(() => { if (selection) focusSelection(); else fit(); });
    } else if (viewName === "report") renderReportView();
    updateGlobalHeader();
  }

  function syncAllViews() {
    updateGlobalHeader();
    if (activeView === "setup") renderSetupView();
    else if (activeView === "monitor") renderMonitorView();
    else if (activeView === "graph") syncGraphView();
    else if (activeView === "report") renderReportView();
  }

  // ==================== 3. 视图 01：准备与人工确认门禁 (Setup & Gate) ====================
  function renderSetupView() {
    const rootEl = $("view-setup");
    const unconfirmed = [...conventions.values()].filter((c) => !c.confirmed).length;
    const enabledCount = skills.filter((s) => s.enabled).length;
    const p50Sum = planMeta.rows.reduce((s, r) => s + r.p50_k, 0);
    const p90Sum = planMeta.rows.reduce((s, r) => s + r.p90_k, 0);
    const overBudget = p90Sum * 1000 > budgetTokens;
    const editSk = skillById.get(editingSkillId) || skills[0];

    const stage = html("div", undefined, "stage-container");

    // Hero
    const hero = html("section", undefined, "stage-hero");
    const hLeft = html("div");
    hLeft.append(
      html("h2", "01 · 审计准备、SKILL.md 配置与人工确认门禁"),
      html("p", "在派发高成本 LLM 任务前，由人确认代码快照、启用的 Markdown 审计技能、Recon 侦察约定与 Token 预算上限。")
    );
    const hRight = html("div", undefined, "hero-actions");
    const gatePill = html("span", unconfirmed ? "门禁待确认 (" + unconfirmed + " 项约定未勾)" : "门禁就绪 (AuditRun: ready)", "tag " + (unconfirmed ? "warn" : "dismissed"));
    const launchBtn = html("button", "确认门禁并启动多 Agent 运行 →", "pill-button primary");
    launchBtn.type = "button";
    launchBtn.addEventListener("click", () => {
      if (unconfirmed > 0) {
        for (const c of conventions.values()) c.confirmed = true;
        persist("conventions", { keys: [...conventions.keys()], confirmed: true });
      }
      persist("run", { budget_tokens: budgetTokens });
      showToast(LIVE ? "已确认门禁，已请求本地服务启动多 Agent 调度…" : "已确认门禁，正在启动多 Agent 黑板运行回放…");
      switchView("monitor");
      startPlayback(true);
    });
    hRight.append(gatePill, launchBtn);
    hero.append(hLeft, hRight);
    stage.append(hero);

    const grid = html("div", undefined, "grid-2");
    const leftCol = html("div");
    leftCol.style.display = "grid";
    leftCol.style.gap = "16px";
    const rightCol = html("div");
    rightCol.style.display = "grid";
    rightCol.style.gap = "16px";

    // Card 1: SKILL.md 技能包与实时编辑器
    const skillCard = html("section", undefined, "panel-card");
    const scHead = html("div", undefined, "panel-card-head");
    scHead.append(
      html("h3", "Markdown 审计技能库（skills/*/SKILL.md）"),
      html("span", "已启用 " + enabledCount + "/" + skills.length + " 项技能", "tag summary-tag")
    );
    const scBody = html("div", undefined, "panel-card-body");

    const skGrid = html("div", undefined, "skill-grid");
    for (const sk of skills) {
      const card = html("div", undefined, "skill-card" + (sk.id === editSk.id ? " active-edit" : "") + (!sk.enabled ? " disabled" : ""));
      const top = html("div", undefined, "skill-card-top");
      const lbl = html("label");
      const cb = html("input");
      cb.type = "checkbox";
      cb.checked = sk.enabled;
      cb.addEventListener("click", (ev) => ev.stopPropagation());
      cb.addEventListener("change", () => {
        sk.enabled = cb.checked;
        showToast((sk.enabled ? "已启用技能 " : "已停用技能 ") + sk.spec);
        renderSetupView();
      });
      lbl.append(cb, document.createTextNode(sk.id));
      top.append(lbl, html("span", sk.unit_mode, "tag summary-tag"));
      card.append(top, html("div", sk.title, "skill-card-title"), html("div", sk.skill_path, "skill-card-sub"));
      card.addEventListener("click", () => { editingSkillId = sk.id; renderSetupView(); });
      skGrid.append(card);
    }
    scBody.append(skGrid);

    // Live Markdown Editor for selected SKILL.md
    const edWrap = html("div", undefined, "md-editor-wrap");
    const edBar = html("div", undefined, "md-editor-bar");
    edBar.append(
      html("strong", editSk.skill_path + "  (实时编辑扩展审计能力)", "mono"),
      (() => {
        const btn = html("button", "保存并热解析 Frontmatter", "text-button");
        btn.type = "button";
        btn.addEventListener("click", () => {
          const ta = rootEl.querySelector("#skill-md-editor");
          if (ta) {
            editSk.markdown = ta.value;
            const mMode = ta.value.match(/unit_mode:\s*(\w+)/);
            if (mMode) editSk.unit_mode = mMode[1];
            const stepsMatched = (ta.value.match(/^\s*-\s*\{id:/gm) || []).length;
            showToast("已热更新 " + editSk.id + "/SKILL.md（模式: " + editSk.unit_mode + "，解析 " + (stepsMatched || 4) + " 个必答步骤）");
            buildSkillTabs();
            renderSetupView();
          }
        });
        return btn;
      })()
    );
    const textarea = html("textarea", undefined, "md-editor");
    textarea.id = "skill-md-editor";
    textarea.value = editSk.markdown || "";
    edWrap.append(edBar, textarea);

    const refStrip = html("div", undefined, "ref-strip");
    refStrip.append(html("strong", "Recon 按需挂载的 references/*.md："));
    if (editSk.loaded_refs?.length) {
      for (const r of editSk.loaded_refs) {
        refStrip.append(html("span", "✓ " + r.path, "tag dismissed mono"));
      }
    } else {
      refStrip.append(html("span", "当前技术栈无需额外挂载细分参考库（可在 skills/" + editSk.id + "/references/ 中新增 .md 扩展）", "detail-body hint"));
    }
    edWrap.append(refStrip);
    scBody.append(edWrap);
    skillCard.append(scHead, scBody);
    leftCol.append(skillCard);

    // Card 2: 确定性预筛列表与人工干预
    const preCard = html("section", undefined, "panel-card");
    const preHead = html("div", undefined, "panel-card-head");
    const excludedTotal = allUnits.filter((u) => u.state === "excluded" && !forceIncludedUnits.has(u.id)).length;
    preHead.append(
      html("h3", "确定性预筛清单（正向 entry 闭包 + 逆向 sink 切片）"),
      html("span", "适用 " + (allUnits.length - excludedTotal) + " · 预筛排除 " + excludedTotal, "tag context mono")
    );
    const preBody = html("div", undefined, "panel-card-body");
    preBody.style.padding = "0";
    const tbl = html("table", undefined, "data-table");
    const thead = html("thead");
    thead.innerHTML = "<tr><th>单元</th><th>技能与模式</th><th>起点符号</th><th>预筛判定</th><th style='text-align:right'>人工干预</th></tr>";
    const tbody = html("tbody");
    for (const u of allUnits) {
      const isForced = forceIncludedUnits.has(u.id);
      const isExcl = u.state === "excluded" && !isForced;
      const tr = html("tr");
      const tdAct = html("td");
      tdAct.style.textAlign = "right";
      if (u.state === "excluded") {
        const b = html("button", isForced ? "恢复排除" : "强制纳入队列", "text-button");
        b.type = "button";
        b.addEventListener("click", () => {
          if (isForced) forceIncludedUnits.delete(u.id);
          else forceIncludedUnits.add(u.id);
          persist("units/" + encodeURIComponent(u.id) + "/include", { include: !isForced });
          showToast(isForced ? u.id + " 已恢复预筛排除" : u.id + " 已强制加入分析队列（等价 --include-excluded）");
          renderSetupView();
          updateGlobalHeader();
        });
        tdAct.append(b);
      } else {
        tdAct.append(html("span", "保留分析", "detail-body hint"));
      }
      tr.append(
        html("td", u.id, "mono"),
        (() => { const td = html("td"); td.append(html("span", u.skill + ":" + u.unit_mode, "tag summary-tag")); return td; })(),
        html("td", u.entry, "mono"),
        (() => {
          const td = html("td");
          td.append(html("span", isExcl ? "预筛排除" : (isForced ? "人工强行纳入" : "适用保留"), "tag " + (isExcl ? "context" : (isForced ? "warn" : "dismissed"))));
          return td;
        })(),
        tdAct
      );
      tbody.append(tr);
    }
    tbl.append(thead, tbody);
    preBody.append(tbl);
    preCard.append(preHead, preBody);
    leftCol.append(preCard);

    // Card 3: Recon 侦察约定人工确认门禁
    const convCard = html("section", undefined, "panel-card");
    const convHead = html("div", undefined, "panel-card-head");
    const confirmAllBtn = html("button", unconfirmed ? "一键确认全部约定" : "全部已确认 ✓", "text-button");
    confirmAllBtn.type = "button";
    confirmAllBtn.disabled = unconfirmed === 0;
    confirmAllBtn.addEventListener("click", () => {
      for (const c of conventions.values()) c.confirmed = true;
      persist("conventions", { keys: [...conventions.keys()], confirmed: true });
      showToast("已确认全部 " + conventions.size + " 条项目约定，人工门禁就绪");
      syncAllViews();
    });
    convHead.append(html("h3", "Recon Agent 侦察约定确认（人工门禁）"), confirmAllBtn);
    const convBody = html("div", undefined, "panel-card-body");
    const cList = html("div", undefined, "check-list");
    for (const c of conventions.values()) {
      const item = html("div", undefined, "check-item" + (c.confirmed ? " confirmed" : ""));
      const cb = html("input");
      cb.type = "checkbox";
      cb.checked = c.confirmed;
      cb.addEventListener("change", () => {
        c.confirmed = cb.checked;
        persist("conventions", { keys: [c.id], confirmed: cb.checked });
        syncAllViews();
      });
      const textDiv = html("div");
      const titleDiv = html("div", undefined, "check-item-title");
      titleDiv.append(html("span", c.id, "mono"), html("span", c.label), html("span", c.path + ":" + (c.start || ""), "tag context mono"));
      textDiv.append(titleDiv, html("p", c.quote, "check-item-desc"));
      item.append(cb, textDiv, html("span", c.confirmed ? "已确认" : "待确认", "tag " + (c.confirmed ? "dismissed" : "warn")));
      cList.append(item);
    }
    convBody.append(cList);
    convCard.append(convHead, convBody);
    rightCol.append(convCard);

    // Card 4: plan 多 Agent 成本估算与预算门禁
    const planCard = html("section", undefined, "panel-card");
    const plHead = html("div", undefined, "panel-card-head");
    plHead.append(html("h3", "plan · 多 Agent 成本估算与预算控制"), html("span", "固定样例无真实扣费", "tag context"));
    const plBody = html("div", undefined, "panel-card-body");
    const ptbl = html("table", undefined, "data-table");
    ptbl.innerHTML = "<thead><tr><th>Agent 角色</th><th>模型配置</th><th class='num'>任务</th><th class='num'>p50</th><th class='num'>p90</th></tr></thead>";
    const ptb = html("tbody");
    for (const r of planMeta.rows) {
      const tr = html("tr");
      tr.append(
        html("td", r.label),
        html("td", r.model, "mono"),
        html("td", String(r.tasks), "num"),
        html("td", r.p50_k + "K", "num"),
        html("td", r.p90_k + "K", "num")
      );
      ptb.append(tr);
    }
    const totTr = html("tr");
    totTr.style.fontWeight = "700";
    totTr.append(
      html("td", "合计估算"),
      html("td", "异构双模型"),
      html("td", String(planMeta.rows.reduce((s, r) => s + r.tasks, 0)), "num"),
      html("td", (p50Sum / 1000).toFixed(2) + "M", "num"),
      html("td", (p90Sum / 1000).toFixed(2) + "M", "num")
    );
    ptb.append(totTr);
    ptbl.append(ptb);
    plBody.append(ptbl);

    const bBox = html("div", undefined, "budget-box");
    const bRow = html("div", undefined, "budget-row");
    bRow.append(
      html("strong", "Token 预算上限（达 80% 自动转入收尾模式）"),
      html("span", (budgetTokens / 1000000).toFixed(2) + "M Tokens", "mono")
    );
    const slider = html("input", undefined, "budget-slider");
    slider.type = "range";
    slider.min = "1500000";
    slider.max = "5000000";
    slider.step = "100000";
    slider.value = String(budgetTokens);
    slider.addEventListener("input", () => {
      budgetTokens = Number(slider.value);
      renderSetupView();
    });
    const bAlert = html("div",
      overBudget
        ? "⚠ p90 估算 (" + (p90Sum / 1000).toFixed(2) + "M) 超出预算上限，CLI 运行需显式传入 --accept-plan 或缩小范围。"
        : "✓ p90 估算 (" + (p90Sum / 1000).toFixed(2) + "M) 位于预算安全区间内，允许直接启动调度。",
      "budget-alert " + (overBudget ? "over" : "ok")
    );
    bBox.append(bRow, slider, bAlert);
    plBody.append(bBox);
    planCard.append(plHead, plBody);
    rightCol.append(planCard);

    grid.append(leftCol, rightCol);
    stage.append(grid);
    rootEl.replaceChildren(stage);
  }

  // ==================== 4. 视图 02：多 Agent 黑板运行态监控 (Agent Monitor) ====================
  function stopPlayback() {
    if (playTimer) {
      clearInterval(playTimer);
      playTimer = null;
      updateGlobalHeader();
    }
  }

  function startPlayback(fromStart = false) {
    stopPlayback();
    if (fromStart || timelineStep >= timeline.length - 1) timelineStep = 0;
    renderMonitorView();
    updateGlobalHeader();
    playTimer = setInterval(() => {
      if (timelineStep < timeline.length - 1) {
        timelineStep++;
        renderMonitorView();
        updateGlobalHeader();
      } else {
        stopPlayback();
        showToast("多 Agent 黑板协同回放完成：假设已经过异构盲审并推入复核队列");
        renderMonitorView();
      }
    }, 1150);
    renderMonitorView();
  }

  function renderMonitorView() {
    const rootEl = $("view-monitor");
    const snap = timeline[timelineStep] || timeline[timeline.length - 1];
    const usedRatio = Math.min(100, Math.round((snap.tokens_k * 1000 / budgetTokens) * 100));
    const stage = html("div", undefined, "stage-container");

    // Hero + Playback Controls + Budget Meter
    const hero = html("section", undefined, "stage-hero");
    const hLeft = html("div");
    hLeft.append(
      html("h2", snap.title),
      html("p", snap.desc)
    );
    const hRight = html("div", undefined, "hero-actions");

    const playBtn = html("button", playTimer ? "⏸ 暂停回放" : "▶ 演示多 Agent 回放", "pill-button primary");
    playBtn.type = "button";
    playBtn.addEventListener("click", () => {
      if (playTimer) { stopPlayback(); renderMonitorView(); }
      else startPlayback(timelineStep >= timeline.length - 1);
    });

    const stepBtn = html("button", "⏭ 下一步", "pill-button");
    stepBtn.type = "button";
    stepBtn.disabled = timelineStep >= timeline.length - 1;
    stepBtn.addEventListener("click", () => {
      stopPlayback();
      timelineStep = Math.min(timeline.length - 1, timelineStep + 1);
      renderMonitorView();
      updateGlobalHeader();
    });

    const resetBtn = html("button", "↻ 重置到 S0", "pill-button");
    resetBtn.type = "button";
    resetBtn.addEventListener("click", () => {
      stopPlayback();
      timelineStep = 0;
      renderMonitorView();
      updateGlobalHeader();
    });

    // Global Budget Meter
    const meter = html("div", undefined, "budget-meter-wrap");
    const mTop = html("div", undefined, "budget-meter-top");
    mTop.append(
      html("span", "全局预算水位 (80% 收尾线)"),
      html("span", (snap.tokens_k / 1000).toFixed(2) + "M / " + (budgetTokens / 1000000).toFixed(2) + "M (" + usedRatio + "%)", "mono")
    );
    const track = html("div", undefined, "budget-track");
    const fill = html("div", undefined, "budget-fill" + (usedRatio >= 80 ? " warn" : ""));
    fill.style.width = usedRatio + "%";
    track.append(fill, html("div", "", "budget-tick-80"));
    meter.append(mTop, track);

    hRight.append(meter, playBtn, stepBtn, resetBtn);
    hero.append(hLeft, hRight);

    // 7-step clickable timeline rail inside hero
    const rail = html("div", undefined, "timeline-rail");
    rail.style.flex = "1 0 100%";
    const shortLabels = ["冻结快照", "Recon 侦察", "Ranker 排序", "Summarize 摘要", "Analyze 并发", "Followup 补证", "Challenge 盲审"];
    timeline.forEach((t, idx) => {
      const btn = html("button", undefined, "step-node" + (idx === timelineStep ? " current" : (idx < timelineStep ? " done" : "")));
      btn.type = "button";
      btn.append(html("b", "STEP " + idx + (idx < timelineStep ? " ✓" : "")), html("span", t.short || shortLabels[idx] || t.title));
      btn.addEventListener("click", () => {
        stopPlayback();
        timelineStep = idx;
        renderMonitorView();
        updateGlobalHeader();
      });
      rail.append(btn);
    });
    hero.append(rail);
    stage.append(hero);

    // 级联失效重算提醒横幅（当存在尚未被新版本替代的 superseded 摘要时展示）
    if (supersededSummaries.size > 0) {
      const cBanner = html("div", undefined, "cascade-banner");
      const cbText = html("div");
      const staleDesc = staleCases.size > 0
        ? "受影响的假设（" + [...staleCases].join("、") + "）已转为 stale 状态，其依赖步骤回答已撤销，等待 Summarize Agent 重新提取摘要并由 Analyze Agent 重跑。"
        : "当前尚无受影响的待重核假设；对应方法的重摘要任务已入队，可运行 corvus run --resume 重新提取，或直接撤销失效恢复原摘要。";
      cbText.append(
        html("strong", "⚠ 检测到共享方法摘要失效（" + [...supersededSummaries].join("、") + "）· 已触发 SummaryUse 级联重算队列"),
        html("p", staleDesc, "detail-body")
      );
      const rerunBtn = html("button", LIVE ? "↻ 撤销失效并恢复原摘要有效" : "↻ 立即执行级联重算并恢复有效", "pill-button primary");
      rerunBtn.type = "button";
      rerunBtn.addEventListener("click", () => recoverInvalidatedSummaries());
      cBanner.append(cbText, rerunBtn);
      stage.append(cBanner);
    }

    // Neo4j 风格工作态探索与尝试图谱（核心可视化）
    stage.append(buildNeoExploreCard());

    // 6-Role Agent Status Cards
    const aGrid = html("section", undefined, "agent-cards");
    const roleStateLabel = { done: "已完成", running: "运行中", waiting: "等待前置", pending: "排队中", idle: "待命", stale: "重算排队" };
    const roleTone = { done: "dismissed", running: "summary-tag", waiting: "warn", pending: "context", idle: "context", stale: "warn" };
    const roleCode = { recon: "RC", ranker: "RK", summarize: "SM", analyze: "AN", followup: "FU", challenge: "CH" };

    for (const meta of agentsMeta) {
      const live = snap.agents[meta.role] || { state: "idle", task: "—", progress: 0, lease: "—" };
      let effState = live.state;
      let effTask = live.task;
      if (supersededSummaries.size > 0 && (meta.role === "summarize" || meta.role === "analyze")) {
        effState = "stale";
        effTask = meta.role === "summarize"
          ? "待重算已推翻的摘要 " + [...supersededSummaries].join(", ")
          : (staleCases.size > 0
            ? "已撤销 " + [...staleCases].join(", ") + " 步骤回答，等待新摘要重跑"
            : "等待新版本摘要产出后按需重跑");
      }
      const card = html("div", undefined, "agent-card state-" + effState);
      const top = html("div", undefined, "agent-card-top");
      const idBox = html("div", undefined, "agent-card-id");
      const nameBox = html("div");
      nameBox.append(html("div", meta.name, "agent-card-name"), html("div", meta.title, "agent-card-title"));
      idBox.append(html("div", roleCode[meta.role] || "AG", "agent-avatar"), nameBox);
      top.append(idBox, html("span", roleStateLabel[effState] || effState, "tag " + (roleTone[effState] || "context")));

      const prog = html("div", undefined, "agent-prog-bar");
      const pFill = html("div", undefined, "agent-prog-fill");
      pFill.style.width = (effState === "stale" ? 35 : live.progress) + "%";
      prog.append(pFill);

      const foot = html("div", undefined, "agent-card-foot");
      foot.append(
        html("span", meta.model),
        html("span", "租约: " + (effState === "stale" ? "待领取" : live.lease)),
        html("span", Math.round((meta.tokens_actual * (live.progress / 100)) / 1000) + "K tok")
      );
      card.append(top, html("div", effTask, "agent-task"), prog, foot);
      aGrid.append(card);
    }
    stage.append(aGrid);

    // Bottom 2-Column Split: Blackboard Snapshot + corvus-mcp Live Tool Log
    const bottom = html("div", undefined, "grid-2-eq");

    // Left: Blackboard Snapshot
    const bbCard = html("section", undefined, "panel-card");
    const bbHead = html("div", undefined, "panel-card-head");
    bbHead.append(html("h3", "审计黑板实时对象（run.db 只追加状态）"), html("span", "版本 r" + String(revision).padStart(4, "0"), "tag summary-tag"));
    const bbBody = html("div", undefined, "panel-card-body");

    const counters = html("div", undefined, "bb-counters");
    const cItems = [
      [snap.counts.conventions, "已确认约定"],
      [snap.counts.summaries, "共享方法摘要"],
      [snap.counts.evidence, "已校验锚点"],
      [snap.counts.hypotheses, "漏洞假设"],
      [snap.counts.challenged, "异构盲审"],
    ];
    for (const [val, label] of cItems) {
      const tile = html("div", undefined, "bb-tile");
      tile.append(html("b", String(val)), html("span", label));
      counters.append(tile);
    }
    bbBody.append(counters);

    bbBody.append(html("p", "快捷跳转至路径图与复核台检视黑板对象：", "detail-body hint"));
    const jumpChips = html("div", undefined, "chips");
    for (const s of Object.values(summaries)) {
      const b = html("button", "◈ " + s.id + " (" + symbols[s.symbol].label + ")" + (supersededSummaries.has(s.id) ? " [已失效]" : ""), "chip summary-chip");
      b.type = "button";
      b.addEventListener("click", () => { switchView("graph"); select({ type: "summary", id: s.id }, { focus: true }); });
      jumpChips.append(b);
    }
    for (const f of computeFindings()) {
      const b = html("button", "⚑ " + f.id + " · " + f.skill + " (" + f.cases.length + " 入口)", "chip finding");
      b.type = "button";
      b.addEventListener("click", () => { switchView("graph"); select({ type: "finding", id: f.id }, { focus: true }); });
      jumpChips.append(b);
    }
    bbBody.append(jumpChips);
    bbCard.append(bbHead, bbBody);
    bottom.append(bbCard);

    // Right: corvus-mcp Tool Broker Live Log
    const mcpCard = html("section", undefined, "panel-card");
    const visibleCalls = [
      ...baseToolCalls.filter((tc) => tc.step <= timelineStep),
      ...extraToolCalls,
    ];
    const cacheHits = visibleCalls.filter((tc) => tc.cache_hit).length;
    const mcpHead = html("div", undefined, "panel-card-head");
    mcpHead.append(
      html("h3", "corvus-mcp 工具代理实时日志（ToolCall）"),
      html("span", visibleCalls.length + " 次调用 · 缓存命中 " + cacheHits, "tag context mono")
    );
    const mcpBody = html("div", undefined, "panel-card-body");
    const con = html("div", undefined, "mcp-console");
    if (!visibleCalls.length) {
      con.append(html("div", "等待 Agent 领取任务并向 corvus-mcp 发起只读工具调用…", "mcp-desc"));
    } else {
      for (const tc of visibleCalls.slice().reverse()) {
        const line = html("div", undefined, "mcp-line");
        const meta = html("span", undefined, "mcp-meta");
        meta.append(html("span", tc.policy.toUpperCase(), "mcp-allow"));
        if (tc.cache_hit) meta.append(html("span", "CACHE HIT", "mcp-hit"));
        meta.append(html("span", tc.duration_ms + "ms"));
        line.append(
          html("span", tc.id + " [" + tc.role + "]", "mcp-id"),
          html("span", tc.op, "mcp-op"),
          html("span", tc.summary, "mcp-desc"),
          meta
        );
        con.append(line);
      }
    }
    mcpBody.append(con);
    mcpCard.append(mcpHead, mcpBody);
    bottom.append(mcpCard);

    stage.append(bottom);
    rootEl.replaceChildren(stage);
  }

  // ---------- Neo4j 风格工作态探索与尝试图谱 ----------
  const NEO_STATE_META = {
    exploring: { label: "探索取证中", color: "#60a5fa", tagCls: "summary-tag", dash: false },
    summary_hit: { label: "命中共享摘要", color: "#818cf8", tagCls: "summary-tag", dash: false },
    retry_relocated: { label: "拒收 → 重试修正", color: "#c084fc", tagCls: "warn", dash: true },
    challenge_scan: { label: "异构盲审反查", color: "#22d3ee", tagCls: "summary-tag", dash: true },
    pruned: { label: "反证 / 预筛剪枝", color: "#34d399", tagCls: "dismissed", dash: true },
    blocked_gap: { label: "缺口 / 摘要失效", color: "#fbbf24", tagCls: "warn", dash: true },
    vuln_locked: { label: "高危漏洞锁定", color: "#fb7185", tagCls: "confirmed", dash: false },
  };
  const NEO_BEND = {
    "e:chal_sql": 134,
    "e:chal_fj": -132,
    "e:chal_ois": 28,
    "e:chal_arp": 78,
    "e:prev_m": -18,
    "e:share_m": 44,
    "e:sql_tbl": -26,
    "e:ping_sh": -18,
    "e:trace_sh": 44,
    "e:guard_proc": 34,
    "e:sql_mem_tbl": 20,
    "e:edit_prune": 46,
    "e:ver_prune": 40,
  };
  const NEO_BADGE_T = {
    "e:share_m": 0.42,
    "e:trace_sh": 0.40,
    "e:sql_tbl": 0.56,
    "e:guard_proc": 0.46,
    "e:edit_prune": 0.44,
  };

  function neoEstimateWidth(text, cjkPx = 9.2, asciiPx = 5.8) {
    let w = 0;
    for (const ch of String(text || "")) w += ch.charCodeAt(0) > 255 ? cjkPx : asciiPx;
    return w;
  }

  function neoNodeRadius(n) {
    if (n.pruned) return 15;
    if (n.neo_label === ":Sink" || n.neo_label === ":Dep") return 20;
    if (n.neo_label === ":Gap") return 19;
    if (n.neo_label === ":Method" || n.neo_label === ":Guard") return 18;
    return 17;
  }

  function neoKindClass(n) {
    if (n.pruned) return "neo-kind-pruned";
    const map = {
      ":Source": "neo-kind-source",
      ":Method": "neo-kind-method",
      ":Guard": "neo-kind-guard",
      ":Sink": "neo-kind-sink",
      ":Dep": "neo-kind-dep",
      ":Gap": "neo-kind-gap",
    };
    return map[n.neo_label] || "neo-kind-method";
  }

  function neoGetPos(n) {
    return neoPos.get(n.id) || { x: n.x, y: n.y };
  }

  function neoEdgeState(e, step) {
    if (e.born > step) return null;
    if (e.summary_dep && supersededSummaries.has(e.summary_dep)) return "blocked_gap";
    if (step >= timeline.length - 1 && e.case_id) {
      if (staleCases.has(e.case_id)) return "blocked_gap";
      if (verdictOf(e.case_id) === "dismissed" && !e.id.startsWith("e:chal_")) return "pruned";
    }
    const keys = Object.keys(e.states || {}).map(Number).filter((k) => k <= step).sort((a, b) => a - b);
    return keys.length ? e.states[String(keys[keys.length - 1])] : "exploring";
  }

  function neoEdgeBadge(e, state) {
    if (e.summary_dep && supersededSummaries.has(e.summary_dep)) return "⚠ " + e.summary_dep + "失效";
    if (state === "exploring" && (e.badge || "").startsWith("✕")) return "取证中…";
    return e.badge || "";
  }

  function neoEdgeMatchesFilter(e, state) {
    if (neoFilter === "all") return true;
    if (neoFilter === "retry_relocated") return state === "retry_relocated" || (e.attempts && e.attempts.length > 1);
    if (neoFilter === "summary_hit") return state === "summary_hit" || Boolean(e.summary_dep);
    return state === neoFilter;
  }

  function neoEdgeGeom(e, p1, p2, r1, r2) {
    const dx = p2.x - p1.x;
    const dy = p2.y - p1.y;
    const dist = Math.hypot(dx, dy) || 1;
    const bend = NEO_BEND[e.id] || 0;
    const cx = (p1.x + p2.x) / 2 - (dy / dist) * bend;
    const cy = (p1.y + p2.y) / 2 + (dx / dist) * bend;

    const sDx = cx - p1.x;
    const sDy = cy - p1.y;
    const sDist = Math.hypot(sDx, sDy) || 1;
    const sx = p1.x + (sDx / sDist) * (r1 + 3);
    const sy = p1.y + (sDy / sDist) * (r1 + 3);

    const eDx = p2.x - cx;
    const eDy = p2.y - cy;
    const eDist = Math.hypot(eDx, eDy) || 1;
    const ex = p2.x - (eDx / eDist) * (r2 + 8);
    const ey = p2.y - (eDy / eDist) * (r2 + 8);

    const t = NEO_BADGE_T[e.id] ?? 0.5;
    const u = 1 - t;
    const mx = u * u * sx + 2 * u * t * cx + t * t * ex;
    const my = u * u * sy + 2 * u * t * cy + t * t * ey;
    return {
      d: "M " + sx.toFixed(1) + " " + sy.toFixed(1) + " Q " + cx.toFixed(1) + " " + cy.toFixed(1) + " " + ex.toFixed(1) + " " + ey.toFixed(1),
      mx,
      my,
    };
  }

  function neoGlyphPath(neoLabel) {
    switch (neoLabel) {
      case ":Source": return "M -5 0 H 4 M 1 -4 L 5 0 L 1 4";
      case ":Method": return "M -4 -3 L -7 0 L -4 3 M 4 -3 L 7 0 L 4 3 M 1.5 -5 L -1.5 5";
      case ":Guard": return "M 0 -6 L 5 -3.5 V 1 C 5 4.2 2.6 6 0 7 C -2.6 6 -5 4.2 -5 1 V -3.5 Z";
      case ":Sink": return "M 0 -6 L 6 5 H -6 Z M 0 -2 V 1.5 M 0 3.5 V 3.8";
      case ":Dep": return "M 0 -6.5 L 5.8 -3.2 V 3.2 L 0 6.5 L -5.8 3.2 V -3.2 Z M 0 0 V 6.5 M 0 0 L 5.8 -3.2 M 0 0 L -5.8 -3.2";
      case ":Gap": return "M -2.5 -3.5 A 2.8 2.8 0 1 1 1.5 -0.8 C 0.4 0 0 0.8 0 2 M 0 4.8 V 5.1";
      default: return "M -4 0 H 4";
    }
  }

  function jumpToGraphTarget(skillId, selObj) {
    if (skillId && skillById.has(skillId)) {
      activeSkillId = skillId;
      editingSkillId = skillId;
    }
    switchView("graph");
    select(selObj, { focus: true });
  }

  function buildNeoExploreCard() {
    const step = timelineStep;
    const W = exploreData.width || 1180;
    const H_WORLD = exploreData.height || 580;

    // 过滤当前阶段已生长出的节点和边
    const visNodes = (exploreData.nodes || []).filter((n) => n.born <= step && !(neoHidePruned && n.pruned));
    const visNodeSet = new Set(visNodes.map((n) => n.id));
    const visEdges = [];
    for (const e of exploreData.edges || []) {
      const st = neoEdgeState(e, step);
      if (!st) continue;
      if (neoHidePruned && st === "pruned") continue;
      if (!visNodeSet.has(e.from) || !visNodeSet.has(e.to)) continue;
      visEdges.push({ edge: e, state: st });
    }

    // 计算当前筛选高亮集合
    const matchedEdges = new Set();
    const matchedNodes = new Set();
    for (const { edge, state } of visEdges) {
      if (neoEdgeMatchesFilter(edge, state)) {
        matchedEdges.add(edge.id);
        matchedNodes.add(edge.from);
        matchedNodes.add(edge.to);
      }
    }
    if (neoFilter === "all") {
      for (const n of visNodes) matchedNodes.add(n.id);
    }

    const card = html("section", undefined, "neo-card");

    // 1. 顶部筛选栏与操作按钮
    const head = html("div", undefined, "neo-head");
    const hLeft = html("div", undefined, "neo-head-left");
    const titleEl = html("h3");
    titleEl.append(
      document.createTextNode("工作态探索与尝试图谱（类 Neo4j · 跨 3 技能实时生长）"),
      html("span", "STEP " + step + " · " + visNodes.length + " 节点 / " + visEdges.length + " 条尝试路径", "tag summary-tag mono")
    );
    hLeft.append(titleEl);

    const filters = html("div", undefined, "neo-filters");
    const filterDefs = [
      ["all", "全部"],
      ["vuln_locked", "🔥 高危锁定"],
      ["summary_hit", "⚡ 摘要复用"],
      ["retry_relocated", "↻ 重试修正"],
      ["challenge_scan", "🔍 盲审反查"],
      ["pruned", "🛡 已剪枝"],
      ["blocked_gap", "⚠ 缺口/失效"],
    ];
    for (const [val, lbl] of filterDefs) {
      const b = html("button", lbl, "neo-pill" + (neoFilter === val ? " active" : ""));
      b.type = "button";
      b.addEventListener("click", () => {
        neoFilter = val;
        renderMonitorView();
      });
      filters.append(b);
    }

    const actions = html("div", undefined, "neo-actions");
    const foldBtn = html("button", neoHidePruned ? "展开已剪枝" : "折叠已剪枝", "neo-pill" + (neoHidePruned ? " active" : ""));
    foldBtn.type = "button";
    foldBtn.addEventListener("click", () => {
      neoHidePruned = !neoHidePruned;
      renderMonitorView();
    });
    const resetLayoutBtn = html("button", "↻ 重置布局", "neo-pill");
    resetLayoutBtn.type = "button";
    resetLayoutBtn.addEventListener("click", () => {
      neoPos.clear();
      neoCamera = { x: W / 2, y: H_WORLD / 2, zoom: 1 };
      showToast("已恢复探索图谱默认拓扑布局");
      renderMonitorView();
    });
    actions.append(foldBtn, resetLayoutBtn);
    head.append(hLeft, filters, actions);
    card.append(head);

    // 2. 主体双栏：左侧 Neo4j 深色探索画布 + 右侧 Attempt Inspector
    const body = html("div", undefined, "neo-body");
    const canvasWrap = html("div", undefined, "neo-canvas-wrap");
    const neoSvg = shape("svg", { class: "neo-svg", preserveAspectRatio: "xMidYMid meet" });

    function applyNeoCam() {
      const vw = W / neoCamera.zoom;
      const vh = H_WORLD / neoCamera.zoom;
      neoSvg.setAttribute("viewBox", [
        (neoCamera.x - vw / 2).toFixed(1),
        (neoCamera.y - vh / 2).toFixed(1),
        vw.toFixed(1),
        vh.toFixed(1),
      ].join(" "));
    }
    applyNeoCam();

    // <defs> 7 种状态彩色箭头与柔和发光滤镜
    const defs = shape("defs");
    for (const [stKey, meta] of Object.entries(NEO_STATE_META)) {
      const mk = shape("marker", {
        id: "neo-arr-" + stKey,
        viewBox: "0 0 10 10",
        refX: "7.5",
        refY: "5",
        markerWidth: "6",
        markerHeight: "6",
        orient: "auto-start-reverse",
      });
      mk.append(shape("path", { d: "M 1 1.6 L 8.5 5 L 1 8.4 z", fill: meta.color }));
      defs.append(mk);
    }
    neoSvg.append(defs);

    const clusterLayer = shape("g");
    const edgeLayer = shape("g");
    const nodeLayer = shape("g");
    const cursorLayer = shape("g");
    neoSvg.append(clusterLayer, edgeLayer, nodeLayer, cursorLayer);

    // 2a. 绘制 3 个有机探索簇虚线背板
    for (const cl of exploreData.clusters || []) {
      const g = shape("g");
      g.append(
        shape("rect", { class: "neo-cluster-box", x: cl.x, y: cl.y, width: cl.w, height: cl.h, rx: 14 }),
        shape("text", { class: "neo-cluster-label", x: cl.x + 12, y: cl.y + 17 }, cl.label)
      );
      clusterLayer.append(g);
    }

    // 2b. 绘制尝试路径边并建立邻接索引以支持 60fps 节点拖拽
    const edgeRefsByNode = new Map();
    const registerEdgeRef = (nid, ref) => {
      if (!edgeRefsByNode.has(nid)) edgeRefsByNode.set(nid, []);
      edgeRefsByNode.get(nid).push(ref);
    };

    for (const { edge, state } of visEdges) {
      const n1 = exploreNodeById.get(edge.from);
      const n2 = exploreNodeById.get(edge.to);
      if (!n1 || !n2) continue;
      const p1 = neoGetPos(n1);
      const p2 = neoGetPos(n2);
      const r1 = neoNodeRadius(n1);
      const r2 = neoNodeRadius(n2);
      const geom = neoEdgeGeom(edge, p1, p2, r1, r2);

      const isSel = neoSelection?.type === "edge" && neoSelection.id === edge.id;
      const isMuted = !matchedEdges.has(edge.id);
      const g = shape("g", {
        class: "neo-edge neo-st-" + state + (isSel ? " selected" : "") + (isMuted ? " muted" : ""),
      });

      const hit = shape("path", { class: "neo-hit", d: geom.d });
      const glow = shape("path", { class: "neo-glow", d: geom.d });
      const line = shape("path", { class: "neo-line", d: geom.d, "marker-end": "url(#neo-arr-" + state + ")" });
      const flow = shape("path", { class: "neo-flow", d: geom.d });
      g.append(hit, glow, line, flow);

      const badgeText = neoEdgeBadge(edge, state);
      let badgeG = null;
      if (badgeText) {
        const bw = Math.max(26, neoEstimateWidth(badgeText, 9.4, 5.9) + 12);
        badgeG = shape("g", { transform: "translate(" + geom.mx.toFixed(1) + "," + geom.my.toFixed(1) + ")" });
        badgeG.append(
          shape("rect", { class: "neo-ebadge-bg", x: (-bw / 2).toFixed(1), y: -8.5, width: bw.toFixed(1), height: 17, rx: 8.5 }),
          shape("text", { class: "neo-ebadge-txt", x: 0, y: 3.3, "text-anchor": "middle" }, badgeText)
        );
        g.append(badgeG);
      }

      g.addEventListener("click", (ev) => {
        ev.stopPropagation();
        neoSelection = isSel ? null : { type: "edge", id: edge.id };
        renderMonitorView();
      });

      edgeLayer.append(g);
      const ref = { edge, n1, n2, r1, r2, hit, glow, line, flow, badgeG };
      registerEdgeRef(edge.from, ref);
      registerEdgeRef(edge.to, ref);
    }

    // 2c. 绘制 Neo4j 圆形节点与双环光环 + 直接拖拽
    const cursorRefsByNode = new Map();
    let activeDrag = null;
    let panDrag = null;
    let suppressCanvasClick = false;

    for (const n of visNodes) {
      const pos = neoGetPos(n);
      const r = neoNodeRadius(n);
      const isSel = neoSelection?.type === "node" && neoSelection.id === n.id;
      const isMuted = !matchedNodes.has(n.id);
      const isSup = n.summary_id && supersededSummaries.has(n.summary_id);
      const g = shape("g", {
        class: "neo-node " + neoKindClass(n) + (isSel ? " selected" : "") + (isMuted ? " muted" : ""),
        transform: "translate(" + pos.x.toFixed(1) + "," + pos.y.toFixed(1) + ")",
      });

      // 外层摘要/漏洞能量环
      if (n.summary_id) {
        g.append(shape("circle", { class: "neo-ring " + (isSup ? "is-superseded" : "is-summary"), r: r + 5 }));
      } else if (n.finding_id && step >= 6) {
        g.append(shape("circle", { class: "neo-ring is-finding", r: r + 5 }));
      }

      g.append(
        shape("circle", { class: "neo-circle", r }),
        shape("path", { class: "neo-icon", d: neoGlyphPath(n.neo_label) })
      );

      // 节点下方带半透明深色背板的清晰标签
      const lblW = Math.max(46, neoEstimateWidth(n.label, 10.2, 6.4) + 10);
      g.append(
        shape("rect", { class: "neo-label-bg", x: (-lblW / 2).toFixed(1), y: r + 4, width: lblW.toFixed(1), height: 16, rx: 4 }),
        shape("text", { class: "neo-label", x: 0, y: r + 15.2, "text-anchor": "middle" }, n.label)
      );

      // 摘要或发现角标（紧贴右上角）
      if (n.summary_id) {
        const sTag = isSup ? "⚠" + n.summary_id : "◈" + n.summary_id;
        const tw = neoEstimateWidth(sTag, 8.8, 5.6) + 8;
        g.append(
          shape("rect", { x: r - 6, y: -r - 7, width: tw.toFixed(1), height: 14, rx: 7, fill: isSup ? "#b45309" : "#4338ca", stroke: "#0b111e", "stroke-width": 1.2 }),
          shape("text", { class: "neo-tag", x: r - 6 + tw / 2, y: -r + 3, "text-anchor": "middle" }, sTag)
        );
      } else if (n.finding_id && step >= 6) {
        const tw = 34;
        g.append(
          shape("rect", { x: r - 6, y: -r - 7, width: tw, height: 14, rx: 7, fill: "#be123c", stroke: "#0b111e", "stroke-width": 1.2 }),
          shape("text", { class: "neo-tag", x: r - 6 + tw / 2, y: -r + 3, "text-anchor": "middle" }, n.finding_id)
        );
      }

      g.addEventListener("pointerdown", (ev) => {
        if (!ev.isPrimary || ev.button !== 0) return;
        ev.stopPropagation();
        const pt = new DOMPoint(ev.clientX, ev.clientY).matrixTransform(neoSvg.getScreenCTM().inverse());
        const cur = neoGetPos(n);
        activeDrag = {
          node: n,
          el: g,
          id: ev.pointerId,
          startX: ev.clientX,
          startY: ev.clientY,
          ox: cur.x - pt.x,
          oy: cur.y - pt.y,
          moved: false,
        };
        g.setPointerCapture(ev.pointerId);
      });

      g.addEventListener("pointermove", (ev) => {
        if (!activeDrag || activeDrag.id !== ev.pointerId || activeDrag.node.id !== n.id) return;
        if (!activeDrag.moved && Math.hypot(ev.clientX - activeDrag.startX, ev.clientY - activeDrag.startY) < 4) return;
        activeDrag.moved = true;
        const pt = new DOMPoint(ev.clientX, ev.clientY).matrixTransform(neoSvg.getScreenCTM().inverse());
        const nx = Math.max(24, Math.min(W - 24, pt.x + activeDrag.ox));
        const ny = Math.max(24, Math.min(H_WORLD - 24, pt.y + activeDrag.oy));
        neoPos.set(n.id, { x: nx, y: ny });
        g.setAttribute("transform", "translate(" + nx.toFixed(1) + "," + ny.toFixed(1) + ")");

        // 同步移动游标
        for (const cRef of cursorRefsByNode.get(n.id) || []) {
          const cx = nx - cRef.w / 2;
          const cy = Math.max(6, ny - r - 24);
          cRef.el.setAttribute("transform", "translate(" + cx.toFixed(1) + "," + cy.toFixed(1) + ")");
        }

        // 实时重绘所有相连边
        for (const ref of edgeRefsByNode.get(n.id) || []) {
          const gp = neoEdgeGeom(ref.edge, neoGetPos(ref.n1), neoGetPos(ref.n2), ref.r1, ref.r2);
          ref.hit.setAttribute("d", gp.d);
          ref.glow.setAttribute("d", gp.d);
          ref.line.setAttribute("d", gp.d);
          ref.flow.setAttribute("d", gp.d);
          if (ref.badgeG) ref.badgeG.setAttribute("transform", "translate(" + gp.mx.toFixed(1) + "," + gp.my.toFixed(1) + ")");
        }
      });

      const finishNodeDrag = (ev) => {
        if (!activeDrag || activeDrag.id !== ev.pointerId || activeDrag.node.id !== n.id) return;
        const wasMoved = activeDrag.moved;
        activeDrag = null;
        if (wasMoved) {
          suppressCanvasClick = true;
        } else {
          neoSelection = isSel ? null : { type: "node", id: n.id };
          renderMonitorView();
        }
      };
      g.addEventListener("pointerup", finishNodeDrag);
      g.addEventListener("pointercancel", finishNodeDrag);

      nodeLayer.append(g);
    }

    // 2d. 绘制当前阶段活跃 Agent 游标气泡
    const activeCursors = (exploreData.cursors || {})[String(step)] || [];
    for (const cur of activeCursors) {
      const n = exploreNodeById.get(cur.node);
      if (!n || !visNodeSet.has(n.id)) continue;
      const pos = neoGetPos(n);
      const r = neoNodeRadius(n);
      const cw = Math.max(30, neoEstimateWidth(cur.tag, 9, 6.2) + 14);
      const cx = pos.x - cw / 2;
      const cy = Math.max(6, pos.y - r - 24);
      const cg = shape("g", {
        class: "neo-cursor tone-" + (cur.tone || "accent"),
        transform: "translate(" + cx.toFixed(1) + "," + cy.toFixed(1) + ")",
      });
      cg.append(
        shape("rect", { x: 0, y: 0, width: cw.toFixed(1), height: 17, rx: 8.5 }),
        shape("text", { x: (cw / 2).toFixed(1), y: 11.8, "text-anchor": "middle" }, cur.tag)
      );
      cursorLayer.append(cg);
      if (!cursorRefsByNode.has(n.id)) cursorRefsByNode.set(n.id, []);
      cursorRefsByNode.get(n.id).push({ el: cg, w: cw });
    }

    // 画布空白区平移与缩放
    neoSvg.addEventListener("pointerdown", (ev) => {
      if (!ev.isPrimary || ev.button !== 0 || activeDrag) return;
      panDrag = { id: ev.pointerId, x: ev.clientX, y: ev.clientY, cx: neoCamera.x, cy: neoCamera.y, moved: false };
      suppressCanvasClick = false;
    });
    neoSvg.addEventListener("pointermove", (ev) => {
      if (!panDrag || panDrag.id !== ev.pointerId) return;
      const dx = ev.clientX - panDrag.x;
      const dy = ev.clientY - panDrag.y;
      if (!panDrag.moved && Math.hypot(dx, dy) < 4) return;
      if (!panDrag.moved) neoSvg.setPointerCapture(ev.pointerId);
      panDrag.moved = true;
      const sc = neoSvg.getScreenCTM()?.a || 1;
      neoCamera.x = panDrag.cx - dx / sc;
      neoCamera.y = panDrag.cy - dy / sc;
      applyNeoCam();
    });
    const endPan = (ev) => {
      if (!panDrag || panDrag.id !== ev.pointerId) return;
      suppressCanvasClick = panDrag.moved;
      panDrag = null;
    };
    neoSvg.addEventListener("pointerup", endPan);
    neoSvg.addEventListener("pointercancel", endPan);
    neoSvg.addEventListener("click", () => {
      if (!suppressCanvasClick && neoSelection) {
        neoSelection = null;
        renderMonitorView();
      }
      suppressCanvasClick = false;
    });
    neoSvg.addEventListener("wheel", (ev) => {
      if (!ev.ctrlKey && !ev.metaKey) return;
      ev.preventDefault();
      neoCamera.zoom = Math.max(0.65, Math.min(2.6, neoCamera.zoom * Math.exp(-ev.deltaY * 0.005)));
      applyNeoCam();
    }, { passive: false });

    // 浮动交互提示与缩放控制
    const hud = html("div", "拖拽任意圆形节点重排 · 点击边查看 Attempt 重试修正历史 · Ctrl+滚轮缩放", "neo-hud");
    const zBar = html("div", undefined, "neo-zoom-bar");
    const zOut = html("button", "−", "neo-zoom-btn");
    zOut.type = "button";
    zOut.title = "缩小图谱";
    zOut.addEventListener("click", () => { neoCamera.zoom = Math.max(0.65, neoCamera.zoom * 0.85); applyNeoCam(); });
    const zFit = html("button", "适配", "neo-zoom-btn");
    zFit.type = "button";
    zFit.addEventListener("click", () => { neoCamera = { x: W / 2, y: H_WORLD / 2, zoom: 1 }; applyNeoCam(); });
    const zIn = html("button", "+", "neo-zoom-btn");
    zIn.type = "button";
    zIn.title = "放大图谱";
    zIn.addEventListener("click", () => { neoCamera.zoom = Math.min(2.6, neoCamera.zoom * 1.18); applyNeoCam(); });
    zBar.append(zOut, zFit, zIn);

    canvasWrap.append(neoSvg, hud, zBar);

    // 2e. 右侧 Attempt Inspector 属性与重试历史抽屉
    const insp = html("aside", undefined, "neo-inspector");
    fillNeoInspector(insp, visNodes, visEdges, step);
    body.append(canvasWrap, insp);
    card.append(body);

    // 3. 底部紧凑图例
    const leg = html("div", undefined, "neo-legend");
    const nodeLegs = [
      ["#2563eb", ":Source 入口"],
      ["#6366f1", ":Method 中间方法"],
      ["#059669", ":Guard 校验/控制"],
      ["#be123c", ":Sink 危险汇聚点"],
      ["#b45309", ":Dep 依赖版本"],
      ["#fbbf24", ":Gap 快照外缺口"],
    ];
    for (const [col, txt] of nodeLegs) {
      const it = html("span", undefined, "neo-leg-item");
      const dot = html("span", "", "neo-leg-dot");
      dot.style.background = col;
      it.append(dot, document.createTextNode(txt));
      leg.append(it);
    }
    leg.append(html("span", "", "neo-leg-sep"));
    const edgeLegs = [
      ["#60a5fa", "solid", "探索中"],
      ["#818cf8", "solid", "摘要复用"],
      ["#c084fc", "dashed", "重试修正"],
      ["#22d3ee", "dashed", "盲审反查"],
      ["#34d399", "dashed", "已剪枝"],
      ["#fbbf24", "dashed", "缺口/失效"],
      ["#fb7185", "solid", "高危锁定"],
    ];
    for (const [col, stStyle, txt] of edgeLegs) {
      const it = html("span", undefined, "neo-leg-item");
      const ln = html("span", "", "neo-leg-line");
      ln.style.borderTopColor = col;
      ln.style.borderTopStyle = stStyle;
      it.append(ln, document.createTextNode(txt));
      leg.append(it);
    }
    card.append(leg);
    return card;
  }

  function fillNeoInspector(insp, visNodes, visEdges, step) {
    // Case A: 选中尝试路径边 -> 完整展示 Attempt #1 → #2 重试与校验历史
    if (neoSelection?.type === "edge") {
      const found = visEdges.find((x) => x.edge.id === neoSelection.id);
      if (found) {
        const { edge, state } = found;
        const meta = NEO_STATE_META[state] || NEO_STATE_META.exploring;
        const n1 = exploreNodeById.get(edge.from);
        const n2 = exploreNodeById.get(edge.to);

        const iHead = html("div", undefined, "neo-insp-head");
        iHead.append(html("span", meta.label, "tag " + meta.tagCls));
        const clr = html("button", "← 总览", "text-button");
        clr.type = "button";
        clr.addEventListener("click", () => { neoSelection = null; renderMonitorView(); });
        iHead.append(clr);
        insp.append(iHead, html("h4", (n1?.label || edge.from) + " → " + (n2?.label || edge.to), "neo-insp-title mono"));

        const grid = html("div", undefined, "neo-prop-grid");
        const props = [
          ["路径 ID", edge.id],
          ["所属技能", edge.skill],
          ["执行 Agent", edge.agent || "—"],
          ["工具调用", edge.tc || "—"],
          ["首次尝试", "STEP " + edge.born],
        ];
        if (edge.summary_dep) props.push(["摘要依赖", edge.summary_dep + (supersededSummaries.has(edge.summary_dep) ? " (已失效)" : " (有效)")]);
        if (edge.case_id) props.push(["关联假设", edge.case_id + " (" + VERDICT[verdictOf(edge.case_id)] + ")"]);
        for (const [k, v] of props) {
          const row = html("div", undefined, "neo-prop-row");
          row.append(html("b", k), html("span", v));
          grid.append(row);
        }
        insp.append(grid);

        const attempts = edge.attempts || [];
        insp.append(html("div", "尝试与校验轨迹 (" + attempts.length + " 次提交)", "neo-insp-sec"));
        for (const a of attempts) {
          const cls = a.status === "rejected" ? "st-rejected" : (a.status === "blocked" ? "st-blocked" : (a.status === "verified" ? "st-verified" : ""));
          const stText = a.status === "rejected" ? "校验拒收 REJECTED" : (a.status === "blocked" ? "缺口截断 BLOCKED" : (a.status === "pruned" ? "预筛剪枝 PRUNED" : "通过校验 VERIFIED"));
          const c = html("div", undefined, "attempt-card " + cls);
          const ch = html("div", undefined, "attempt-card-head");
          ch.append(html("span", "Attempt #" + a.no), html("span", stText));
          c.append(ch, html("p", a.detail));
          insp.append(c);
        }
        if (edge.summary_dep && supersededSummaries.has(edge.summary_dep)) {
          const c = html("div", undefined, "attempt-card st-blocked");
          const ch = html("div", undefined, "attempt-card-head");
          ch.append(html("span", "LIVE · 级联失效"), html("span", "STALE"));
          c.append(ch, html("p", "共享摘要 " + edge.summary_dep + " 已被推翻，本条依赖路径已自动降级为待重算，等待 Summarize Agent 重新生成新版本。"));
          insp.append(c);
        }

        const acts = html("div", undefined, "neo-insp-actions");
        if (edge.case_id && caseById.has(edge.case_id)) {
          const b = html("button", "在 03 路径图核对 " + edge.case_id + " 源码与裁决 →", "pill-button primary");
          b.type = "button";
          b.addEventListener("click", () => jumpToGraphTarget(caseById.get(edge.case_id).skill, { type: "case", id: edge.case_id }));
          acts.append(b);
        }
        if (edge.summary_dep && summaries[edge.summary_dep]) {
          const isSup = supersededSummaries.has(edge.summary_dep);
          const sb = html("button", isSup ? "↻ 执行级联重算恢复 " + edge.summary_dep : "⚠ 测试推翻摘要 " + edge.summary_dep + " (观察图谱失效)", "pill-button");
          sb.type = "button";
          sb.addEventListener("click", () => isSup ? recoverInvalidatedSummaries() : invalidateSummary(edge.summary_dep));
          acts.append(sb);
        }
        if (acts.childNodes.length) insp.append(acts);
        return;
      }
    }

    // Case B: 选中圆形节点 -> Neo4j Label 属性卡 + 相邻尝试边 + 跳转视图 03
    if (neoSelection?.type === "node") {
      const n = visNodes.find((x) => x.id === neoSelection.id);
      if (n) {
        const iHead = html("div", undefined, "neo-insp-head");
        iHead.append(html("span", n.neo_label + (n.pruned ? " · 已剪枝" : ""), "tag " + (n.neo_label === ":Sink" ? "confirmed" : (n.neo_label === ":Gap" ? "warn" : "summary-tag"))));
        const clr = html("button", "← 总览", "text-button");
        clr.type = "button";
        clr.addEventListener("click", () => { neoSelection = null; renderMonitorView(); });
        iHead.append(clr);
        insp.append(iHead, html("h4", n.label, "neo-insp-title mono"));

        const grid = html("div", undefined, "neo-prop-grid");
        const props = [
          ["节点 ID", n.id],
          ["所属簇", n.skill],
          ["源码/位置", n.file || "—"],
          ["发现阶段", "STEP " + n.born],
        ];
        if (n.summary_id) props.push(["共享摘要", n.summary_id + (supersededSummaries.has(n.summary_id) ? " (已失效)" : " (已缓存)")]);
        if (n.finding_id) props.push(["归并发现", n.finding_id]);
        if (n.case_id) props.push(["关联假设", n.case_id + " (" + VERDICT[verdictOf(n.case_id)] + ")"]);
        if (n.unit_id) props.push(["审计单元", n.unit_id + " (预筛排除)"]);
        for (const [k, v] of props) {
          const row = html("div", undefined, "neo-prop-row");
          row.append(html("b", k), html("span", v));
          grid.append(row);
        }
        insp.append(grid);

        const incident = visEdges.filter((x) => x.edge.from === n.id || x.edge.to === n.id);
        insp.append(html("div", "相连尝试路径 (" + incident.length + ")", "neo-insp-sec"));
        const list = html("div", undefined, "neo-insp-list");
        for (const { edge, state } of incident) {
          const otherId = edge.from === n.id ? edge.to : edge.from;
          const other = exploreNodeById.get(otherId);
          const dir = edge.from === n.id ? "→ " : "← ";
          const meta = NEO_STATE_META[state] || NEO_STATE_META.exploring;
          const b = html("button", undefined, "neo-insp-card");
          b.type = "button";
          const top = html("div", undefined, "neo-insp-card-top");
          top.append(html("span", dir + (other?.label || otherId), "mono"), html("span", neoEdgeBadge(edge, state) || meta.label, "tag " + meta.tagCls));
          b.append(top, html("div", (edge.attempts?.at(-1)?.detail || "").slice(0, 56) + "…", "neo-insp-card-sub"));
          b.addEventListener("click", () => { neoSelection = { type: "edge", id: edge.id }; renderMonitorView(); });
          list.append(b);
        }
        insp.append(list);

        const acts = html("div", undefined, "neo-insp-actions");
        if (n.summary_id && summaries[n.summary_id]) {
          const isSup = supersededSummaries.has(n.summary_id);
          const tb = html("button", isSup ? "↻ 模拟级联重算恢复 " + n.summary_id : "⚠ 测试推翻摘要 " + n.summary_id + "（观察环状失效）", "pill-button primary");
          tb.type = "button";
          tb.addEventListener("click", () => isSup ? recoverInvalidatedSummaries() : invalidateSummary(n.summary_id));
          const jb = html("button", "前往 03 路径图查看摘要 " + n.summary_id + " →", "pill-button");
          jb.type = "button";
          jb.addEventListener("click", () => jumpToGraphTarget(n.skill, { type: "summary", id: n.summary_id }));
          acts.append(tb, jb);
        } else if (n.finding_id) {
          const jb = html("button", "前往 03 路径图核对发现 " + n.finding_id + " →", "pill-button primary");
          jb.type = "button";
          jb.addEventListener("click", () => jumpToGraphTarget(n.skill, { type: "finding", id: n.finding_id }));
          acts.append(jb);
        } else if (n.case_id && caseById.has(n.case_id)) {
          const jb = html("button", "前往 03 路径图核对假设 " + n.case_id + " →", "pill-button primary");
          jb.type = "button";
          jb.addEventListener("click", () => jumpToGraphTarget(caseById.get(n.case_id).skill, { type: "case", id: n.case_id }));
          acts.append(jb);
        }
        if (acts.childNodes.length) insp.append(acts);
        return;
      }
    }

    // Case C: 默认工作态尝试总览（无需点击即可一眼读懂重试、缺口、盲审剪枝与摘要复用）
    const retryEdges = visEdges.filter((x) => x.state === "retry_relocated" || (x.edge.attempts && x.edge.attempts.length > 1));
    const vulnEdges = visEdges.filter((x) => x.state === "vuln_locked");
    const gapEdges = visEdges.filter((x) => x.state === "blocked_gap");

    const iHead = html("div", undefined, "neo-insp-head");
    iHead.append(html("h4", "Attempt 工作态遥测", "neo-insp-title"), html("span", "STEP " + step + "/6", "tag summary-tag mono"));
    insp.append(iHead);

    const metrics = html("div", undefined, "neo-metrics");
    const mData = [
      [retryEdges.length, "拒收重试", "is-retry"],
      [vulnEdges.length, "高危锁定", "is-vuln"],
      [gapEdges.length, "缺口/失效", "is-gap"],
    ];
    for (const [num, lbl, cls] of mData) {
      const m = html("div", undefined, "neo-metric " + cls);
      m.append(html("b", String(num)), html("span", lbl));
      metrics.append(m);
    }
    insp.append(metrics);

    insp.append(html("div", "关键尝试与纠偏轨迹（点击定位边）", "neo-insp-sec"));
    const priorityScore = (x) => {
      if (x.state === "retry_relocated") return 100;
      if (x.state === "blocked_gap") return 92;
      if ((x.edge.attempts || []).length > 1) return 88;
      if (x.state === "challenge_scan") return 76;
      if (x.state === "summary_hit") return 64;
      if (x.state === "vuln_locked") return 52;
      return 20;
    };
    const highlights = [...visEdges].sort((a, b) => priorityScore(b) - priorityScore(a)).slice(0, 5);
    const list = html("div", undefined, "neo-insp-list");
    if (!highlights.length) {
      insp.append(html("p", "当前处于 STEP 0 确定性预筛阶段，点击上方「⏭ 下一步」或「▶ 演示多 Agent 回放」观察图谱生长。", "detail-body hint"));
    } else {
      for (const { edge, state } of highlights) {
        const n1 = exploreNodeById.get(edge.from);
        const n2 = exploreNodeById.get(edge.to);
        const meta = NEO_STATE_META[state] || NEO_STATE_META.exploring;
        const hasRetry = (edge.attempts || []).length > 1;
        const b = html("button", undefined, "neo-insp-card");
        b.type = "button";
        const top = html("div", undefined, "neo-insp-card-top");
        top.append(
          html("span", (n1?.label || edge.from).replace("()", "") + " → " + (n2?.label || edge.to).replace("()", ""), "mono"),
          html("span", hasRetry ? "↻ #1拒收→#2" : (neoEdgeBadge(edge, state) || meta.label), "tag " + (hasRetry ? "warn" : meta.tagCls))
        );
        const firstNote = hasRetry ? edge.attempts[0].detail : (edge.attempts?.at(-1)?.detail || "");
        b.append(top, html("div", firstNote, "neo-insp-card-sub"));
        b.addEventListener("click", () => { neoSelection = { type: "edge", id: edge.id }; renderMonitorView(); });
        list.append(b);
      }
      insp.append(list);
    }

    // 底部操作按钮：离线演示支持一键模拟级联失效；Live 模式仅在已失效时提供持久化恢复（防误触篡改 run.db）
    const acts = html("div", undefined, "neo-insp-actions");
    const simId = supersededSummaries.size ? [...supersededSummaries][0]
      : (!LIVE ? Object.values(summaries).find((s) => s.status !== "superseded")?.id : null);
    if (simId) {
      const isSup = supersededSummaries.has(simId);
      const simBtn = html(
        "button",
        isSup
          ? (LIVE ? "↻ 撤销 " + simId + " 失效并恢复有效" : "↻ 执行 " + simId + " 级联重算并恢复图谱")
          : "⚠ 模拟 " + simId + " 摘要失效（看图谱级联变琥珀）",
        "pill-button"
      );
      simBtn.type = "button";
      simBtn.addEventListener("click", () => isSup ? recoverInvalidatedSummaries() : invalidateSummary(simId));
      acts.append(simBtn);
      insp.append(acts);
    }
  }

  function invalidateSummary(sumId) {
    const s = summaries[sumId];
    if (!s) return;
    s.status = "superseded";
    supersededSummaries.add(sumId);
    for (const cid of s.used_by) staleCases.add(cid);
    persist("summaries/" + encodeURIComponent(sumId) + "/invalidate", { reason: "人工标记有误" });
    const nowTc = "tc_inv_" + (extraToolCalls.length + 1);
    const affectedText = s.used_by.length ? "级联撤销 " + s.used_by.join(", ") + " 步骤并置为 stale" : "当前无受影响假设，已入队重摘要";
    extraToolCalls.push({
      id: nowTc,
      step: lastStep(),
      role: "summarize",
      tool: "blackboard",
      op: "summary.invalidate(" + sumId + ")",
      duration_ms: 3,
      cache_hit: false,
      policy: "audit",
      summary: "人工标记 " + sumId + " 有误 → " + affectedText,
    });
    invalidationLog.push({
      summary: sumId,
      symbol: symbols[s.symbol].label,
      affected: [...s.used_by],
      action: "人工标记有误 → " + affectedText,
    });
    showToast("已推翻摘要 " + sumId + "：" + affectedText);
    syncAllViews();
  }

  function recoverInvalidatedSummaries() {
    const list = [...supersededSummaries];
    if (!list.length) return;
    for (const sid of list) {
      if (summaries[sid]) summaries[sid].status = "valid";
    }
    supersededSummaries.clear();
    staleCases.clear();
    if (LIVE) {
      Promise.all(list.map((sid) => persist("summaries/" + encodeURIComponent(sid) + "/restore", { reason: "工作台撤销失效并恢复有效" })))
        .then(() => {
          showToast("已撤销失效并持久化恢复：" + list.join("、"));
          syncAllViews();
        })
        .catch(() => {
          for (const sid of list) {
            if (summaries[sid]) summaries[sid].status = "superseded";
            supersededSummaries.add(sid);
          }
          syncAllViews();
        });
      syncAllViews();
      return;
    }
    extraToolCalls.push({
      id: "tc_rec_" + (extraToolCalls.length + 1),
      step: lastStep(),
      role: "summarize",
      tool: "blackboard",
      op: "summary.recompute(" + list.join(",") + ")",
      duration_ms: 42,
      cache_hit: false,
      policy: "allow",
      summary: "Summarize Agent 重新核验并生成新版本摘要，依赖单元已重新校验恢复有效",
    });
    showToast("级联重算完成：" + list.join("、") + " 已更新为新版本，依赖假设已恢复");
    syncAllViews();
  }

  // ==================== 5. 视图 03：代码路径图与交互式复核 ====================
  const nodes = new Map();
  const edges = new Map();
  const edgeByEvidenceKey = new Map();
  const findingAt = new Map();

  function addNode(id) {
    if (!nodes.has(id)) {
      const s = symbols[id];
      nodes.set(id, { id, ...s, col: COLUMN[s.kind], cases: new Set(), controls: [], into: [], out: [] });
    }
    return nodes.get(id);
  }

  function rebuildGraph() {
    nodes.clear();
    edges.clear();
    edgeByEvidenceKey.clear();
    findingAt.clear();

    for (const f of skillFindings()) {
      if (!findingAt.has(f.sink)) findingAt.set(f.sink, []);
      findingAt.get(f.sink).push(f);
    }

    for (const u of skillUnits()) {
      const entry = addNode(u.entry_symbol);
      entry.unit = u;
      if (!u.case_id) continue;
      entry.cases.add(u.case_id);
      const anchors = new Map(u.anchors.map((a) => [a.key, a]));
      for (const [from, to, keys] of u.path) {
        addNode(from).cases.add(u.case_id);
        addNode(to).cases.add(u.case_id);
        const id = from + ">" + to;
        if (!edges.has(id)) {
          const e = { id, from: nodes.get(from), to: nodes.get(to), cases: new Set(), evidence: new Map(), keys: [] };
          edges.set(id, e);
          e.from.out.push(e);
          e.to.into.push(e);
        }
        const e = edges.get(id);
        e.cases.add(u.case_id);
        for (const key of keys) {
          if (!e.keys.includes(key)) e.keys.push(key);
          edgeByEvidenceKey.set(u.case_id + ":" + key, e);
          const a = anchors.get(key);
          if (!a) continue;
          const loc = a.path + ":" + a.start + "-" + a.end;
          if (!e.evidence.has(loc)) e.evidence.set(loc, { anchor: a, uses: [] });
          e.evidence.get(loc).uses.push({ case_id: u.case_id, key, stance: a.stance });
        }
      }
      const c = u.control;
      if (nodes.has(c.at)) {
        nodes.get(c.at).controls.push({ ...c, case_id: u.case_id, anchors: c.evidence.map((k) => anchors.get(k)).filter(Boolean) });
      }
    }
  }

  function controlStatus(n) {
    const order = ["missing", "unknown", "present"];
    for (const s of order) if (n.controls.some((c) => c.status === s)) return s;
    return null;
  }

  function extractNodeSnippet(n) {
    if (n.kind === "entry") {
      if (n.unit?.state === "excluded") {
        return n.id.includes("agentVersion") ? 'runArgs("uname", "-r") [常量]' : 'return "training-catalog-v1"';
      }
      const outEdge = n.out[0];
      const firstEv = outEdge && [...outEdge.evidence.values()][0]?.anchor;
      if (firstEv?.quote) {
        const lines = firstEv.quote.split("\n").map((l) => l.trim()).filter(Boolean);
        const callLine = lines.find((l) => l.startsWith("return ")) || lines[1] || lines[0];
        return callLine.replace(/^return\s+/, "").replace(/;$/, "");
      }
    }
    if (n.kind === "mapper" || n.kind === "interface") {
      const edge = n.out[0] || n.into[0];
      const ev = edge && [...edge.evidence.values()][0]?.anchor;
      if (ev?.quote) {
        const whereOrFilter = ev.quote.split("\n").map((l) => l.trim()).find((l) => l.includes("HOST_WHITELIST") || l.includes("runShell"));
        if (whereOrFilter) return whereOrFilter.replace(/^if\s*\(/, "").replace(/\)\s*\{$/, "");
        const m = ev.quote.match(/\((.*)\)/);
        if (m) return "(" + m[1].replace(/\bString\s+/g, "").replace(/\s+/g, " ").trim() + ")";
      }
    }
    if (n.kind === "statement") {
      const edge = n.out[0] || n.into[0];
      const ev = edge && [...edge.evidence.values()][0]?.anchor;
      if (ev?.quote) {
        const lines = ev.quote.split("\n").map((l) => l.trim());
        const keyLine = lines.find((l) => /^WHERE\b/i.test(l) || l.includes("ProcessBuilder") || l.includes("createFilter") || l.includes("parseObject"));
        if (keyLine) return keyLine.replace(/^Process\s+p\s*=\s*/, "").replace(/;$/, "");
      }
    }
    if (n.kind === "unknown") return "缺口：未随附实现类与过滤条件";
    if (n.kind === "table") {
      return n.note || n.file || "";
    }
    return n.file || n.note || "";
  }

  let world = { width: 0, height: 0 };
  const customNodePos = new Map();
  let nodeDrag = null;
  let drag = null;
  let ignoreClick = false;
  let spacePan = false;
  const canvasWrap = $("canvas-wrap");

  function customPosKey(nodeId) {
    return activeSkillId + "|" + nodeId;
  }
  function hasCustomLayout() {
    const prefix = activeSkillId + "|";
    for (const key of customNodePos.keys()) {
      if (key.startsWith(prefix)) return true;
    }
    return false;
  }
  function syncResetLayoutBtn() {
    const btn = $("reset-layout");
    if (btn) btn.disabled = !hasCustomLayout();
  }
  function svgScale() {
    const ctm = svg.getScreenCTM();
    return (ctm && ctm.a) ? ctm.a : 1;
  }
  function clientToSvg(clientX, clientY) {
    const ctm = svg.getScreenCTM();
    if (!ctm) return { x: 0, y: 0 };
    return new DOMPoint(clientX, clientY).matrixTransform(ctm.inverse());
  }

  function layout() {
    const xs = [];
    let x = 24;
    for (let i = 0; i < 4; i++) { xs.push(x); x += COLUMN_WIDTH[i] + GAP; }
    world.width = x - GAP + 24;
    const byCol = [[], [], [], []];
    for (const n of nodes.values()) {
      n.x = xs[n.col] ?? xs[0];
      n.y = TOP;
      n.w = COLUMN_WIDTH[n.col] ?? COLUMN_WIDTH[0];
      (byCol[n.col] || byCol[0]).push(n);
    }
    const order = skillUnits().map((u) => u.entry_symbol);
    const placeEntries = (key) => {
      // sink 模式：第 0 列是回溯出的 Source，不一定是单元起点（n.unit 可能为空）
      byCol[0].sort((a, b) => (a.unit?.state === "excluded") - (b.unit?.state === "excluded") ||
        key(a) - key(b) || order.indexOf(a.id) - order.indexOf(b.id));
      byCol[0].forEach((n, i) => { n.y = TOP + i * PITCH + (n.unit?.state === "excluded" ? 8 : 0); });
    };
    const placeRest = () => {
      for (let c = 1; c < 4; c++) {
        for (const n of byCol[c]) {
          const ys = n.into.map((e) => e.from.y).filter(Number.isFinite);
          n.bary = ys.length ? ys.reduce((s, v) => s + v, 0) / ys.length : TOP;
        }
        byCol[c].sort((a, b) => a.bary - b.bary);
        let last = -Infinity;
        for (const n of byCol[c]) {
          n.y = Math.max(Number.isFinite(n.bary) ? n.bary : TOP, last + PITCH);
          last = n.y;
        }
      }
    };
    placeEntries(() => 0);
    placeRest();
    placeEntries((n) => {
      const ys = n.out.map((e) => e.to.y).filter(Number.isFinite);
      return ys.length ? Math.min(...ys) : Infinity;
    });
    placeRest();
    for (const n of nodes.values()) {
      const saved = customNodePos.get(customPosKey(n.id));
      if (saved && Number.isFinite(saved.x) && Number.isFinite(saved.y)) { n.x = saved.x; n.y = saved.y; }
    }
    const finiteYs = [...nodes.values()].map((n) => n.y).filter(Number.isFinite);
    const maxY = finiteYs.length ? Math.max(...finiteYs, TOP) : TOP;
    world.height = Math.max(320, maxY + H + 32);
    return xs;
  }

  function textWidth(str, size) {
    let w = 0;
    for (const ch of str) w += ch.codePointAt(0) > 255 ? size : size * 0.6;
    return w;
  }
  function fitText(value, width, size) {
    let len = 0;
    let out = "";
    for (const ch of value) {
      const adv = ch.codePointAt(0) > 255 ? size : size * 0.6;
      if (len + adv > width) return out + "…";
      len += adv;
      out += ch;
    }
    return out;
  }

  function nodeIconPath(n) {
    if (n.kind === "entry") return "M3.5 5h6M3.5 9h4M9.5 11.5L12.5 8.5 9.5 5.5";
    if (n.kind === "mapper" || n.kind === "interface") return "M8 2.8l4.5 1.8v3.4c0 2.7-1.9 4.6-4.5 5.6-2.6-1-4.5-2.9-4.5-5.6V4.6L8 2.8z";
    if (n.kind === "statement") return "M4 5.2l3 2.8-3 2.8M8.2 11h4";
    if (n.kind === "unknown") return "M8 3.2l5 8.8H3L8 3.2zM8 6.8v2.2M8 10.5h.01";
    return "M8 2.8l4.6 2.5v5.4L8 13.2l-4.6-2.5V5.3L8 2.8zM3.4 5.3L8 7.8l4.6-2.5M8 7.8v5.4";
  }

  function nodeText(n) {
    const [cls, method] = n.label.includes("#") ? n.label.split("#") : [null, n.label];
    const snippet = extractNodeSnippet(n);
    if (n.kind === "entry" && n.unit) {
      const u = n.unit;
      const status = u.case_id ? u.case_id + " " + VERDICT[verdictOf(u.case_id)] : (forceIncludedUnits.has(u.id) ? "强行纳入" : "预筛排除");
      return { name: (method || n.label) + (method ? "()" : ""), meta: (cls || "") + " · " + u.id, status, snippet };
    }
    if (n.kind === "mapper" || n.kind === "interface") {
      const s = controlStatus(n);
      const c = n.controls.find((x) => x.status === s);
      return { name: method ? method + "()" : n.label, meta: cls || "映射 / 校验", status: c ? c.label : (n.kind === "mapper" ? "Mapper" : "接口"), snippet };
    }
    if (n.kind === "statement") {
      const s = controlStatus(n);
      const c = n.controls.find((x) => x.status === s);
      return { name: method ? method + "()" : n.label.replace(/^SQL /, ""), meta: cls || "SQL / 控制", status: c ? c.label : "封装", snippet };
    }
    if (n.kind === "unknown") return { name: n.label, meta: n.note, status: "实现缺失", snippet };
    return { name: n.label, meta: n.file || "汇聚点", status: n.note || "", snippet };
  }

  function nodeClasses(n) {
    const cls = ["node", "kind-" + n.kind];
    if (n.kind === "entry") {
      const cid = n.unit?.case_id || [...n.cases][0];
      cls.push(cid ? "verdict-" + verdictOf(cid) : "is-excluded");
    }
    const s = controlStatus(n);
    if (s && n.kind !== "entry") cls.push("control-" + s);
    return cls.join(" ");
  }

  function drawNode(n) {
    const t = nodeText(n);
    const g = shape("g", {
      class: nodeClasses(n), transform: `translate(${n.x} ${n.y})`, tabindex: 0, role: "button",
      "aria-label": [KIND[n.kind], n.label, t.status].filter(Boolean).join("，"),
    });
    const statusW = t.status ? Math.ceil(textWidth(t.status, 10)) + 12 : 0;

    const cardWrap = shape("g", { class: "card-wrap" });
    const innerClip = shape("g", { "clip-path": `url(#node-clip-${n.col})` });
    innerClip.append(
      shape("rect", { class: "body", width: n.w, height: H, rx: 10, ry: 10 }),
      shape("rect", { class: "strip", x: 0, y: STRIP_Y, width: n.w, height: H - STRIP_Y }),
      shape("line", { class: "strip-line", x1: 0, y1: STRIP_Y, x2: n.w, y2: STRIP_Y }),
      shape("rect", { class: "bar", x: 0, y: 0, width: 4.5, height: H })
    );
    cardWrap.append(innerClip, shape("rect", { class: "body", width: n.w, height: H, rx: 10, ry: 10, fill: "none" }));

    const iconBox = shape("g", { transform: "translate(11 10)" });
    iconBox.append(
      shape("rect", { class: "icon-bg", width: 22, height: 22, rx: 6, ry: 6 }),
      shape("path", { class: "icon-glyph", d: nodeIconPath(n), transform: "translate(3 3)" })
    );

    g.append(
      shape("title", {}, n.label + (t.status ? "\n" + t.status : "") + (t.snippet ? "\n" + t.snippet : "")),
      cardWrap,
      iconBox,
      shape("text", { x: 39, y: 20, class: "name" }, fitText(t.name, n.w - 48, 12.2 * 1.04)),
      shape("text", { x: 39, y: 38, class: "meta" }, fitText(t.meta || "", n.w - 50 - statusW, 10.8))
    );

    if (t.status) {
      const bx = n.w - statusW - 8;
      g.append(
        shape("rect", { class: "badge-bg", x: bx, y: 25, width: statusW, height: 17, rx: 8.5, ry: 8.5 }),
        shape("text", { x: bx + statusW / 2, y: 36.8, class: "status", "text-anchor": "middle" }, t.status)
      );
    }
    if (t.snippet) {
      g.append(shape("text", { x: 12, y: 65.5, class: "snippet" }, fitText(t.snippet, n.w - 22, 10.2 * 1.02)));
    }
    bindActivate(g, () => select({ type: "node", id: n.id }));
    g.addEventListener("pointerdown", (ev) => {
      if (!ev.isPrimary || ev.button !== 0 || spacePan) return;
      ev.stopPropagation();
      const pt = clientToSvg(ev.clientX, ev.clientY);
      nodeDrag = {
        node: n,
        el: g,
        id: ev.pointerId,
        startX: ev.clientX,
        startY: ev.clientY,
        ox: n.x - pt.x,
        oy: n.y - pt.y,
        moved: false,
      };
      ignoreClick = false;
    });
    n.el = g;
    n.summaryEl = null;
    n.flagEls = [];
    svg.append(g);

    if (n.summary_id && summaries[n.summary_id]) {
      const sum = summaries[n.summary_id];
      const isSup = supersededSummaries.has(sum.id);
      const label = (isSup ? "⚠ " : "◈ ") + sum.id + (isSup ? " 已失效 · 待重算" : " 摘要 · " + sum.used_by.length + " 单元复用");
      const w = 14 + Math.ceil(textWidth(label, 9.8));
      const sp = shape("g", {
        class: "sum-pill" + (isSup ? " is-superseded" : ""), tabindex: 0, role: "button",
        transform: `translate(${n.x + 4} ${n.y - 22})`,
      });
      sp.append(
        shape("title", {}, sum.producer + "：" + sum.facts.control_status),
        shape("line", { class: "sum-stem", x1: 14, y1: 17, x2: 14, y2: 22 }),
        shape("rect", { class: "sum-bg", width: w, height: 18, rx: 9, ry: 9 }),
        shape("text", { x: w / 2, y: 12.4, "text-anchor": "middle" }, label)
      );
      bindActivate(sp, () => select({ type: "summary", id: sum.id }));
      sum.el = sp;
      n.summaryEl = sp;
      svg.append(sp);
    }

    (findingAt.get(n.id) || []).forEach((f, i) => {
      const label = "⚑ " + f.id + " · " + f.cases.length + " 个入口共用根因";
      const w = 16 + Math.ceil(textWidth(label, 10));
      const pill = shape("g", {
        class: "flag", tabindex: 0, role: "button",
        transform: `translate(${n.x + n.w - w - 4 - i * (w + 6)} ${n.y - 22})`,
      });
      pill.append(
        shape("title", {}, f.title),
        shape("line", { class: "flag-stem", x1: w - 16, y1: 18, x2: w - 16, y2: 22 }),
        shape("rect", { class: "flag-bg", width: w, height: 18, rx: 9, ry: 9 }),
        shape("text", { x: w / 2, y: 12.6, "text-anchor": "middle" }, label)
      );
      bindActivate(pill, () => select({ type: "finding", id: f.id }));
      f.el = pill;
      n.flagEls.push({ el: pill, w, idx: i });
      svg.append(pill);
    });
  }

  function edgeGeometry(e) {
    const x1 = e.from.x + e.from.w;
    const y1 = e.from.y + H / 2;
    const x2 = e.to.x - 4;
    const inIdx = e.to.into.indexOf(e);
    const inCount = e.to.into.length;
    const targetOffset = inCount > 1 ? (inIdx - (inCount - 1) / 2) * 11 : 0;
    const y2 = e.to.y + H / 2 + targetOffset;
    const curve = Math.max(48, Math.abs(x2 - x1) * 0.48);
    const cx1 = x1 + curve;
    const cx2 = x2 - curve;
    const d = `M ${x1} ${y1} C ${cx1} ${y1}, ${cx2} ${y2}, ${x2} ${y2}`;
    const t = inCount > 1 ? (inIdx % 2 === 0 ? 0.43 : 0.57) : 0.5;
    const pt = cubicPoint(x1, y1, cx1, y1, cx2, y2, x2, y2, t);
    return { d, pt };
  }

  function updateEdgeVisual(e) {
    const { d, pt } = edgeGeometry(e);
    e.hitEl?.setAttribute("d", d);
    e.glowEl?.setAttribute("d", d);
    e.lineEl?.setAttribute("d", d);
    e.flowEl?.setAttribute("d", d);
    e.badgePt = pt;
    if (e.badgeBox && e.badgeText) {
      const bw = Number(e.badgeBox.getAttribute("width")) || 24;
      e.badgeBox.setAttribute("x", pt.x - bw / 2);
      e.badgeBox.setAttribute("y", pt.y - 9);
      e.badgeText.setAttribute("x", pt.x);
      e.badgeText.setAttribute("y", pt.y + 3.6);
    }
  }

  function updateNodeVisual(n) {
    n.el?.setAttribute("transform", `translate(${n.x} ${n.y})`);
    if (n.summaryEl) n.summaryEl.setAttribute("transform", `translate(${n.x + 4} ${n.y - 22})`);
    for (const item of n.flagEls || []) {
      item.el.setAttribute("transform", `translate(${n.x + n.w - item.w - 4 - item.idx * (item.w + 6)} ${n.y - 22})`);
    }
    const touched = new Set([...n.into, ...n.out]);
    touched.forEach(updateEdgeVisual);
  }

  function edgeLabelFor(e, activeCaseId) {
    if (!e.evidence.size) return "";
    const keys = [];
    for (const item of e.evidence.values()) {
      for (const u of item.uses) {
        if ((!activeCaseId || u.case_id === activeCaseId) && !keys.includes(u.key)) keys.push(u.key);
      }
    }
    const list = keys.length ? keys : e.keys;
    if (!list.length) return String(e.evidence.size);
    return list.length === 1 ? list[0] : list[0] + "+" + (list.length - 1);
  }

  function cubicPoint(x1, y1, cx1, cy1, cx2, cy2, x2, y2, t) {
    const mt = 1 - t;
    return {
      x: mt * mt * mt * x1 + 3 * mt * mt * t * cx1 + 3 * mt * t * t * cx2 + t * t * t * x2,
      y: mt * mt * mt * y1 + 3 * mt * mt * t * cy1 + 3 * mt * t * t * cy2 + t * t * t * y2,
    };
  }

  function drawEdge(e) {
    const { d, pt } = edgeGeometry(e);
    const isExt = e.to.kind === "unknown";
    const g = shape("g", { class: "edge" + (isExt ? " is-external" : ""), tabindex: 0, role: "button" });
    const hitLine = shape("path", { d, class: "hit" });
    const glowLine = shape("path", { d, class: "glow" });
    const pathLine = shape("path", { d, class: "line", "marker-end": isExt ? "url(#arrow-amber)" : "url(#arrow)" });
    const flowLine = shape("path", { d, class: "flow" });
    g.append(
      shape("title", {}, relation(e) + "（证据 " + e.keys.join(", ") + "）"),
      hitLine,
      glowLine,
      pathLine,
      flowLine
    );
    e.hitEl = hitLine;
    e.glowEl = glowLine;
    e.lineEl = pathLine;
    e.flowEl = flowLine;
    if (e.evidence.size) {
      const label = edgeLabelFor(e, null);
      const bw = Math.max(24, Math.ceil(textWidth(label, 10.5)) + 12);
      const box = shape("rect", { x: pt.x - bw / 2, y: pt.y - 9, width: bw, height: 18, rx: 9, ry: 9, class: "ev-box" });
      const txt = shape("text", { x: pt.x, y: pt.y + 3.6, class: "ev-count", "text-anchor": "middle" }, label);
      e.badgeBox = box;
      e.badgeText = txt;
      e.badgePt = pt;
      g.append(box, txt);
    }
    bindActivate(g, () => select({ type: "edge", id: e.id }));
    e.el = g;
    svg.append(g);
  }

  function relation(e) {
    if (e.to.kind === "statement") return "调用 / 绑定到控制点";
    if (e.to.kind === "table") return "到达汇聚点 / 依赖面";
    if (e.to.kind === "unknown") return "接口的实现（快照外）";
    return "调用与数据流传递";
  }

  function makeMarker(id, cls) {
    const marker = shape("marker", { id, viewBox: "0 0 8 8", refX: 6.8, refY: 4, markerWidth: 6.5, markerHeight: 6.5, orient: "auto" });
    marker.append(shape("path", { d: "M0,0.6 L7.8,4 L0,7.4 z", class: cls }));
    return marker;
  }

  function renderGraphCanvas() {
    rebuildGraph();
    const xs = layout();
    const cols = activeSkill().columns;
    svg.replaceChildren();
    const defs = shape("defs");
    const filterEl = shape("filter", { id: "node-shadow", x: "-10%", y: "-10%", width: "120%", height: "130%" });
    filterEl.append(shape("feDropShadow", { dx: "0", dy: "2", stdDeviation: "2.5", "flood-color": "#0f172a", "flood-opacity": "0.07" }));
    defs.append(filterEl, makeMarker("arrow", "arrow"), makeMarker("arrow-lit", "arrow-lit"), makeMarker("arrow-sibling", "arrow-sibling"), makeMarker("arrow-amber", "arrow-amber"));
    COLUMN_WIDTH.forEach((w, idx) => {
      const cp = shape("clipPath", { id: `node-clip-${idx}` });
      cp.append(shape("rect", { width: w, height: H, rx: 10, ry: 10 }));
      defs.append(cp);
    });
    svg.append(defs);

    xs.forEach((x, i) => {
      const col = cols[i] || { index: "0" + (i + 1), title: "层级", sub: "" };
      svg.append(
        shape("rect", { x: x - 10, y: 6, width: COLUMN_WIDTH[i] + 20, height: world.height - 14, rx: 14, ry: 14, class: "swimlane-dock" }),
        shape("rect", { x, y: 14, width: COLUMN_WIDTH[i], height: 40, rx: 9, ry: 9, class: "col-head-bg" }),
        shape("rect", { x: x + 9, y: 21, width: 22, height: 15, rx: 5, ry: 5, class: "col-badge" }),
        shape("text", { x: x + 20, y: 32, class: "col-index", "text-anchor": "middle" }, col.index),
        shape("text", { x: x + 37, y: 32.5, class: "column-label" }, col.title),
        shape("text", { x: x + 10, y: 47, class: "column-sub" }, col.sub)
      );
    });
    edges.forEach(drawEdge);
    nodes.forEach(drawNode);
    $("mode-indicator").textContent = activeSkill().mode_label;
    syncResetLayoutBtn();
  }

  function bindActivate(el, fn) {
    el.addEventListener("click", (ev) => { ev.stopPropagation(); if (!ignoreClick) fn(); });
    el.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); fn(); } });
  }

  function casesFor(sel) {
    if (!sel) return null;
    if (sel.type === "case") return [sel.id];
    if (sel.type === "finding") return computeFindings().find((f) => f.id === sel.id)?.cases || [];
    if (sel.type === "summary") return summaries[sel.id]?.used_by || [];
    if (sel.type === "node") return [...(nodes.get(sel.id)?.cases || [])];
    if (sel.type === "edge") return [...(edges.get(sel.id)?.cases || [])];
    if (sel.type === "convention") return skillCases().filter((u) => u.steps.some((s) => s.conventions.includes(sel.id))).map((u) => u.case_id);
    return null;
  }

  function siblingCasesFor(sel) {
    if (sel?.type === "case") {
      const f = findingOf(sel.id);
      if (f) return new Set(f.cases.filter((c) => c !== sel.id));
    }
    return new Set();
  }

  function highlight() {
    let focus = casesFor(selection);
    if (!focus && filter !== "all") {
      focus = skillCases().filter((u) => {
        const v = verdictOf(u.case_id);
        return filter === "pending" ? (v === "pending" || v === "stale") : v === filter;
      }).map((u) => u.case_id);
    }
    const on = focus ? new Set(focus) : null;
    const siblings = siblingCasesFor(selection);
    const activeCaseId = selection?.type === "case" ? selection.id : null;

    for (const n of nodes.values()) {
      const isDirectNode = (selection?.type === "node" && selection.id === n.id) || (selection?.type === "summary" && n.summary_id === selection.id);
      const isPrimary = !on || [...n.cases].some((c) => on.has(c)) || isDirectNode;
      const isSibling = !isPrimary && [...n.cases].some((c) => siblings.has(c));
      n.el.classList.toggle("lit", !!on && isPrimary && !isDirectNode);
      n.el.classList.toggle("sibling", isSibling);
      n.el.classList.toggle("muted", !isPrimary && !isSibling);
      n.el.classList.toggle("selected", isDirectNode);
    }

    for (const e of edges.values()) {
      const isDirectEdge = selection?.type === "edge" && selection.id === e.id;
      const isPrimary = !on || [...e.cases].some((c) => on.has(c));
      const isSibling = !isPrimary && [...e.cases].some((c) => siblings.has(c));
      const isExt = e.to.kind === "unknown";
      e.el.classList.toggle("lit", !!on && isPrimary);
      e.el.classList.toggle("sibling", isSibling);
      e.el.classList.toggle("muted", !isPrimary && !isSibling);
      e.el.classList.toggle("selected", isDirectEdge);
      if (isDirectEdge || (!!on && isPrimary)) e.lineEl.setAttribute("marker-end", "url(#arrow-lit)");
      else if (isSibling) e.lineEl.setAttribute("marker-end", "url(#arrow-sibling)");
      else e.lineEl.setAttribute("marker-end", isExt ? "url(#arrow-amber)" : "url(#arrow)");

      if (e.badgeText && e.badgeBox) {
        const label = edgeLabelFor(e, activeCaseId);
        const bw = Math.max(24, Math.ceil(textWidth(label, 10.5)) + 12);
        e.badgeText.textContent = label;
        e.badgeBox.setAttribute("x", e.badgePt.x - bw / 2);
        e.badgeBox.setAttribute("width", bw);
      }
    }

    for (const f of skillFindings()) {
      const fLit = !on || f.cases.some((c) => on.has(c));
      f.el?.classList.toggle("muted", !fLit);
      f.el?.classList.toggle("selected", selection?.type === "finding" && selection.id === f.id);
    }
    for (const s of skillSummaries()) {
      const sLit = !on || s.used_by.some((c) => on.has(c));
      s.el?.classList.toggle("muted", !sLit);
      s.el?.classList.toggle("selected", selection?.type === "summary" && selection.id === s.id);
    }

    document.querySelectorAll("[data-select]").forEach((el) => {
      const cut = el.dataset.select.indexOf(":");
      const type = el.dataset.select.slice(0, cut);
      const id = el.dataset.select.slice(cut + 1);
      el.classList.toggle("selected", selection?.type === type && selection.id === id);
      el.classList.toggle("sibling-row", type === "case" && siblings.has(id));
      if (type === "case") {
        const v = verdictOf(id);
        const match = filter === "all" || (filter === "pending" ? (v === "pending" || v === "stale") : v === filter);
        el.classList.toggle("filtered-out", !match);
      }
    });
    document.querySelectorAll("[data-stat-filter]").forEach((el) => {
      el.classList.toggle("active", el.dataset.statFilter === filter && filter !== "all");
    });

    $("clear").disabled = !selection && filter === "all";
    $("focus-label").textContent = selection
      ? "已聚焦：" + focusName(selection) + (siblings.size ? "（同根因 " + [...siblings].join("、") + "）" : "") + " · Esc"
      : "";
  }

  function focusName(sel) {
    if (sel.type === "node") return nodes.get(sel.id)?.label || sel.id;
    if (sel.type === "edge") {
      const e = edges.get(sel.id);
      return e ? e.from.label + " → " + e.to.label : sel.id;
    }
    if (sel.type === "skill") return sel.id + "/SKILL.md";
    return sel.id;
  }

  function syncGraphView() {
    buildSkillTabs();
    buildGraphSummary();
    buildLists();
    renderGraphCanvas();
    highlight();
    describe();
  }

  function switchSkill(skillId, keepSelection = false) {
    if (!skillById.has(skillId)) return;
    activeSkillId = skillId;
    filter = "all";
    if (!keepSelection) selection = null;
    syncGraphView();
    fit();
  }

  function select(sel, opts = {}) {
    if (sel?.type === "case") {
      const u = caseById.get(sel.id);
      if (u && u.skill && u.skill !== activeSkillId) {
        selection = sel;
        switchSkill(u.skill, true);
        if (opts.focus) focusSelection();
        return;
      }
    } else if (sel?.type === "finding") {
      const f = computeFindings().find((x) => x.id === sel.id);
      if (f && f.skill && f.skill !== activeSkillId) {
        selection = sel;
        switchSkill(f.skill, true);
        if (opts.focus) focusSelection();
        return;
      }
    } else if (sel?.type === "summary") {
      const s = summaries[sel.id];
      if (s && s.skill && s.skill !== activeSkillId) {
        selection = sel;
        switchSkill(s.skill, true);
        if (opts.focus) focusSelection();
        return;
      }
    }
    selection = sel;
    highlight();
    describe();
    if (opts.focus && sel) focusSelection();
    inspector.scrollTop = 0;
  }

  function pulseEdgeForEvidence(caseId, evKey) {
    const edge = edgeByEvidenceKey.get(caseId + ":" + evKey);
    if (!edge?.el) return;
    edge.el.classList.add("pulse");
    setTimeout(() => edge.el.classList.remove("pulse"), 900);
  }
  function focusEvidenceCard(caseId, evKey) {
    pulseEdgeForEvidence(caseId, evKey);
    const card = document.getElementById("ev-card-" + evKey);
    if (!card) return;
    card.scrollIntoView({ behavior: "smooth", block: "nearest" });
    card.classList.add("flash");
    setTimeout(() => card.classList.remove("flash"), 1100);
  }

  // ---------- IDE 语法高亮 ----------
  const TOKEN_RE = /("[^"]*"|'[^']*')|(@[A-Za-z_]\w*)|(\b(?:return|interface|final|class|try|catch|new|throws|throw|if|import|package|private|static|void|record)\b)|(\b(?:SELECT|FROM|WHERE|AND|OR|IN|JOIN|ON)\b)|(<\/?[A-Za-z_][\w.-]*|\/>)/g;
  function highlightLineNodes(lineText) {
    const frag = document.createDocumentFragment();
    if (/^\s*(?:#|\/\/|---)/.test(lineText)) {
      frag.append(html("span", lineText + "\n", "tok-cmt"));
      return frag;
    }
    let last = 0;
    for (const m of lineText.matchAll(TOKEN_RE)) {
      if (m.index > last) frag.append(document.createTextNode(lineText.slice(last, m.index)));
      const text = m[0];
      let cls = "tok-kw";
      if (m[1]) cls = "tok-str";
      else if (m[2]) cls = "tok-ann";
      else if (m[4]) cls = "tok-sql";
      else if (m[5]) cls = "tok-tag";
      frag.append(html("span", text, cls));
      last = m.index + text.length;
    }
    if (last < lineText.length) frag.append(document.createTextNode(lineText.slice(last)));
    frag.append(document.createTextNode("\n"));
    return frag;
  }
  function isKeyLine(lineText, stance) {
    const t = lineText.trim();
    if (!t || t === "{" || t === "}" || t.startsWith("</")) return "";
    if (stance === "support" && /return\s+|WHERE\s+|ProcessBuilder|readObject|parseObject|<version>|@Param/.test(t)) return "is-risk";
    if (stance === "refute" && /tenantId|WHERE\s+|HOST_WHITELIST|setObjectInputFilter|runArgs|@Param/.test(t)) return "is-safe";
    return "";
  }

  // ---------- 右侧详情检查器 + 实时裁决表单 ----------
  function head(type, title, meta, subTag = "") {
    inspectorSub.textContent = subTag || type;
    inspector.replaceChildren(html("p", type, "detail-type"), html("h3", title, "detail-title"));
    if (meta) inspector.append(html("p", meta, "detail-meta"));
  }
  const section = (title) => inspector.append(html("h4", title));
  const para = (text, cls = "detail-body") => inspector.append(html("p", text, cls));
  function field(label, value) {
    const p = html("p", undefined, "detail-body");
    p.append(html("strong", label + "　"), document.createTextNode(value));
    inspector.append(p);
  }
  function chip(label, sel, cls = "") {
    const b = html("button", label, "chip " + cls);
    b.type = "button";
    b.addEventListener("click", () => select(sel, { focus: true }));
    return b;
  }
  function chips(list) {
    const div = html("div", undefined, "chips");
    div.append(...list);
    inspector.append(div);
  }
  function verdictBadge(id) {
    const v = verdictOf(id);
    return html("span", VERDICT[v], "tag " + v);
  }

  function renderVerdictBanner(id) {
    const list = reviewsFor(id);
    const latest = list.at(-1);
    const v = verdictOf(id);
    const banner = html("div", undefined, "verdict-banner " + v);
    const header = html("div", undefined, "verdict-banner-head");
    header.append(html("span", "当前裁决：" + VERDICT[v]));
    if (v === "stale") {
      header.append(html("span", "依赖摘要已失效", "tag warn"));
      banner.append(header, html("p", "该假设依赖的共享摘要已被人工推翻，需重新核实或等待 Agent 级联重算。历史裁决已保留。"));
    } else if (latest) {
      header.append(html("span", "· " + latest.actor, "actor"), html("span", "裁决 #" + latest.id, "rev-id"));
      banner.append(header, html("p", latest.reason));
    } else {
      banner.append(header, html("p", "尚无人工裁决，可在下方直接提交裁决。"));
    }
    inspector.append(banner);
  }

  function renderInteractiveReviewForm(u) {
    const id = u.case_id;
    const panel = html("div", undefined, "review-panel");
    const rHead = html("div", undefined, "review-panel-head");
    const current = verdictOf(id);
    rHead.append(
      html("span", "人工复核裁决台（实时写回黑板）"),
      html("span", "乐观锁 r" + String(revision).padStart(4, "0"), "mono count")
    );

    let chosen = ["confirmed", "dismissed", "inconclusive"].includes(current) ? current : (u.gap ? "inconclusive" : "confirmed");
    const choices = html("div", undefined, "verdict-choices");
    const btns = [];
    const errEl = html("div", "", "review-err");
    errEl.hidden = true;

    const opts = [["confirmed", "✓ 确认漏洞"], ["dismissed", "✕ 排除误报"], ["inconclusive", "? 证据不足"]];
    const reasonInput = html("textarea", undefined, "review-input");
    const updatePlaceholder = () => {
      reasonInput.placeholder = chosen === "inconclusive"
        ? "请填写仍缺少哪份材料（例如：需要归档组件实现类与过滤配置）…"
        : "请填写确认或排除该假设的代码依据与裁决理由…";
    };
    updatePlaceholder();

    for (const [val, label] of opts) {
      const b = html("button", label, "v-btn v-" + val + (val === chosen ? " active" : ""));
      b.type = "button";
      b.addEventListener("click", () => {
        chosen = val;
        btns.forEach(([v, el]) => el.classList.toggle("active", v === chosen));
        errEl.hidden = true;
        updatePlaceholder();
      });
      btns.push([val, b]);
      choices.append(b);
    }

    const foot = html("div", undefined, "review-foot");
    const actorInput = html("input", undefined, "actor-input");
    actorInput.type = "text";
    actorInput.value = lastActor;
    actorInput.placeholder = "复核署名";

    const submitBtn = html("button", "提交裁决 → 更新黑板", "pill-button primary");
    submitBtn.type = "button";
    submitBtn.style.marginLeft = "auto";
    submitBtn.addEventListener("click", () => {
      const reason = reasonInput.value.trim();
      const actor = actorInput.value.trim() || "本地复核者";
      if (chosen === "confirmed" && u.gap) {
        errEl.textContent = "程序拦截：该路径存在未解决材料缺口（" + u.gap + "），禁止裁决为「已确认」。";
        errEl.hidden = false;
        return;
      }
      if (!reason) {
        errEl.textContent = chosen === "inconclusive" ? "请说明缺少哪份材料后再提交。" : "请填写非空的裁决理由。";
        errEl.hidden = false;
        return;
      }
      lastActor = actor;
      const prev = reviewsFor(id).at(-1);
      persist("reviews", {
        hyp_id: id, verdict: chosen, reason, reviewer: actor,
        expected_prev_review_id: prev ? prev.id : null,
      });
      revision += 1;
      staleCases.delete(id);
      liveReviews.push({ id: revision, case_id: id, verdict: chosen, reason, actor });
      showToast("已提交裁决 #" + revision + "：" + id + " → " + VERDICT[chosen] + "（已动态重算根因归并与报告）");
      syncAllViews();
    });

    foot.append(actorInput, submitBtn);
    panel.append(rHead, choices, reasonInput, errEl, foot);
    inspector.append(panel);
  }

  function renderAgentBox(u) {
    const box = html("div", undefined, "agent-box");
    if (u.summaries?.length) {
      const r1 = html("div", undefined, "agent-row");
      r1.append(html("span", "Summarize", "agent-role"));
      const note = html("span", "复用热点方法摘要 ", "agent-note");
      for (const sid of u.summaries) {
        const isSup = supersededSummaries.has(sid);
        note.append(chip((isSup ? "⚠ " : "◈ ") + sid + (isSup ? " [失效]" : ""), { type: "summary", id: sid }, isSup ? "warn" : "summary-chip"));
      }
      r1.append(note, html("span", agentModel("summarize", "summarize"), "agent-tc"));
      box.append(r1);
    }
    if (u.challenge) {
      const ch = u.challenge;
      const r2 = html("div", undefined, "agent-row");
      const tone = ch.verdict === "not_found" ? "confirmed" : (ch.verdict === "refuted" ? "dismissed" : "inconclusive");
      r2.append(
        html("span", "Challenge", "agent-role chal"),
        html("span", ch.label, "tag " + tone),
        html("span", (ch.searched || [])[0] || agentModel("challenge", "challenge"), "agent-tc"),
        html("span", ch.note, "agent-note full-line")
      );
      box.append(r2);
    }
    inspector.append(box);
  }

  function code(anchor, extra, cardId = "", extraCls = "") {
    const box = html("div", undefined, "code-card " + (anchor.stance || "") + (extraCls ? " " + extraCls : ""));
    if (cardId) box.id = cardId;
    const top = html("div", undefined, "code-head");
    if (anchor.key) top.append(html("span", anchor.key, "code-key"));
    if (anchor.stance) top.append(html("span", STANCE[anchor.stance], "tag " + anchor.stance));
    if (anchor.kind === "config") top.append(html("span", "配置/依赖", "tag summary-tag"));
    if (anchor.role) top.append(html("strong", anchor.role));
    if (extra) top.append(html("span", extra, "code-extra"));

    const start = anchor.start || 1;
    const end = anchor.end || anchor.quote.split("\n").length;
    const loc = start === end ? start : start + "-" + end;
    const locBar = html("div", undefined, "code-loc-bar");
    locBar.append(html("p", anchor.path + ":" + loc, "code-loc"), html("p", anchor.sha256 ? "SHA-256 " + anchor.sha256.slice(0, 12) + "…" : "", "code-sha"));
    box.append(top, locBar);

    const pre = html("pre");
    anchor.quote.split("\n").forEach((line, i) => {
      const hlTone = isKeyLine(line, anchor.stance);
      const row = html("span", undefined, "code-line" + (hlTone ? " " + hlTone : ""));
      row.append(html("span", String(start + i), "ln"), highlightLineNodes(line));
      pre.append(row);
    });
    box.append(pre);
    inspector.append(box);
  }

  function describeSkill(skillId) {
    const sk = skillById.get(skillId) || activeSkill();
    head("审计技能契约 (SKILL.md)", sk.title, sk.spec + " · " + sk.mode_label, sk.id + "/SKILL.md");
    const editBtn = html("button", "在「01 准备与门禁」中热编辑此 SKILL.md →", "pill-button primary");
    editBtn.type = "button";
    editBtn.style.marginBottom = "8px";
    editBtn.addEventListener("click", () => { editingSkillId = sk.id; switchView("setup"); });
    inspector.append(editBtn);
    if (sk.markdown) {
      code({ key: "SKILL.md", role: sk.spec + " 核心契约与多 Agent 指南", path: sk.skill_path, quote: sk.markdown.trimEnd(), sha256: sk.sha256 || "" }, "YAML + Markdown", "", "skill-doc");
    }
    if (sk.loaded_refs?.length) {
      section("Recon 按需挂载的细分技术栈知识 (" + sk.loaded_refs.length + ")");
      for (const ref of sk.loaded_refs) {
        code({ key: "REF", role: "按需激活知识片段", path: ref.path, quote: ref.content.trimEnd(), sha256: ref.sha256 || "" }, "Recon 匹配挂载", "", "skill-doc");
      }
    }
  }

  function describeSummary(sumId) {
    const s = summaries[sumId];
    const isSup = supersededSummaries.has(sumId);
    head("共享方法摘要 " + s.id + (isSup ? " · 已失效 (superseded)" : ""), symbols[s.symbol].label, s.producer + " · " + s.kind, s.id);
    field("控制 / 净化状态", s.facts.control_status);
    field("可达汇聚点", s.facts.sinks_reached);
    field("参数与污点传递", s.facts.taint_or_param);
    field("分支条件", s.facts.conditions);

    // 交互式摘要异议与级联失效体验盒
    const dBox = html("div", undefined, "danger-box");
    const usedText = s.used_by.length ? "（" + s.used_by.join("、") + "）" : "（当前尚无假设引用）";
    if (!isSup) {
      dBox.append(html("p", "级联撤销机制：若复核者认为该热点方法摘要遗漏了分支或存在误判，标记有误后程序将顺着 SummaryUse 自动撤销相关依赖" + usedText + "并重新入队摘要提取。"));
      const invBtn = html("button", "⚠ 标记摘要 " + s.id + " 有误（触发级联失效）", "pill-button danger");
      invBtn.type = "button";
      invBtn.addEventListener("click", () => invalidateSummary(s.id));
      dBox.append(invBtn);
    } else {
      dBox.append(html("p", s.used_by.length
        ? "当前摘要处于 superseded 状态，依赖它的假设" + usedText + "已转为 stale 待重新核实。可运行 corvus run --resume 重算，或直接恢复原摘要有效。"
        : "当前摘要处于 superseded 状态（尚无受影响的待重核假设）。可运行 corvus run --resume 重新提取摘要，或直接撤销失效恢复原摘要。"));
      const row = html("div", undefined, "chips");
      const recBtn = html("button", LIVE ? "↻ 撤销失效并恢复原摘要有效" : "↻ 模拟级联重算并恢复有效", "pill-button primary");
      recBtn.type = "button";
      recBtn.addEventListener("click", () => recoverInvalidatedSummaries());
      const monBtn = html("button", "前往 Agent 运行态查看队列 →", "pill-button");
      monBtn.type = "button";
      monBtn.addEventListener("click", () => switchView("monitor"));
      row.append(recBtn, monBtn);
      dBox.append(row);
    }
    inspector.append(dBox);

    section("复用此摘要的假设（SummaryUse: " + s.used_by.length + "）");
    chips(s.used_by.map((cid) => {
      const u = caseById.get(cid);
      if (!u) return null;
      const b = chip(cid + " " + u.entry.split("#")[1] + "()", { type: "case", id: cid }, "sym");
      b.prepend(verdictBadge(cid));
      return b;
    }).filter(Boolean));
    const firstCase = caseById.get(s.used_by[0]);
    if (firstCase) {
      section("支撑该摘要的底层代码证据");
      for (const k of s.evidence) {
        const a = firstCase.anchors.find((x) => x.key === k);
        if (a) code(a, "行 " + (a.start === a.end ? a.start : a.start + "-" + a.end));
      }
    }
  }

  function describeOverview() {
    const sk = activeSkill();
    const uList = skillUnits();
    const fList = skillFindings();
    const sList = skillSummaries();
    head("当前技能总览 · " + sk.spec, sk.title, sk.mode_label + " · 裁决版本 r" + String(revision).padStart(4, "0"), sk.id.toUpperCase());
    para("点击左侧任一假设，可在右侧直接提交或改判人工裁决，并实时观察画布节点颜色、根因归并 Finding 与交付报告的同步变化；点击 ◈ 共享摘要可体验摘要级联失效机制。");
    field("当前技能范围", uList.length + " 个单元（" + (uList.length - skillExcluded().length) + " 个适用，" + skillExcluded().length + " 个预筛排除）");
    chips([chip("查看 / 编辑 " + sk.id + "/SKILL.md", { type: "skill", id: sk.id }, "summary-chip")]);
    if (fList.length) {
      section("当前技能正式发现（按根因实时归并）");
      chips(fList.map((f) => chip("⚑ " + f.id + "  " + f.title + "（" + f.cases.length + " 个入口）", { type: "finding", id: f.id }, "finding")));
    }
    if (sList.length) {
      section("Summarize Agent 共享方法摘要");
      chips(sList.map((s) => chip("◈ " + s.id + "  " + symbols[s.symbol].label + "（" + s.used_by.length + " 单元复用）", { type: "summary", id: s.id }, "summary-chip")));
    }
  }

  function describeCase(id) {
    const u = caseById.get(id);
    const f = findingOf(id);
    head("假设 " + id + " · " + u.skill + " (" + u.unit_mode + ")", u.title, undefined, id + " · 得分 " + (u.score ?? 0).toFixed(2));
    const meta = html("div", undefined, "detail-meta");
    meta.append(verdictBadge(id), html("span", "得分 " + (u.score ?? 0).toFixed(2), "tag summary-tag"), html("span", u.id + " " + STATE[u.state], "tag context mono"));
    if (f) meta.append(chip("⚑ 归入 " + f.id + "（" + f.cases.length + " 个入口共用根因）", { type: "finding", id: f.id }, "finding"));
    inspector.append(meta);

    renderVerdictBanner(id);
    renderInteractiveReviewForm(u);
    renderAgentBox(u);

    const pathBox = html("div", undefined, "path-box");
    const path = [u.path[0][0], ...u.path.map((h) => h[1])];
    const trail = html("div", undefined, "chips trail");
    path.forEach((sid, i) => {
      if (i) trail.append(html("span", "→", "arrow-sep"));
      trail.append(chip(symbols[sid].label, { type: "node", id: sid }, "sym" + (sid === u.control.at ? " control-" + u.control.status : "")));
    });
    const ctrlLine = html("div", undefined, "path-control");
    ctrlLine.append(html("strong", "控制点"), document.createTextNode(symbols[u.control.at].label + " · " + u.control.label + "（" + CONTROL[u.control.status] + "）"));
    pathBox.append(trail, ctrlLine);
    inspector.append(pathBox);

    if (u.gap) para("缺口：" + u.gap, "gap-text");

    section("必答步骤（" + u.steps.filter((s) => s.status === "answered" && !(s.summaries || []).some((sid) => supersededSummaries.has(sid))).length + "/" + u.steps.length + "）");
    const anchors = new Map(u.anchors.map((a) => [a.key, a]));
    const ul = html("ul", undefined, "steps");
    for (const s of u.steps) {
      const revoked = (s.summaries || []).some((sid) => supersededSummaries.has(sid));
      const stCls = revoked ? "revoked" : s.status;
      const li = html("li", undefined, "step step-" + stCls);
      li.append(html("span", revoked ? "撤销" : (s.status === "answered" ? "✓" : "缺口"), "step-mark"));
      const body = html("div");
      const sHead = html("div", undefined, "step-head");
      sHead.append(html("strong", batch.step_labels[s.id]), html("span", s.id, "step-id"));
      body.append(sHead, html("p", revoked ? "【已因依赖摘要失效而撤销】" + s.answer : s.answer));
      const refs = html("div", undefined, "chips");
      for (const k of s.evidence) {
        const a = anchors.get(k);
        if (!a) continue;
        const btn = html("button", undefined, "chip ref " + a.stance);
        btn.type = "button";
        btn.append(html("b", k), document.createTextNode(" " + a.role));
        btn.addEventListener("click", () => focusEvidenceCard(id, k));
        btn.addEventListener("mouseenter", () => edgeByEvidenceKey.get(id + ":" + k)?.el?.classList.add("pulse"));
        btn.addEventListener("mouseleave", () => edgeByEvidenceKey.get(id + ":" + k)?.el?.classList.remove("pulse"));
        refs.append(btn);
      }
      for (const sid of (s.summaries || [])) {
        refs.append(chip((supersededSummaries.has(sid) ? "⚠ " : "◈ ") + sid + " 方法摘要", { type: "summary", id: sid }, "ref summary-chip"));
      }
      for (const c of s.conventions) {
        const cObj = conventions.get(c);
        if (cObj) refs.append(chip(c + " " + cObj.label, { type: "convention", id: c }, "ref convention"));
      }
      if (refs.childNodes.length) body.append(refs);
      li.append(body);
      ul.append(li);
    }
    inspector.append(ul);

    for (const stance of ["support", "refute", "context"]) {
      const list = u.anchors.filter((a) => a.stance === stance);
      if (!list.length) continue;
      section(STANCE[stance] + "源码与配置证据（" + list.length + "）");
      list.forEach((a) => code(a, "行 " + (a.start === a.end ? a.start : a.start + "-" + a.end), "ev-card-" + a.key));
    }

    const rList = reviewsFor(id);
    if (rList.length) {
      section("只追加裁决历史（" + rList.length + " 条）");
      const ol = html("ol", undefined, "detail-list");
      for (const r of rList.slice().reverse()) {
        const li = html("li");
        li.append(html("strong", "#" + r.id + "  " + VERDICT[r.verdict] + "  ·  " + r.actor), html("p", r.reason));
        ol.append(li);
      }
      inspector.append(ol);
    }
  }

  function nodeEvidence(n) {
    const seen = new Map();
    for (const e of [...n.into, ...n.out]) {
      for (const [loc, item] of e.evidence) if (item.anchor.path === n.file) seen.set(loc, item);
    }
    return [...seen.values()];
  }
  function usesText(uses) {
    return uses.map((x) => x.case_id + ":" + x.key + " (" + STANCE[x.stance] + ")").join("，");
  }
  function describeNode(id) {
    const n = nodes.get(id);
    if (!n) return describeOverview();
    head(KIND[n.kind], n.label, n.file || n.note || "", id);
    if (n.kind === "entry" && n.unit?.state === "excluded") {
      field("审计单元", n.unit.id + (forceIncludedUnits.has(n.unit.id) ? " · 已由人工强行纳入" : " · 预筛排除"));
      para(n.unit.reason);
      const toggleBtn = html("button", forceIncludedUnits.has(n.unit.id) ? "恢复预筛排除" : "强制纳入审计队列 (--include-excluded)", "pill-button");
      toggleBtn.type = "button";
      toggleBtn.addEventListener("click", () => {
        const include = !forceIncludedUnits.has(n.unit.id);
        if (include) forceIncludedUnits.add(n.unit.id);
        else forceIncludedUnits.delete(n.unit.id);
        persist("units/" + encodeURIComponent(n.unit.id) + "/include", { include });
        syncAllViews();
      });
      inspector.append(toggleBtn);
      return;
    }
    if (n.summary_id && summaries[n.summary_id]) {
      section("关联共享方法摘要");
      chips([chip("◈ " + n.summary_id + " · " + summaries[n.summary_id].facts.control_status, { type: "summary", id: n.summary_id }, "summary-chip")]);
    }
    section("经过此符号的假设（" + n.cases.size + "）");
    chips([...n.cases].map((c) => {
      const b = chip(c + " " + caseById.get(c).entry.split("#")[1] + "()", { type: "case", id: c }, "sym");
      b.prepend(verdictBadge(c));
      return b;
    }));
    if (n.controls.length) {
      section("控制 / 净化点状态");
      for (const c of n.controls) para(c.case_id + "：" + c.label + "（" + CONTROL[c.status] + "）", "detail-body control-line control-" + c.status);
    }
    if (n.kind === "unknown") {
      section("材料缺口");
      [...n.cases].map((c) => caseById.get(c).gap).filter(Boolean).forEach((g) => para(g, "gap-text"));
    }
    (findingAt.get(id) || []).forEach((f) => {
      section("关联正式发现");
      chips([chip("⚑ " + f.id + "  " + f.title, { type: "finding", id: f.id }, "finding")]);
    });
    const ev = nodeEvidence(n);
    if (ev.length) {
      section("该符号上的源码/配置证据（" + ev.length + "）");
      ev.forEach((item) => code({ ...item.anchor, stance: null }, usesText(item.uses)));
    }
  }

  function describeEdge(id) {
    const e = edges.get(id);
    if (!e) return describeOverview();
    head(relation(e), e.from.label + " → " + e.to.label, "证据 " + e.keys.join(", ") + " · 被 " + e.cases.size + " 个假设经过", e.keys.join(", "));
    section("经过此跳的假设");
    chips([...e.cases].map((c) => {
      const b = chip(c + " " + caseById.get(c).entry.split("#")[1] + "()", { type: "case", id: c }, "sym");
      b.prepend(verdictBadge(c));
      return b;
    }));
    if (e.to.kind === "unknown") para("这一跳指向快照外的实现，当前快照只能看到接口声明。", "gap-text");
    section("本跳源码证据（" + e.evidence.size + "）");
    for (const item of e.evidence.values()) code({ ...item.anchor, stance: null }, usesText(item.uses));
  }

  function describeFinding(id) {
    const f = computeFindings().find((x) => x.id === id);
    if (!f) { selection = null; return describeOverview(); }
    head("正式发现 " + f.id + " · " + f.skill, f.title, "根因：" + symbols[f.sink].label + " · " + f.control, f.id);
    section("受影响入口（" + f.cases.length + " 个已确认假设归并）");
    chips(f.cases.map((c) => {
      const b = chip(c + "  " + caseById.get(c).entry, { type: "case", id: c }, "sym");
      b.prepend(verdictBadge(c));
      return b;
    }));
    if (f.impact) field("安全影响", f.impact);
    if (f.fix) field("修复建议", f.fix);
    section("各入口确认记录");
    const ol = html("ol", undefined, "detail-list");
    for (const c of f.cases) {
      const r = reviewsFor(c).at(-1);
      if (!r) continue;
      const li = html("li");
      li.append(html("strong", c + " · 裁决 #" + r.id + " · " + r.actor), html("p", r.reason));
      ol.append(li);
    }
    inspector.append(ol);
  }

  function describeConvention(id) {
    const c = conventions.get(id);
    head("项目约定 " + c.id, c.label, "由 Recon Agent 侦察提取，状态：" + (c.confirmed ? "已由人确认" : "待确认"), c.id);
    code({ ...c, stance: null, role: "约定原文" });
    const users = allCases.filter((u) => u.steps.some((s) => s.conventions.includes(id)));
    section("引用该约定的分析步骤");
    const ul = html("ul", undefined, "detail-list plain");
    for (const u of users) {
      for (const s of u.steps.filter((s) => s.conventions.includes(id))) {
        const li = html("li");
        li.append(chip(u.case_id, { type: "case", id: u.case_id }, "sym"), document.createTextNode(" " + batch.step_labels[s.id]));
        ul.append(li);
      }
    }
    inspector.append(ul);
  }

  function describe() {
    if (!selection) return describeOverview();
    const { type, id } = selection;
    if (type === "case") describeCase(id);
    else if (type === "node") describeNode(id);
    else if (type === "edge") describeEdge(id);
    else if (type === "finding") describeFinding(id);
    else if (type === "summary") describeSummary(id);
    else if (type === "skill") describeSkill(id);
    else if (type === "convention") describeConvention(id);
  }

  // ---------- 左栏列表与副栏技能切换 ----------
  function listItem(sel, build) {
    const li = html("li");
    const b = html("button", undefined, "row");
    b.type = "button";
    b.dataset.select = sel.type + ":" + sel.id;
    build(b);
    b.addEventListener("click", () => {
      const next = selection?.type === sel.type && selection.id === sel.id ? null : sel;
      select(next, { focus: !!next });
    });
    li.append(b);
    return li;
  }

  function setFilter(value) {
    filter = value;
    $("filters").querySelectorAll("button").forEach((x) => {
      const on = x.dataset.filterValue === value;
      x.classList.toggle("active", on);
      x.setAttribute("aria-pressed", String(on));
    });
    highlight();
  }

  function buildLists() {
    const cList = skillCases();
    const fList = skillFindings();
    const sList = skillSummaries();
    const exList = skillExcluded();

    $("case-count").textContent = cList.length;
    $("case-list").replaceChildren(...cList.map((u) => listItem({ type: "case", id: u.case_id }, (b) => {
      const top = html("span", undefined, "row-top");
      top.append(html("strong", u.case_id), verdictBadge(u.case_id));
      if (u.score !== undefined) top.append(html("span", u.score.toFixed(2), "row-score"));
      if (u.summaries?.length) top.append(html("span", (supersededSummaries.has(u.summaries[0]) ? "⚠ " : "◈ ") + u.summaries[0], "row-sum-badge"));
      if (u.state === "partial") top.append(html("span", "缺口", "tag warn"));
      const f = findingOf(u.case_id);
      if (f) top.append(html("span", "→ " + f.id, "row-link"));
      b.append(top, html("span", u.title, "row-title"), html("span", u.entry, "row-sub"));
    })));

    $("finding-count").textContent = fList.length;
    $("finding-list").replaceChildren(...(fList.length ? fList.map((f) => listItem({ type: "finding", id: f.id }, (b) => {
      const top = html("span", undefined, "row-top");
      top.append(html("strong", "⚑ " + f.id), html("span", f.cases.length + " 个入口 (" + f.cases.join(", ") + ")", "row-sub"));
      b.append(top, html("span", f.title, "row-title"));
    })) : [html("li", "当前技能无已确认发现", "empty")]));

    $("summary-count").textContent = sList.length;
    $("summary-list").replaceChildren(...(sList.length ? sList.map((s) => listItem({ type: "summary", id: s.id }, (b) => {
      const isSup = supersededSummaries.has(s.id);
      const top = html("span", undefined, "row-top");
      top.append(html("strong", (isSup ? "⚠ " : "◈ ") + s.id), html("span", isSup ? "已失效" : s.used_by.length + " 单元复用", isSup ? "tag warn" : "row-sum-badge"), html("span", symbols[s.symbol].label, "row-sub"));
      b.append(top, html("span", s.facts.control_status, "row-title clamp"));
    })) : [html("li", "当前技能无多入口共享热点摘要", "empty")]));

    $("convention-count").textContent = conventions.size;
    $("convention-list").replaceChildren(...[...conventions.values()].map((c) => listItem({ type: "convention", id: c.id }, (b) => {
      const top = html("span", undefined, "row-top");
      top.append(html("strong", c.id), html("span", c.label, "row-sub"));
      b.append(top, html("span", c.quote, "row-title clamp"));
    })));

    $("excluded-count").textContent = exList.length;
    $("excluded-list").replaceChildren(...(exList.length ? exList.map((u) => listItem({ type: "node", id: u.entry_symbol }, (b) => {
      const top = html("span", undefined, "row-top");
      top.append(html("strong", u.id), html("span", u.entry, "row-sub"));
      b.append(top, html("span", u.reason, "row-title clamp"));
    })) : [html("li", "当前技能无预筛排除项", "empty")]));

    const options = [["all", "全部"], ["pending", "待审"], ["confirmed", "确认"], ["dismissed", "排除"], ["inconclusive", "存疑"]];
    $("filters").replaceChildren(...options.map(([value, label]) => {
      const n = value === "all" ? cList.length : cList.filter((u) => {
        const v = verdictOf(u.case_id);
        return value === "pending" ? (v === "pending" || v === "stale") : v === value;
      }).length;
      const b = html("button", label + " " + n, value === filter ? "active" : "");
      b.type = "button";
      b.dataset.filterValue = value;
      b.disabled = n === 0 && value !== "all";
      b.addEventListener("click", () => setFilter(value));
      return b;
    }));
  }

  function buildSkillTabs() {
    const wrap = $("skill-tabs");
    wrap.replaceChildren(...skills.map((s) => {
      const b = html("button", undefined, "skill-tab" + (s.id === activeSkillId ? " active" : ""));
      b.type = "button";
      b.role = "tab";
      b.dataset.skillId = s.id;
      b.title = s.spec + " · " + s.title;
      const shortName = s.title.split(/[/(]/)[0].trim();
      b.append(html("span", "", "skill-dot"), html("span", shortName), html("span", s.unit_mode, "mode-pill"));
      b.addEventListener("click", () => switchSkill(s.id));
      return b;
    }));
    wrap.querySelector(".skill-tab.active")?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }

  function buildGraphSummary() {
    const uList = skillUnits();
    const cList = skillCases();
    const exList = skillExcluded();
    const fList = skillFindings();
    const sList = skillSummaries();
    const applicable = uList.length - exList.length;
    const complete = uList.filter((u) => u.state === "complete").length;
    const partial = uList.filter((u) => u.state === "partial").length;
    const pending = cList.filter((u) => ["pending", "stale"].includes(verdictOf(u.case_id))).length;
    const dismissed = cList.filter((u) => verdictOf(u.case_id) === "dismissed").length;
    const inconclusive = cList.filter((u) => verdictOf(u.case_id) === "inconclusive").length;

    const covBar = html("span", undefined, "cov-bar");
    if (applicable > 0) {
      const segOk = html("span", undefined, "cov-seg complete");
      segOk.style.width = Math.round((complete / applicable) * 100) + "%";
      const segPart = html("span", undefined, "cov-seg partial");
      segPart.style.width = Math.round((partial / applicable) * 100) + "%";
      covBar.append(segOk, segPart);
    }

    const covStat = html("button", undefined, "stat");
    covStat.type = "button";
    covStat.append(html("b", complete + "/" + applicable), html("span", "覆盖"), covBar);
    covStat.addEventListener("click", () => { setFilter("all"); select(null); });

    const sumStat = html("button", undefined, "stat accent-tone");
    sumStat.type = "button";
    sumStat.append(html("b", String(sList.length)), html("span", "摘要"));
    sumStat.addEventListener("click", () => { if (sList[0]) select({ type: "summary", id: sList[0].id }, { focus: true }); });

    const mk = (label, count, tone, fVal) => {
      const btn = html("button", undefined, "stat " + tone);
      btn.type = "button";
      btn.dataset.statFilter = fVal;
      btn.append(html("b", String(count)), html("span", label));
      btn.addEventListener("click", () => {
        if (fVal === "finding" && fList[0]) select({ type: "finding", id: fList[0].id }, { focus: true });
        else if (count > 0) setFilter(filter === fVal ? "all" : fVal);
      });
      return btn;
    };

    $("metrics").replaceChildren(
      covStat,
      sumStat,
      mk("发现", fList.length, fList.length ? "alert" : "", "finding"),
      mk("排除", dismissed, dismissed ? "ok" : "", "dismissed"),
      mk("存疑", inconclusive, inconclusive ? "warn" : "", "inconclusive"),
      mk("待核", pending, pending ? "warn" : "", "pending")
    );
  }

  // ==================== 6. 视图 04：实时交互式交付报告 (Report) ====================
  function generateLiveMarkdown() {
    const findings = computeFindings();
    const lines = [
      `# ${batch.title} · 审计报告 (r${String(revision).padStart(4, "0")})`,
      "",
      `- **快照 SHA-256**：\`${batch.snapshot}\``,
      `- **启用技能**：${skills.filter((s) => s.enabled).map((s) => `${s.spec} (${s.unit_mode})`).join("、")}`,
      `- **正式发现数**：${findings.length}（按根因归并）`,
      "",
      "## 正式发现（按根因归并）",
      "",
    ];
    if (!findings.length) lines.push("当前裁决版本下暂无已确认的正式发现。");
    for (const f of findings) {
      lines.push(`### ${f.id} · [${f.skill}] ${f.title}`);
      lines.push(`- 根因：${symbols[f.sink]?.label || f.sink} · ${f.control}`);
      lines.push(`- 受影响入口：${f.cases.map((c) => caseById.get(c).entry).join("、")}（归并 ${f.cases.join("、")}）`);
      lines.push(`- 影响：${f.impact}`);
      lines.push(`- 修复建议：${f.fix}`);
      lines.push("");
    }
    lines.push("## 裁决与改判审计历史", "");
    lines.push("| 记录 | 假设 | 裁决 | 复核人 | 理由 |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const r of liveReviews) {
      lines.push(`| #${r.id} | ${r.case_id} | ${VERDICT[r.verdict]} | ${r.actor} | ${r.reason} |`);
    }
    return lines.join("\n") + "\n";
  }

  function renderReportView() {
    const rootEl = $("view-report");
    const findings = computeFindings();
    const applicable = allUnits.length - allUnits.filter((u) => u.state === "excluded" && !forceIncludedUnits.has(u.id)).length;
    const complete = allUnits.filter((u) => u.state === "complete").length;
    const confirmed = allCases.filter((u) => verdictOf(u.case_id) === "confirmed").length;
    const dismissed = allCases.filter((u) => verdictOf(u.case_id) === "dismissed").length;
    const pendingOrGap = allCases.filter((u) => ["inconclusive", "pending", "stale"].includes(verdictOf(u.case_id))).length;

    const stage = html("div", undefined, "report-stage");

    // Hero & Export Actions
    const hero = html("section", undefined, "stage-hero");
    const hLeft = html("div");
    hLeft.append(
      html("h2", "04 · 实时交互式交付报告 · 版本 r" + String(revision).padStart(4, "0")),
      html("p", "报告随「03 路径图与复核」中的实时裁决与摘要失效动态重算。快照 SHA-256: " + batch.snapshot.slice(0, 16) + "…")
    );
    const hRight = html("div", undefined, "hero-actions");

    const copyMdBtn = html("button", "复制 Markdown 报告", "pill-button primary");
    copyMdBtn.type = "button";
    copyMdBtn.addEventListener("click", () => {
      const md = generateLiveMarkdown();
      navigator.clipboard?.writeText(md).then(
        () => showToast("已复制当前版本 r" + String(revision).padStart(4, "0") + " 的完整 Markdown 报告"),
        () => showToast("浏览器禁止剪贴板写入，请使用「下载 report.md」")
      );
    });

    const dlBtn = html("button", "下载 report-r" + String(revision).padStart(4, "0") + ".md", "pill-button");
    dlBtn.type = "button";
    dlBtn.addEventListener("click", () => {
      const blob = new Blob([generateLiveMarkdown()], { type: "text/markdown;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "report-r" + String(revision).padStart(4, "0") + ".md";
      a.click();
      URL.revokeObjectURL(url);
      showToast("已触发下载 report-r" + String(revision).padStart(4, "0") + ".md");
    });

    const cliBtn = html("button", "复制 CLI 裁决同步脚本", "pill-button");
    cliBtn.type = "button";
    cliBtn.addEventListener("click", () => {
      const cmds = liveReviews.map((r) => {
        const flag = r.verdict === "confirmed" ? "--confirm --reason" : (r.verdict === "dismissed" ? "--dismiss --reason" : "--inconclusive --need");
        return `python3 corvus.py review ${r.case_id} ${flag} ${JSON.stringify(r.reason)} --actor ${JSON.stringify(r.actor)}`;
      }).join("\n");
      navigator.clipboard?.writeText(cmds).then(
        () => showToast("已复制 " + liveReviews.length + " 条 CLI 裁决命令"),
        () => showToast("复制失败")
      );
    });
    hRight.append(copyMdBtn, dlBtn, cliBtn);
    hero.append(hLeft, hRight);
    stage.append(hero);

    // KPI Strip
    const kpi = html("section", undefined, "kpi-strip");
    const kpis = [
      [complete + "/" + applicable, "完整覆盖 (适用单元)", ""],
      [String(findings.length), "正式发现 (根因归并)", findings.length ? "alert" : ""],
      [String(confirmed), "已确认假设", confirmed ? "alert" : ""],
      [String(dismissed), "已排除假设 (盲审反证)", "ok"],
      [String(pendingOrGap), "证据不足 / 待重核", pendingOrGap ? "warn" : ""],
    ];
    for (const [val, label, cls] of kpis) {
      const c = html("div", undefined, "kpi-card " + cls);
      c.append(html("b", val), html("span", label));
      kpi.append(c);
    }
    stage.append(kpi);

    // Findings Section
    const fCard = html("section", undefined, "panel-card");
    const fHead = html("div", undefined, "panel-card-head");
    fHead.append(html("h3", "正式发现清单（按 root_key 自动归并）"), html("span", findings.length + " 项正式发现", "tag " + (findings.length ? "confirmed" : "context")));
    const fBody = html("div", undefined, "panel-card-body");
    if (!findings.length) {
      fBody.append(html("p", "当前裁决状态下无已确认的正式发现。", "detail-body hint"));
    } else {
      for (const f of findings) {
        const fc = html("div", undefined, "finding-card");
        const top = html("div", undefined, "finding-card-head");
        const openBtn = html("button", "在路径图中查看 →", "text-button");
        openBtn.type = "button";
        openBtn.style.marginLeft = "auto";
        openBtn.addEventListener("click", () => { switchView("graph"); select({ type: "finding", id: f.id }, { focus: true }); });
        top.append(html("span", "⚑ " + f.id, "tag confirmed mono"), html("span", f.skill, "tag summary-tag"), html("h4", f.title), openBtn);
        fc.append(
          top,
          html("div", "根因位置：" + (symbols[f.sink]?.label || f.sink) + " · " + f.control + "　｜　受影响入口：" + f.cases.map((c) => caseById.get(c).entry).join("、") + "（归并 " + f.cases.join("、") + "）", "detail-body"),
          html("div", "修复建议：" + f.fix, "detail-body")
        );
        fBody.append(fc);
      }
    }
    fCard.append(fHead, fBody);
    stage.append(fCard);

    // Cost Comparison & Review History
    const two = html("div", undefined, "grid-2-eq");

    const costCard = html("section", undefined, "panel-card");
    costCard.append(
      (() => { const h = html("div", undefined, "panel-card-head"); h.append(html("h3", "多 Agent 成本：估算 (plan) vs 实际消耗"), html("span", "合计 1.75M tok", "tag summary-tag")); return h; })(),
      (() => {
        const b = html("div", undefined, "panel-card-body");
        b.style.padding = "0";
        const t = html("table", undefined, "data-table");
        t.innerHTML = "<thead><tr><th>角色</th><th>模型</th><th class='num'>p50 估算</th><th class='num'>实际用量</th></tr></thead>";
        const tb = html("tbody");
        for (const r of planMeta.rows) {
          const tr = html("tr");
          tr.append(html("td", r.label), html("td", r.model, "mono"), html("td", r.p50_k + "K", "num"), html("td", r.actual_k + "K", "num"));
          tb.append(tr);
        }
        t.append(tb);
        b.append(t);
        return b;
      })()
    );
    two.append(costCard);

    const revCard = html("section", undefined, "panel-card");
    revCard.append(
      (() => { const h = html("div", undefined, "panel-card-head"); h.append(html("h3", "只追加裁决与改判审计历史"), html("span", liveReviews.length + " 条记录", "tag context mono")); return h; })(),
      (() => {
        const b = html("div", undefined, "panel-card-body");
        b.style.padding = "0";
        const t = html("table", undefined, "data-table");
        t.innerHTML = "<thead><tr><th>版本</th><th>假设</th><th>裁决</th><th>复核人</th><th>理由</th></tr></thead>";
        const tb = html("tbody");
        for (const r of liveReviews.slice().reverse()) {
          const tr = html("tr");
          tr.append(
            html("td", "#" + r.id, "mono"),
            html("td", r.case_id, "mono"),
            (() => { const td = html("td"); td.append(html("span", VERDICT[r.verdict], "tag " + r.verdict)); return td; })(),
            html("td", r.actor),
            html("td", r.reason)
          );
          tb.append(tr);
        }
        t.append(tb);
        b.append(t);
        return b;
      })()
    );
    two.append(revCard);

    stage.append(two);
    rootEl.replaceChildren(stage);
  }

  // ==================== 7. 主题、画布相机与事件绑定 ====================
  const root = document.documentElement;
  const media = matchMedia("(prefers-color-scheme: dark)");
  let manualTheme = null;
  function applyTheme() {
    const theme = manualTheme || (media.matches ? "dark" : "light");
    root.dataset.theme = theme;
    $("theme").textContent = theme === "dark" ? "☀ 珍珠浅色" : "☾ 黑曜石深色";
  }
  media.addEventListener("change", applyTheme);
  $("theme").addEventListener("click", () => {
    manualTheme = root.dataset.theme === "dark" ? "light" : "dark";
    applyTheme();
  });
  applyTheme();

  const MIN_ZOOM = 0.15;
  const MAX_ZOOM = 4;
  let camera = { x: 0, y: 0, zoom: 1 };
  function applyCamera() {
    const rect = svg.getBoundingClientRect();
    const safeWorldW = Number.isFinite(world.width) && world.width > 0 ? world.width : 1000;
    const safeWorldH = Number.isFinite(world.height) && world.height > 0 ? world.height : 600;
    const aspect = rect.width > 0 && rect.height > 0 ? rect.width / rect.height : safeWorldW / safeWorldH;
    const baseW = safeWorldW;
    const baseH = baseW / aspect;
    if (!Number.isFinite(camera.zoom) || camera.zoom <= 0) camera.zoom = 1;
    if (!Number.isFinite(camera.x)) camera.x = safeWorldW / 2;
    if (!Number.isFinite(camera.y)) camera.y = baseH / 2;
    const w = baseW / camera.zoom;
    const h = baseH / camera.zoom;
    svg.setAttribute("viewBox", [camera.x - w / 2, camera.y - h / 2, w, h].join(" "));
    $("zoom-label").textContent = Math.round(camera.zoom * 100) + "%";
    $("zoom-in").disabled = camera.zoom >= MAX_ZOOM;
    $("zoom-out").disabled = camera.zoom <= MIN_ZOOM;
  }
  function fit() {
    const rect = svg.getBoundingClientRect();
    let bestZoom = 1;
    let cy = world.height / 2;
    if (rect.width > 0 && rect.height > 0) {
      const aspect = rect.width / rect.height;
      const baseH = world.width / aspect;
      const maxZoomH = (baseH * 0.94) / Math.max(1, world.height);
      bestZoom = Math.max(0.75, Math.min(1.04, maxZoomH));
      const viewH = baseH / bestZoom;
      if (world.height > viewH) {
        // 长图默认对齐顶部，让 4 列泳道表头与优先节点立即可见
        cy = viewH / 2 - 12;
      } else {
        cy = world.height / 2 + (viewH - world.height) * 0.34;
      }
    }
    camera = { x: world.width / 2, y: cy, zoom: bestZoom };
    applyCamera();
  }
  function focusSelection() {
    if (!selection || !nodes.size) return;
    const matched = [];
    const focusCases = casesFor(selection);
    const focusSet = focusCases ? new Set(focusCases) : null;
    for (const n of nodes.values()) {
      const direct = (selection.type === "node" && selection.id === n.id)
        || (selection.type === "summary" && n.summary_id === selection.id);
      if (direct || (focusSet && [...n.cases].some((c) => focusSet.has(c)))) matched.push(n);
    }
    if (!matched.length && selection.type === "edge") {
      const e = edges.get(selection.id);
      if (e) matched.push(e.from, e.to);
    }
    if (!matched.length) return;
    const rect = svg.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const padX = 72;
    const padY = 64;
    const minX = Math.min(...matched.map((n) => n.x)) - padX;
    const maxX = Math.max(...matched.map((n) => n.x + n.w)) + padX;
    const minY = Math.min(...matched.map((n) => n.y)) - padY;
    const maxY = Math.max(...matched.map((n) => n.y + H)) + padY;
    const boxW = Math.max(240, maxX - minX);
    const boxH = Math.max(160, maxY - minY);
    const aspect = rect.width / rect.height;
    const baseW = world.width || 1000;
    const baseH = baseW / aspect;
    const targetZoom = Math.max(0.35, Math.min(1.35, Math.min(baseW / boxW, baseH / boxH)));
    camera = { x: (minX + maxX) / 2, y: (minY + maxY) / 2, zoom: targetZoom };
    applyCamera();
  }
  function zoom(factor, point = camera) {
    const value = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, camera.zoom * factor));
    const ratio = camera.zoom / value;
    camera = { x: point.x + (camera.x - point.x) * ratio, y: point.y + (camera.y - point.y) * ratio, zoom: value };
    applyCamera();
  }

  window.addEventListener("resize", () => { if (activeView === "graph") applyCamera(); });

  const startCanvasPan = (ev) => {
    if (!ev.isPrimary) return;
    const allowBtn = ev.button === 0 || ev.button === 1;
    if (!allowBtn) return;
    if (ev.button === 1) ev.preventDefault();
    drag = { id: ev.pointerId, x: ev.clientX, y: ev.clientY, cx: camera.x, cy: camera.y, moved: false };
    ignoreClick = false;
  };
  svg.addEventListener("pointerdown", startCanvasPan);
  canvasWrap.addEventListener("pointerdown", (ev) => {
    if (ev.target === canvasWrap) startCanvasPan(ev);
  });

  window.addEventListener("pointermove", (ev) => {
    if (nodeDrag && ev.pointerId === nodeDrag.id) {
      const dx = ev.clientX - nodeDrag.startX;
      const dy = ev.clientY - nodeDrag.startY;
      if (!nodeDrag.moved && Math.hypot(dx, dy) < 4) return;
      if (!nodeDrag.moved) {
        nodeDrag.moved = true;
        nodeDrag.el.classList.add("is-dragging");
        try { nodeDrag.el.setPointerCapture(ev.pointerId); } catch (_) {}
        // 将拖拽中的节点及其挂件置顶，避免滑入其他卡片下方
        svg.append(nodeDrag.el);
        if (nodeDrag.node.summaryEl) svg.append(nodeDrag.node.summaryEl);
        for (const item of nodeDrag.node.flagEls || []) svg.append(item.el);
      }
      const pt = clientToSvg(ev.clientX, ev.clientY);
      nodeDrag.node.x = pt.x + nodeDrag.ox;
      nodeDrag.node.y = pt.y + nodeDrag.oy;
      customNodePos.set(customPosKey(nodeDrag.node.id), { x: nodeDrag.node.x, y: nodeDrag.node.y });
      updateNodeVisual(nodeDrag.node);
      return;
    }
    if (!drag || ev.pointerId !== drag.id) return;
    const dx = ev.clientX - drag.x;
    const dy = ev.clientY - drag.y;
    if (!drag.moved && Math.hypot(dx, dy) < 4) return;
    if (!drag.moved) {
      drag.moved = true;
      svg.classList.add("is-panning");
      canvasWrap.classList.add("is-panning");
      try { svg.setPointerCapture(ev.pointerId); } catch (_) {}
    }
    const scale = svgScale();
    camera.x = drag.cx - dx / scale;
    camera.y = drag.cy - dy / scale;
    applyCamera();
  });

  const endAllDrags = (ev) => {
    if (nodeDrag && ev.pointerId === nodeDrag.id) {
      const wasMoved = nodeDrag.moved;
      nodeDrag.el.classList.remove("is-dragging");
      nodeDrag = null;
      if (wasMoved) {
        ignoreClick = true;
        setTimeout(() => { ignoreClick = false; }, 0);
        syncResetLayoutBtn();
      }
      return;
    }
    if (!drag || ev.pointerId !== drag.id) return;
    const wasMoved = drag.moved;
    svg.classList.remove("is-panning");
    canvasWrap.classList.remove("is-panning");
    drag = null;
    if (wasMoved) {
      ignoreClick = true;
      setTimeout(() => { ignoreClick = false; }, 0);
    }
  };
  window.addEventListener("pointerup", endAllDrags);
  window.addEventListener("pointercancel", endAllDrags);

  svg.addEventListener("click", () => { if (!ignoreClick && selection) select(null); });
  svg.addEventListener("dblclick", (ev) => {
    if (ev.target === svg || ev.target.classList?.contains("swimlane-dock")) fit();
  });
  canvasWrap.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    if (ev.ctrlKey || ev.metaKey) {
      zoom(Math.exp(-ev.deltaY * 0.006), clientToSvg(ev.clientX, ev.clientY));
      return;
    }
    const scale = svgScale();
    const dx = ev.shiftKey && !ev.deltaX ? ev.deltaY : ev.deltaX;
    const dy = ev.shiftKey && !ev.deltaX ? 0 : ev.deltaY;
    camera.x += dx / scale;
    camera.y += dy / scale;
    applyCamera();
  }, { passive: false });

  const isTypingTarget = (el) => !!el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable);
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && activeView === "graph" && selection) select(null);
    if (ev.code === "Space" && activeView === "graph" && !isTypingTarget(ev.target)) {
      if (!spacePan) {
        spacePan = true;
        canvasWrap.classList.add("space-pan");
      }
      if (ev.target === canvasWrap || ev.target === document.body) ev.preventDefault();
    }
  });
  document.addEventListener("keyup", (ev) => {
    if (ev.code === "Space" && spacePan) {
      spacePan = false;
      canvasWrap.classList.remove("space-pan");
    }
  });
  window.addEventListener("blur", () => {
    spacePan = false;
    canvasWrap.classList.remove("space-pan", "is-panning");
    svg.classList.remove("is-panning");
  });
  canvasWrap.addEventListener("keydown", (ev) => {
    const step = 36 / camera.zoom;
    if (ev.key === "+" || ev.key === "=") zoom(1.25);
    else if (ev.key === "-") zoom(0.8);
    else if (ev.key === "0") fit();
    else if (ev.key === "ArrowLeft") camera.x -= step;
    else if (ev.key === "ArrowRight") camera.x += step;
    else if (ev.key === "ArrowUp") camera.y -= step;
    else if (ev.key === "ArrowDown") camera.y += step;
    else return;
    ev.preventDefault();
    applyCamera();
  });

  $("zoom-in").addEventListener("click", () => zoom(1.25));
  $("zoom-out").addEventListener("click", () => zoom(0.8));
  $("fit").addEventListener("click", fit);
  $("reset-layout")?.addEventListener("click", () => {
    const prefix = activeSkillId + "|";
    for (const key of [...customNodePos.keys()]) {
      if (key.startsWith(prefix)) customNodePos.delete(key);
    }
    renderGraphCanvas();
    highlight();
    fit();
    showToast("已恢复当前技能 4 列默认布局");
  });
  $("clear").addEventListener("click", () => { filter = "all"; buildLists(); select(null); });
  $("view-skill").addEventListener("click", () => select({ type: "skill", id: activeSkillId }));
  document.querySelectorAll(".list-pane .group-head").forEach((headEl) => {
    headEl.addEventListener("click", () => headEl.closest(".group")?.classList.toggle("collapsed"));
  });
  document.querySelectorAll(".view-tab").forEach((tab) => {
    tab.addEventListener("click", () => switchView(tab.dataset.view));
  });

  // 初始化 URL Hash 路由
  const params = new URLSearchParams(location.hash.slice(1));
  if (["light", "dark"].includes(params.get("theme"))) { manualTheme = params.get("theme"); applyTheme(); }
  if (params.get("skill") && skillById.has(params.get("skill"))) {
    activeSkillId = params.get("skill");
    editingSkillId = activeSkillId;
  }
  const stepParam = params.get("step");
  if (stepParam !== null && /^\d+$/.test(stepParam)) {
    timelineStep = Math.max(0, Math.min(timeline.length - 1, Number(stepParam)));
  }
  const neoParam = params.get("neo");
  if (neoParam && neoParam.includes(":")) {
    const cut = neoParam.indexOf(":");
    const nType = neoParam.slice(0, cut);
    const nId = neoParam.slice(cut + 1);
    if (nType === "edge" || nType === "node") neoSelection = { type: nType, id: nId };
  }
  const initialView = ["setup", "monitor", "graph", "report"].includes(params.get("view")) ? params.get("view") : "graph";
  syncGraphView();
  fit();
  const initial = params.get("select");
  if (initial && initial.includes(":")) {
    const cut = initial.indexOf(":");
    select({ type: initial.slice(0, cut), id: initial.slice(cut + 1) }, { focus: true });
  } else {
    select(null);
  }
  switchView(initialView);

  if (LIVE) {
    const refreshBtn = $("live-refresh");
    const saveUrlState = () => {
      const p = new URLSearchParams();
      if (activeView) p.set("view", activeView);
      if (activeSkillId) p.set("skill", activeSkillId);
      if (manualTheme) p.set("theme", manualTheme);
      if (selection && selection.type && selection.id) p.set("select", selection.type + ":" + selection.id);
      if (activeView === "monitor") {
        p.set("step", String(timelineStep));
        if (neoSelection && neoSelection.type && neoSelection.id) p.set("neo", neoSelection.type + ":" + neoSelection.id);
      }
      history.replaceState(null, "", "#" + p.toString());
    };
    const reloadWithState = () => {
      saveUrlState();
      location.reload();
    };
    if (refreshBtn) {
      refreshBtn.hidden = false;
      refreshBtn.addEventListener("click", reloadWithState);
    }
    if (typeof window.__CORVUS_LIVE__ !== "function") {
      let pollBusy = false;
      setInterval(() => {
        if (pollBusy || document.visibilityState !== "visible") return;
        pollBusy = true;
        fetch("/api/state")
          .then((r) => (r.ok ? r.json() : null))
          .then((st) => {
            if (!st) return;
            const sig = stateFingerprint(st);
            if (sig === knownServerSig) return;
            const tag = document.activeElement?.tagName;
            if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
              if (refreshBtn) {
                refreshBtn.textContent = "↻ 有新状态";
                refreshBtn.classList.add("primary");
              }
              return;
            }
            knownServerSig = sig;
            reloadWithState();
          })
          .catch(() => {})
          .finally(() => { pollBusy = false; });
      }, 5000);
    }
  }
})();
