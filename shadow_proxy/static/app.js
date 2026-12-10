(() => {
  "use strict";

  const state = {
    overview: null,
    calls: [],
    alerts: [],
    webhooks: [],
    alertFilter: "open",
    lastAnnounced: "",
  };

  const els = {
    proxyEndpointCode: document.getElementById("proxy-endpoint-code"),
    sseStatus: document.getElementById("sse-status"),
    sseStatusText: document.getElementById("sse-status-text"),
    modeBannerValue: document.getElementById("mode-banner-value"),
    modeRadios: document.querySelectorAll('input[name="protection-mode"]'),
    killSwitchBtn: document.getElementById("kill-switch-btn"),
    kpiTotalSaved: document.getElementById("kpi-total-saved"),
    kpiSavedSub: document.getElementById("kpi-saved-sub"),
    kpiHourlyBurn: document.getElementById("kpi-hourly-burn"),
    kpiDailyProj: document.getElementById("kpi-daily-proj"),
    kpiTodaySpend: document.getElementById("kpi-today-spend"),
    kpiBudgetSub: document.getElementById("kpi-budget-sub"),
    kpiOpenAlerts: document.getElementById("kpi-open-alerts"),
    kpiBlockedCalls: document.getElementById("kpi-blocked-calls"),
    kpiEfficiency: document.getElementById("kpi-efficiency"),
    kpiCacheSub: document.getElementById("kpi-cache-sub"),
    optAutoCache: document.getElementById("opt-auto-cache"),
    optSemanticCache: document.getElementById("opt-semantic-cache"),
    optAutoDowngrade: document.getElementById("opt-auto-downgrade"),
    optAutoCap: document.getElementById("opt-auto-cap"),
    optAutoTrim: document.getElementById("opt-auto-trim"),
    optPiiRedact: document.getElementById("opt-pii-redact"),
    budgetDialog: document.getElementById("budget-dialog"),
    budgetForm: document.getElementById("budget-form"),
    closeBudgetBtn: document.getElementById("close-budget-btn"),
    cancelBudgetBtn: document.getElementById("cancel-budget-btn"),
    timelineCallsNote: document.getElementById("timeline-calls-note"),
    burnChart: document.getElementById("burn-chart"),
    callerList: document.getElementById("caller-list"),
    callsTbody: document.getElementById("calls-tbody"),
    alertsList: document.getElementById("alerts-list"),
    webhooksList: document.getElementById("webhooks-list"),
    tabAlertsCount: document.getElementById("tab-alerts-count"),
    alertStatusFilter: document.getElementById("alert-status-filter"),
    simButtons: document.getElementById("sim-buttons"),
    simFeedback: document.getElementById("sim-feedback"),
    resetDemoBtn: document.getElementById("reset-demo-btn"),
    openSettingsBtn: document.getElementById("open-settings-btn"),
    settingsDialog: document.getElementById("settings-dialog"),
    settingsForm: document.getElementById("settings-form"),
    closeSettingsBtn: document.getElementById("close-settings-btn"),
    cancelSettingsBtn: document.getElementById("cancel-settings-btn"),
    inspectorDialog: document.getElementById("inspector-dialog"),
    inspectorBody: document.getElementById("inspector-body"),
    closeInspectorBtn: document.getElementById("close-inspector-btn"),
    sandboxForm: document.getElementById("sandbox-form"),
    sandboxPresetBtn: document.getElementById("sandbox-preset-btn"),
    sandboxResults: document.getElementById("sandbox-results"),
    testWebhookBtn: document.getElementById("test-webhook-btn"),
    toastRegion: document.getElementById("toast-region"),
    livePolite: document.getElementById("live-announcer-polite"),
    liveAssertive: document.getElementById("live-announcer-assertive"),
  };

  const origin = window.location.origin;
  if (els.proxyEndpointCode) {
    els.proxyEndpointCode.textContent = `${origin}/proxy/<provider>/...`;
  }
  const pyCode = document.getElementById("py-sdk-code");
  if (pyCode) pyCode.textContent = pyCode.textContent.replace("http://127.0.0.1:8787", origin);
  const curlCode = document.getElementById("curl-sdk-code");
  if (curlCode) curlCode.textContent = curlCode.textContent.replace("http://127.0.0.1:8787", origin);

  function announce(message, urgent = false) {
    const target = urgent ? els.liveAssertive : els.livePolite;
    if (!target) return;
    let text = message;
    if (text === state.lastAnnounced) text += "\u00A0";
    state.lastAnnounced = text;
    target.textContent = text;
  }

  function formatUsd(val) {
    const n = Number(val || 0);
    if (n === 0) return "$0.00";
    if (n < 0.01) return `$${n.toFixed(5)}`;
    if (n < 1) return `$${n.toFixed(4)}`;
    return `$${n.toFixed(2)}`;
  }

  function formatTime(epochSec) {
    return new Date(epochSec * 1000).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function severityBadge(severity, labelOverride) {
    const span = document.createElement("span");
    const sev = (severity || "info").toLowerCase();
    const icon = sev === "critical" ? "🚨" : sev === "high" || sev === "warning" ? "⚠️" : "✓";
    span.className = `badge ${
      sev === "critical" ? "badge-critical" : sev === "high" || sev === "warning" ? "badge-warning" : "badge-ok"
    }`;
    const ico = document.createElement("span");
    ico.setAttribute("aria-hidden", "true");
    ico.textContent = icon;
    const txt = document.createElement("span");
    txt.textContent = labelOverride || sev.toUpperCase();
    span.append(ico, txt);
    return span;
  }

  // Light-dismiss Safari fallback for <dialog closedby="any">
  for (const dlg of [els.inspectorDialog, els.settingsDialog, els.budgetDialog]) {
    if (!dlg) continue;
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      dlg.addEventListener("click", (event) => {
        if (event.target !== dlg) return;
        const rect = dlg.getBoundingClientRect();
        const inside =
          rect.top <= event.clientY &&
          event.clientY <= rect.top + rect.height &&
          rect.left <= event.clientX &&
          event.clientX <= rect.left + rect.width;
        if (!inside) dlg.close();
      });
    }
  }

  // Accessible Copy buttons via Invoker Commands + fallback
  const copyTimers = new WeakMap();
  async function performCopy(button, target) {
    const text = target.matches("input, textarea") ? target.value : target.innerText.trim();
    if (!text) return;
    let ok = false;
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch {
      ok = false;
    }
    const tip = button.nextElementSibling;
    clearTimeout(copyTimers.get(button));
    button.removeAttribute("data-copied");
    button.removeAttribute("data-failed");
    button.setAttribute(ok ? "data-copied" : "data-failed", "");
    if (tip) {
      tip.textContent = "";
      requestAnimationFrame(() => {
        tip.textContent = ok ? "Copied" : "Copy failed";
      });
    }
    copyTimers.set(
      button,
      setTimeout(() => {
        button.removeAttribute("data-copied");
        button.removeAttribute("data-failed");
        if (tip) tip.textContent = "";
      }, 2000)
    );
  }

  if ("CommandEvent" in window) {
    document.addEventListener(
      "command",
      (event) => {
        if (event.command && event.command.startsWith("--copy") && event.target) {
          performCopy(event.source, event.target);
        }
      },
      true
    );
  } else {
    document.addEventListener("click", (event) => {
      const btn = event.target.closest('button[command^="--copy"]');
      if (!btn) return;
      const target = document.getElementById(btn.getAttribute("commandfor"));
      if (target) performCopy(btn, target);
    });
  }

  // Accessible Tabs with arrow-key roving focus
  const tabButtons = Array.from(document.querySelectorAll('#main-tablist [role="tab"]'));
  function activateTab(tab) {
    for (const btn of tabButtons) {
      const selected = btn === tab;
      btn.setAttribute("aria-selected", selected ? "true" : "false");
      btn.tabIndex = selected ? 0 : -1;
      const panel = document.getElementById(btn.dataset.panel);
      if (panel) panel.hidden = !selected;
    }
  }

  tabButtons.forEach((btn, idx) => {
    btn.addEventListener("click", () => activateTab(btn));
    btn.addEventListener("keydown", (event) => {
      let next = null;
      if (event.key === "ArrowRight") next = tabButtons[(idx + 1) % tabButtons.length];
      if (event.key === "ArrowLeft") next = tabButtons[(idx - 1 + tabButtons.length) % tabButtons.length];
      if (event.key === "Home") next = tabButtons[0];
      if (event.key === "End") next = tabButtons[tabButtons.length - 1];
      if (next) {
        event.preventDefault();
        next.focus();
        activateTab(next);
      }
    });
  });

  function showToast(alertData) {
    if (!els.toastRegion) return;
    if (document.querySelector("dialog[open]")) return;

    while (els.toastRegion.children.length >= 3) {
      els.toastRegion.firstElementChild.remove();
    }

    const toast = document.createElement("div");
    toast.className = "toast-item";
    toast.id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    if (Object.hasOwn(HTMLElement.prototype, "popover")) {
      toast.setAttribute("popover", "manual");
    }

    const top = document.createElement("div");
    top.className = "toast-top";
    top.append(severityBadge(alertData.severity));

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn btn-ghost";
    closeBtn.textContent = "Dismiss";
    closeBtn.addEventListener("click", () => toast.remove());
    top.append(closeBtn);

    const title = document.createElement("strong");
    title.textContent = alertData.title;

    const summary = document.createElement("p");
    summary.className = "muted-note";
    summary.textContent = `${alertData.caller} • ${alertData.provider}${alertData.endpoint}`;

    toast.append(top, title, summary);
    els.toastRegion.append(toast);
    if (typeof toast.showPopover === "function") {
      try {
        toast.showPopover();
      } catch {}
    }

    announce(`${alertData.severity} alert: ${alertData.title}`, alertData.severity === "critical");

    setTimeout(() => {
      if (toast.isConnected && !toast.matches(":focus-within")) {
        toast.remove();
      }
    }, 7500);
  }

  function renderChart(timeline) {
    const svg = els.burnChart;
    if (!svg) return;
    while (svg.childNodes.length > 1) {
      svg.removeChild(svg.lastChild);
    }
    const items = Array.isArray(timeline) ? timeline : [];
    const maxVal = Math.max(
      0.005,
      ...items.map((b) => Math.max(Number(b.spend_usd || 0), Number(b.saved_usd || 0)))
    );
    const w = 640;
    const h = 180;
    const padX = 24;
    const padY = 20;
    const chartW = w - padX * 2;
    const chartH = h - padY * 2;
    const step = items.length ? chartW / items.length : chartW;

    const ns = "http://www.w3.org/2000/svg";
    const axis = document.createElementNS(ns, "line");
    axis.setAttribute("x1", String(padX));
    axis.setAttribute("x2", String(w - padX));
    axis.setAttribute("y1", String(h - padY));
    axis.setAttribute("y2", String(h - padY));
    axis.setAttribute("stroke", "currentColor");
    axis.setAttribute("stroke-opacity", "0.25");
    svg.append(axis);

    const subW = Math.max(4, (step - 6) / 2);
    items.forEach((b, idx) => {
      const spend = Number(b.spend_usd || 0);
      const saved = Number(b.saved_usd || 0);
      const calls = Number(b.calls || 0);
      const blocked = Number(b.blocked_calls || 0);
      const anom = Number(b.anomalous_calls || 0);
      const xBase = padX + idx * step + 2;

      const spendH = spend > 0 ? Math.max(6, (spend / maxVal) * chartH) : calls > 0 ? 4 : 0;
      if (spendH > 0) {
        const rect = document.createElementNS(ns, "rect");
        rect.setAttribute("x", String(xBase));
        rect.setAttribute("y", String(h - padY - spendH));
        rect.setAttribute("width", String(subW));
        rect.setAttribute("height", String(spendH));
        rect.setAttribute("rx", "2");
        const color = blocked > 0 ? "var(--danger)" : anom > 0 ? "var(--warn)" : "var(--accent)";
        rect.setAttribute("fill", color);
        const t = document.createElementNS(ns, "title");
        t.textContent = `${b.label}: ${calls} calls, Spent ${formatUsd(spend)}, Saved ${formatUsd(saved)}, ${blocked} blocked`;
        rect.append(t);
        svg.append(rect);
      }

      const savedH = saved > 0 ? Math.max(6, (saved / maxVal) * chartH) : 0;
      if (savedH > 0) {
        const rectS = document.createElementNS(ns, "rect");
        rectS.setAttribute("x", String(xBase + subW + 1));
        rectS.setAttribute("y", String(h - padY - savedH));
        rectS.setAttribute("width", String(subW));
        rectS.setAttribute("height", String(savedH));
        rectS.setAttribute("rx", "2");
        rectS.setAttribute("fill", "var(--ok)");
        const ts = document.createElementNS(ns, "title");
        ts.textContent = `${b.label}: Saved ${formatUsd(saved)}`;
        rectS.append(ts);
        svg.append(rectS);
      }
    });
  }

  function renderOverview(data) {
    state.overview = data;
    const cfg = data.config || {};
    els.modeBannerValue.textContent = cfg.emergency_kill_switch
      ? `${cfg.mode || "alert"} (KILL SWITCH ON)`
      : cfg.mode || "alert";

    for (const radio of els.modeRadios) {
      radio.checked = radio.value === cfg.mode;
    }

    const killOn = Boolean(cfg.emergency_kill_switch);
    els.killSwitchBtn.setAttribute("aria-pressed", killOn ? "true" : "false");
    els.killSwitchBtn.textContent = killOn ? "Kill Switch: ACTIVE" : "Kill Switch: Off";
    els.killSwitchBtn.classList.toggle("btn-kill-active", killOn);

    els.optAutoCache.checked = Boolean(cfg.auto_cache_enabled);
    els.optSemanticCache.checked = Boolean(cfg.semantic_cache_enabled);
    els.optAutoDowngrade.checked = Boolean(cfg.auto_downgrade_enabled);
    els.optAutoCap.checked = Boolean(cfg.auto_cap_tokens_enabled);
    els.optAutoTrim.checked = Boolean(cfg.auto_trim_history_enabled);
    els.optPiiRedact.checked = cfg.pii_guard_mode === "redact";

    els.kpiTotalSaved.textContent = formatUsd(data.total_saved_usd);
    els.kpiSavedSub.textContent = `${formatUsd(data.window_saved_usd)} active + ${formatUsd(data.window_avoided_usd)} blocked loops`;
    els.kpiHourlyBurn.textContent = `${formatUsd(data.projected_hourly_usd)}/hr`;
    els.kpiDailyProj.textContent = `${formatUsd(data.projected_daily_usd)} projected / 24h`;
    els.kpiTodaySpend.textContent = formatUsd(data.today_spend_usd);
    const budgetCap = cfg.thresholds?.daily_budget_usd ?? 50;
    els.kpiBudgetSub.textContent = `Daily cap: ${formatUsd(budgetCap)}`;
    els.kpiOpenAlerts.textContent = String(data.open_alerts ?? 0);
    els.kpiBlockedCalls.textContent = `${data.blocked_calls ?? 0} calls blocked by guard`;
    els.kpiEfficiency.textContent = `${Math.round(data.avg_efficiency_score ?? 100)}%`;
    const semCount = Number(data.semantic_cache_hits || 0);
    const piiCount = Number(data.privacy_redactions || 0);
    els.kpiCacheSub.textContent = `${data.cache_hit_rate ?? 0}% cache (${semCount} semantic) • ${data.optimized_calls ?? 0} opt • ${piiCount} PII scrubbed`;
    els.timelineCallsNote.textContent = `${data.total_calls ?? 0} calls • ${Number(data.total_tokens || 0).toLocaleString()} tokens (60m)`;
    els.tabAlertsCount.textContent = String(data.open_alerts ?? 0);

    renderChart(data.timeline);
    renderCallers(data.top_callers || [], data.blocked_callers || [], data.service_budgets || {});
  }

  function renderCallers(callers, blockedList, serviceBudgets) {
    const blockedSet = new Set(blockedList);
    els.callerList.textContent = "";
    if (!callers.length) {
      const li = document.createElement("li");
      li.className = "empty-state";
      li.textContent = "No API calls recorded yet. Run a simulation or route requests through port 8787.";
      els.callerList.append(li);
      return;
    }

    for (const c of callers) {
      const li = document.createElement("li");
      li.className = "caller-row";

      const meta = document.createElement("div");
      meta.className = "caller-meta";
      const name = document.createElement("strong");
      name.textContent = c.caller;
      const cap = serviceBudgets[c.caller];
      const capTxt = cap ? ` • Cap ${formatUsd(cap)}/d` : "";
      const stats = document.createElement("span");
      stats.textContent = `${c.calls} calls • Spent ${formatUsd(c.spend_usd)} • Saved ${formatUsd(c.saved_usd)}${capTxt}`;
      meta.append(name, stats);

      const actions = document.createElement("div");
      actions.className = "caller-actions";

      const capBtn = document.createElement("button");
      capBtn.type = "button";
      capBtn.className = "btn btn-secondary";
      capBtn.textContent = cap ? `Cap ${formatUsd(cap)}` : "Set Cap";
      capBtn.addEventListener("click", () => {
        document.getElementById("budget-caller-input").value = c.caller;
        document.getElementById("budget-cap-input").value = cap ? String(cap) : "0.05";
        els.budgetDialog.showModal();
      });

      const isBlocked = blockedSet.has(c.caller);
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `btn ${isBlocked ? "btn-secondary" : "btn-danger"}`;
      btn.textContent = isBlocked ? "Unblock" : "Quarantine";
      btn.addEventListener("click", async () => {
        await apiPost("/api/callers/block", { caller: c.caller, blocked: !isBlocked });
        await refreshAll();
      });

      actions.append(capBtn, btn);
      li.append(meta, actions);
      els.callerList.append(li);
    }
  }

  function renderCalls(calls) {
    state.calls = calls;
    els.callsTbody.textContent = "";
    if (!calls.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 8;
      td.className = "empty-cell";
      td.textContent = "Waiting for proxied API traffic…";
      tr.append(td);
      els.callsTbody.append(tr);
      return;
    }

    for (const call of calls) {
      const tr = document.createElement("tr");

      const timeCell = document.createElement("th");
      timeCell.scope = "row";
      timeCell.textContent = formatTime(call.ts);

      const svcCell = document.createElement("td");
      const inspectBtn = document.createElement("button");
      inspectBtn.type = "button";
      inspectBtn.className = "row-inspect-btn";
      inspectBtn.textContent = call.caller;
      inspectBtn.setAttribute("aria-label", `Inspect call from ${call.caller} at ${formatTime(call.ts)}`);
      inspectBtn.addEventListener("click", () => openInspector(call));
      svcCell.append(inspectBtn);

      const targetCell = document.createElement("td");
      let targetLabel = call.model ? `${call.provider} • ${call.model}` : `${call.provider}${call.normalized_path}`;
      if (call.original_model && call.model && call.original_model !== call.model) {
        targetLabel = `${call.provider} • ${call.original_model} → ${call.model}`;
      }
      targetCell.textContent = targetLabel;
      if (call.cache_hit) {
        const hitLabel =
          call.cache_match_type === "semantic"
            ? `SEMANTIC HIT (${Math.round(Number(call.cache_similarity || 0) * 100)}%)`
            : "CACHE HIT";
        targetCell.append(" ", severityBadge("ok", hitLabel));
      } else if (call.optimization_applied) {
        targetCell.append(" ", severityBadge("ok", "OPTIMIZED"));
      }
      if (call.privacy_redacted) {
        targetCell.append(" ", severityBadge("warning", "PII REDACTED"));
      }

      const tokCell = document.createElement("td");
      tokCell.textContent = call.is_llm
        ? `${call.input_tokens.toLocaleString()} in / ${call.output_tokens.toLocaleString()} out`
        : "Cloud API";

      const costCell = document.createElement("td");
      const totalSaved = Number(call.saved_usd || 0) + Number(call.avoided_usd || 0);
      costCell.textContent = totalSaved > 0
        ? `${formatUsd(call.cost_usd)} (Saved ${formatUsd(totalSaved)})`
        : formatUsd(call.cost_usd);

      const effCell = document.createElement("td");
      effCell.textContent = call.is_llm ? `${call.efficiency_score}%` : "—";

      const statusCell = document.createElement("td");
      if (call.blocked) {
        statusCell.append(severityBadge("critical", `429 BLOCKED (${call.block_reason})`));
      } else if (call.status_code >= 400) {
        statusCell.append(severityBadge("warning", `HTTP ${call.status_code}`));
      } else {
        statusCell.append(severityBadge("ok", `HTTP ${call.status_code}`));
      }

      const findingsCell = document.createElement("td");
      if (call.findings && call.findings.length) {
        findingsCell.append(
          severityBadge(call.max_severity, `${call.findings.length} issue(s): ${call.findings.map((f) => f.rule_id).join(", ")}`)
        );
      } else {
        findingsCell.textContent = "Clean";
      }

      tr.append(timeCell, svcCell, targetCell, tokCell, costCell, effCell, statusCell, findingsCell);
      tr.addEventListener("click", (e) => {
        if (!e.target.closest("button")) openInspector(call);
      });
      els.callsTbody.append(tr);
    }
  }

  function renderAlerts(alerts) {
    state.alerts = alerts;
    els.alertsList.textContent = "";
    if (!alerts.length) {
      const p = document.createElement("p");
      p.className = "empty-state";
      p.textContent = "No alerts matching this filter.";
      els.alertsList.append(p);
      return;
    }

    for (const a of alerts) {
      const card = document.createElement("article");
      card.className = "alert-card";

      const header = document.createElement("div");
      header.className = "alert-header";
      header.append(severityBadge(a.severity, `${a.severity.toUpperCase()} • ${a.rule_id}`));

      const meta = document.createElement("span");
      meta.className = "muted-note";
      meta.textContent = `Seen ${a.occurrences}x • ${a.caller} • ${formatTime(a.last_seen_ts)}`;
      header.append(meta);

      const title = document.createElement("h3");
      title.textContent = a.title;

      const summary = document.createElement("p");
      summary.textContent = a.summary;

      const rec = document.createElement("p");
      rec.className = "muted-note";
      rec.textContent = `Fix: ${a.recommendation} (Est. ${formatUsd(a.estimated_monthly_savings_usd)}/mo savings)`;

      card.append(header, title, summary, rec);

      if (a.suggested_fix_snippet) {
        const pre = document.createElement("pre");
        const code = document.createElement("code");
        code.textContent = a.suggested_fix_snippet;
        pre.append(code);
        card.append(pre);
      }

      const actions = document.createElement("div");
      actions.className = "alert-actions";
      if (a.status === "open") {
        const ackBtn = document.createElement("button");
        ackBtn.type = "button";
        ackBtn.className = "btn btn-secondary";
        ackBtn.textContent = "Acknowledge";
        ackBtn.addEventListener("click", () => updateAlertStatus(a.id, "acknowledged"));
        actions.append(ackBtn);
      }
      if (a.status !== "resolved") {
        const resBtn = document.createElement("button");
        resBtn.type = "button";
        resBtn.className = "btn btn-primary";
        resBtn.textContent = "Mark Resolved";
        resBtn.addEventListener("click", () => updateAlertStatus(a.id, "resolved"));
        actions.append(resBtn);
      }
      const blockBtn = document.createElement("button");
      blockBtn.type = "button";
      blockBtn.className = "btn btn-danger";
      blockBtn.textContent = `Quarantine '${a.caller}'`;
      blockBtn.addEventListener("click", async () => {
        await apiPost("/api/callers/block", { caller: a.caller, blocked: true });
        await refreshAll();
      });
      actions.append(blockBtn);
      card.append(actions);
      els.alertsList.append(card);
    }
  }

  function renderWebhooks(webhooks) {
    state.webhooks = webhooks;
    els.webhooksList.textContent = "";
    if (!webhooks.length) {
      const p = document.createElement("p");
      p.className = "empty-state";
      p.textContent = "No Slack/Discord webhook alerts logged yet.";
      els.webhooksList.append(p);
      return;
    }

    for (const w of webhooks) {
      const card = document.createElement("article");
      card.className = "webhook-card";

      const top = document.createElement("div");
      top.className = "alert-header";
      const badge = severityBadge(
        w.delivered ? "ok" : "warning",
        w.delivered ? `DELIVERED (${w.http_status})` : `PREVIEW (${w.channel})`
      );
      const tsSpan = document.createElement("span");
      tsSpan.className = "muted-note";
      tsSpan.textContent = `${formatTime(w.ts)} • ${w.target_url}`;
      top.append(badge, tsSpan);

      const pre = document.createElement("pre");
      const code = document.createElement("code");
      code.textContent = JSON.stringify(w.payload, null, 2);
      pre.append(code);

      card.append(top, pre);
      els.webhooksList.append(card);
    }
  }

  function renderSandboxResult(res) {
    els.sandboxResults.textContent = "";

    const grid = document.createElement("div");
    grid.className = "compare-grid";

    const beforeCard = document.createElement("div");
    beforeCard.className = "compare-card";
    const bh = document.createElement("strong");
    bh.textContent = "Before Optimization";
    const bm = document.createElement("p");
    bm.textContent = `${res.before.model} • ${res.before.input_tokens.toLocaleString()} input tok`;
    const bc = document.createElement("p");
    bc.className = "muted-note";
    bc.textContent = `${formatUsd(res.before.cost_per_call_usd)}/call • ${formatUsd(res.before.monthly_usd)}/mo`;
    beforeCard.append(bh, bm, bc);

    const afterCard = document.createElement("div");
    afterCard.className = "compare-card";
    const ah = document.createElement("strong");
    ah.textContent = `After Shadow (${res.savings_pct}% saved)`;
    const am = document.createElement("p");
    am.textContent = `${res.after.model} • ${res.after.input_tokens.toLocaleString()} tok (${res.after.cached_tokens.toLocaleString()} cached)`;
    const ac = document.createElement("p");
    ac.className = "kpi-value-ok";
    ac.textContent = `${formatUsd(res.after.cost_per_call_usd)}/call • Save ${formatUsd(res.monthly_savings_usd)}/mo`;
    afterCard.append(ah, am, ac);

    grid.append(beforeCard, afterCard);
    els.sandboxResults.append(grid);

    const listHeading = document.createElement("h4");
    listHeading.textContent = "Applied Optimizations";
    const ul = document.createElement("ul");
    for (const note of res.optimizations) {
      const li = document.createElement("li");
      li.textContent = note;
      ul.append(li);
    }
    els.sandboxResults.append(listHeading, ul);

    const pre = document.createElement("pre");
    const code = document.createElement("code");
    code.id = "sandbox-optimized-code";
    code.textContent = JSON.stringify(res.optimized_payload, null, 2);
    pre.append(code);
    els.sandboxResults.append(pre);
  }

  function openInspector(call) {
    els.inspectorBody.textContent = "";

    const summary = document.createElement("p");
    summary.textContent = `${call.method} ${call.provider}${call.path} • Service: ${call.caller} (${call.environment}) • Latency: ${call.latency_ms} ms • Spent: ${formatUsd(call.cost_usd)}`;

    const optLine = document.createElement("p");
    optLine.className = "kpi-value-ok";
    const totalSaved = Number(call.saved_usd || 0) + Number(call.avoided_usd || 0);
    optLine.textContent =
      totalSaved > 0 || call.optimization_applied || call.cache_hit
        ? `Optimization: ${call.optimization_applied || "blocked_avoidance"} | Original Model: ${call.original_model || call.model || "n/a"} → Executed: ${call.model || "blocked"} | Saved: ${formatUsd(totalSaved)}`
        : `No active optimization applied on this call.`;

    const breakdown = document.createElement("p");
    breakdown.className = "muted-note";
    const zTxt = Number(call.baseline_z_score || 0) !== 0 ? ` | Baseline Z: ${call.baseline_z_score}σ` : "";
    const privTxt = call.privacy_redacted ? ` | Outbound PII scrubbed (${(call.privacy_findings || []).join(", ")})` : "";
    breakdown.textContent = call.is_llm
      ? `Tokens — System: ${call.system_tokens}, History: ${call.history_tokens}, Tools: ${call.tools_tokens}, Total In: ${call.input_tokens}, Out: ${call.output_tokens}, Cached: ${call.cached_tokens} | Eff: ${call.efficiency_score}%${zTxt}${privTxt}`
      : `Non-LLM Cloud API call • Fingerprint: ${call.fingerprint}${zTxt}`;

    els.inspectorBody.append(summary, optLine, breakdown);

    if (call.findings && call.findings.length) {
      const fh = document.createElement("h3");
      fh.textContent = "Triggered Findings";
      els.inspectorBody.append(fh);
      for (const f of call.findings) {
        const box = document.createElement("div");
        box.className = "alert-card";
        const t = document.createElement("strong");
        t.textContent = `[${f.severity.toUpperCase()}] ${f.title}`;
        const d = document.createElement("p");
        d.textContent = `${f.summary} Fix: ${f.recommendation}`;
        box.append(t, d);
        els.inspectorBody.append(box);
      }
    }

    if (call.prompt_preview) {
      const ph = document.createElement("h3");
      ph.textContent = "Prompt Payload Preview";
      const pre = document.createElement("pre");
      const code = document.createElement("code");
      code.textContent = call.prompt_preview;
      pre.append(code);
      els.inspectorBody.append(ph, pre);
    }

    const hh = document.createElement("h3");
    hh.textContent = "Sanitized Headers";
    const hPre = document.createElement("pre");
    const hCode = document.createElement("code");
    hCode.textContent = JSON.stringify(call.headers || {}, null, 2);
    hPre.append(hCode);
    els.inspectorBody.append(hh, hPre);

    els.inspectorDialog.showModal();
  }

  async function apiGet(url) {
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return resp.json();
  }

  async function apiPost(url, body) {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return resp.json();
  }

  async function updateAlertStatus(id, status) {
    await apiPost(`/api/alerts/${id}/status`, { status });
    await refreshAll();
  }

  async function refreshAll() {
    try {
      const [overview, callsRes, alertsRes, webhooksRes] = await Promise.all([
        apiGet("/api/overview?window=60"),
        apiGet("/api/calls?limit=60"),
        apiGet(`/api/alerts?status=${encodeURIComponent(state.alertFilter)}&limit=60`),
        apiGet("/api/webhooks"),
      ]);
      renderOverview(overview);
      renderCalls(callsRes.calls || []);
      renderAlerts(alertsRes.alerts || []);
      renderWebhooks(webhooksRes.webhooks || []);
    } catch (err) {
      console.error("Refresh failed", err);
    }
  }

  // Protection mode switcher
  for (const radio of els.modeRadios) {
    radio.addEventListener("change", async () => {
      if (!radio.checked) return;
      await apiPost("/api/config", { mode: radio.value });
      announce(`Protection mode changed to ${radio.value}`);
      await refreshAll();
    });
  }

  // Emergency Kill Switch toggle
  els.killSwitchBtn.addEventListener("click", async () => {
    const current = Boolean(state.overview?.config?.emergency_kill_switch);
    await apiPost("/api/config", { emergency_kill_switch: !current });
    announce(!current ? "Emergency kill switch activated" : "Emergency kill switch released", true);
    await refreshAll();
  });

  // Active Auto-Savings checkbox toggles
  const optBindings = [
    [els.optAutoCache, "auto_cache_enabled"],
    [els.optSemanticCache, "semantic_cache_enabled"],
    [els.optAutoDowngrade, "auto_downgrade_enabled"],
    [els.optAutoCap, "auto_cap_tokens_enabled"],
    [els.optAutoTrim, "auto_trim_history_enabled"],
  ];
  for (const [checkbox, field] of optBindings) {
    checkbox.addEventListener("change", async () => {
      await apiPost("/api/config", { [field]: checkbox.checked });
      await refreshAll();
    });
  }
  els.optPiiRedact.addEventListener("change", async () => {
    await apiPost("/api/config", { pii_guard_mode: els.optPiiRedact.checked ? "redact" : "alert" });
    await refreshAll();
  });

  // Per-Service Budget Dialog
  els.closeBudgetBtn.addEventListener("click", () => els.budgetDialog.close());
  els.cancelBudgetBtn.addEventListener("click", () => els.budgetDialog.close());
  els.budgetForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = new FormData(els.budgetForm);
    await apiPost("/api/services/budget", {
      caller: form.get("caller"),
      daily_budget_usd: Number(form.get("daily_budget_usd") || 0),
    });
    els.budgetDialog.close();
    announce("Service daily budget updated");
    await refreshAll();
  });

  // Scenario simulation triggers
  els.simButtons.addEventListener("click", async (event) => {
    const btn = event.target.closest("button[data-scenario]");
    if (!btn) return;
    const scenario = btn.dataset.scenario;
    els.simFeedback.textContent = `Running '${btn.textContent.trim()}' scenario through proxy…`;
    await apiPost("/api/simulate", { scenario });
  });

  // Reset telemetry
  els.resetDemoBtn.addEventListener("click", async () => {
    await apiPost("/api/reset", {});
    els.simFeedback.textContent = "Telemetry and response cache reset.";
    announce("Telemetry cleared");
    await refreshAll();
  });

  // Alert filter
  els.alertStatusFilter.addEventListener("change", async () => {
    state.alertFilter = els.alertStatusFilter.value;
    await refreshAll();
  });

  // Prompt Optimizer Sandbox
  els.sandboxPresetBtn.addEventListener("click", () => {
    document.getElementById("sb-provider").value = "openai";
    document.getElementById("sb-model").value = "gpt-4o";
    document.getElementById("sb-monthly-calls").value = "50000";
    document.getElementById("sb-history-turns").value = "18";
    document.getElementById("sb-system-prompt").value =
      "STRICT ENTERPRISE POLICY MANUAL & COMPLIANCE GUIDELINES:\n" +
      "Always verify billing jurisdiction, invoice tiers, refund SLA clauses, and tax exemptions. ".repeat(110);
    document.getElementById("sb-user-prompt").value = "What should the agent respond next?";
  });

  els.sandboxForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = new FormData(els.sandboxForm);
    const result = await apiPost("/api/optimize/preview", {
      provider: form.get("provider"),
      model: form.get("model"),
      monthly_calls: Number(form.get("monthly_calls") || 10000),
      history_turns: Number(form.get("history_turns") || 0),
      system_prompt: form.get("system_prompt") || "",
      user_prompt: form.get("user_prompt") || "",
    });
    renderSandboxResult(result);
    announce(`Sandbox calculated ${result.savings_pct}% potential monthly savings`);
  });

  // Send Test Webhook
  els.testWebhookBtn.addEventListener("click", async () => {
    await apiPost("/api/webhooks/test", {});
    setTimeout(refreshAll, 250);
    announce("Test alert queued to webhook log");
  });

  // Settings dialog
  function applyTheme(theme) {
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (!meta) return;
    if (theme === "light" || theme === "dark") {
      meta.content = theme;
      try {
        localStorage.setItem("shadow-color-scheme", theme);
      } catch {}
    } else {
      meta.content = "light dark";
      try {
        localStorage.removeItem("shadow-color-scheme");
      } catch {}
    }
  }

  els.openSettingsBtn.addEventListener("click", () => {
    const cfg = state.overview?.config;
    if (cfg) {
      let saved = "system";
      try {
        saved = localStorage.getItem("shadow-color-scheme") || "system";
      } catch {}
      document.getElementById("cfg-theme").value = saved;
      document.getElementById("cfg-webhook-format").value = cfg.webhook_format || "slack";
      document.getElementById("cfg-webhook-url").value = cfg.webhook_url || "";
      document.getElementById("cfg-loop-repeat").value = cfg.thresholds?.loop_repeat_threshold ?? 5;
      document.getElementById("cfg-loop-window").value = cfg.thresholds?.loop_window_seconds ?? 15;
      document.getElementById("cfg-sys-bloat").value = cfg.thresholds?.system_prompt_bloat_tokens ?? 1800;
      document.getElementById("cfg-hourly-warn").value = cfg.thresholds?.hourly_burn_warn_usd ?? 5;
      document.getElementById("cfg-daily-budget").value = cfg.thresholds?.daily_budget_usd ?? 50;
      document.getElementById("cfg-cache-ttl").value = cfg.cache_ttl_seconds ?? 300;
      document.getElementById("cfg-sem-threshold").value = cfg.semantic_similarity_threshold ?? 0.85;
      document.getElementById("cfg-pii-mode").value = cfg.pii_guard_mode || "redact";
      document.getElementById("cfg-default-mock").checked = Boolean(cfg.default_mock_mode);
    }
    els.settingsDialog.showModal();
  });

  els.closeSettingsBtn.addEventListener("click", () => els.settingsDialog.close());
  els.cancelSettingsBtn.addEventListener("click", () => els.settingsDialog.close());
  els.closeInspectorBtn.addEventListener("click", () => els.inspectorDialog.close());

  els.settingsForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = new FormData(els.settingsForm);
    applyTheme(String(form.get("theme") || "system"));
    await apiPost("/api/config", {
      webhook_format: form.get("webhook_format"),
      webhook_url: form.get("webhook_url"),
      cache_ttl_seconds: Number(form.get("cache_ttl_seconds")),
      semantic_similarity_threshold: Number(form.get("semantic_similarity_threshold")),
      pii_guard_mode: form.get("pii_guard_mode"),
      default_mock_mode: document.getElementById("cfg-default-mock").checked,
      thresholds: {
        loop_repeat_threshold: Number(form.get("loop_repeat_threshold")),
        loop_window_seconds: Number(form.get("loop_window_seconds")),
        system_prompt_bloat_tokens: Number(form.get("system_prompt_bloat_tokens")),
        hourly_burn_warn_usd: Number(form.get("hourly_burn_warn_usd")),
        daily_budget_usd: Number(form.get("daily_budget_usd")),
      },
    });
    els.settingsDialog.close();
    announce("Settings saved");
    await refreshAll();
  });

  // Live SSE Event Stream
  let refreshTimer = null;
  function scheduleRefresh() {
    if (refreshTimer) return;
    refreshTimer = setTimeout(async () => {
      refreshTimer = null;
      await refreshAll();
    }, 180);
  }

  function connectSSE() {
    const source = new EventSource("/api/events");
    source.addEventListener("connected", () => {
      els.sseStatus.classList.add("is-live");
      els.sseStatusText.textContent = "Live stream active";
    });
    source.addEventListener("call", () => scheduleRefresh());
    source.addEventListener("alert", (evt) => {
      try {
        showToast(JSON.parse(evt.data));
      } catch {}
      scheduleRefresh();
    });
    source.addEventListener("simulation", (evt) => {
      try {
        const res = JSON.parse(evt.data);
        els.simFeedback.textContent = `Completed '${res.name}': ${res.requests_sent} requests (${res.blocked_count} blocked by guard).`;
      } catch {}
      scheduleRefresh();
    });
    source.addEventListener("config", () => scheduleRefresh());
    source.addEventListener("service_budget", () => scheduleRefresh());
    source.addEventListener("reset", () => scheduleRefresh());
    source.onerror = () => {
      els.sseStatus.classList.remove("is-live");
      els.sseStatusText.textContent = "Reconnecting stream…";
    };
  }

  refreshAll();
  connectSSE();
})();
