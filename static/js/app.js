(() => {
  "use strict";

  const VIEW_META = {
    screening: {
      title: "Live Transaction Screening",
      subtitle: "Hybrid ML scoring + cybersecurity telemetry & velocity detection",
    },
    queue: {
      title: "Case Queue & History",
      subtitle: "Audit screened transactions, automated decisions, and analyst resolutions",
    },
    batch: {
      title: "Batch CSV Screening",
      subtitle: "Screen multiple transactions from a spreadsheet (.csv) file at once",
    },
    security: {
      title: "Security & Audit Log",
      subtitle: "Monitor API rate limiting, access role controls, and audit trail",
    },
    settings: {
      title: "Policy Rules",
      subtitle: "Configure automated risk thresholds for Approve, Manual Review, and Block",
    },
  };

  const ROLE_INFO = {
    "SOC Analyst": {
      summary: "Screen & review flagged cases",
      desc: "Can screen transactions, upload CSV batches, and resolve cases",
    },
    "Senior Fraud Lead": {
      summary: "Full access + policy & queue reset",
      desc: "Full access: screening, case resolution, policy thresholds, and clearing history",
    },
    "Read-Only Auditor": {
      summary: "View-only audit & queue access",
      desc: "Read-only: can inspect cases and audit logs; edits and screening are locked",
    },
  };

  const PRESETS = {
    legit: {
      merchant: "Third Wave Coffee",
      channel: "POS",
      card_last4: "4242",
      ip_address: "103.21.124.88",
      country: "IN",
      billing_country: "IN",
      failed_attempts_1h: 0,
      is_vpn_or_tor: false,
      is_new_device: false,
      Time: 3600,
      Amount: 420.0,
      V1: -0.45, V2: 0.62, V3: 1.15, V4: -0.32,
      V10: 0.21, V12: 0.54, V14: 0.18, V17: 0.09,
    },
    ato: {
      merchant: "Malabar Luxury Jewels",
      channel: "Online",
      card_last4: "7731",
      ip_address: "185.220.101.4",
      country: "NL",
      billing_country: "IN",
      failed_attempts_1h: 4,
      is_vpn_or_tor: true,
      is_new_device: true,
      Time: 29100,
      Amount: 14800.0,
      V1: -0.5, V2: 0.4, V3: -0.3, V4: 0.2,
      V10: -0.4, V12: -0.3, V14: -0.5, V17: -0.2,
    },
    fraud: {
      merchant: "Reliance Digital Online",
      channel: "Online",
      card_last4: "8819",
      ip_address: "91.132.147.22",
      country: "RU",
      billing_country: "IN",
      failed_attempts_1h: 5,
      is_vpn_or_tor: true,
      is_new_device: true,
      Time: 406,
      Amount: 5290.0,
      V1: -3.4, V2: 3.1, V3: -4.5, V4: 3.4,
      V10: -4.1, V12: -4.6, V14: -5.4, V17: -4.8,
    },
  };

  const state = {
    activeView: "screening",
    lastScoredTx: null,
    activeModalTxId: null,
    settings: { review_threshold: 0.35, block_threshold: 0.70 },
  };

  const globalAlert = document.getElementById("globalAlert");
  const featureGrid = document.getElementById("featureGrid");

  for (let i = 1; i <= 28; i++) {
    const field = document.createElement("div");
    field.className = "field";
    field.innerHTML = `
      <label for="V${i}">V${i}</label>
      <input type="number" id="V${i}" name="V${i}" step="any" value="0" />
    `;
    featureGrid.appendChild(field);
  }

  function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = String(text ?? "");
    return div.innerHTML;
  }

  function formatMoney(amount) {
    return new Intl.NumberFormat("en-IN", {
      style: "currency",
      currency: "INR",
    }).format(Number(amount || 0));
  }

  function formatPercent(prob) {
    return `${(Math.max(0, Math.min(1, Number(prob || 0))) * 100).toFixed(1)}%`;
  }

  function formatStatusLabel(status) {
    if (status === "confirmed_fraud") return "Confirmed Fraud";
    if (status === "false_positive") return "False Positive";
    return "Pending";
  }

  function showAlert(message, type = "error") {
    globalAlert.textContent = message;
    globalAlert.className = `alert alert-${type} show`;
  }

  function clearAlert() {
    globalAlert.textContent = "";
    globalAlert.className = "alert";
  }

  function getOperatorHeaders() {
    const actor = document.getElementById("operatorName").value.trim() || "analyst@local";
    const role = document.getElementById("operatorRole").value || "SOC Analyst";
    return { "X-Operator": actor, "X-Operator-Role": role };
  }

  function applyRolePermissions(redirectOnSwitch = false) {
    const role = document.getElementById("operatorRole").value;
    const isReadOnly = role === "Read-Only Auditor";
    const isLead = role === "Senior Fraud Lead";
    const info = ROLE_INFO[role] || ROLE_INFO["SOC Analyst"];

    document.getElementById("roleSummary").textContent = info.summary;
    document.getElementById("secActiveRole").textContent = role;
    document.getElementById("secRoleDesc").textContent = info.desc;

    document.querySelectorAll(".write-action").forEach((el) => {
      el.disabled = isReadOnly;
      el.title = isReadOnly ? "Locked in Read-Only Auditor mode" : "";
    });
    document.getElementById("seedDemoBtn").disabled = isReadOnly;
    document.getElementById("clearQueueBtn").style.display = isLead ? "inline-flex" : "none";

    if (redirectOnSwitch) {
      if (isReadOnly) {
        switchView("security");
        showAlert("Read-Only Auditor active: switched to Security & Audit view. Screening and edits are locked.", "success");
      } else if (isLead) {
        switchView("settings");
        showAlert("Senior Fraud Lead active: Policy Rules and Clear History are unlocked.", "success");
      } else {
        switchView("screening");
        showAlert("SOC Analyst active: Live Screening and Case Queue review enabled.", "success");
      }
    }
  }

  async function api(url, options = {}) {
    const headers = {
      ...getOperatorHeaders(),
      ...(options.headers || {}),
    };
    const response = await fetch(url, { ...options, headers });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.error || `Request failed (${response.status})`);
    }
    return data;
  }

  function switchView(viewName) {
    state.activeView = viewName;
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    document.querySelectorAll(".view").forEach((section) => {
      section.classList.toggle("active", section.id === `view-${viewName}`);
    });
    const meta = VIEW_META[viewName] || VIEW_META.screening;
    document.getElementById("pageTitle").textContent = meta.title;
    document.getElementById("pageSubtitle").textContent = meta.subtitle;

    if (viewName === "queue") {
      loadTransactions();
    } else if (viewName === "security") {
      loadSecurityAndAudit();
    } else if (viewName === "settings") {
      loadSettings();
    }
  }

  async function loadHealthAndStats() {
    try {
      const [health, stats, settings] = await Promise.all([
        api("/api/health"),
        api("/api/stats"),
        api("/api/settings"),
      ]);

      state.settings = settings;

      const modelDot = health.model_loaded ? "dot" : "dot warn";
      document.getElementById("modelStatus").innerHTML =
        `<span class="${modelDot}"></span>${health.model_loaded ? "Active" : "Missing"}`;
      document.getElementById("protectionStatus").innerHTML = `<span class="dot"></span>Active`;

      document.getElementById("kpiTotal").textContent = stats.total_count;
      document.getElementById("kpiAvgRisk").textContent = `Avg score: ${formatPercent(stats.avg_probability)}`;
      document.getElementById("kpiHigh").textContent = stats.high_risk_count;
      document.getElementById("kpiConfirmed").textContent = `Confirmed fraud: ${stats.confirmed_fraud_count}`;
      document.getElementById("kpiPending").textContent = stats.pending_review_count;
      document.getElementById("pendingBadge").textContent = stats.pending_review_count;
      document.getElementById("kpiCyberAlerts").textContent = `Cyber alerts: ${stats.cyber_alert_count || 0}`;
      document.getElementById("kpiVolume").textContent = formatMoney(stats.flagged_volume);

      document.getElementById("secRateLimit").textContent = health.rate_limit || "60 req / 60s";
    } catch (err) {
      showAlert(err.message, "error");
    }
  }

  function applyPreset(key) {
    const preset = PRESETS[key];
    if (!preset) return;
    const form = document.getElementById("screenForm");
    form.reset();
    for (let i = 1; i <= 28; i++) {
      document.getElementById(`V${i}`).value = "0";
    }
    Object.entries(preset).forEach(([field, val]) => {
      const el = document.getElementById(field);
      if (!el) return;
      if (el.type === "checkbox") {
        el.checked = Boolean(val);
      } else {
        el.value = val;
      }
    });
  }

  function collectScreeningPayload() {
    const payload = {
      merchant: document.getElementById("merchant").value.trim() || "Manual Screening",
      channel: document.getElementById("channel").value,
      card_last4: document.getElementById("card_last4").value.trim() || "0000",
      ip_address: document.getElementById("ip_address").value.trim() || "127.0.0.1",
      country: document.getElementById("country").value.trim().toUpperCase() || "IN",
      billing_country: document.getElementById("billing_country").value.trim().toUpperCase() || "IN",
      failed_attempts_1h: Number(document.getElementById("failed_attempts_1h").value || 0),
      is_vpn_or_tor: document.getElementById("is_vpn_or_tor").checked,
      is_new_device: document.getElementById("is_new_device").checked,
    };

    const numInputs = document.querySelectorAll('#screenForm input[type="number"]');
    for (const input of numInputs) {
      const raw = input.value.trim();
      if (raw === "") {
        throw new Error(`"${input.name}" cannot be empty. Enter a number or 0.`);
      }
      const val = Number(raw);
      if (!Number.isFinite(val)) {
        throw new Error(`"${input.name}" must be a valid number.`);
      }
      if ((input.name === "Amount" || input.name === "Time" || input.name === "failed_attempts_1h") && val < 0) {
        throw new Error(`"${input.name}" cannot be negative.`);
      }
      payload[input.name] = val;
    }
    return payload;
  }

  function renderRulesList(container, rules) {
    if (!rules || !rules.length) {
      container.innerHTML = `<div class="rule-item"><span>No cybersecurity anomaly rules triggered.</span><span class="badge badge-low">Clear</span></div>`;
      return;
    }
    container.innerHTML = rules
      .map(
        (r) => `
        <div class="rule-item ${escapeHtml(r.severity)}">
          <div>
            <strong class="mono">${escapeHtml(r.code)}</strong>
            <div style="color: var(--text-secondary); font-size: 12px;">${escapeHtml(r.detail)}</div>
          </div>
          <span class="badge badge-${escapeHtml(r.severity)}">+${Math.round(Number(r.weight || 0) * 100)}%</span>
        </div>
      `
      )
      .join("");
  }

  function renderAssessment(tx) {
    state.lastScoredTx = tx;
    document.getElementById("resultEmpty").style.display = "none";
    document.getElementById("resultContent").style.display = "block";

    const pct = Math.max(0, Math.min(100, Number(tx.probability) * 100));
    document.getElementById("resultRef").textContent = tx.reference_id || "";
    document.getElementById("resultPercent").textContent = `${pct.toFixed(1)}%`;
    document.getElementById("resultSubScores").textContent =
      `ML Model: ${formatPercent(tx.ml_probability ?? tx.probability)} · Cyber Telemetry: ${formatPercent(tx.cyber_risk_score ?? 0)}`;

    const badge = document.getElementById("resultDecisionBadge");
    badge.textContent = tx.decision;
    const decisionClass = tx.decision.startsWith("Manual") ? "Manual" : tx.decision;
    badge.className = `badge badge-${decisionClass}`;

    const meterFill = document.getElementById("resultMeterFill");
    meterFill.style.width = `${pct.toFixed(1)}%`;
    meterFill.className = `meter-fill ${tx.risk_level}`;

    document.getElementById("resultThresholdNote").textContent =
      `Policy thresholds: Review >= ${Math.round(state.settings.review_threshold * 100)}% | Block >= ${Math.round(state.settings.block_threshold * 100)}%`;

    document.getElementById("resMerchant").textContent = tx.merchant;
    document.getElementById("resChannelCard").textContent = `${tx.channel} · •••• ${tx.card_last4} · ${formatMoney(tx.amount)}`;
    document.getElementById("resIpGeo").textContent = `${tx.ip_address || "127.0.0.1"} (${tx.country || "IN"}/${tx.billing_country || "IN"})`;

    renderRulesList(document.getElementById("triggeredRulesBox"), tx.triggered_rules);

    const tbody = document.getElementById("signalsBody");
    const signals = tx.top_signals || [];
    if (!signals.length) {
      tbody.innerHTML = `<tr><td colspan="4" style="color: var(--text-muted);">No feature signal breakdown available.</td></tr>`;
    } else {
      tbody.innerHTML = signals
        .map(
          (s) => `
          <tr>
            <td class="mono"><strong>${escapeHtml(s.feature)}</strong></td>
            <td class="num">${Number(s.value).toFixed(4)}</td>
            <td class="num">${Number(s.z_score) >= 0 ? "+" : ""}${Number(s.z_score).toFixed(2)}σ</td>
            <td class="num">${Number(s.impact).toFixed(4)}</td>
          </tr>
        `
        )
        .join("");
    }
  }

  async function quickReviewLastTx(reviewStatus) {
    if (!state.lastScoredTx || !state.lastScoredTx.id) return;
    clearAlert();
    try {
      const updated = await api(`/api/transactions/${state.lastScoredTx.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ review_status: reviewStatus }),
      });
      state.lastScoredTx = updated;
      showAlert(`Case ${updated.reference_id} updated to "${formatStatusLabel(reviewStatus)}".`, "success");
      loadHealthAndStats();
    } catch (err) {
      showAlert(err.message, "error");
    }
  }

  async function loadTransactions() {
    const search = document.getElementById("searchInput").value.trim();
    const risk = document.getElementById("filterRisk").value;
    const status = document.getElementById("filterStatus").value;
    const params = new URLSearchParams({ risk_level: risk, review_status: status, search });

    try {
      const data = await api(`/api/transactions?${params.toString()}`);
      const tbody = document.getElementById("queueBody");
      const rows = data.transactions || [];

      if (!rows.length) {
        tbody.innerHTML = `<tr><td colspan="10" class="empty-state">No transactions in the queue yet. Run a check in Live Screening or click "Populate Demo Cases".</td></tr>`;
        return;
      }

      tbody.innerHTML = rows
        .map((tx) => {
          const decisionClass = tx.decision.startsWith("Manual") ? "Manual" : tx.decision;
          const timeStr = (tx.created_at || "").replace("T", " ").slice(0, 19);
          const vpnTag = tx.is_vpn_or_tor ? " · VPN" : "";
          return `
            <tr>
              <td class="mono">${escapeHtml(tx.reference_id)}</td>
              <td class="mono" style="font-size: 12px; color: var(--text-secondary);">${escapeHtml(timeStr)}</td>
              <td>${escapeHtml(tx.merchant)}</td>
              <td class="mono" style="font-size: 12px;">${escapeHtml(tx.ip_address || "127.0.0.1")} (${escapeHtml(tx.country || "IN")}${vpnTag})</td>
              <td class="mono">•••• ${escapeHtml(tx.card_last4)}</td>
              <td class="num">${formatMoney(tx.amount)}</td>
              <td class="num"><strong>${formatPercent(tx.probability)}</strong></td>
              <td><span class="badge badge-${decisionClass}">${escapeHtml(tx.decision)}</span></td>
              <td><span class="badge badge-${escapeHtml(tx.review_status)}">${formatStatusLabel(tx.review_status)}</span></td>
              <td><button type="button" class="btn btn-sm inspect-btn" data-id="${tx.id}">Inspect</button></td>
            </tr>
          `;
        })
        .join("");

      tbody.querySelectorAll(".inspect-btn").forEach((btn) => {
        btn.addEventListener("click", () => openCaseModal(Number(btn.dataset.id)));
      });
    } catch (err) {
      showAlert(err.message, "error");
    }
  }

  async function openCaseModal(txId) {
    try {
      const tx = await api(`/api/transactions/${txId}`);
      state.activeModalTxId = tx.id;
      document.getElementById("modalTitle").textContent = `${tx.merchant} (${tx.decision})`;
      document.getElementById("modalSub").textContent = `${tx.reference_id} · ${tx.created_at}`;
      document.getElementById("modalMeta").innerHTML = `
        <div><span>Amount / Risk</span><strong class="num">${formatMoney(tx.amount)} (${formatPercent(tx.probability)})</strong></div>
        <div><span>ML vs Cyber</span><strong class="num">${formatPercent(tx.ml_probability)} / ${formatPercent(tx.cyber_risk_score)}</strong></div>
        <div><span>IP / Geo / Card</span><strong class="mono">${escapeHtml(tx.ip_address)} (${escapeHtml(tx.country)}/${escapeHtml(tx.billing_country)}) · •••• ${escapeHtml(tx.card_last4)}</strong></div>
      `;
      renderRulesList(document.getElementById("modalRules"), tx.triggered_rules);
      document.getElementById("modalReviewStatus").value = tx.review_status;
      document.getElementById("modalNotes").value = tx.notes || "";
      document.getElementById("modalFeatures").textContent = JSON.stringify(tx.features || {}, null, 2);
      document.getElementById("caseModal").classList.add("open");
    } catch (err) {
      showAlert(err.message, "error");
    }
  }

  function closeCaseModal() {
    state.activeModalTxId = null;
    document.getElementById("caseModal").classList.remove("open");
  }

  async function loadSecurityAndAudit() {
    try {
      const [health, audit] = await Promise.all([api("/api/health"), api("/api/audit-logs")]);
      document.getElementById("secRateLimit").textContent = health.rate_limit || "60 req / 60s";

      const logs = audit.logs || [];
      document.getElementById("secAuditCount").textContent = `${logs.length} events`;

      const tbody = document.getElementById("auditBody");
      if (!logs.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty-state">No security audit events recorded yet.</td></tr>`;
        return;
      }
      tbody.innerHTML = logs
        .map((row) => {
          const ts = (row.created_at || "").replace("T", " ").slice(0, 19);
          return `
            <tr>
              <td class="mono" style="font-size: 12px;">${escapeHtml(ts)}</td>
              <td class="mono">${escapeHtml(row.actor)}</td>
              <td><span class="badge badge-pending">${escapeHtml(row.role)}</span></td>
              <td class="mono"><strong>${escapeHtml(row.action)}</strong></td>
              <td class="mono">${escapeHtml(row.target_ref)}</td>
              <td class="mono" style="font-size: 12px;">${escapeHtml(row.source_ip)}</td>
              <td style="font-size: 12.5px; color: var(--text-secondary);">${escapeHtml(row.details)}</td>
            </tr>
          `;
        })
        .join("");
    } catch (err) {
      showAlert(err.message, "error");
    }
  }

  async function loadSettings() {
    try {
      const settings = await api("/api/settings");
      state.settings = settings;
      document.getElementById("reviewThresholdInput").value = settings.review_threshold;
      document.getElementById("blockThresholdInput").value = settings.block_threshold;
    } catch (err) {
      showAlert(err.message, "error");
    }
  }

  // Event Listeners
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.getElementById("operatorRole").addEventListener("change", () => {
    applyRolePermissions(true);
  });

  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => applyPreset(btn.dataset.preset));
  });

  document.getElementById("screenForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAlert();
    let payload;
    try {
      payload = collectScreeningPayload();
    } catch (err) {
      showAlert(err.message, "error");
      return;
    }

    const submitBtn = document.getElementById("screenSubmitBtn");
    submitBtn.disabled = true;
    submitBtn.textContent = "Scoring...";
    try {
      const saved = await api("/api/predict", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      renderAssessment(saved);
      await loadHealthAndStats();
    } catch (err) {
      showAlert(err.message, "error");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Run Risk Check";
    }
  });

  document.getElementById("screenResetBtn").addEventListener("click", () => {
    document.getElementById("screenForm").reset();
    clearAlert();
  });

  document.getElementById("quickConfirmFraudBtn").addEventListener("click", () => quickReviewLastTx("confirmed_fraud"));
  document.getElementById("quickMarkSafeBtn").addEventListener("click", () => quickReviewLastTx("false_positive"));

  document.getElementById("searchInput").addEventListener("input", loadTransactions);
  document.getElementById("filterRisk").addEventListener("change", loadTransactions);
  document.getElementById("filterStatus").addEventListener("change", loadTransactions);

  document.getElementById("clearQueueBtn").addEventListener("click", async () => {
    clearAlert();
    try {
      const res = await api("/api/transactions", { method: "DELETE" });
      showAlert(`Cleared ${res.cleared} transaction records from history.`, "success");
      await Promise.all([loadHealthAndStats(), loadTransactions()]);
    } catch (err) {
      showAlert(err.message, "error");
    }
  });

  document.getElementById("closeModalBtn").addEventListener("click", closeCaseModal);
  document.getElementById("caseModal").addEventListener("click", (e) => {
    if (e.target.id === "caseModal") closeCaseModal();
  });

  document.getElementById("modalReviewForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeModalTxId) return;
    clearAlert();
    try {
      const updated = await api(`/api/transactions/${state.activeModalTxId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          review_status: document.getElementById("modalReviewStatus").value,
          notes: document.getElementById("modalNotes").value,
        }),
      });
      closeCaseModal();
      showAlert(`Updated case ${updated.reference_id}.`, "success");
      await Promise.all([loadTransactions(), loadHealthAndStats()]);
    } catch (err) {
      showAlert(err.message, "error");
    }
  });

  document.getElementById("modalDeleteBtn").addEventListener("click", async () => {
    if (!state.activeModalTxId) return;
    clearAlert();
    try {
      await api(`/api/transactions/${state.activeModalTxId}`, { method: "DELETE" });
      closeCaseModal();
      showAlert("Transaction record deleted.", "success");
      await Promise.all([loadTransactions(), loadHealthAndStats()]);
    } catch (err) {
      showAlert(err.message, "error");
    }
  });

  document.getElementById("batchForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAlert();
    const fileInput = document.getElementById("csvFile");
    if (!fileInput.files.length) {
      showAlert("Select a CSV file first.", "error");
      return;
    }

    const formData = new FormData();
    formData.append("file", fileInput.files[0]);

    const btn = document.getElementById("batchSubmitBtn");
    btn.disabled = true;
    btn.textContent = "Screening...";
    try {
      const res = await api("/api/batch-predict", { method: "POST", body: formData });
      document.getElementById("batchResults").style.display = "block";
      document.getElementById("batchTotal").textContent = res.total;
      document.getElementById("batchHigh").textContent = res.high_risk;
      document.getElementById("batchMed").textContent = res.medium_risk;
      document.getElementById("batchLow").textContent = res.low_risk;

      document.getElementById("batchBody").innerHTML = (res.rows || [])
        .map((tx) => {
          const decisionClass = tx.decision.startsWith("Manual") ? "Manual" : tx.decision;
          return `
            <tr>
              <td class="mono">${escapeHtml(tx.reference_id)}</td>
              <td>${escapeHtml(tx.merchant)}</td>
              <td class="mono">${escapeHtml(tx.ip_address || "127.0.0.1")} (${escapeHtml(tx.country || "IN")})</td>
              <td class="num">${formatMoney(tx.amount)}</td>
              <td class="num"><strong>${formatPercent(tx.probability)}</strong></td>
              <td><span class="badge badge-${decisionClass}">${escapeHtml(tx.decision)}</span></td>
            </tr>
          `;
        })
        .join("");

      showAlert(`Screened and saved ${res.total} batch transactions.`, "success");
      await loadHealthAndStats();
    } catch (err) {
      showAlert(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Screen Batch";
    }
  });

  document.getElementById("settingsForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAlert();
    try {
      const updated = await api("/api/settings", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          review_threshold: Number(document.getElementById("reviewThresholdInput").value),
          block_threshold: Number(document.getElementById("blockThresholdInput").value),
        }),
      });
      state.settings = { ...state.settings, ...updated };
      showAlert("Decision policy thresholds saved.", "success");
    } catch (err) {
      showAlert(err.message, "error");
    }
  });

  document.getElementById("seedDemoBtn").addEventListener("click", async () => {
    clearAlert();
    const btn = document.getElementById("seedDemoBtn");
    btn.disabled = true;
    try {
      const res = await api("/api/seed-demo", { method: "POST" });
      showAlert(`Scored and stored ${res.inserted} sample transactions.`, "success");
      await Promise.all([loadHealthAndStats(), loadTransactions()]);
    } catch (err) {
      showAlert(err.message, "error");
    } finally {
      applyRolePermissions(false);
    }
  });

  document.getElementById("refreshAllBtn").addEventListener("click", async () => {
    clearAlert();
    await Promise.all([loadHealthAndStats(), loadTransactions(), loadSecurityAndAudit()]);
  });

  document.getElementById("refreshAuditBtn").addEventListener("click", loadSecurityAndAudit);

  // Boot
  applyRolePermissions(false);
  loadHealthAndStats();
})();
