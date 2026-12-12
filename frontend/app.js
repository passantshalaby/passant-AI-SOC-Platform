/* =========================================================================
   SENTINEL SOC Dashboard - logic
   Module 5: talks to the FastAPI backend (/api/v1/...) and renders the data.
   Every number on screen comes from the backend; nothing is hard-coded.
   ========================================================================= */
(() => {
  "use strict";

  const API = "/api/v1";
  const REFRESH_MS = 3000;     // dashboard refresh interval
  const LIVE_MS = 2000;        // live traffic: send events every 2 s

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

  const SCENARIO_LABELS = {
    normal: "Normal traffic", brute_force: "Brute Force", port_scan: "Port Scan",
    malware: "Malware", privilege_escalation: "Privilege Escalation",
    data_exfiltration: "Data Exfiltration",
  };
  const VIEW_TITLES = {
    overview: "Security Overview", monitoring: "Live Monitoring", incidents: "Incidents",
    audit: "Response & Audit", model: "AI Model Report",
  };
  const RISK_LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const RISK_COLORS = { CRITICAL: "var(--red)", HIGH: "var(--orange)", MEDIUM: "var(--yellow)", LOW: "var(--green)" };
  const STATUS_CLASS = { OPEN: "st-new", INVESTIGATING: "st-investigating", RESOLVED: "st-resolved", FALSE_POSITIVE: "st-muted" };
  const RESPONSE_CLASS = { PENDING: "st-investigating", EXECUTED: "st-resolved", FAILED: "sev-critical", REJECTED: "st-muted", MANUAL_REVIEW: "st-new" };
  const PORT_NAMES = { 22: "SSH", 53: "DNS", 80: "HTTP", 443: "HTTPS", 445: "SMB", 3389: "RDP" };
  const RISK_PARTS = { severity: "Attack severity", confidence: "AI confidence", asset: "Asset importance", ioc: "Threat-intel match" };
  const FEATURE_LABELS = {
    failed_logins: "Failed logins", distinct_ports: "Distinct ports", connection_count: "Connections",
    bytes_out_mb: "Outbound MB", duration_s: "Duration", privilege_change: "Privilege change",
    suspicious_process: "Suspicious process", off_hours: "Off-hours", distinct_dest_hosts: "Distinct hosts",
  };

  const state = {
    user: loadUser(),
    view: "overview",
    stats: null,
    incidents: [],
    events: [],
    audit: [],
    model: null,
    online: null,
    refreshTimer: null,
    liveTimer: null,
    openIncidentId: null,
  };

  // ---- Helpers ------------------------------------------------------------
  // The session (username, role, token) lives in sessionStorage: it is
  // forgotten when the browser tab is closed.
  function loadUser() {
    try { return JSON.parse(sessionStorage.getItem("sentinel_session")); } catch { return null; }
  }

  // Escape text before putting it into HTML (prevents HTML injection).
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  // Every request carries the session token. A 401 means the session ended.
  async function apiResponse(path, options = {}) {
    const headers = { "Content-Type": "application/json" };
    if (state.user && state.user.token) headers.Authorization = `Bearer ${state.user.token}`;
    const res = await fetch(API + path, { ...options, headers });
    if (res.status === 401 && path !== "/auth/login" && state.user) {
      signOut("Your session has ended. Please sign in again.", false);
    }
    return res;
  }

  async function api(path, options = {}) {
    const res = await apiResponse(path, options);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) {
      const detail = body.detail;
      throw new Error(typeof detail === "string" ? detail
        : Array.isArray(detail) ? detail.map((d) => d.msg).join("; ") : `HTTP ${res.status}`);
    }
    return body;
  }

  let toastTimer = null;
  function toast(message, kind = "") {
    const el = $("#toast");
    el.textContent = message;
    el.className = `toast show ${kind}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 3500);
  }

  function fmtTime(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString("en-GB", { hour12: false });
  }
  const pct = (x, digits = 1) => (x == null ? "-" : `${(x * 100).toFixed(digits)}%`);
  const label = (s) => String(s ?? "").replace(/_/g, " ");
  const badge = (text, cls) => `<span class="badge ${cls || "st-muted"}">${esc(label(text))}</span>`;
  const riskBadge = (level) => (level ? badge(level, `sev-${level.toLowerCase()}`) : "-");
  const statusBadge = (s) => badge(s, STATUS_CLASS[s]);
  const responseBadge = (s) => badge(s, RESPONSE_CLASS[s]);
  const portLabel = (p) => (p == null ? "-" : PORT_NAMES[p] ? `${p} · ${PORT_NAMES[p]}` : String(p));
  const isAdmin = () => state.user && state.user.role === "SOC Admin";
  const setText = (sel, value) => { $(sel).textContent = value; };

  // ---- Theme (from the team prototype) -------------------------------------
  function applyTheme(theme) {
    const t = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    localStorage.setItem("sentinel_theme", t);
    $$(".theme-toggle-btn").forEach((b) => { b.textContent = t === "dark" ? "☀" : "☾"; });
  }

  // ---- Sign-in ---------------------------------------------------------------
  let selectedRole = "SOC Admin";

  function applyUser() {
    const { name, role } = state.user;
    setText("#top-username", name);
    setText("#top-role", role);
    setText("#top-avatar", name.slice(0, 2).toUpperCase());
    document.body.classList.toggle("is-admin", role === "SOC Admin");
  }

  function showLoginError(message) {
    $("#login-feedback").textContent = message;
    $("#login-feedback").classList.add("show");
  }

  async function signIn(username, password, role) {
    const button = $("#login-submit");
    button.disabled = true;
    try {
      const r = await api("/auth/login", {
        method: "POST", body: JSON.stringify({ username, password, role }) });
      state.user = { name: r.username, role: r.role, token: r.token };
      sessionStorage.setItem("sentinel_session", JSON.stringify(state.user));
      $("#login-feedback").classList.remove("show");
      $("#login-password").value = "";
      enterApp();
      toast(`Signed in as ${r.username} (${r.role})`, "ok");
    } catch (err) {
      showLoginError(err.message);   // e.g. "Invalid username or password"
    } finally {
      button.disabled = false;
    }
  }

  function enterApp() {
    applyUser();
    $("#login-overlay").classList.add("hidden");
    startRefreshing();
    loadModelReport();
  }

  function signOut(message = "", notifyServer = true) {
    if (notifyServer && state.user) api("/auth/logout", { method: "POST" }).catch(() => {});
    stopLive();
    clearInterval(state.refreshTimer);
    sessionStorage.removeItem("sentinel_session");
    state.user = null;
    state.online = null;
    closeModal();
    $("#login-password").value = "";
    $("#login-overlay").classList.remove("hidden");
    if (message) showLoginError(message);
  }

  // ---- Navigation ------------------------------------------------------------
  function switchView(view) {
    state.view = view;
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${view}`));
    $$(".nav-btn[data-view]").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
    setText("#crumb-label", VIEW_TITLES[view] || "");
    $("#sidebar").classList.remove("open");
    $("#drawer-backdrop").classList.remove("show");
    if (view === "model" && !state.model) loadModelReport();
  }

  // ---- Data refresh ------------------------------------------------------------
  async function refresh() {
    try {
      const attacksOnly = $("#events-attacks-only").checked;
      const [stats, incidents, events, audit] = await Promise.all([
        api("/stats"),
        api("/incidents?limit=300"),
        api(`/events?limit=100&attacks_only=${attacksOnly}`),
        api("/audit?limit=300"),
      ]);
      Object.assign(state, { stats, incidents, events, audit });
      setOnline(true);
      renderAll();
    } catch (err) {
      if (state.user) setOnline(false);   // not "offline" if we were just signed out
    }
  }

  function startRefreshing() {
    clearInterval(state.refreshTimer);
    refresh();
    state.refreshTimer = setInterval(refresh, REFRESH_MS);
  }

  function setOnline(online) {
    if (state.online === online) return;
    state.online = online;
    const pill = $("#conn-pill");
    pill.textContent = online ? "● API online" : "● API offline";
    pill.className = `conn-pill ${online ? "online" : "offline"}`;
    if (!online) {
      renderHealth();
      toast("Cannot reach the backend API. Is the server running?", "error");
    }
  }

  async function loadModelReport() {
    try {
      state.model = await api("/model/report");
      renderModel();
      renderHealth();
    } catch (err) {
      setText("#model-meta", `Model report not available: ${err.message}`);
    }
  }

  // ---- Rendering: overview -------------------------------------------------------
  function renderAll() {
    renderStats();
    renderTimeline();
    renderRiskAndTypes();
    renderPorts();
    renderHealth();
    renderRecentIncidents();
    renderEvents();
    renderIncidents();
    renderAudit();
  }

  function renderStats() {
    const t = state.stats.totals;
    setText("#stat-events", t.events.toLocaleString());
    setText("#stat-attacks", t.attacks.toLocaleString());
    setText("#stat-attacks-sub", t.events ? `${((t.attacks / t.events) * 100).toFixed(1)}% of all events` : "No events yet");
    setText("#stat-open", t.open_incidents);
    setText("#stat-open-sub", `${t.critical_open} critical · ${t.incidents} incidents in total`);
    setText("#stat-pending", t.pending_approvals);
    setText("#nav-pending", t.pending_approvals || "");

    const count = (s) => state.incidents.filter((i) => i.status === s).length;
    setText("#inc-open", count("OPEN"));
    setText("#inc-investigating", count("INVESTIGATING"));
    setText("#inc-closed", count("RESOLVED") + count("FALSE_POSITIVE"));
    setText("#inc-closed-sub", `${count("RESOLVED")} resolved · ${count("FALSE_POSITIVE")} false positive`);
  }

  function renderTimeline() {
    const points = state.stats.timeline;
    const bars = $("#chart-bars");
    if (!points.length) {
      bars.innerHTML = `<div class="chart-empty">No events yet. Use the attack simulator above.</div>`;
      $("#chart-x-axis").innerHTML = "";
      $("#chart-y-axis").innerHTML = "";
      return;
    }
    const max = Math.max(...points.map((p) => p.events), 1);
    const top = Math.max(4, Math.ceil(max / 4) * 4);   // round up so labels are whole numbers
    $("#chart-y-axis").innerHTML = [1, 0.75, 0.5, 0.25, 0]
      .map((f) => `<div class="chart-y-line"><small>${top * f}</small></div>`).join("");
    bars.innerHTML = points.map((p) => `
      <div class="bar-pair" title="${esc(p.minute.slice(11))} UTC: ${p.events} events, ${p.attacks} attacks">
        <span class="bar-col bar-events" style="height:${(p.events / top) * 100}%"></span>
        <span class="bar-col bar-attacks" style="height:${(p.attacks / top) * 100}%"></span>
      </div>`).join("");
    const step = Math.max(1, Math.ceil(points.length / 6));
    $("#chart-x-axis").innerHTML = points.filter((_, i) => i % step === 0)
      .map((p) => `<span>${esc(p.minute.slice(11, 16))}</span>`).join("");
  }

  function hbars(container, entries, colorFn, emptyText) {
    if (!entries.length) {
      container.innerHTML = `<div class="muted-note">${esc(emptyText)}</div>`;
      return;
    }
    // Largest value = full-width bar. "|| 1" only avoids dividing by zero.
    const max = Math.max(...entries.map((e) => e[1])) || 1;
    container.innerHTML = entries.map(([name, value, shown]) => `
      <div class="sev-item">
        <span title="${esc(name)}">${esc(name)}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${value ? Math.max(4, (value / max) * 100) : 0}%;background:${colorFn(name)}"></div></div>
        <strong>${esc(shown ?? value)}</strong>
      </div>`).join("");
  }

  function renderRiskAndTypes() {
    const byRisk = state.stats.incidents_by_risk;
    hbars($("#risk-bars"), RISK_LEVELS.map((l) => [l, byRisk[l] || 0]), (l) => RISK_COLORS[l], "");
    hbars($("#type-bars"), Object.entries(state.stats.incidents_by_attack), () => "var(--blue)",
      "No incidents yet.");
  }

  function renderPorts() {
    const entries = Object.entries(state.stats.attacks_by_port || {});
    const box = $("#ports-list");
    if (!entries.length) {
      box.innerHTML = `<div class="muted-note">No attacks detected yet.</div>`;
      return;
    }
    const max = Math.max(...entries.map((e) => e[1]));
    box.innerHTML = entries.map(([port, n]) => `
      <div class="port-row">
        <span class="port-name">${esc(portLabel(port))}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${Math.max(8, (n / max) * 100)}%;background:var(--cyan)"></div></div>
        <span class="port-count">${n} ${n === 1 ? "attack" : "attacks"}</span>
      </div>`).join("");
  }

  function renderHealth() {
    const online = state.online === true;
    const sources = state.stats ? Object.entries(state.stats.events_by_source) : [];
    const rows = [
      ["Backend API (FastAPI)", online, online ? "Online" : "Unreachable"],
      ["AI models (RF + Isolation Forest)", online && !!state.model,
        state.model ? `Loaded · trained ${fmtTime(state.model.trained_at)}` : "Not loaded"],
      ["Event database (SQLite)", online && !!state.stats,
        state.stats ? `${state.stats.totals.events} events stored` : "-"],
      ["Data sources (simulated)", online && sources.length > 0,
        sources.length ? sources.map(([s, n]) => `${s} ${n}`).join(" · ") : "No events yet"],
      ["Response playbooks", online, online ? "4 available · simulated" : "-"],
    ];
    $("#health-rows").innerHTML = rows.map(([name, ok, value]) => `
      <div class="health-row ${ok ? "ok" : "bad"}">
        <span><i class="health-dot"></i>${esc(name)}</span>
        <span class="health-val">${esc(value)}</span>
      </div>`).join("");
  }

  function incidentRow(i, compact) {
    if (compact) {
      return `<tr class="clickable" data-incident="${esc(i.incident_id)}">
        <td class="mono-ip">${esc(i.incident_id)}</td>
        <td><strong>${esc(i.attack_type)}</strong></td>
        <td class="mono-ip">${esc(i.source_ip)}</td>
        <td>${riskBadge(i.risk_level)} ${esc(i.risk_score)}</td>
        <td>${responseBadge(i.response_status)}</td>
        <td>${esc(fmtTime(i.updated_at))}</td>
      </tr>`;
    }
    return `<tr class="clickable" data-incident="${esc(i.incident_id)}">
      <td class="mono-ip">${esc(i.incident_id)}</td>
      <td><strong>${esc(i.attack_type)}</strong></td>
      <td class="mono-ip">${esc(i.source_ip)}</td>
      <td>${esc((i.assessment && i.assessment.asset && i.assessment.asset.name) || i.destination_ip)}</td>
      <td>${riskBadge(i.risk_level)} ${esc(i.risk_score)}</td>
      <td>${esc(i.mitre_technique || "-")}</td>
      <td>${esc(i.event_count)}</td>
      <td>${responseBadge(i.response_status)}</td>
      <td>${statusBadge(i.status)}</td>
      <td>${esc(i.owner || "-")}</td>
      <td>${esc(fmtTime(i.updated_at))}</td>
    </tr>`;
  }

  function renderRecentIncidents() {
    const rows = state.incidents.slice(0, 7);
    $("#recent-incidents-tbody").innerHTML = rows.length
      ? rows.map((i) => incidentRow(i, true)).join("")
      : `<tr><td colspan="6" class="empty-cell">No incidents yet. Click an attack in the simulator above.</td></tr>`;
  }

  // ---- Rendering: other pages ------------------------------------------------------
  function renderEvents() {
    const q = $("#events-search").value.trim().toLowerCase();
    const rows = state.events.filter((e) => !q ||
      `${e.event_id} ${e.source_ip} ${e.destination_ip} ${e.event_type} ${e.attack_type} ${e.source}`
        .toLowerCase().includes(q));
    $("#events-tbody").innerHTML = rows.length ? rows.map((e) => `
      <tr class="${e.is_attack ? "attack-row" : ""}">
        <td>${esc(fmtTime(e.received_at))}</td>
        <td class="mono">${esc(e.event_id)}</td>
        <td>${esc(e.source)}</td>
        <td>${esc(label(e.event_type))}</td>
        <td><span class="mono-ip">${esc(e.source_ip)}</span> → <span class="mono-ip">${esc(e.destination_ip)}</span></td>
        <td><span class="port-badge">${esc(portLabel(e.destination_port))}</span></td>
        <td>${e.is_attack ? badge(e.attack_type, "sev-high") : badge("Normal", "st-muted")}</td>
        <td>${esc(pct(e.confidence, 0))}</td>
        <td>${esc(e.model)}</td>
        <td>${e.incident_id ? `<button type="button" class="link-btn" data-incident="${esc(e.incident_id)}">${esc(e.incident_id)}</button>` : "-"}</td>
      </tr>`).join("")
      : `<tr><td colspan="10" class="empty-cell">No events match. Send some traffic with the simulator.</td></tr>`;
  }

  function filteredIncidents() {
    const q = $("#incidents-search").value.trim().toLowerCase();
    const status = $("#incidents-status").value;
    return state.incidents.filter((i) =>
      (status === "all" || i.status === status) &&
      (!q || `${i.incident_id} ${i.source_ip} ${i.destination_ip} ${i.attack_type} ${i.mitre_technique}`
        .toLowerCase().includes(q)));
  }

  function renderIncidents() {
    const rows = filteredIncidents();
    $("#incidents-tbody").innerHTML = rows.length
      ? rows.map((i) => incidentRow(i, false)).join("")
      : `<tr><td colspan="11" class="empty-cell">No incidents match the current filters.</td></tr>`;
  }

  function renderAudit() {
    $("#audit-tbody").innerHTML = state.audit.length ? state.audit.map((a) => `
      <tr>
        <td class="mono">${esc(fmtTime(a.timestamp))}</td>
        <td><strong>${esc(a.actor)}</strong></td>
        <td>${esc(label(a.action))}</td>
        <td>${a.incident_id ? `<button type="button" class="link-btn" data-incident="${esc(a.incident_id)}">${esc(a.incident_id)}</button>` : "-"}</td>
        <td class="wrap">${esc(a.details)}</td>
      </tr>`).join("")
      : `<tr><td colspan="5" class="empty-cell">No actions recorded yet.</td></tr>`;
  }

  function renderModel() {
    const m = state.model;
    setText("#model-meta", `Trained ${new Date(m.trained_at).toLocaleString("en-GB")} on ${m.dataset_size.toLocaleString()} ` +
      `${m.data.toLowerCase().startsWith("simulated") ? "simulated" : ""} events · ` +
      `${m.train_size.toLocaleString()} for training, ${m.test_size.toLocaleString()} held out for testing.`);
    setText("#m-accuracy", pct(m.accuracy));
    setText("#m-recall", pct(m.attack_recall));
    setText("#m-fpr", pct(m.false_positive_rate));
    setText("#m-anomaly", pct(m.anomaly_evaluation.attacks_flagged_rate));
    setText("#m-anomaly-sub", `Attacks flagged by Isolation Forest · ${pct(m.anomaly_evaluation.normal_false_alarm_rate)} false alarms`);
    $("#model-class-tbody").innerHTML = Object.entries(m.per_class).map(([cls, v]) => `
      <tr>
        <td><strong>${esc(label(cls))}</strong></td>
        <td>${esc(v.precision.toFixed(2))}</td>
        <td>${esc(v.recall.toFixed(2))}</td>
        <td>${esc(v["f1-score"].toFixed(2))}</td>
        <td>${esc(v.support)}</td>
      </tr>`).join("");
    hbars($("#importance-bars"),
      Object.entries(m.feature_importance).map(([f, v]) => [FEATURE_LABELS[f] || f, v, v.toFixed(2)]),
      () => "var(--cyan)", "");
    loadConfusionMatrix();
  }

  // An <img src> cannot send the session token, so fetch the image ourselves.
  async function loadConfusionMatrix() {
    try {
      const res = await apiResponse("/model/confusion-matrix");
      if (!res.ok) return;
      const img = $("#cm-img");
      if (img.src.startsWith("blob:")) URL.revokeObjectURL(img.src);
      img.src = URL.createObjectURL(await res.blob());
    } catch { /* image stays empty; the rest of the report still shows */ }
  }

  // ---- Incident investigation modal ------------------------------------------------
  async function openIncident(id) {
    try {
      const incident = await api(`/incidents/${encodeURIComponent(id)}`);
      state.openIncidentId = id;
      renderIncidentModal(incident);
      $("#incident-modal").classList.add("show");
    } catch (err) {
      toast(`Could not load ${id}: ${err.message}`, "error");
    }
  }

  function closeModal() {
    $("#incident-modal").classList.remove("show");
    state.openIncidentId = null;
  }

  function renderIncidentModal(inc) {
    const a = inc.assessment || {};
    const latest = (inc.events || [])[0] || {};
    const mitre = a.mitre;
    setText("#modal-title", `${inc.attack_type} · ${inc.incident_id}`);
    setText("#modal-meta", `Opened ${fmtTime(inc.created_at)} · last activity ${fmtTime(inc.updated_at)} · owner: ${inc.owner || "unassigned"}`);

    const details = [
      ["Risk", `${riskBadge(inc.risk_level)} ${esc(inc.risk_score)}/100`],
      ["Status", statusBadge(inc.status)],
      ["Response", responseBadge(inc.response_status)],
      ["Source IP", `<span class="mono-ip">${esc(inc.source_ip)}</span>`],
      ["Target", `<span class="mono-ip">${esc(inc.destination_ip)}</span><br>${esc(a.asset ? a.asset.name : "")}`],
      ["Host / user", `${esc(inc.host || "-")} / ${esc(inc.user || "-")}`],
      ["MITRE ATT&CK", mitre
        ? `<a href="${esc(mitre.url)}" target="_blank" rel="noopener">${esc(mitre.technique_id)} · ${esc(mitre.technique)}</a><br><small>${esc(mitre.tactic)}</small>`
        : "Not mapped (unknown behaviour)"],
      ["AI prediction", latest.confidence != null ? `${esc(pct(latest.confidence, 0))} confidence · ${esc(latest.model)}` : "-"],
      ["Correlated events", `${esc(inc.event_count)} event(s)`],
    ];

    const breakdown = Object.entries(a.risk_breakdown || {}).map(([k, v]) => `
      <div class="risk-row">
        <span>${esc(RISK_PARTS[k] || k)}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${Math.min(100, v.value)}%;background:var(--blue)"></div></div>
        <span class="calc">${esc(v.value)} × ${esc(v.weight)} = ${esc((v.value * v.weight).toFixed(1))}</span>
      </div>`).join("");

    const iocs = (a.ioc_matches || []).map((m) => `
      <li><span class="mono-ip">${esc(m.indicator)}</span> · ${esc(m.threat)} (confidence ${esc(m.confidence)})<br>
      <small>Source: ${esc(m.source)} · looked up ${esc(fmtTime(m.lookup_time))}</small></li>`).join("");

    $("#modal-body").innerHTML = `
      <div class="detail-grid">${details.map(([k, v]) => `<div class="detail-box"><small>${esc(k)}</small><strong>${v}</strong></div>`).join("")}</div>

      <div class="modal-section">
        <div class="modal-section-title"><span>Why was this flagged?</span><span class="tag">Feature values compared with normal traffic</span></div>
        <ul class="reason-list">${(a.explanation || []).map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
      </div>

      <div class="modal-section">
        <div class="modal-section-title"><span>Risk score breakdown</span><span class="tag">score = Σ value × weight</span></div>
        ${breakdown}
        <div class="risk-total">Total: ${esc(inc.risk_score)} / 100 → ${riskBadge(inc.risk_level)}</div>
      </div>

      ${iocs ? `<div class="modal-section"><div class="modal-section-title"><span>Threat intelligence matches</span></div><ul class="reason-list">${iocs}</ul></div>` : ""}

      <div class="modal-section">
        <div class="modal-section-title"><span>Recommended investigation</span></div>
        <p class="playbook-desc">${esc(a.recommended_action || "")}</p>
        <ol class="steps-list">${(a.investigation_steps || []).map((s) => `<li>${esc(s)}</li>`).join("")}</ol>
      </div>

      ${renderPlaybookSection(inc)}

      <div class="modal-section">
        <div class="modal-section-title"><span>Analyst actions</span><span class="tag">Signed in as ${esc(state.user.name)} (${esc(state.user.role)})</span></div>
        <label class="field-label" for="modal-comment">Comment (saved in the audit trail)</label>
        <textarea class="note-area" id="modal-comment" maxlength="300" placeholder="Why are you approving, rejecting or changing the status?"></textarea>
        <div class="playbook-controls">
          <select class="select-ctrl" id="modal-status" aria-label="New status">
            ${Object.keys(STATUS_CLASS).map((s) => `<option value="${s}" ${s === inc.status ? "selected" : ""}>${esc(label(s))}</option>`).join("")}
          </select>
          <button type="button" class="btn" data-action="status">Update status</button>
        </div>
      </div>

      <div class="modal-section">
        <div class="modal-section-title"><span>Incident history</span></div>
        <ul class="audit-mini">${(inc.audit || []).map((h) => `
          <li><span class="when">${esc(fmtTime(h.timestamp))}</span><strong>${esc(h.actor)}</strong> · ${esc(label(h.action))} - ${esc(h.details)}</li>`).join("")
          || "<li>No history.</li>"}</ul>
      </div>`;
  }

  function renderPlaybookSection(inc) {
    if (!inc.playbook) {
      return `<div class="modal-section"><div class="modal-section-title"><span>Response</span></div>
        <p class="playbook-desc">No automatic playbook: the behaviour does not match a known attack, so an analyst must investigate manually.</p></div>`;
    }
    const info = inc.playbook_info || {};
    const target = inc[info.target_field] || "-";
    let body;
    if (inc.response_status === "PENDING") {
      body = `
        <div class="playbook-controls">
          <button type="button" class="btn btn-admin" data-action="approve" ${isAdmin() ? "" : "disabled"}>⚡ Approve &amp; execute</button>
          <button type="button" class="btn" data-action="reject">Reject recommendation</button>
        </div>
        ${isAdmin() ? "" : `<p class="panel-sub" style="margin-top:8px">Only a SOC Admin can approve and execute playbooks.</p>`}`;
    } else {
      const r = inc.response_result;
      body = `<p class="playbook-desc">Status: ${responseBadge(inc.response_status)}</p>
        ${r ? `<div class="playbook-result">${esc(r.message)}</div>` : ""}`;
    }
    return `
      <div class="modal-section playbook-box">
        <div class="modal-section-title"><span>Response playbook: ${esc(info.name || inc.playbook)}</span><span class="tag">Simulated action · human approval required</span></div>
        <p class="playbook-desc">${esc(info.description || "")} Target: <span class="mono-ip">${esc(target)}</span></p>
        ${body}
      </div>`;
  }

  async function modalAction(action, button) {
    const id = state.openIncidentId;
    const comment = $("#modal-comment").value.trim() || null;
    button.disabled = true;
    try {
      if (action === "status") {
        const status = $("#modal-status").value;
        await api(`/incidents/${encodeURIComponent(id)}/status`, {
          method: "PATCH", body: JSON.stringify({ status, comment }) });
        toast(`Status changed to ${label(status)}`, "ok");
      } else {
        const r = await api(`/incidents/${encodeURIComponent(id)}/response`, {
          method: "POST",
          body: JSON.stringify({ decision: action, comment }),
        });
        if (action === "reject") toast("Recommendation rejected and logged", "ok");
        else if (r.result.success) toast(r.result.message, "ok");
        else toast(`Playbook failed: ${r.result.message}`, "error");
      }
      await openIncident(id);
      refresh();
    } catch (err) {
      toast(err.message, "error");
      button.disabled = false;
    }
  }

  // ---- Simulator controls -------------------------------------------------------------
  async function simulate(scenario, count, quiet = false) {
    try {
      const r = await api("/simulate", { method: "POST", body: JSON.stringify({ scenario, count }) });
      if (!quiet) {
        const newInc = r.new_incidents.length ? ` · ${r.new_incidents.length} new incident(s)` : "";
        const last = r.results[r.results.length - 1];
        toast(`${r.processed} × ${SCENARIO_LABELS[scenario] || scenario} sent → ${r.attacks_detected} detected as attack` +
          `${newInc}${last && last.attack_type !== "Normal" ? ` (last: ${last.attack_type}, ${last.risk_level})` : ""}`,
          r.attacks_detected ? "error" : "ok");
      }
      refresh();
    } catch (err) {
      if (!quiet) toast(err.message, "error");
    }
  }

  function startLive() {
    stopLive();
    state.liveTimer = setInterval(() => simulate("mixed", 3, true), LIVE_MS);
    toast("Live traffic started: mostly normal events with occasional attacks", "ok");
  }

  function stopLive() {
    clearInterval(state.liveTimer);
    state.liveTimer = null;
    $("#live-toggle").checked = false;
  }

  async function resetDemo() {
    if (!confirm("Delete all events, incidents and audit entries?")) return;
    try {
      await api("/admin/reset", { method: "POST" });
      toast("Database reset", "ok");
      refresh();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function exportCsv() {
    const headers = ["Incident", "Attack", "Source IP", "Destination IP", "Risk score", "Risk level",
      "MITRE", "Events", "Response", "Status", "Owner", "Created", "Last seen"];
    const rows = filteredIncidents().map((i) => [i.incident_id, i.attack_type, i.source_ip, i.destination_ip,
      i.risk_score, i.risk_level, i.mitre_technique || "", i.event_count, i.response_status, i.status,
      i.owner || "", i.created_at, i.updated_at]);
    const csv = [headers, ...rows].map((r) => r.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(",")).join("\r\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8;" }));
    const link = Object.assign(document.createElement("a"), { href: url, download: "sentinel-incidents.csv" });
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    toast(`Exported ${rows.length} incidents`, "ok");
  }

  // ---- Event wiring ---------------------------------------------------------------------
  $("#role-grid").addEventListener("click", (e) => {
    const btn = e.target.closest(".role-option");
    if (!btn) return;
    selectedRole = btn.dataset.role;
    $$(".role-option").forEach((b) => b.classList.toggle("active", b === btn));
  });

  $("#login-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const username = $("#login-username").value.trim();
    const password = $("#login-password").value;
    if (!username || !password) return showLoginError("Please enter both a username and a password.");
    signIn(username, password, selectedRole);
  });

  $("#toggle-pw-btn").addEventListener("click", () => {
    const input = $("#login-password");
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    $("#toggle-pw-btn").textContent = show ? "Hide" : "Show";
  });

  $("#logout-btn").addEventListener("click", () => signOut());
  $$(".theme-toggle-btn").forEach((b) => b.addEventListener("click", () =>
    applyTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark")));

  $("#mobile-burger-btn").addEventListener("click", () => {
    $("#sidebar").classList.toggle("open");
    $("#drawer-backdrop").classList.toggle("show");
  });
  $("#drawer-backdrop").addEventListener("click", () => {
    $("#sidebar").classList.remove("open");
    $("#drawer-backdrop").classList.remove("show");
  });

  // One click handler for navigation, simulator buttons and incident links.
  document.addEventListener("click", (e) => {
    const nav = e.target.closest("[data-view]");
    if (nav) return switchView(nav.dataset.view);
    const goto = e.target.closest("[data-goto-view]");
    if (goto) return switchView(goto.dataset.gotoView);
    const sim = e.target.closest("[data-scenario]");
    if (sim) return simulate(sim.dataset.scenario, Number($("#sim-count").value));
    const action = e.target.closest("#incident-modal [data-action]");
    if (action) return modalAction(action.dataset.action, action);
    const inc = e.target.closest("[data-incident]");
    if (inc) return openIncident(inc.dataset.incident);
  });

  $("#close-modal-btn").addEventListener("click", closeModal);
  $("#incident-modal").addEventListener("click", (e) => { if (e.target.id === "incident-modal") closeModal(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });

  $("#live-toggle").addEventListener("change", (e) => (e.target.checked ? startLive() : stopLive()));
  $("#reset-btn").addEventListener("click", resetDemo);
  $("#export-csv-btn").addEventListener("click", exportCsv);
  $("#events-search").addEventListener("input", renderEvents);
  $("#events-attacks-only").addEventListener("change", refresh);
  $("#incidents-search").addEventListener("input", renderIncidents);
  $("#incidents-status").addEventListener("change", renderIncidents);

  // ---- Start ------------------------------------------------------------------------------
  applyTheme(localStorage.getItem("sentinel_theme") || "dark");
  // Still signed in from earlier in this tab? Check the token is still valid.
  if (state.user) {
    api("/auth/me").then(enterApp).catch(() => signOut("", false));
  }
})();
