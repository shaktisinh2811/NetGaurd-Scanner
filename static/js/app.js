/* NetGuard Port Scanner Dashboard Client */

const state = {
  currentView: "dashboard",
  activeScanId: null,
  pollTimer: null,
  alertTimer: null,
  lastAlertId: 0,
  currentResults: null,
  resultsTab: "Open",
  historyCache: [],
  settings: null,
  authEnabled: false,
  hasUsers: false,
  currentUser: null,
  hasAdmin: false,
  isSuperAdmin: false,
  adminUsername: null,
  authenticated: true,
  userLockTimer: null,
  adminLockTimer: null,
  adminCache: null,
  adminRefreshTimer: null,
};

const VIEW_META = {
  dashboard: ["Security Dashboard", "Overview of port scanning activity, trends, and exposed services"],
  scanner: ["Port Scanner", "Run authorized TCP/UDP scans with smart banner probes and speed control"],
  results: ["Scan Results", "Visual port analytics, service detection, insights, notes, and exports"],
  history: ["History & Compare", "Browse saved scans, re-scan targets, and compare port changes over time"],
  monitor: ["Discovery & Monitor", "Discover active hosts on your subnet and manage recurring scan schedules"],
  settings: ["Settings & Audit Logs", "Configure scanner limits, passcode lock, safety policy, and logs"],
  admin: ["Super Admin Panel", "Owner-only visibility into tool visitors, logins, and registered user accounts"],
};

async function api(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(url, {
    cache: "no-store",
    ...options,
    headers,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !url.startsWith("/api/auth/")) {
    showLockScreen();
  }
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    err.lockedSeconds = Number(data.locked_seconds || 0);
    throw err;
  }
  return data;
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function statusBadge(status) {
  const s = String(status || "Unknown");
  const clsMap = {
    Open: "badge-open",
    Closed: "badge-closed",
    Filtered: "badge-filtered",
    completed: "badge-open",
    running: "badge-cyan",
    stopped: "badge-amber",
    failed: "badge-closed",
  };
  return `<span class="badge ${clsMap[s] || "badge-muted"}">${escapeHtml(s)}</span>`;
}

function showToast(message, type = "info") {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function playAlertChime() {
  if (state.settings && state.settings.sound_alerts === false) return;
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return;
    const ctx = new Ctx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sine";
    osc.frequency.setValueAtTime(660, ctx.currentTime);
    osc.frequency.exponentialRampToValueAtTime(880, ctx.currentTime + 0.14);
    gain.gain.setValueAtTime(0.08, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.28);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.3);
  } catch (_) {}
}

function notifyDesktop(title, body) {
  if ("Notification" in window && Notification.permission === "granted") {
    try {
      new Notification(title, { body });
    } catch (_) {}
  }
}

const EYE_OPEN_SVG = `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle></svg>`;
const EYE_OFF_SVG = `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"></path><line x1="1" y1="1" x2="23" y2="23"></line></svg>`;
const REMEMBER_KEY = "netguard_remember_email";

function evaluatePasswordStrength(pw) {
  const val = String(pw || "");
  if (!val) return { pct: 0, label: "", cls: "" };
  let score = 0;
  if (val.length >= 6) score += 1;
  if (val.length >= 10) score += 1;
  if (/[a-z]/.test(val) && /[A-Z]/.test(val)) score += 1;
  if (/\d/.test(val)) score += 0.5;
  if (/[^A-Za-z0-9]/.test(val)) score += 0.5;
  if (score <= 1.5) return { pct: 28, label: "Weak", cls: "pw-weak" };
  if (score <= 2.5) return { pct: 56, label: "Fair", cls: "pw-fair" };
  if (score <= 3.5) return { pct: 80, label: "Good", cls: "pw-good" };
  return { pct: 100, label: "Strong", cls: "pw-strong" };
}

function bindStrengthMeter(inputId, wrapId, barId, labelId) {
  const input = document.getElementById(inputId);
  const wrap = document.getElementById(wrapId);
  const bar = document.getElementById(barId);
  const label = document.getElementById(labelId);
  if (!input || !wrap || !bar || !label) return;
  const update = () => {
    const val = input.value;
    if (!val) {
      wrap.classList.add("hidden");
      return;
    }
    const info = evaluatePasswordStrength(val);
    wrap.classList.remove("hidden");
    bar.style.width = `${info.pct}%`;
    bar.className = `pw-strength-bar ${info.cls}`;
    label.textContent = info.label;
    label.className = `pw-strength-label ${info.cls}`;
  };
  input.addEventListener("input", update);
}

function updateCapsLockState(isOn) {
  ["auth-caps-warning", "admin-caps-warning"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.classList.toggle("hidden", !isOn);
  });
}

function initPasswordToggleButtons() {
  document.querySelectorAll('input[type="password"]').forEach((input) => {
    if (input.parentElement?.classList.contains("pw-wrap")) return;
    const wrap = document.createElement("div");
    wrap.className = "pw-wrap";
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "pw-toggle-btn";
    btn.setAttribute("aria-label", "Show password");
    btn.innerHTML = EYE_OPEN_SVG;
    btn.addEventListener("click", () => {
      const showing = input.type === "text";
      input.type = showing ? "password" : "text";
      btn.innerHTML = showing ? EYE_OPEN_SVG : EYE_OFF_SVG;
      btn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
    });
    wrap.appendChild(btn);

    const checkCaps = (e) => {
      if (typeof e.getModifierState === "function") {
        updateCapsLockState(e.getModifierState("CapsLock"));
      }
    };
    input.addEventListener("keydown", checkCaps);
    input.addEventListener("keyup", checkCaps);
    input.addEventListener("blur", () => updateCapsLockState(false));
  });
}

function startLockoutCountdown(bannerId, submitBtnId, seconds, timerKey) {
  const banner = document.getElementById(bannerId);
  const btn = document.getElementById(submitBtnId);
  if (state[timerKey]) {
    clearInterval(state[timerKey]);
    state[timerKey] = null;
  }
  let remaining = Math.max(1, Number(seconds || 60));
  const render = () => {
    if (banner) {
      banner.textContent = `Too many wrong attempts — login locked for ${remaining}s.`;
      banner.classList.remove("hidden");
    }
    if (btn) btn.disabled = true;
  };
  render();
  state[timerKey] = setInterval(() => {
    remaining -= 1;
    if (remaining <= 0) {
      clearInterval(state[timerKey]);
      state[timerKey] = null;
      if (banner) banner.classList.add("hidden");
      if (btn) btn.disabled = false;
      return;
    }
    render();
  }, 1000);
}

function loadRememberedEmail() {
  try {
    const raw = localStorage.getItem(REMEMBER_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch (_) {
    return null;
  }
}

function saveRememberedEmail(email, remember) {
  try {
    if (remember && email) {
      localStorage.setItem(REMEMBER_KEY, JSON.stringify({ email, remember: true }));
    } else {
      localStorage.removeItem(REMEMBER_KEY);
    }
  } catch (_) {}
}

function syncAdminEntryVisibility() {
  const wrap = document.getElementById("open-admin-auth-wrap");
  if (!wrap) return;
  wrap.classList.toggle("hidden", Boolean(state.hasAdmin || state.isSuperAdmin));
}

function showAuthScreen(mode = "login", prefillEmail = "") {
  document.getElementById("main-app-shell").classList.add("hidden");
  document.getElementById("welcome-screen").classList.add("hidden");
  document.getElementById("lock-screen").classList.add("hidden");
  document.getElementById("admin-auth-screen").classList.add("hidden");
  document.getElementById("auth-screen").classList.remove("hidden");
  syncAdminEntryVisibility();

  const loginForm = document.getElementById("login-form");
  const regForm = document.getElementById("register-form");
  const forgotForm = document.getElementById("forgot-form");
  const badge = document.getElementById("auth-badge");
  const title = document.getElementById("auth-title");
  const sub = document.getElementById("auth-subtitle");

  loginForm.classList.add("hidden");
  regForm.classList.add("hidden");
  forgotForm.classList.add("hidden");

  if (mode === "register") {
    regForm.classList.remove("hidden");
    badge.textContent = state.hasUsers ? "New Account" : "First-Time Setup";
    title.textContent = "Create Your Account";
    sub.textContent = "Enter your details, password, and a recovery security question to get started.";
  } else if (mode === "forgot") {
    forgotForm.classList.remove("hidden");
    document.getElementById("forgot-step-reset").classList.add("hidden");
    badge.textContent = "Password Recovery";
    title.textContent = "Reset Your Password";
    sub.textContent = "Verify your email and answer your security question to set a new password.";
    if (prefillEmail) {
      document.getElementById("forgot-email").value = prefillEmail;
    }
  } else {
    loginForm.classList.remove("hidden");
    badge.textContent = "Account Sign In";
    title.textContent = "Sign In to NetGuard";
    sub.textContent = "Enter your email and password to access the port scanner.";
    const saved = loadRememberedEmail();
    const rememberChk = document.getElementById("login-remember");
    if (prefillEmail) {
      document.getElementById("login-email").value = prefillEmail;
    } else if (saved?.email) {
      document.getElementById("login-email").value = saved.email;
      if (rememberChk) rememberChk.checked = Boolean(saved.remember);
    }
  }
}

function showAdminAuthScreen() {
  document.getElementById("main-app-shell").classList.add("hidden");
  document.getElementById("welcome-screen").classList.add("hidden");
  document.getElementById("lock-screen").classList.add("hidden");
  document.getElementById("auth-screen").classList.add("hidden");
  document.getElementById("admin-auth-screen").classList.remove("hidden");

  const loginF = document.getElementById("admin-login-form");
  const setupF = document.getElementById("admin-setup-form");
  const badge = document.getElementById("admin-auth-badge");
  const title = document.getElementById("admin-auth-title");
  const sub = document.getElementById("admin-auth-subtitle");

  if (!state.hasAdmin) {
    loginF.classList.add("hidden");
    setupF.classList.remove("hidden");
    badge.textContent = "One-Time Owner Setup";
    title.textContent = "Create Super Admin";
    sub.textContent = "Set your private Super Admin username and password. Once saved, only you can access the Admin Panel.";
  } else {
    setupF.classList.add("hidden");
    loginF.classList.remove("hidden");
    badge.textContent = "Owner Only";
    title.textContent = "Super Admin Login";
    sub.textContent = "Sign in with your Super Admin username and password to view tool visitors and registered accounts.";
  }
}

function showLockScreen() {
  document.getElementById("main-app-shell").classList.add("hidden");
  document.getElementById("welcome-screen").classList.add("hidden");
  if (state.hasUsers && !state.currentUser) {
    showAuthScreen("login");
  } else {
    document.getElementById("lock-screen").classList.remove("hidden");
  }
}

function switchView(viewName) {
  state.currentView = viewName;
  document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
  document.getElementById(`view-${viewName}`).classList.add("active");

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });

  const [title, sub] = VIEW_META[viewName] || ["NetGuard", ""];
  document.getElementById("page-title").textContent = title;
  document.getElementById("page-subtitle").textContent = sub;

  if (viewName === "dashboard") loadDashboard();
  if (viewName === "history") loadHistory();
  if (viewName === "monitor") loadMonitorView();
  if (viewName === "admin") {
    loadAdminPanel();
    if (!state.adminRefreshTimer) {
      state.adminRefreshTimer = setInterval(() => {
        if (state.currentView === "admin" && state.isSuperAdmin && !document.getElementById("main-app-shell").classList.contains("hidden")) {
          loadAdminPanel();
        }
      }, 10000);
    }
  } else if (state.adminRefreshTimer) {
    clearInterval(state.adminRefreshTimer);
    state.adminRefreshTimer = null;
  }
  if (viewName === "settings") {
    loadSettings();
    loadLogs();
  }
}

/* Dashboard & Trend Chart */
async function loadDashboard() {
  try {
    const data = await api("/api/dashboard");
    document.getElementById("kpi-total-scans").textContent = data.total_scans;
    document.getElementById("kpi-total-open").textContent = data.total_open_ports;
    document.getElementById("kpi-total-probed").textContent = data.total_ports_scanned;

    if (data.last_scan) {
      document.getElementById("kpi-last-target").textContent = data.last_scan.target_ip;
      document.getElementById("kpi-last-meta").textContent =
        `${data.last_scan.open_count} open · ${formatDate(data.last_scan.created_at)}`;
    } else {
      document.getElementById("kpi-last-target").textContent = "—";
      document.getElementById("kpi-last-meta").textContent = "No scans yet";
    }

    const tbody = document.getElementById("dashboard-recent-tbody");
    const recent = data.recent_scans || [];
    if (recent.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No scans recorded yet.</td></tr>';
      document.getElementById("dashboard-chart").innerHTML =
        '<p class="muted">Run a scan to visualize open/closed/filtered trends.</p>';
      return;
    }

    tbody.innerHTML = recent
      .map(
        (s) => `
        <tr>
          <td>
            <div class="mono">${escapeHtml(s.target_ip)}</div>
            <small class="muted">${escapeHtml(s.note || s.hostname)}</small>
          </td>
          <td><span class="badge badge-open">${s.open_count}</span></td>
          <td>${statusBadge(s.status)}</td>
          <td>${s.duration_sec}s</td>
          <td><button type="button" class="btn btn-sm btn-secondary" data-action="view" data-id="${s.id}">View</button></td>
        </tr>`
      )
      .join("");

    renderDashboardChart(recent);
  } catch (err) {
    showToast(err.message, "error");
  }
}

function renderDashboardChart(scans) {
  const container = document.getElementById("dashboard-chart");
  const rows = scans
    .map((s) => {
      const total = Math.max(1, s.open_count + s.closed_count + s.filtered_count);
      const openPct = ((s.open_count / total) * 100).toFixed(1);
      const closedPct = ((s.closed_count / total) * 100).toFixed(1);
      const filtPct = ((s.filtered_count / total) * 100).toFixed(1);
      return `
        <div class="bar-row">
          <span class="mono">${escapeHtml(s.target_ip)}</span>
          <div class="bar-track" title="Open: ${s.open_count}, Closed: ${s.closed_count}, Filtered: ${s.filtered_count}">
            <div class="bar-seg-open" style="width:${openPct}%"></div>
            <div class="bar-seg-closed" style="width:${closedPct}%"></div>
            <div class="bar-seg-filtered" style="width:${filtPct}%"></div>
          </div>
          <span class="muted">${s.open_count} open</span>
        </div>`;
    })
    .join("");
  container.innerHTML = `<div class="bar-chart">${rows}</div>`;
}

/* Target Resolution & My Public IP */
async function resolveTargetPreview() {
  const target = document.getElementById("scan-target").value.trim();
  const box = document.getElementById("resolve-preview");
  if (!target) {
    box.className = "resolve-preview error";
    box.textContent = "Enter an IPv4 address or hostname first.";
    box.classList.remove("hidden");
    return;
  }

  try {
    const res = await api("/api/resolve", {
      method: "POST",
      body: JSON.stringify({ target }),
    });
    const t = res.target;
    box.className = "resolve-preview ok";
    box.textContent = t.is_private_or_local
      ? `Resolved IPv4: ${t.target_ip} · Hostname: ${t.hostname} (Local / Private Network)`
      : `Resolved IPv4: ${t.target_ip} · Hostname: ${t.hostname} (Public / External IP — Confirm authorization before scanning. Tip: Use Normal or Slow speed for internet latency.)`;
    box.classList.remove("hidden");
  } catch (err) {
    box.className = "resolve-preview error";
    box.textContent = err.message;
    box.classList.remove("hidden");
  }
}

async function detectMyPublicIp() {
  const box = document.getElementById("resolve-preview");
  try {
    const data = await api("/api/my-ip");
    if (data.public_ip) {
      document.getElementById("scan-target").value = data.public_ip;
      box.className = "resolve-preview ok";
      box.textContent = `Your Public IPv4: ${data.public_ip} · Local LAN IPv4: ${data.local_ip}`;
    } else {
      box.className = "resolve-preview error";
      box.textContent = `${data.error || "Public IP unavailable."} Local LAN IPv4: ${data.local_ip}`;
    }
    box.classList.remove("hidden");
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function fetchIpInfo() {
  const raw = document.getElementById("scan-target").value.trim().split(",")[0].trim();
  const card = document.getElementById("ip-info-card");
  if (!raw) {
    showToast("Enter a target IP or hostname first.", "error");
    return;
  }
  try {
    const info = await api("/api/ip-info", {
      method: "POST",
      body: JSON.stringify({ target: raw }),
    });
    card.innerHTML = `
      <div><strong>Resolved IP:</strong> <span class="mono">${escapeHtml(info.target_ip)}</span></div>
      <div><strong>Scope:</strong> ${escapeHtml(info.scope)}</div>
      <div><strong>ISP / Org:</strong> ${escapeHtml(info.isp)}</div>
      <div><strong>ASN:</strong> ${escapeHtml(info.asn)} · <strong>Region:</strong> ${escapeHtml(info.location)}</div>`;
    card.classList.remove("hidden");
  } catch (err) {
    card.classList.add("hidden");
    showToast(err.message, "error");
  }
}

/* Start, Poll & Re-Scan */
async function startScan(payload) {
  try {
    const job = await api("/api/scans", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    state.activeScanId = job.scan_id;
    switchView("scanner");
    document.getElementById("start-scan-btn").disabled = true;
    document.getElementById("stop-scan-btn").disabled = false;
    document.getElementById("open-full-results-btn").classList.add("hidden");
    document.getElementById("active-scan-pill").classList.remove("hidden");
    updateLiveMonitor(job);

    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(pollActiveScan, 450);
    showToast(`Scan started on ${job.target_ip} (${job.total_ports} checks)`, "success");
  } catch (err) {
    showToast(err.message, "error");
  }
}

function prefillScanner({ target, ports, protocol = "TCP", speed = "normal", note = "" }) {
  document.getElementById("scan-target").value = target || "";
  if (ports) document.getElementById("scan-ports").value = ports;
  document.getElementById("scan-protocol").value = (protocol || "TCP").toUpperCase();
  document.getElementById("scan-note").value = note || "";
  document.querySelectorAll("#speed-selector .speed-card").forEach((card) => {
    const inp = card.querySelector("input");
    const match = inp.value === (speed || "normal");
    inp.checked = match;
    card.classList.toggle("selected", match);
  });
  switchView("scanner");
  showToast(`Loaded ${target} into Port Scanner. Confirm authorization and click Start Scan.`, "info");
}

async function pollActiveScan() {
  if (!state.activeScanId) return;
  try {
    const snap = await api(`/api/scans/${state.activeScanId}/status`);
    updateLiveMonitor(snap);

    if (snap.status !== "running") {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
      document.getElementById("start-scan-btn").disabled = false;
      document.getElementById("stop-scan-btn").disabled = true;
      document.getElementById("active-scan-pill").classList.add("hidden");

      const full = await api(`/api/scans/${state.activeScanId}/status?include_results=1`);
      if (full.db_scan_id) full.id = full.db_scan_id;
      state.currentResults = full;
      document.getElementById("open-full-results-btn").classList.remove("hidden");
      renderResults(full);
      playAlertChime();
      notifyDesktop("NetGuard Scan Complete", `${snap.target_ip}: ${snap.open_count} open port(s) found.`);
      showToast(`Scan ${snap.status}: ${snap.open_count} open port(s) found.`, "success");
    }
  } catch (err) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
    document.getElementById("start-scan-btn").disabled = false;
    document.getElementById("stop-scan-btn").disabled = true;
    document.getElementById("active-scan-pill").classList.add("hidden");
    showToast(err.message, "error");
  }
}

function updateLiveMonitor(snap) {
  const badge = document.getElementById("live-status-badge");
  badge.textContent = snap.status.toUpperCase();
  badge.className = `badge ${
    snap.status === "running"
      ? "badge-cyan"
      : snap.status === "completed"
      ? "badge-open"
      : snap.status === "stopped"
      ? "badge-amber"
      : "badge-closed"
  }`;

  document.getElementById("progress-bar").style.width = `${snap.progress_percent}%`;
  document.getElementById("progress-pct").textContent = `${snap.progress_percent}%`;
  document.getElementById("progress-counts").textContent = `${snap.scanned_ports} / ${snap.total_ports} checks completed`;
  document.getElementById("progress-elapsed").textContent = `${snap.duration_sec}s elapsed`;
  document.getElementById("progress-label").textContent =
    snap.status === "running"
      ? `Scanning ${snap.target_ip}${snap.current_port ? ` (port ${snap.current_port})` : ""}...`
      : `Scan ${snap.status} on ${snap.target_ip}`;

  document.getElementById("active-scan-pill-text").textContent = `${snap.target_ip} · ${snap.progress_percent}%`;
  document.getElementById("live-open-count").textContent = snap.open_count;
  document.getElementById("live-closed-count").textContent = snap.closed_count;
  document.getElementById("live-filtered-count").textContent = snap.filtered_count;

  const tbody = document.getElementById("live-open-tbody");
  const openList = snap.open_ports_preview || [];
  if (openList.length === 0) {
    tbody.innerHTML =
      snap.status === "running"
        ? '<tr><td colspan="4" class="empty-cell">Scanning for open ports...</td></tr>'
        : '<tr><td colspan="4" class="empty-cell">No open ports detected.</td></tr>';
  } else {
    tbody.innerHTML = openList
      .map(
        (p) => `
        <tr>
          <td class="mono">${p.port}/${escapeHtml(p.protocol)}</td>
          <td><strong>${escapeHtml(p.service)}</strong></td>
          <td>${p.response_time_ms} ms</td>
          <td class="muted">${escapeHtml(p.info)}</td>
        </tr>`
      )
      .join("");
  }
}

async function stopActiveScan() {
  if (!state.activeScanId) return;
  try {
    await api(`/api/scans/${state.activeScanId}/stop`, { method: "POST" });
    showToast("Stopping scan gracefully...", "info");
  } catch (err) {
    showToast(err.message, "error");
  }
}

/* Results View & Charts */
window.openSavedScan = async function openSavedScan(dbScanId) {
  try {
    const scan = await api(`/api/history/${dbScanId}`);
    state.currentResults = scan;
    renderResults(scan);
    switchView("results");
  } catch (err) {
    showToast(err.message, "error");
  }
};

function renderResults(scan) {
  document.getElementById("results-empty-state").classList.add("hidden");
  document.getElementById("results-content").classList.remove("hidden");

  document.getElementById("res-target-title").textContent =
    `${scan.target_ip}${scan.hostname && scan.hostname !== scan.target_ip ? ` (${scan.hostname})` : ""}`;
  document.getElementById("res-meta-line").textContent =
    `Proto: ${scan.protocol || "TCP"} · Ports: ${scan.port_spec} · Speed: ${scan.speed} · Timeout: ${scan.timeout}s · Scanned: ${formatDate(scan.created_at)}`;
  document.getElementById("res-note-input").value = scan.note || "";

  document.getElementById("res-total-scanned").textContent = scan.scanned_ports;
  document.getElementById("res-open-count").textContent = scan.open_count;
  document.getElementById("res-closed-count").textContent = scan.closed_count;
  document.getElementById("res-filtered-count").textContent = scan.filtered_count;
  document.getElementById("res-duration").textContent = `${scan.duration_sec}s`;
  document.getElementById("res-status").innerHTML = statusBadge(scan.status);

  const exp = scan.exposure || { score: 100, grade: "Low Exposure", color: "green" };
  const expEl = document.getElementById("res-exposure-score");
  expEl.className = `accent-${exp.color || "cyan"}`;
  expEl.textContent = `${exp.score}/100 · ${exp.grade}`;

  document.getElementById("tab-count-open").textContent = scan.open_count;
  document.getElementById("tab-count-closed").textContent = scan.closed_count;
  document.getElementById("tab-count-filtered").textContent = scan.filtered_count;
  document.getElementById("tab-count-all").textContent = (scan.ports || []).length;

  renderResultsCharts(scan);

  const insightsEl = document.getElementById("res-insights-list");
  const insights = scan.insights || [];
  insightsEl.innerHTML = insights
    .map((ins) => {
      const fwRows = [];
      if (ins.windows_cmd) {
        fwRows.push(`
          <div class="fw-row">
            <span class="fw-cmd" title="Windows PowerShell">${escapeHtml(ins.windows_cmd)}</span>
            <button type="button" class="btn btn-sm btn-ghost" data-copy-cmd="${escapeHtml(ins.windows_cmd)}">Copy PS</button>
          </div>`);
      }
      if (ins.linux_cmd) {
        fwRows.push(`
          <div class="fw-row">
            <span class="fw-cmd" title="Linux UFW">${escapeHtml(ins.linux_cmd)}</span>
            <button type="button" class="btn btn-sm btn-ghost" data-copy-cmd="${escapeHtml(ins.linux_cmd)}">Copy UFW</button>
          </div>`);
      }
      return `
        <div class="insight-card ${escapeHtml(ins.severity)}">
          <div class="insight-title">
            <span>${escapeHtml(ins.title)}</span>
            <span class="badge badge-muted">${escapeHtml(String(ins.severity).toUpperCase())}</span>
          </div>
          <div class="insight-obs">${escapeHtml(ins.observation)}</div>
          <div class="insight-rec"><strong>Recommendation:</strong> ${escapeHtml(ins.recommendation)}</div>
          ${fwRows.length ? `<div class="fw-box"><strong>Firewall Hardening Commands:</strong>${fwRows.join("")}</div>` : ""}
        </div>`;
    })
    .join("");

  state.resultsTab = scan.open_count > 0 ? "Open" : "All";
  document.querySelectorAll("#results-tabs .tab-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === state.resultsTab);
  });

  renderPortRows();
}

function renderResultsCharts(scan) {
  const total = Math.max(1, scan.open_count + scan.closed_count + scan.filtered_count + (scan.unknown_count || 0));
  const segs = [
    { label: "Open", count: scan.open_count, color: "var(--green)" },
    { label: "Closed", count: scan.closed_count, color: "var(--red)" },
    { label: "Filtered", count: scan.filtered_count, color: "var(--amber)" },
    { label: "Unknown", count: scan.unknown_count || 0, color: "var(--text-muted)" },
  ];

  const r = 46;
  const circ = 2 * Math.PI * r;
  let offset = 0;
  const circles = segs
    .filter((s) => s.count > 0)
    .map((s) => {
      const dash = (s.count / total) * circ;
      const el = `<circle cx="60" cy="60" r="${r}" fill="none" stroke="${s.color}" stroke-width="14" stroke-dasharray="${dash.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="-${offset.toFixed(2)}" transform="rotate(-90 60 60)" />`;
      offset += dash;
      return el;
    })
    .join("");

  const legend = segs
    .map(
      (s) => `
      <div class="legend-item">
        <span class="legend-swatch" style="background:${s.color}"></span>
        <span>${s.label}: <strong>${s.count}</strong> (${((s.count / total) * 100).toFixed(0)}%)</span>
      </div>`
    )
    .join("");

  document.getElementById("results-donut-chart").innerHTML = `
    <div class="donut-wrap">
      <svg width="120" height="120" viewBox="0 0 120 120" aria-label="Port Status Donut Chart">
        <circle cx="60" cy="60" r="${r}" fill="none" stroke="var(--border)" stroke-width="14" />
        ${circles}
        <text x="60" y="64" text-anchor="middle" fill="var(--text-primary)" font-size="16" font-weight="700">${scan.scanned_ports}</text>
      </svg>
      <div class="donut-legend">${legend}</div>
    </div>`;

  const openPorts = (scan.ports || []).filter((p) => p.status === "Open").slice(0, 8);
  const latEl = document.getElementById("results-latency-chart");
  if (openPorts.length === 0) {
    latEl.innerHTML = '<p class="muted">No open ports detected to plot latency.</p>';
    return;
  }
  const maxRtt = Math.max(1, ...openPorts.map((p) => Number(p.response_time_ms) || 0));
  latEl.innerHTML = `<div class="bar-chart">${openPorts
    .map((p) => {
      const pct = Math.max(4, Math.round((Number(p.response_time_ms) / maxRtt) * 100));
      return `
        <div class="bar-row">
          <span class="mono">${p.port}/${escapeHtml(p.protocol)} (${escapeHtml(p.service)})</span>
          <div class="bar-track"><div class="bar-latency" style="width:${pct}%"></div></div>
          <span class="muted">${p.response_time_ms} ms</span>
        </div>`;
    })
    .join("")}</div>`;
}

function renderPortRows() {
  const scan = state.currentResults;
  if (!scan) return;
  const query = document.getElementById("results-search").value.trim().toLowerCase();
  const ports = scan.ports || [];

  const filtered = ports.filter((p) => {
    if (state.resultsTab !== "All" && p.status !== state.resultsTab) return false;
    if (!query) return true;
    return (
      String(p.port).includes(query) ||
      String(p.protocol).toLowerCase().includes(query) ||
      String(p.service).toLowerCase().includes(query) ||
      String(p.info).toLowerCase().includes(query) ||
      String(p.status).toLowerCase().includes(query)
    );
  });

  const tbody = document.getElementById("results-ports-tbody");
  const note = document.getElementById("results-truncation-note");
  const MAX_RENDER = 500;

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No ${state.resultsTab.toLowerCase()} ports match the current filter.</td></tr>`;
    note.classList.add("hidden");
    return;
  }

  const slice = filtered.slice(0, MAX_RENDER);
  tbody.innerHTML = slice
    .map(
      (p) => `
      <tr>
        <td class="mono"><strong>${p.port}</strong></td>
        <td><span class="badge badge-muted">${escapeHtml(p.protocol)}</span></td>
        <td>${statusBadge(p.status)}</td>
        <td>${escapeHtml(p.service)}</td>
        <td>${p.response_time_ms} ms</td>
        <td class="muted">${escapeHtml(p.info)}</td>
      </tr>`
    )
    .join("");

  if (filtered.length > MAX_RENDER) {
    note.textContent = `Showing first ${MAX_RENDER} of ${filtered.length} matching rows. Use search or export CSV/JSON for the complete list.`;
    note.classList.remove("hidden");
  } else {
    note.classList.add("hidden");
  }
}

/* History & Scan Compare */
async function loadHistory() {
  try {
    const data = await api("/api/history");
    state.historyCache = data.scans || [];
    renderHistoryRows();
    populateCompareSelectors();
  } catch (err) {
    showToast(err.message, "error");
  }
}

function populateCompareSelectors() {
  const baseSel = document.getElementById("compare-base");
  const targetSel = document.getElementById("compare-target");
  if (state.historyCache.length === 0) {
    baseSel.innerHTML = '<option value="">No scans</option>';
    targetSel.innerHTML = '<option value="">No scans</option>';
    return;
  }
  const opts = state.historyCache
    .map((s) => `<option value="${s.id}">#${s.id} · ${escapeHtml(s.target_ip)} (${s.open_count} open) · ${formatDate(s.created_at)}</option>`)
    .join("");
  baseSel.innerHTML = opts;
  targetSel.innerHTML = opts;
  if (state.historyCache.length >= 2) {
    baseSel.selectedIndex = 1;
    targetSel.selectedIndex = 0;
  }
}

async function runCompare() {
  const baseId = document.getElementById("compare-base").value;
  const targetId = document.getElementById("compare-target").value;
  if (!baseId || !targetId) {
    showToast("Save at least two scans to compare.", "error");
    return;
  }
  try {
    const diff = await api(`/api/compare?base=${baseId}&target=${targetId}`);
    const el = document.getElementById("compare-results");
    el.classList.remove("hidden");
    const rows = [
      ...diff.newly_opened.map((x) => ({ ...x, tag: "Newly Opened", cls: "badge-open" })),
      ...diff.newly_closed.map((x) => ({ ...x, tag: "Newly Closed", cls: "badge-closed" })),
      ...diff.status_changed.map((x) => ({ ...x, tag: "Status Changed", cls: "badge-amber" })),
    ];
    el.innerHTML = `
      <div class="diff-summary">
        <div class="strip-item"><span class="strip-label">Newly Opened</span><strong class="accent-green">+${diff.summary.newly_opened}</strong></div>
        <div class="strip-item"><span class="strip-label">Newly Closed</span><strong class="accent-red">-${diff.summary.newly_closed}</strong></div>
        <div class="strip-item"><span class="strip-label">Still Open</span><strong class="accent-cyan">${diff.summary.unchanged_open}</strong></div>
        <div class="strip-item"><span class="strip-label">Other Changes</span><strong class="accent-amber">${diff.summary.other_changes}</strong></div>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Port</th><th>Service</th><th>Baseline (#${diff.base_scan.id})</th><th>Target (#${diff.target_scan.id})</th><th>Change</th></tr></thead>
          <tbody>
            ${
              rows.length === 0
                ? '<tr><td colspan="5" class="empty-cell">No port status changes detected between these two scans.</td></tr>'
                : rows
                    .map(
                      (r) => `
                  <tr>
                    <td class="mono">${r.port}/${escapeHtml(r.protocol)}</td>
                    <td>${escapeHtml(r.service)}</td>
                    <td>${statusBadge(r.base_status)}</td>
                    <td>${statusBadge(r.target_status)}</td>
                    <td><span class="badge ${r.cls}">${r.tag}</span></td>
                  </tr>`
                    )
                    .join("")
            }
          </tbody>
        </table>
      </div>`;
  } catch (err) {
    showToast(err.message, "error");
  }
}

function renderHistoryRows() {
  const query = document.getElementById("history-search").value.trim().toLowerCase();
  const rows = state.historyCache.filter(
    (s) =>
      !query ||
      String(s.target_ip).toLowerCase().includes(query) ||
      String(s.hostname).toLowerCase().includes(query) ||
      String(s.note || "").toLowerCase().includes(query)
  );

  const tbody = document.getElementById("history-tbody");
  if (rows.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">No scan history records found.</td></tr>';
    return;
  }

  tbody.innerHTML = rows
    .map(
      (s) => `
      <tr>
        <td>${formatDate(s.created_at)}</td>
        <td>
          <div class="mono">${escapeHtml(s.target_ip)}</div>
          <small class="muted">${escapeHtml(s.hostname)}</small>
          ${s.note ? `<div><span class="badge badge-cyan">${escapeHtml(s.note)}</span></div>` : ""}
        </td>
        <td class="mono">${escapeHtml(s.port_spec)} <small class="muted">(${escapeHtml(s.protocol || "TCP")})</small></td>
        <td>${escapeHtml(s.speed)}</td>
        <td>
          <span class="badge badge-open">${s.open_count}</span>
          <span class="badge badge-closed">${s.closed_count}</span>
          <span class="badge badge-filtered">${s.filtered_count}</span>
        </td>
        <td>${s.duration_sec}s</td>
        <td>${statusBadge(s.status)}</td>
        <td>
          <div class="btn-row">
            <button type="button" class="btn btn-sm btn-secondary" data-action="view" data-id="${s.id}">View</button>
            <button type="button" class="btn btn-sm btn-ghost" data-action="rescan" data-id="${s.id}">Re-Scan</button>
            <button type="button" class="btn btn-sm btn-danger" data-action="delete" data-id="${s.id}">Delete</button>
          </div>
        </td>
      </tr>`
    )
    .join("");
}

function resetResultsIfDeleted(deletedId = null) {
  if (!state.currentResults) return;
  if (deletedId === null || Number(state.currentResults.id) === Number(deletedId)) {
    state.currentResults = null;
    document.getElementById("results-content").classList.add("hidden");
    document.getElementById("results-empty-state").classList.remove("hidden");
  }
}

window.deleteSavedScan = async function deleteSavedScan(dbScanId, btnEl = null) {
  if (btnEl) {
    btnEl.disabled = true;
    btnEl.textContent = "Deleting...";
  }
  try {
    await api(`/api/history/${dbScanId}`, { method: "DELETE" });
    state.historyCache = state.historyCache.filter((s) => Number(s.id) !== Number(dbScanId));
    renderHistoryRows();
    populateCompareSelectors();
    resetResultsIfDeleted(dbScanId);
    showToast(`Deleted scan #${dbScanId}`, "success");
    await loadHistory();
    loadDashboard();
  } catch (err) {
    if (btnEl) {
      btnEl.disabled = false;
      btnEl.textContent = "Delete";
    }
    showToast(err.message, "error");
  }
};

/* Discovery & Scheduled Monitor */
async function loadMonitorView() {
  try {
    const def = await api("/api/discover/default");
    const subInput = document.getElementById("discover-subnet");
    if (!subInput.value.trim()) subInput.placeholder = `e.g. ${def.subnet} (auto-detects if blank)`;
  } catch (_) {}
  loadSchedules();
}

async function runSubnetDiscovery(e) {
  e.preventDefault();
  const btn = document.getElementById("discover-btn");
  const summary = document.getElementById("discover-summary");
  const tbody = document.getElementById("discover-tbody");
  btn.disabled = true;
  btn.textContent = "Discovering...";
  summary.textContent = "Probing subnet hosts...";

  try {
    const subnet = document.getElementById("discover-subnet").value.trim();
    const res = await api("/api/discover", {
      method: "POST",
      body: JSON.stringify({ subnet: subnet || null }),
    });
    summary.textContent = `Scanned ${res.total_probed} addresses in ${res.subnet} — ${res.online_count} online host(s) found (${res.duration_sec}s).`;
    const batchBtn = document.getElementById("discover-batch-btn");
    if (!res.hosts || res.hosts.length === 0) {
      batchBtn.classList.add("hidden");
      tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No active hosts responded in this subnet.</td></tr>';
    } else {
      batchBtn.classList.remove("hidden");
      tbody.innerHTML = res.hosts
        .map(
          (h) => `
          <tr>
            <td><input type="checkbox" class="discover-chk" value="${escapeHtml(h.ip)}" checked /></td>
            <td class="mono">${escapeHtml(h.ip)}</td>
            <td>${escapeHtml(h.hostname)}</td>
            <td class="mono">${h.open_ports.length ? h.open_ports.join(", ") : "RST (Alive)"}</td>
            <td><button type="button" class="btn btn-sm btn-secondary" data-discover-ip="${escapeHtml(h.ip)}">Scan Host</button></td>
          </tr>`
        )
        .join("");
    }
  } catch (err) {
    summary.textContent = "";
    showToast(err.message, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Discover Hosts";
  }
}

async function loadSchedules() {
  try {
    const data = await api("/api/schedules");
    const rows = data.schedules || [];
    const tbody = document.getElementById("schedules-tbody");
    if (rows.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No monitoring schedules created yet.</td></tr>';
      return;
    }
    tbody.innerHTML = rows
      .map(
        (sc) => `
        <tr>
          <td>
            <div class="mono">${escapeHtml(sc.target)}</div>
            <small class="muted">${escapeHtml(sc.port_spec)} (${escapeHtml(sc.protocol)})</small>
          </td>
          <td>${sc.interval_minutes}m</td>
          <td>${sc.last_open_count === null || sc.last_open_count === undefined ? "—" : sc.last_open_count}</td>
          <td><span class="badge ${sc.enabled ? "badge-open" : "badge-muted"}">${sc.enabled ? "Active" : "Paused"}</span></td>
          <td>
            <div class="btn-row">
              <button type="button" class="btn btn-sm btn-secondary" data-sched-action="run" data-sched-id="${sc.id}">Run</button>
              <button type="button" class="btn btn-sm btn-ghost" data-sched-action="toggle" data-sched-enabled="${sc.enabled}" data-sched-id="${sc.id}">${sc.enabled ? "Pause" : "Resume"}</button>
              <button type="button" class="btn btn-sm btn-danger" data-sched-action="delete" data-sched-id="${sc.id}">Delete</button>
            </div>
          </td>
        </tr>`
      )
      .join("");
  } catch (err) {
    showToast(err.message, "error");
  }
}

/* Settings, Auth & Logs */
function updateSidebarUser(user) {
  const box = document.getElementById("sidebar-user-box");
  if (state.isSuperAdmin) {
    document.getElementById("sidebar-user-name").textContent = "Super Admin";
    document.getElementById("sidebar-user-email").textContent = state.adminUsername || "Owner";
    box.classList.remove("hidden");
  } else if (user) {
    document.getElementById("sidebar-user-name").textContent = `${user.first_name} ${user.last_name}`;
    document.getElementById("sidebar-user-email").textContent = user.email;
    box.classList.remove("hidden");
  } else {
    box.classList.add("hidden");
  }
  document.getElementById("nav-admin-btn").classList.toggle("hidden", !state.isSuperAdmin);
  syncAdminEntryVisibility();
}

async function checkAuthStatus() {
  try {
    const auth = await api("/api/auth/status");
    state.authEnabled = Boolean(auth.auth_enabled);
    state.hasUsers = Boolean(auth.has_users);
    state.currentUser = auth.user || null;
    state.hasAdmin = Boolean(auth.has_admin);
    state.isSuperAdmin = Boolean(auth.is_super_admin);
    state.adminUsername = auth.admin_username || null;
    state.authenticated = Boolean(auth.authenticated);
    updateSidebarUser(state.currentUser);
    document.getElementById("sidebar-lock-btn").classList.toggle("hidden", !state.authEnabled);
    return auth;
  } catch (_) {
    return { auth_enabled: false, has_users: false, user: null, has_admin: false, is_super_admin: false, authenticated: false };
  }
}

function parseBrowserInfo(ua) {
  const s = String(ua || "");
  if (!s) return "Unknown Client";
  let os = "Unknown OS";
  if (/Windows NT/i.test(s)) os = "Windows";
  else if (/Android/i.test(s)) os = "Android";
  else if (/iPhone|iPad|iOS/i.test(s)) os = "iOS";
  else if (/Mac OS X|Macintosh/i.test(s)) os = "macOS";
  else if (/Linux/i.test(s)) os = "Linux";

  let browser = "";
  const edg = s.match(/Edg\/(\d+)/);
  const opr = s.match(/OPR\/(\d+)/);
  const chr = s.match(/Chrome\/(\d+)/);
  const ffx = s.match(/Firefox\/(\d+)/);
  const saf = s.match(/Version\/(\d+).*Safari/);
  if (edg) browser = `Edge ${edg[1]}`;
  else if (opr) browser = `Opera ${opr[1]}`;
  else if (chr) browser = `Chrome ${chr[1]}`;
  else if (ffx) browser = `Firefox ${ffx[1]}`;
  else if (saf) browser = `Safari ${saf[1]}`;
  else browser = s.slice(0, 32);

  return `${browser} · ${os}`;
}

function eventBadgeHtml(ev) {
  const evt = String(ev || "INFO");
  const isWarn = evt.includes("FAILED") || evt.includes("LOCKED");
  const isAdmin = evt.includes("ADMIN") || evt.includes("RESET");
  const cls = isWarn
    ? "badge-closed"
    : isAdmin
      ? "badge-amber"
      : evt === "USER_REGISTERED"
        ? "badge-open"
        : evt === "USER_LOGIN"
          ? "badge-cyan"
          : "badge-info";
  return `<span class="badge ${cls}">${escapeHtml(evt)}</span>`;
}

function renderAdminTables() {
  const data = state.adminCache;
  if (!data) return;

  const searchQ = (document.getElementById("admin-user-search")?.value || "").trim().toLowerCase();
  const uBody = document.getElementById("admin-users-tbody");
  const users = (data.users || []).filter((u) => {
    if (!searchQ) return true;
    return `${u.first_name} ${u.last_name} ${u.email}`.toLowerCase().includes(searchQ);
  });
  if (users.length === 0) {
    uBody.innerHTML = '<tr><td colspan="8" class="empty-cell">No matching registered users found.</td></tr>';
  } else {
    uBody.innerHTML = users
      .map(
        (u) => `
        <tr>
          <td class="mono">#${u.id}</td>
          <td><strong>${escapeHtml(u.first_name)} ${escapeHtml(u.last_name)}</strong></td>
          <td class="mono">${escapeHtml(u.email)}</td>
          <td class="muted">${u.has_security_question ? escapeHtml(u.security_question) : "Not set"}</td>
          <td>${formatDate(u.created_at)}</td>
          <td>${formatDate(u.last_login_at)}</td>
          <td><span class="badge badge-cyan">${u.login_count || 0}</span>${u.is_locked ? ' <span class="badge badge-amber">Locked</span>' : ""}</td>
          <td>
            <div class="btn-row">
              <button type="button" class="btn btn-sm btn-secondary" data-admin-reset-user="${u.id}" data-admin-reset-email="${escapeHtml(u.email)}">Reset PW</button>
              <button type="button" class="btn btn-sm btn-danger" data-admin-del-user="${u.id}">Delete</button>
            </div>
          </td>
        </tr>`
      )
      .join("");
  }

  const vsBody = document.getElementById("admin-visitors-summary-tbody");
  const vsList = data.visitors_summary || [];
  if (vsList.length === 0) {
    vsBody.innerHTML = '<tr><td colspan="7" class="empty-cell">No visitors tracked yet.</td></tr>';
  } else {
    vsBody.innerHTML = vsList
      .map((vs) => {
        const actorHtml = vs.user_email
          ? `<span class="mono">${escapeHtml(vs.user_email)}</span>`
          : '<span class="badge badge-muted">Guest Visitor</span>';
        return `
        <tr>
          <td class="mono">${escapeHtml(vs.visitor_ip)}</td>
          <td>${actorHtml}</td>
          <td>${escapeHtml(parseBrowserInfo(vs.user_agent))}</td>
          <td><span class="badge badge-cyan">${vs.visit_count || 0}</span></td>
          <td>${eventBadgeHtml(vs.last_event)}</td>
          <td>${formatDate(vs.first_seen)}</td>
          <td>${formatDate(vs.last_seen)}</td>
        </tr>`;
      })
      .join("");
  }

  const filterMode = document.getElementById("admin-visit-filter")?.value || "all";
  const vBody = document.getElementById("admin-visits-tbody");
  const visits = (data.visits || []).filter((v) => {
    const ev = String(v.event || "");
    if (filterMode === "visits") return ev === "PAGE_VISIT";
    if (filterMode === "auth") return ev.startsWith("USER_") || ev.includes("PASSWORD");
    if (filterMode === "warn") return ev.includes("FAILED") || ev.includes("LOCKED");
    if (filterMode === "scans") return ev.includes("SCAN") || ev.includes("DISCOVERY");
    return true;
  });
  if (visits.length === 0) {
    vBody.innerHTML = '<tr><td colspan="6" class="empty-cell">No matching visitor records yet.</td></tr>';
  } else {
    vBody.innerHTML = visits
      .map((v) => {
        const actorHtml = v.user_email
          ? `<span class="mono">${escapeHtml(v.user_email)}</span>`
          : '<span class="badge badge-muted">Guest Visitor</span>';
        return `
        <tr>
          <td>${formatDate(v.created_at)}</td>
          <td>${eventBadgeHtml(v.event)}</td>
          <td class="mono">${escapeHtml(v.visitor_ip)}</td>
          <td>${actorHtml}</td>
          <td>${escapeHtml(parseBrowserInfo(v.user_agent))}</td>
          <td class="muted">${escapeHtml(v.details || "—")}</td>
        </tr>`;
      })
      .join("");
  }
}

async function loadAdminPanel() {
  if (!state.isSuperAdmin) return;
  try {
    const data = await api("/api/admin/overview");
    state.adminCache = data;
    const sum = data.summary || {};
    document.getElementById("admin-kpi-users").textContent = sum.total_users ?? 0;
    const uniqEl = document.getElementById("admin-kpi-unique-visitors");
    if (uniqEl) uniqEl.textContent = sum.unique_visitors ?? 0;
    document.getElementById("admin-kpi-visits").textContent = sum.total_visits ?? 0;
    document.getElementById("admin-kpi-logins").textContent = sum.total_logins ?? 0;
    document.getElementById("admin-kpi-scans").textContent = sum.total_scans ?? 0;
    renderAdminTables();
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function loadSettings() {
  try {
    const s = await api("/api/settings");
    state.settings = s;
    document.getElementById("set-timeout").value = s.default_timeout;
    document.getElementById("set-workers").value = s.max_workers;
    document.getElementById("set-port-range").value = s.default_port_range;
    document.getElementById("set-export-fmt").value = s.default_export_format;
    document.getElementById("set-restrict-private").checked = Boolean(s.restrict_private_only);
    document.getElementById("set-auth-enabled").checked = Boolean(s.auth_enabled);
    document.getElementById("set-passcode").value = "";
    document.getElementById("set-webhook-url").value = s.webhook_url || "";
    document.getElementById("set-sound-alerts").checked = s.sound_alerts !== false;

    state.authEnabled = Boolean(s.auth_enabled);
    document.getElementById("sidebar-lock-btn").classList.toggle("hidden", !state.authEnabled);

    const profileCard = document.getElementById("user-profile-card");
    if (profileCard) {
      if (state.currentUser) {
        profileCard.classList.remove("hidden");
        document.getElementById("profile-email-badge").textContent = state.currentUser.email || "—";
        document.getElementById("profile-first-name").value = state.currentUser.first_name || "";
        document.getElementById("profile-last-name").value = state.currentUser.last_name || "";
        if (state.currentUser.security_question) {
          const qSel = document.getElementById("profile-sec-question");
          if ([...qSel.options].some((o) => o.value === state.currentUser.security_question)) {
            qSel.value = state.currentUser.security_question;
          }
        }
        document.getElementById("profile-sec-answer").value = "";
      } else {
        profileCard.classList.add("hidden");
      }
    }

    const pill = document.getElementById("sidebar-policy-pill");
    const pillText = document.getElementById("sidebar-policy-text");
    if (s.restrict_private_only) {
      pill.classList.remove("warn");
      pillText.textContent = "Local & Private Only";
    } else {
      pill.classList.add("warn");
      pillText.textContent = "Public + Local (Auth Req.)";
    }
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function loadLogs() {
  try {
    const data = await api("/api/logs");
    const logs = data.logs || [];
    const tbody = document.getElementById("logs-tbody");
    if (logs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No activity logs yet.</td></tr>';
      return;
    }
    tbody.innerHTML = logs
      .map(
        (l) => `
        <tr>
          <td>${formatDate(l.created_at)}</td>
          <td><span class="badge ${l.level === "WARN" ? "badge-amber" : "badge-info"}">${escapeHtml(l.level)}</span></td>
          <td class="mono">${escapeHtml(l.action)}</td>
          <td class="muted">${escapeHtml(l.message)}</td>
        </tr>`
      )
      .join("");
  } catch (err) {
    showToast(err.message, "error");
  }
}

/* Event Bindings */
function initEvents() {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.getElementById("top-history-btn").addEventListener("click", () => switchView("history"));
  document.getElementById("top-new-scan-btn").addEventListener("click", () => switchView("scanner"));
  document.getElementById("goto-custom-scanner").addEventListener("click", () => switchView("scanner"));
  document.getElementById("goto-history-btn").addEventListener("click", () => switchView("history"));
  document.getElementById("empty-goto-scanner").addEventListener("click", () => switchView("scanner"));
  document.getElementById("open-full-results-btn").addEventListener("click", () => switchView("results"));

  document.getElementById("resolve-btn").addEventListener("click", resolveTargetPreview);
  document.getElementById("ip-info-btn").addEventListener("click", fetchIpInfo);
  document.getElementById("my-ip-btn").addEventListener("click", detectMyPublicIp);
  document.getElementById("stop-scan-btn").addEventListener("click", stopActiveScan);

  document.querySelectorAll("#port-presets .chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.querySelectorAll("#port-presets .chip").forEach((c) => c.classList.remove("active"));
      chip.classList.add("active");
      document.getElementById("scan-ports").value = chip.dataset.ports;
    });
  });

  document.querySelectorAll("#speed-selector .speed-card").forEach((card) => {
    card.addEventListener("click", () => {
      document.querySelectorAll("#speed-selector .speed-card").forEach((c) => c.classList.remove("selected"));
      card.classList.add("selected");
      card.querySelector("input").checked = true;
    });
  });

  document.getElementById("quick-scan-form").addEventListener("submit", (e) => {
    e.preventDefault();
    startScan({
      target: document.getElementById("quick-target").value.trim(),
      ports: state.settings?.default_port_range || "21,22,23,25,53,80,110,143,443,445,3306,3389,8080",
      protocol: "TCP",
      speed: "normal",
      authorized: document.getElementById("quick-auth").checked,
    });
  });

  document.getElementById("scanner-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const rawTarget = document.getElementById("scan-target").value.trim();
    const speedInput = document.querySelector('input[name="speed"]:checked');
    const timeoutVal = document.getElementById("scan-timeout").value.trim();
    const workersVal = document.getElementById("scan-workers").value.trim();
    const common = {
      ports: document.getElementById("scan-ports").value.trim(),
      protocol: document.getElementById("scan-protocol").value,
      note: document.getElementById("scan-note").value.trim(),
      speed: speedInput ? speedInput.value : "normal",
      timeout: timeoutVal ? Number(timeoutVal) : null,
      max_workers: workersVal ? Number(workersVal) : null,
      authorized: document.getElementById("scan-auth").checked,
    };

    if (rawTarget.includes(",")) {
      try {
        const res = await api("/api/scans/batch", {
          method: "POST",
          body: JSON.stringify({ ...common, targets: rawTarget }),
        });
        showToast(`Batch scan started for ${res.jobs.length} target(s).`, "success");
        if (res.jobs.length > 0) {
          state.activeScanId = res.jobs[0].scan_id;
          document.getElementById("start-scan-btn").disabled = true;
          document.getElementById("stop-scan-btn").disabled = false;
          document.getElementById("active-scan-pill").classList.remove("hidden");
          updateLiveMonitor(res.jobs[0]);
          if (state.pollTimer) clearInterval(state.pollTimer);
          state.pollTimer = setInterval(pollActiveScan, 450);
        }
      } catch (err) {
        showToast(err.message, "error");
      }
      return;
    }

    startScan({ ...common, target: rawTarget });
  });

  document.querySelectorAll("#results-tabs .tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#results-tabs .tab-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.resultsTab = btn.dataset.tab;
      renderPortRows();
    });
  });
  document.getElementById("results-search").addEventListener("input", renderPortRows);

  document.getElementById("res-rescan-btn").addEventListener("click", () => {
    const s = state.currentResults;
    if (!s) return;
    prefillScanner({
      target: s.input_target || s.target_ip,
      ports: s.port_spec,
      protocol: s.protocol || "TCP",
      speed: s.speed || "normal",
      note: s.note || "",
    });
  });

  document.getElementById("res-save-note-btn").addEventListener("click", async () => {
    const s = state.currentResults;
    if (!s || !s.id) return;
    const note = document.getElementById("res-note-input").value.trim();
    try {
      await api(`/api/history/${s.id}/note`, {
        method: "PATCH",
        body: JSON.stringify({ note }),
      });
      s.note = note;
      showToast("Scan note saved.", "success");
      loadDashboard();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.querySelectorAll("[data-export]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const scan = state.currentResults;
      if (!scan || !scan.id) {
        showToast("Please wait for the scan to save or open a saved scan first.", "error");
        return;
      }
      window.location.href = `/api/history/${scan.id}/export/${btn.dataset.export}`;
    });
  });

  document.getElementById("dashboard-recent-tbody").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-action='view']");
    if (btn) openSavedScan(Number(btn.dataset.id));
  });

  document.getElementById("history-tbody").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const id = Number(btn.dataset.id);
    if (btn.dataset.action === "view") {
      openSavedScan(id);
    } else if (btn.dataset.action === "rescan") {
      const found = state.historyCache.find((x) => Number(x.id) === id);
      if (found) {
        prefillScanner({
          target: found.input_target || found.target_ip,
          ports: found.port_spec,
          protocol: found.protocol || "TCP",
          speed: found.speed || "normal",
          note: found.note || "",
        });
      }
    } else if (btn.dataset.action === "delete") {
      deleteSavedScan(id, btn);
    }
  });

  document.getElementById("run-compare-btn").addEventListener("click", runCompare);
  document.getElementById("history-search").addEventListener("input", renderHistoryRows);
  document.getElementById("refresh-history-btn").addEventListener("click", async () => {
    await loadHistory();
    showToast(`History refreshed (${state.historyCache.length} scan(s)).`, "info");
  });

  const clearAllHistory = async (btn) => {
    const origText = btn.textContent;
    btn.textContent = "Clearing...";
    btn.disabled = true;
    try {
      const res = await api("/api/history", { method: "DELETE" });
      state.historyCache = [];
      renderHistoryRows();
      populateCompareSelectors();
      resetResultsIfDeleted(null);
      const count = Number(res.cleared || 0);
      showToast(
        count > 0 ? `Cleared ${count} saved scan(s) from history.` : "Scan history is already empty.",
        "success"
      );
      await loadHistory();
      loadDashboard();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = origText;
    }
  };

  document.getElementById("clear-history-btn").addEventListener("click", (e) => clearAllHistory(e.currentTarget));
  document.getElementById("dashboard-clear-history-btn").addEventListener("click", (e) => clearAllHistory(e.currentTarget));

  document.getElementById("res-insights-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-copy-cmd]");
    if (!btn) return;
    try {
      await navigator.clipboard.writeText(btn.dataset.copyCmd);
      showToast("Firewall command copied!", "success");
    } catch (_) {
      showToast("Copy failed — select command text manually.", "info");
    }
  });

  document.getElementById("discover-form").addEventListener("submit", runSubnetDiscovery);
  document.getElementById("discover-select-all").addEventListener("change", (e) => {
    document.querySelectorAll(".discover-chk").forEach((chk) => {
      chk.checked = e.target.checked;
    });
  });
  document.getElementById("discover-batch-btn").addEventListener("click", () => {
    const selected = Array.from(document.querySelectorAll(".discover-chk:checked")).map((c) => c.value);
    if (selected.length === 0) {
      showToast("Select at least one host.", "error");
      return;
    }
    prefillScanner({
      target: selected.join(", "),
      ports: state.settings?.default_port_range || "21,22,23,25,53,80,110,143,443,445,3306,3389,8080",
      note: "Subnet Batch Scan",
    });
  });

  document.getElementById("diag-ping-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("diag-ping-btn");
    const out = document.getElementById("diag-ping-result");
    btn.disabled = true;
    btn.textContent = "Pinging...";
    try {
      const res = await api("/api/diagnostics/ping", {
        method: "POST",
        body: JSON.stringify({ target: document.getElementById("diag-ping-target").value.trim() }),
      });
      out.innerHTML = `
        <div><strong>Status:</strong> ${res.reachable ? '<span class="accent-green">Reachable</span>' : '<span class="accent-red">Unreachable</span>'}
        · <strong>Packet Loss:</strong> ${res.packet_loss_pct}%
        ${res.avg_rtt_ms !== null ? `· <strong>Avg RTT:</strong> ${res.avg_rtt_ms} ms` : ""}</div>
        <pre class="diag-pre">${escapeHtml(res.raw_output)}</pre>`;
      out.classList.remove("hidden");
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Run Ping";
    }
  });

  document.getElementById("diag-dns-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("diag-dns-btn");
    const out = document.getElementById("diag-dns-result");
    btn.disabled = true;
    btn.textContent = "Looking up...";
    try {
      const res = await api("/api/diagnostics/dns", {
        method: "POST",
        body: JSON.stringify({ target: document.getElementById("diag-dns-target").value.trim() }),
      });
      const lines = [
        `A (IPv4): ${(res.A || []).join(", ") || "None"}`,
        `PTR (Reverse): ${(res.PTR || []).join(", ") || "None"}`,
        ...(res.AAAA || []).map((x) => `AAAA: ${x}`),
        ...(res.MX || []).map((x) => `MX: ${x}`),
        ...(res.NS || []).map((x) => `NS: ${x}`),
        ...(res.TXT || []).map((x) => `TXT: ${x}`),
      ];
      out.innerHTML = `<pre class="diag-pre">${escapeHtml(lines.join("\n"))}</pre>`;
      out.classList.remove("hidden");
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Lookup DNS";
    }
  });
  document.getElementById("discover-tbody").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-discover-ip]");
    if (btn) {
      prefillScanner({
        target: btn.dataset.discoverIp,
        ports: state.settings?.default_port_range || "21,22,23,25,53,80,110,143,443,445,3306,3389,8080",
      });
    }
  });

  document.getElementById("schedule-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/schedules", {
        method: "POST",
        body: JSON.stringify({
          target: document.getElementById("sched-target").value.trim(),
          ports: document.getElementById("sched-ports").value.trim(),
          protocol: document.getElementById("sched-protocol").value,
          interval_minutes: Number(document.getElementById("sched-interval").value),
        }),
      });
      showToast("Monitoring schedule added.", "success");
      loadSchedules();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("schedules-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-sched-action]");
    if (!btn) return;
    const id = Number(btn.dataset.schedId);
    const act = btn.dataset.schedAction;
    try {
      if (act === "delete") {
        await api(`/api/schedules/${id}`, { method: "DELETE" });
        showToast(`Schedule #${id} deleted.`, "success");
      } else if (act === "toggle") {
        const cur = btn.dataset.schedEnabled === "1";
        await api(`/api/schedules/${id}`, {
          method: "PATCH",
          body: JSON.stringify({ enabled: !cur }),
        });
        showToast(`Schedule #${id} ${!cur ? "resumed" : "paused"}.`, "info");
      } else if (act === "run") {
        const job = await api(`/api/schedules/${id}/run`, { method: "POST" });
        showToast(`Triggered schedule #${id} (${job.target_ip}).`, "success");
      }
      loadSchedules();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const updated = await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          default_timeout: Number(document.getElementById("set-timeout").value),
          max_workers: Number(document.getElementById("set-workers").value),
          default_port_range: document.getElementById("set-port-range").value.trim(),
          default_export_format: document.getElementById("set-export-fmt").value,
          restrict_private_only: document.getElementById("set-restrict-private").checked,
          auth_enabled: document.getElementById("set-auth-enabled").checked,
          passcode: document.getElementById("set-passcode").value,
          webhook_url: document.getElementById("set-webhook-url").value.trim(),
          sound_alerts: document.getElementById("set-sound-alerts").checked,
        }),
      });
      state.settings = updated;
      document.getElementById("scan-ports").value = updated.default_port_range;
      loadSettings();
      loadLogs();
      showToast("Settings saved.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("refresh-logs-btn").addEventListener("click", loadLogs);
  document.getElementById("enable-browser-notif-btn").addEventListener("click", async () => {
    if (!("Notification" in window)) {
      showToast("Desktop notifications are not supported in this browser.", "error");
      return;
    }
    const perm = await Notification.requestPermission();
    showToast(`Desktop notification permission: ${perm}`, perm === "granted" ? "success" : "info");
  });

  const pollAlerts = async () => {
    if (!state.authenticated || document.getElementById("main-app-shell").classList.contains("hidden")) return;
    try {
      const data = await api(`/api/alerts/recent?since_id=${state.lastAlertId}`);
      const alerts = data.alerts || [];
      if (alerts.length > 0) {
        state.lastAlertId = Math.max(state.lastAlertId, ...alerts.map((a) => Number(a.id)));
        alerts.forEach((a) => {
          showToast(`Monitor Alert: ${a.message}`, "error");
          notifyDesktop("NetGuard Monitor Alert", a.message);
        });
        playAlertChime();
      }
    } catch (_) {}
  };
  state.alertTimer = setInterval(pollAlerts, 18000);

  const applyTheme = (themeName) => {
    const allowed = ["aurora", "emerald", "crimson", "sunset", "gold", "arctic"];
    const chosen = allowed.includes(themeName) ? themeName : "aurora";
    document.documentElement.setAttribute("data-theme", chosen);
    localStorage.setItem("netguard_theme", chosen);
    document.querySelectorAll(".theme-dot").forEach((dot) => {
      dot.classList.toggle("active", dot.dataset.themeChoice === chosen);
    });
  };

  applyTheme(localStorage.getItem("netguard_theme") || "aurora");
  document.querySelectorAll(".theme-dot").forEach((dot) => {
    dot.addEventListener("click", () => applyTheme(dot.dataset.themeChoice));
  });

  const enterBtn = document.getElementById("enter-tool-btn");
  const welcomeScreen = document.getElementById("welcome-screen");
  const authScreen = document.getElementById("auth-screen");
  const adminAuthScreen = document.getElementById("admin-auth-screen");
  const lockScreen = document.getElementById("lock-screen");
  const mainShell = document.getElementById("main-app-shell");

  const openWorkspace = (defaultView = null) => {
    welcomeScreen.classList.add("hidden");
    authScreen.classList.add("hidden");
    adminAuthScreen.classList.add("hidden");
    lockScreen.classList.add("hidden");
    mainShell.classList.remove("hidden");
    loadSettings();
    if (defaultView) {
      switchView(defaultView);
    } else {
      loadDashboard();
    }
  };

  enterBtn.addEventListener("click", async () => {
    welcomeScreen.classList.add("hidden");
    const auth = await checkAuthStatus();
    if (auth.is_super_admin) {
      openWorkspace("admin");
    } else if (!auth.has_users) {
      showAuthScreen("register");
    } else if (!auth.user) {
      showAuthScreen("login");
    } else if (auth.auth_enabled && !auth.authenticated) {
      lockScreen.classList.remove("hidden");
    } else {
      openWorkspace();
    }
  });

  initPasswordToggleButtons();
  bindStrengthMeter("reg-password", "reg-pw-strength", "reg-pw-bar", "reg-pw-label");
  bindStrengthMeter("forgot-new-password", "forgot-pw-strength", "forgot-pw-bar", "forgot-pw-label");
  bindStrengthMeter("profile-new-pass", "profile-pw-strength", "profile-pw-bar", "profile-pw-label");

  const regPwInput = document.getElementById("reg-password");
  const regConfirmInput = document.getElementById("reg-confirm-password");
  const regMatchHint = document.getElementById("reg-match-hint");
  const syncRegMatch = () => {
    const p1 = regPwInput.value;
    const p2 = regConfirmInput.value;
    if (!p2) {
      regMatchHint.classList.add("hidden");
      return;
    }
    regMatchHint.classList.remove("hidden");
    const ok = p1 === p2;
    regMatchHint.textContent = ok ? "Passwords match" : "Passwords do not match";
    regMatchHint.className = `pw-match-hint ${ok ? "match-ok" : "match-bad"}`;
  };
  regPwInput.addEventListener("input", syncRegMatch);
  regConfirmInput.addEventListener("input", syncRegMatch);

  document.getElementById("show-register-btn").addEventListener("click", () => showAuthScreen("register"));
  document.getElementById("show-login-btn").addEventListener("click", () => showAuthScreen("login"));
  document.getElementById("show-forgot-btn").addEventListener("click", () => {
    showAuthScreen("forgot", document.getElementById("login-email").value.trim());
  });
  document.getElementById("forgot-back-btn").addEventListener("click", () => showAuthScreen("login"));

  document.getElementById("forgot-find-btn").addEventListener("click", async () => {
    const email = document.getElementById("forgot-email").value.trim();
    if (!email) {
      showToast("Enter your registered email first.", "error");
      return;
    }
    try {
      const res = await api("/api/auth/forgot/question", {
        method: "POST",
        body: JSON.stringify({ email }),
      });
      document.getElementById("forgot-question-text").textContent = res.security_question;
      document.getElementById("forgot-step-reset").classList.remove("hidden");
      showToast("Security question loaded. Enter your answer and new password.", "info");
    } catch (err) {
      document.getElementById("forgot-step-reset").classList.add("hidden");
      showToast(err.message, "error");
    }
  });

  document.getElementById("forgot-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = document.getElementById("forgot-email").value.trim();
    const security_answer = document.getElementById("forgot-answer").value.trim();
    const new_password = document.getElementById("forgot-new-password").value;
    const confirm_password = document.getElementById("forgot-confirm-password").value;
    if (document.getElementById("forgot-step-reset").classList.contains("hidden")) {
      document.getElementById("forgot-find-btn").click();
      return;
    }
    if (new_password !== confirm_password) {
      showToast("New passwords do not match.", "error");
      return;
    }
    try {
      await api("/api/auth/forgot/reset", {
        method: "POST",
        body: JSON.stringify({ email, security_answer, new_password, confirm_password }),
      });
      document.getElementById("forgot-form").reset();
      document.getElementById("forgot-pw-strength").classList.add("hidden");
      showAuthScreen("login", email);
      showToast("Password reset successfully! You can now sign in.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });
  document.getElementById("open-admin-auth-btn").addEventListener("click", async () => {
    await checkAuthStatus();
    showAdminAuthScreen();
  });
  document.getElementById("back-to-user-auth-btn").addEventListener("click", () => {
    if (window.location.pathname === "/admin") {
      window.history.replaceState(null, "", "/");
    }
    showAuthScreen(state.hasUsers ? "login" : "register");
  });

  document.getElementById("admin-setup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = document.getElementById("admin-setup-user").value.trim();
    const password = document.getElementById("admin-setup-pass").value;
    const confirmPw = document.getElementById("admin-setup-confirm").value;
    if (password !== confirmPw) {
      showToast("Passwords do not match.", "error");
      return;
    }
    try {
      await api("/api/admin/setup", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      state.hasAdmin = true;
      document.getElementById("admin-setup-form").reset();
      document.getElementById("admin-login-user").value = username;
      showAdminAuthScreen();
      showToast("Super Admin created! Sign in with your username and password.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("admin-login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = document.getElementById("admin-login-user").value.trim();
    const password = document.getElementById("admin-login-pass").value;
    const remember = document.getElementById("admin-login-remember").checked;
    try {
      const res = await api("/api/admin/login", {
        method: "POST",
        body: JSON.stringify({ username, password, remember }),
      });
      document.getElementById("admin-login-pass").value = "";
      document.getElementById("admin-lockout-banner").classList.add("hidden");
      state.isSuperAdmin = true;
      state.adminUsername = res.admin_username;
      state.authenticated = true;
      updateSidebarUser(null);
      openWorkspace("admin");
      showToast(`Signed in as Super Admin (${res.admin_username}).`, "success");
    } catch (err) {
      if (err.status === 429 && err.lockedSeconds) {
        startLockoutCountdown("admin-lockout-banner", "admin-login-submit-btn", err.lockedSeconds, "adminLockTimer");
      }
      showToast(err.message, "error");
    }
  });

  const adminResetModal = document.getElementById("admin-reset-modal");
  const closeAdminResetModal = () => {
    adminResetModal.classList.add("hidden");
    document.getElementById("admin-reset-form").reset();
  };
  document.getElementById("admin-reset-close-btn").addEventListener("click", closeAdminResetModal);
  document.getElementById("admin-reset-cancel-btn").addEventListener("click", closeAdminResetModal);

  document.getElementById("refresh-admin-btn").addEventListener("click", loadAdminPanel);
  document.getElementById("admin-user-search").addEventListener("input", renderAdminTables);
  document.getElementById("admin-visit-filter").addEventListener("change", renderAdminTables);
  document.getElementById("admin-users-tbody").addEventListener("click", async (e) => {
    const resetBtn = e.target.closest("button[data-admin-reset-user]");
    if (resetBtn) {
      document.getElementById("admin-reset-user-id").value = resetBtn.dataset.adminResetUser;
      document.getElementById("admin-reset-target-email").textContent = resetBtn.dataset.adminResetEmail || "User";
      adminResetModal.classList.remove("hidden");
      return;
    }
    const btn = e.target.closest("button[data-admin-del-user]");
    if (!btn) return;
    const uid = Number(btn.dataset.adminDelUser);
    try {
      await api(`/api/admin/users/${uid}`, { method: "DELETE" });
      showToast(`Deleted user #${uid}`, "success");
      loadAdminPanel();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("admin-reset-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const uid = Number(document.getElementById("admin-reset-user-id").value);
    const new_password = document.getElementById("admin-reset-new-pw").value;
    const confirm_password = document.getElementById("admin-reset-confirm-pw").value;
    if (new_password !== confirm_password) {
      showToast("Passwords do not match.", "error");
      return;
    }
    try {
      const res = await api(`/api/admin/users/${uid}/reset-password`, {
        method: "POST",
        body: JSON.stringify({ new_password }),
      });
      closeAdminResetModal();
      showToast(`Password reset for ${res.user?.email || "user"}.`, "success");
      loadAdminPanel();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("admin-creds-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/admin/credentials", {
        method: "POST",
        body: JSON.stringify({
          current_password: document.getElementById("admin-cur-pass").value,
          new_username: document.getElementById("admin-new-user").value.trim(),
          new_password: document.getElementById("admin-new-pass").value,
        }),
      });
      state.adminUsername = res.admin_username;
      updateSidebarUser(null);
      document.getElementById("admin-creds-form").reset();
      showToast(`Super Admin updated (${res.admin_username}).`, "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("register-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const first_name = document.getElementById("reg-first-name").value.trim();
    const last_name = document.getElementById("reg-last-name").value.trim();
    const email = document.getElementById("reg-email").value.trim();
    const password = document.getElementById("reg-password").value;
    const confirm_password = document.getElementById("reg-confirm-password").value;
    const security_question = document.getElementById("reg-sec-question").value;
    const security_answer = document.getElementById("reg-sec-answer").value.trim();
    if (password !== confirm_password) {
      showToast("Passwords do not match.", "error");
      return;
    }
    try {
      await api("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({
          first_name,
          last_name,
          email,
          password,
          confirm_password,
          security_question,
          security_answer,
        }),
      });
      state.hasUsers = true;
      document.getElementById("register-form").reset();
      document.getElementById("reg-pw-strength").classList.add("hidden");
      document.getElementById("reg-match-hint").classList.add("hidden");
      showAuthScreen("login", email);
      showToast("Account created! Now sign in with your email and password.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = document.getElementById("login-email").value.trim();
    const password = document.getElementById("login-password").value;
    const remember = document.getElementById("login-remember").checked;
    try {
      const res = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password, remember }),
      });
      document.getElementById("login-password").value = "";
      document.getElementById("auth-lockout-banner").classList.add("hidden");
      if (res.is_super_admin) {
        document.getElementById("login-email").value = "";
        state.currentUser = null;
        state.isSuperAdmin = true;
        state.adminUsername = res.admin_username;
        state.authenticated = true;
        updateSidebarUser(null);
        openWorkspace("admin");
        showToast(`Signed in as Super Admin (${res.admin_username}).`, "success");
        return;
      }
      saveRememberedEmail(email, remember);
      state.currentUser = res.user || null;
      state.isSuperAdmin = false;
      state.adminUsername = null;
      state.authenticated = true;
      updateSidebarUser(state.currentUser);
      openWorkspace();
      showToast(`Welcome, ${state.currentUser?.first_name || "User"}!`, "success");
    } catch (err) {
      if (err.status === 429 && err.lockedSeconds) {
        startLockoutCountdown("auth-lockout-banner", "login-submit-btn", err.lockedSeconds, "userLockTimer");
      }
      showToast(err.message, "error");
    }
  });

  document.getElementById("profile-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/profile", {
        method: "PUT",
        body: JSON.stringify({
          first_name: document.getElementById("profile-first-name").value.trim(),
          last_name: document.getElementById("profile-last-name").value.trim(),
          security_question: document.getElementById("profile-sec-question").value,
          security_answer: document.getElementById("profile-sec-answer").value.trim(),
        }),
      });
      state.currentUser = res.user;
      updateSidebarUser(state.currentUser);
      document.getElementById("profile-sec-answer").value = "";
      showToast("Profile updated successfully.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("profile-password-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const current_password = document.getElementById("profile-cur-pass").value;
    const new_password = document.getElementById("profile-new-pass").value;
    const confirm_password = document.getElementById("profile-confirm-pass").value;
    if (new_password !== confirm_password) {
      showToast("New passwords do not match.", "error");
      return;
    }
    try {
      await api("/api/profile/password", {
        method: "POST",
        body: JSON.stringify({ current_password, new_password, confirm_password }),
      });
      document.getElementById("profile-password-form").reset();
      document.getElementById("profile-pw-strength").classList.add("hidden");
      showToast("Your password has been changed.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("unlock-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const passcode = document.getElementById("unlock-passcode").value;
    try {
      await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ passcode }),
      });
      document.getElementById("unlock-passcode").value = "";
      state.authenticated = true;
      openWorkspace();
      showToast("NetGuard unlocked.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  document.getElementById("sidebar-logout-btn").addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST" });
    state.currentUser = null;
    state.isSuperAdmin = false;
    state.adminUsername = null;
    state.authenticated = false;
    if (state.adminRefreshTimer) {
      clearInterval(state.adminRefreshTimer);
      state.adminRefreshTimer = null;
    }
    updateSidebarUser(null);
    if (state.currentView === "admin") switchView("dashboard");
    showAuthScreen("login");
    showToast("Logged out successfully.", "info");
  });

  document.getElementById("sidebar-lock-btn").addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST" });
    state.currentUser = null;
    state.isSuperAdmin = false;
    state.adminUsername = null;
    state.authenticated = false;
    updateSidebarUser(null);
    showLockScreen();
  });
}

document.addEventListener("DOMContentLoaded", async () => {
  initEvents();
  const auth = await checkAuthStatus();
  const isAdminPortal =
    document.body?.dataset?.adminPortal === "1" ||
    window.location.pathname === "/admin" ||
    new URLSearchParams(window.location.search).get("admin") === "1";

  if (isAdminPortal) {
    if (auth.is_super_admin) {
      document.getElementById("welcome-screen").classList.add("hidden");
      document.getElementById("auth-screen").classList.add("hidden");
      document.getElementById("admin-auth-screen").classList.add("hidden");
      document.getElementById("main-app-shell").classList.remove("hidden");
      loadSettings();
      switchView("admin");
    } else {
      showAdminAuthScreen();
    }
  }
});
