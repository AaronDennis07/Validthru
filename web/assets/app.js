// Validthru dashboard. A dependency-free single-page app.
//
// Security notes: every interpolated value goes through the `html` tagged
// template, which HTML-escapes it unless explicitly wrapped in raw(). No
// inline event handlers are used (the CSP forbids them); interaction is
// wired through data-action attributes and event delegation.

// ---------------------------------------------------------------------------
// HTML helpers
// ---------------------------------------------------------------------------

class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
const raw = (s) => new Raw(String(s));
const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
function esc(v) {
  if (v instanceof Raw) return v.s;
  if (v === null || v === undefined || v === false) return "";
  if (Array.isArray(v)) return v.map(esc).join("");
  return String(v).replace(/[&<>"']/g, (c) => ESC[c]);
}
function html(strings, ...vals) {
  let out = strings[0];
  vals.forEach((v, i) => { out += esc(v) + strings[i + 1]; });
  return raw(out);
}

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

// ---------------------------------------------------------------------------
// Icons (inline SVG, stroke-based)
// ---------------------------------------------------------------------------

const ICONS = {
  shield: '<path d="M12 3l7 3v5c0 4.5-3 8.4-7 10-4-1.6-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/>',
  home: '<path d="M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/>',
  cert: '<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M7 9h10M7 13h5"/><path d="M15 17v4l2-1 2 1v-4"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  server: '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01"/>',
  bell: '<path d="M6 8a6 6 0 1 1 12 0c0 7 3 8 3 8H3s3-1 3-8"/><path d="M10 20a2 2 0 0 0 4 0"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  refresh: '<path d="M21 12a9 9 0 1 1-2.6-6.4L21 8"/><path d="M21 3v5h-5"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>',
  download: '<path d="M12 3v12M7 10l5 5 5-5"/><path d="M5 21h14"/>',
  moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
};
const icon = (name) => raw(`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ""}</svg>`);

// ---------------------------------------------------------------------------
// API client
// ---------------------------------------------------------------------------

class ApiError extends Error {
  constructor(status, body) {
    super((body && body.error) || `Request failed (HTTP ${status})`);
    this.status = status;
    this.fields = (body && body.fields) || {};
  }
}

async function api(method, path, body) {
  const opts = { method, headers: { "X-Requested-With": "validthru" }, credentials: "same-origin" };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(`/api/v1${path}`, opts);
  if (res.status === 204) return null;
  let data = null;
  const text = await res.text();
  if (text) { try { data = JSON.parse(text); } catch { data = { error: text }; } }
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith("/auth/")) {
      state.user = null;
      renderAuth("login");
    }
    throw new ApiError(res.status, data);
  }
  return data;
}

// ---------------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------------

const dtf = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "numeric" });
const dttf = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
const fmtDate = (s) => (s ? dtf.format(new Date(s)) : "—");
const fmtDateTime = (s) => (s ? dttf.format(new Date(s)) : "—");

function timeAgo(s) {
  if (!s) return "never";
  const d = (Date.now() - new Date(s).getTime()) / 1000;
  const fut = d < 0;
  const a = Math.abs(d);
  let v;
  if (a < 45) v = "just now";
  else if (a < 3600) v = `${Math.round(a / 60)} min`;
  else if (a < 86400) v = `${Math.round(a / 3600)} h`;
  else v = `${Math.round(a / 86400)} d`;
  if (v === "just now") return v;
  return fut ? `in ${v}` : `${v} ago`;
}

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

function fmtInterval(sec) {
  if (sec % 86400 === 0) return `${sec / 86400}d`;
  if (sec % 3600 === 0) return `${sec / 3600}h`;
  if (sec % 60 === 0) return `${sec / 60}m`;
  return `${sec}s`;
}

const STATUS_LABEL = {
  ok: "OK", warning: "Expiring", critical: "Critical", expired: "Expired", invalid: "Invalid", error: "Error",
};
const statusPill = (s) => html`<span class="pill ${s}"><span class="dot ${s}"></span>${STATUS_LABEL[s] || s}</span>`;

function daysCell(c) {
  if (c.days_remaining === null || c.days_remaining === undefined) return html`<span class="faint">—</span>`;
  // Colour by time remaining alone; the status pill conveys other problems.
  const d = c.days_remaining;
  const st = state.settings || { warning_days: 30, critical_days: 7 };
  let cls = "ok";
  if (c.status === "expired" || d < 0) cls = "expired";
  else if (d <= st.critical_days) cls = "critical";
  else if (d <= st.warning_days) cls = "warning";
  const label = d < 0 ? `${-d}d ago` : d === 0 ? "today" : `${d}d`;
  return html`<span class="days ${cls}">${label}</span>`;
}

const labelsTags = (labels) => {
  const entries = Object.entries(labels || {});
  if (!entries.length) return "";
  return entries.map(([k, v]) => html`<span class="tag">${k}=${v}</span>`);
};

function parseLabels(text) {
  const out = {};
  for (const part of String(text || "").split(/[\n,]/)) {
    const p = part.trim();
    if (!p) continue;
    const i = p.indexOf("=");
    if (i <= 0) throw new Error(`Invalid label "${p}" (expected key=value)`);
    out[p.slice(0, i).trim()] = p.slice(i + 1).trim();
  }
  return out;
}
const formatLabels = (l) => Object.entries(l || {}).map(([k, v]) => `${k}=${v}`).join("\n");

function parseHeaders(text) {
  const out = {};
  for (const line of String(text || "").split("\n")) {
    const p = line.trim();
    if (!p) continue;
    const i = p.indexOf(":");
    if (i <= 0) throw new Error(`Invalid header "${p}" (expected Name: value)`);
    out[p.slice(0, i).trim()] = p.slice(i + 1).trim();
  }
  return out;
}

// ---------------------------------------------------------------------------
// UI primitives: toasts, modals, forms
// ---------------------------------------------------------------------------

function toast(msg, kind = "") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), kind === "error" ? 6000 : 3500);
}

let modalActions = {};
function openModal({ title, body, foot, wide = false, actions = {} }) {
  modalActions = actions;
  $("#modal-root").innerHTML = esc(html`
    <div class="modal-backdrop" data-action="modal-backdrop">
      <div class="modal ${wide ? "wide" : ""}" role="dialog" aria-modal="true" aria-label="${title}">
        <div class="modal-head"><h2>${title}</h2>
          <button class="btn ghost icon-btn" data-action="modal-close" aria-label="Close">${icon("x")}</button></div>
        <div class="modal-body">${body}</div>
        ${foot ? html`<div class="modal-foot">${foot}</div>` : ""}
      </div>
    </div>`);
  const first = $("#modal-root input:not([type=hidden]):not([type=checkbox]), #modal-root select, #modal-root textarea");
  if (first) first.focus();
}
function closeModal() { $("#modal-root").innerHTML = ""; modalActions = {}; }

function confirmDialog(title, message, { confirmLabel = "Delete", danger = true } = {}) {
  return new Promise((resolve) => {
    openModal({
      title,
      body: html`<p class="muted">${message}</p>`,
      foot: html`<button class="btn" data-action="cancel">Cancel</button>
        <button class="btn ${danger ? "danger" : "primary"}" data-action="confirm">${confirmLabel}</button>`,
      actions: {
        cancel: () => { closeModal(); resolve(false); },
        confirm: () => { closeModal(); resolve(true); },
      },
    });
  });
}

function showFieldErrors(form, err) {
  $$(".field.invalid", form).forEach((f) => f.classList.remove("invalid"));
  $$(".field .err", form).forEach((e) => e.remove());
  let shown = false;
  for (const [name, msg] of Object.entries(err.fields || {})) {
    const input = form.querySelector(`[name="${CSS.escape(name)}"]`);
    const field = input && input.closest(".field");
    if (field) {
      field.classList.add("invalid");
      const e = document.createElement("span");
      e.className = "err";
      e.textContent = msg;
      field.appendChild(e);
      shown = true;
    }
  }
  if (!shown) toast(err.message, "error");
}

async function submitting(form, fn) {
  const btn = form.querySelector("[type=submit]") || $("#modal-root [type=submit]");
  if (btn) btn.disabled = true;
  try { await fn(); } catch (err) {
    if (err instanceof ApiError) showFieldErrors(form, err); else toast(err.message, "error");
  } finally { if (btn) btn.disabled = false; }
}

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast("Copied to clipboard"); }
  catch { toast("Copy failed; select the text manually", "error"); }
}

// ---------------------------------------------------------------------------
// App state, routing and event delegation
// ---------------------------------------------------------------------------

const state = { user: null, meta: null, settings: null, setupRequired: false };
let pageActions = {};
let pageForms = {};
let pageCleanup = null;

const NAV = [
  { href: "#/", label: "Overview", icon: "home", match: /^\/$/ },
  { href: "#/certificates", label: "Certificates", icon: "cert", match: /^\/certificates/ },
  { href: "#/monitors", label: "Monitors", icon: "globe", match: /^\/monitors/ },
  { href: "#/agents", label: "Agents", icon: "server", match: /^\/agents/ },
  { href: "#/webhooks", label: "Webhooks", icon: "bell", match: /^\/webhooks/ },
  { href: "#/settings", label: "Settings", icon: "gear", match: /^\/settings/ },
];

function parseHash() {
  const h = location.hash.replace(/^#/, "") || "/";
  const [path, qs] = h.split("?");
  return { path, query: new URLSearchParams(qs || "") };
}

function renderShell() {
  $("#app").innerHTML = esc(html`
    <div class="mobile-bar">
      <button class="btn ghost icon-btn" data-action="toggle-nav" aria-label="Menu">${icon("menu")}</button>
      <strong>Validthru</strong>
    </div>
    <div class="shell">
      <aside class="sidebar" id="sidebar">
        <div class="brand"><span class="brand-mark">${icon("shield")}</span>Validthru</div>
        <nav class="nav" id="nav">
          ${NAV.map((n) => html`<a href="${n.href}" data-nav="${n.href}">${icon(n.icon)}${n.label}</a>`)}
        </nav>
        <div class="sidebar-foot">
          <div class="row"><span>Signed in as <strong>${state.user ? state.user.username : ""}</strong></span></div>
          <div class="row">
            <button class="btn sm ghost" data-action="toggle-theme" title="Toggle theme">${icon("moon")} Theme</button>
            <button class="btn sm ghost" data-action="logout" title="Sign out">${icon("logout")} Sign out</button>
          </div>
          <div class="faint">${state.meta ? `v${state.meta.version}` : ""}</div>
        </div>
      </aside>
      <main class="main" id="view"></main>
    </div>`);
}

function setView(content) {
  const v = $("#view");
  if (v) v.innerHTML = esc(content);
}

function setLoading() { setView(html`<div class="loading"><span class="spinner"></span> Loading…</div>`); }

async function route() {
  if (!state.user) return;
  if (!$("#view")) renderShell();
  if (pageCleanup) { pageCleanup(); pageCleanup = null; }
  pageActions = {};
  pageForms = {};
  closeModal();
  $("#sidebar")?.classList.remove("open");

  const { path, query } = parseHash();
  $$("#nav a").forEach((a) => {
    const n = NAV.find((x) => x.href === a.dataset.nav);
    a.classList.toggle("active", !!n && n.match.test(path));
  });

  const routes = [
    [/^\/$/, pageOverview],
    [/^\/certificates$/, pageCertificates],
    [/^\/certificates\/(\d+)$/, pageCertificate],
    [/^\/monitors$/, pageMonitors],
    [/^\/agents$/, pageAgents],
    [/^\/webhooks$/, pageWebhooks],
    [/^\/settings$/, pageSettings],
  ];
  for (const [re, fn] of routes) {
    const m = path.match(re);
    if (m) {
      setLoading();
      try { await fn({ params: m.slice(1), query }); } catch (err) {
        if (err instanceof ApiError && err.status === 401) return;
        setView(html`<div class="card"><div class="empty"><h3>Something went wrong</h3><p>${err.message}</p>
          <button class="btn" data-action="reload">Retry</button></div></div>`);
        pageActions.reload = route;
      }
      return;
    }
  }
  setView(html`<div class="card"><div class="empty"><h3>Page not found</h3><p><a href="#/">Back to overview</a></p></div></div>`);
}

const globalActions = {
  "toggle-nav": () => $("#sidebar")?.classList.toggle("open"),
  "toggle-theme": () => {
    const root = document.documentElement;
    const cur = root.getAttribute("data-theme") ||
      (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    const next = cur === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("validthru-theme", next); } catch { /* ignore */ }
  },
  logout: async () => {
    try { await api("POST", "/auth/logout"); } catch { /* ignore */ }
    state.user = null;
    renderAuth("login");
  },
  "modal-close": closeModal,
  "modal-backdrop": (el, ev) => { if (ev.target === el) closeModal(); },
  copy: (el) => copyText(el.dataset.text || ""),
  go: (el) => { location.hash = el.dataset.href; },
};

document.addEventListener("click", (ev) => {
  const el = ev.target.closest("[data-action]");
  if (!el) return;
  const name = el.dataset.action;
  const fn = modalActions[name] || pageActions[name] || globalActions[name];
  if (fn) {
    if (el.tagName === "A" || el.tagName === "BUTTON") ev.preventDefault();
    fn(el, ev);
  }
});

document.addEventListener("submit", (ev) => {
  const form = ev.target.closest("form[data-form]");
  if (!form) return;
  ev.preventDefault();
  const fn = pageForms[form.dataset.form] || modalActions[`form:${form.dataset.form}`];
  if (fn) fn(form, ev);
});

document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape" && $("#modal-root").innerHTML) closeModal();
});

window.addEventListener("hashchange", route);

// ---------------------------------------------------------------------------
// Authentication screens
// ---------------------------------------------------------------------------

function renderAuth(mode) {
  if (pageCleanup) { pageCleanup(); pageCleanup = null; }
  const setup = mode === "setup";
  $("#app").innerHTML = esc(html`
    <div class="auth">
      <div class="card"><div class="card-body">
        <div class="brand"><span class="brand-mark">${icon("shield")}</span>Validthru</div>
        <p class="lead">${setup ? "Create the first administrator account." : "Sign in to your certificate dashboard."}</p>
        <form id="auth-form" autocomplete="on">
          <label class="field"><span>Username</span>
            <input type="text" name="username" autocomplete="username" required value="${setup ? "admin" : ""}"></label>
          <label class="field"><span>Password</span>
            <input type="password" name="password" autocomplete="${setup ? "new-password" : "current-password"}" required minlength="${setup ? 8 : 1}">
            ${setup ? html`<small>At least 8 characters.</small>` : ""}</label>
          <button class="btn primary" type="submit">${setup ? "Create account" : "Sign in"}</button>
        </form>
      </div></div>
    </div>`);
  const form = $("#auth-form");
  form.querySelector(setup ? "[name=password]" : "[name=username]").focus();
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    submitting(form, async () => {
      const body = { username: form.username.value.trim(), password: form.password.value };
      const res = await api("POST", setup ? "/auth/setup" : "/auth/login", body);
      state.user = res.user;
      await boot();
    });
  });
}

async function boot() {
  const st = await api("GET", "/auth/status");
  state.setupRequired = st.setup_required;
  if (st.setup_required) return renderAuth("setup");
  if (!st.authenticated) return renderAuth("login");
  state.user = st.user;
  [state.meta, state.settings] = await Promise.all([api("GET", "/meta"), api("GET", "/settings")]);
  renderShell();
  route();
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

async function pageOverview() {
  const load = async () => {
    const o = await api("GET", "/overview");
    const c = o.counts;
    const problems = c.invalid + c.error;
    const maxBucket = Math.max(1, ...o.buckets.map((b) => b.count));
    const issuers = Object.entries(o.issuers).sort((a, b) => b[1] - a[1]).slice(0, 6);
    const maxIssuer = Math.max(1, ...issuers.map((i) => i[1]));

    if (o.total === 0) {
      setView(html`
        <div class="page-head"><div><h1>Overview</h1><p>Welcome to Validthru.</p></div></div>
        <div class="card"><div class="empty">
          <h3>No certificates yet</h3>
          <p>Add a <strong>monitor</strong> to watch a public or server-reachable TLS endpoint, or install an
            <strong>agent</strong> to discover certificates on private hosts and internal networks.</p>
          <div class="actions center">
            <a class="btn primary" href="#/monitors">${icon("globe")} Add a monitor</a>
            <a class="btn" href="#/agents">${icon("server")} Install an agent</a>
          </div>
        </div></div>`);
      return;
    }

    setView(html`
      <div class="page-head">
        <div><h1>Overview</h1><p>${plural(o.total, "certificate")} from ${plural(o.monitors.enabled, "monitor")} and ${plural(o.agents.total, "agent")}.</p></div>
        <div class="actions"><button class="btn" data-action="refresh">${icon("refresh")} Refresh</button></div>
      </div>
      <div class="stats">
        ${statTile("Total", o.total, "", "#/certificates")}
        ${statTile("Healthy", c.ok, "ok", "#/certificates?status=ok")}
        ${statTile(`Expiring ≤ ${o.settings.warning_days}d`, c.warning, "warning", "#/certificates?status=warning")}
        ${statTile(`Critical ≤ ${o.settings.critical_days}d`, c.critical, "critical", "#/certificates?status=critical")}
        ${statTile("Expired", c.expired, "expired", "#/certificates?status=expired")}
        ${statTile("Invalid / errors", problems, "error", "#/certificates?status=invalid,error")}
      </div>
      <div class="grid grid-2">
        <div class="card">
          <div class="card-head"><h2>Expiry distribution</h2></div>
          <div class="card-body"><div class="bars">
            ${o.buckets.map((b, i) => html`<div class="bar-row"><span class="name">${b.label}</span>
              <div class="bar-track"><div class="bar-fill b${i}" data-width="${(b.count / maxBucket) * 100}"></div></div>
              <span class="num">${b.count}</span></div>`)}
          </div></div>
        </div>
        <div class="card">
          <div class="card-head"><h2>Sources</h2></div>
          <div class="card-body">
            <dl class="kv">
              <dt>Monitors</dt><dd>${o.monitors.enabled} enabled <span class="faint">of ${o.monitors.total}</span> · <a href="#/monitors">manage</a></dd>
              <dt>Agents</dt><dd>${o.agents.online} online <span class="faint">of ${o.agents.total}</span>
                ${o.agents.offline > 0 ? html` · <span class="pill critical">${o.agents.offline} offline</span>` : ""}
                ${o.agents.never_connected > 0 ? html` · <span class="pill pending">${o.agents.never_connected} awaiting first report</span>` : ""} · <a href="#/agents">manage</a></dd>
            </dl>
            <h3 class="mt">Top issuers</h3>
            <div class="bars mt">
              ${issuers.map(([name, n]) => html`<div class="bar-row"><span class="name" title="${name}">${name}</span>
                <div class="bar-track"><div class="bar-fill" data-width="${(n / maxIssuer) * 100}"></div></div>
                <span class="num">${n}</span></div>`)}
            </div>
          </div>
        </div>
      </div>
      <div class="card mt">
        <div class="card-head"><h2>Needs attention</h2><a href="#/certificates?status=warning,critical,expired,invalid,error">View all</a></div>
        ${o.attention.length ? certTable(o.attention) : html`<div class="empty"><h3>All clear</h3><p>Every certificate is healthy.</p></div>`}
      </div>
      <div class="card mt">
        <div class="card-head"><h2>Recent notifications</h2><a href="#/webhooks">Webhooks</a></div>
        ${o.recent_deliveries.length ? deliveriesTable(o.recent_deliveries, false)
          : html`<div class="empty"><p>No notifications sent yet. <a href="#/webhooks">Configure a webhook</a> to get alerted.</p></div>`}
      </div>`);
    applyBarWidths();
  };
  pageActions.refresh = load;
  pageActions["open-cert"] = (el) => { location.hash = `#/certificates/${el.dataset.id}`; };
  await load();
  const timer = setInterval(() => { if (!document.hidden && !$("#modal-root").innerHTML) load().catch(() => {}); }, 30000);
  pageCleanup = () => clearInterval(timer);
}

function statTile(label, value, cls, href) {
  return html`<a class="stat" href="${href}"><div class="label">${cls ? html`<span class="dot ${cls}"></span>` : ""}${label}</div>
    <div class="value">${value}</div></a>`;
}

// CSP forbids inline style attributes, so widths are applied via CSSOM.
function applyBarWidths() {
  requestAnimationFrame(() => $$("[data-width]").forEach((el) => { el.style.width = `${el.dataset.width}%`; }));
}

function certTable(items) {
  return html`<div class="table-wrap"><table>
    <thead><tr><th>Status</th><th>Certificate</th><th>Issuer</th><th>Expires</th><th class="num">Days</th><th>Source</th></tr></thead>
    <tbody>${items.map((c) => html`<tr class="clickable" data-action="open-cert" data-id="${c.id}">
      <td>${statusPill(c.status)}</td>
      <td><div class="truncate"><strong>${c.subject_cn || (c.sans && c.sans[0]) || c.location}</strong></div>
        <div class="sub truncate mono">${c.location}</div></td>
      <td><div class="truncate">${c.issuer_org || c.issuer_cn || "—"}</div></td>
      <td class="nowrap">${fmtDate(c.not_after)}</td>
      <td class="num">${daysCell(c)}</td>
      <td><span class="tag">${c.source_kind}</span> ${c.source_name}</td>
    </tr>`)}</tbody></table></div>`;
}

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

async function pageCertificates({ query }) {
  const PAGE = 100;
  const f = {
    q: query.get("q") || "",
    status: query.get("status") || "",
    source: query.get("source") || "",
    source_id: query.get("source_id") || "",
    offset: parseInt(query.get("offset") || "0", 10) || 0,
  };
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(f)) if (v) qs.set(k, v);
  qs.set("limit", PAGE);
  const data = await api("GET", `/certificates?${qs}`);

  const statusOpts = [
    ["", "All statuses"], ["ok", "OK"], ["warning", "Expiring"], ["critical", "Critical"], ["expired", "Expired"],
    ["invalid", "Invalid"], ["error", "Error"], ["warning,critical,expired,invalid,error", "Needs attention"],
    ["invalid,error", "Invalid / errors"],
  ];
  if (f.status && !statusOpts.some((o) => o[0] === f.status)) statusOpts.push([f.status, f.status]);

  setView(html`
    <div class="page-head"><div><h1>Certificates</h1><p>Every certificate observed by monitors and agents.</p></div></div>
    <div class="card">
      <form class="toolbar" data-form="filter">
        <input type="search" name="q" placeholder="Search name, SAN, location, issuer, fingerprint…" value="${f.q}" aria-label="Search">
        <select name="status" aria-label="Status">${statusOpts.map(([v, l]) => html`<option value="${v}" ${v === f.status ? "selected" : ""}>${l}</option>`)}</select>
        <select name="source" aria-label="Source">
          <option value="">All sources</option>
          <option value="monitor" ${f.source === "monitor" ? "selected" : ""}>Monitors</option>
          <option value="agent" ${f.source === "agent" ? "selected" : ""}>Agents</option>
        </select>
        ${f.source_id ? html`<span class="tag">${f.source} #${f.source_id} <a href="#/certificates" aria-label="Clear source filter">×</a></span>` : ""}
        <span class="faint">${data.total} result${data.total === 1 ? "" : "s"}</span>
      </form>
      ${data.items.length ? certTable(data.items) : html`<div class="empty"><h3>No certificates match</h3><p>Try a different filter.</p></div>`}
      ${data.total > PAGE ? html`<div class="pager">
        <span>${data.offset + 1}–${data.offset + data.items.length} of ${data.total}</span>
        <span class="actions">
          <button class="btn sm" data-action="page" data-offset="${Math.max(0, data.offset - PAGE)}" ${data.offset === 0 ? "disabled" : ""}>Previous</button>
          <button class="btn sm" data-action="page" data-offset="${data.offset + PAGE}" ${data.offset + PAGE >= data.total ? "disabled" : ""}>Next</button>
        </span></div>` : ""}
    </div>`);

  const apply = (over = {}) => {
    const form = $("form[data-form=filter]");
    const n = new URLSearchParams();
    const vals = { q: form.q.value.trim(), status: form.status.value, source: form.source.value, source_id: f.source_id, ...over };
    if (vals.source !== f.source) vals.source_id = "";
    for (const [k, v] of Object.entries(vals)) if (v) n.set(k, v);
    const s = n.toString();
    location.hash = `#/certificates${s ? `?${s}` : ""}`;
  };
  pageForms.filter = () => apply();
  pageActions["open-cert"] = (el) => { location.hash = `#/certificates/${el.dataset.id}`; };
  pageActions.page = (el) => apply({ offset: el.dataset.offset === "0" ? "" : el.dataset.offset });
  $$("form[data-form=filter] select").forEach((s) => s.addEventListener("change", () => apply()));
  let t;
  const search = $("form[data-form=filter] [name=q]");
  search.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => apply(), 400); });
  if (f.q) { search.focus(); search.setSelectionRange(f.q.length, f.q.length); }
}

async function pageCertificate({ params }) {
  const id = params[0];
  const { certificate: c, events } = await api("GET", `/certificates/${id}`);
  const name = c.subject_cn || (c.sans && c.sans[0]) || c.location;
  const validity = (v, err) => (v === null || v === undefined ? html`<span class="faint">not checked</span>`
    : v ? html`<span class="pill ok">valid</span>` : html`<span class="pill invalid">failed</span> <span class="muted">${err}</span>`);
  const eventDot = { discovered: "ok", renewed: "ok", recovered: "ok", error: "error" };

  setView(html`
    <div class="page-head">
      <div><a href="#/certificates" class="faint">← Certificates</a>
        <h1 class="mt">${name} ${statusPill(c.status)}</h1>
        <p class="mono">${c.location}</p></div>
      <div class="actions">
        ${c.source_kind === "monitor" ? html`<button class="btn" data-action="scan">${icon("refresh")} Scan now</button>` : ""}
        ${c.pem_chain && c.pem_chain.length ? html`<a class="btn" href="/api/v1/certificates/${c.id}/pem" download>${icon("download")} Download PEM</a>` : ""}
      </div>
    </div>
    ${c.last_error ? html`<div class="callout crit"><strong>Last check failed:</strong> ${c.last_error}
      ${c.fingerprint_sha256 ? " (showing the last successfully observed certificate)" : ""}</div>` : ""}
    <div class="grid grid-2">
      <div class="card"><div class="card-head"><h2>Validity</h2></div><div class="card-body"><dl class="kv">
        <dt>Expires</dt><dd>${fmtDateTime(c.not_after)} ${c.days_remaining !== null ? html`· ${daysCell(c)}` : ""}</dd>
        <dt>Valid from</dt><dd>${fmtDateTime(c.not_before)}</dd>
        <dt>Chain of trust</dt><dd>${validity(c.chain_valid, c.chain_error)}</dd>
        <dt>Hostname</dt><dd>${validity(c.hostname_valid, c.hostname_error)}</dd>
        ${c.tls_version ? html`<dt>TLS version</dt><dd>${c.tls_version}</dd>` : ""}
        <dt>Source</dt><dd><span class="tag">${c.source_kind}</span> ${c.source_name}</dd>
        <dt>First seen</dt><dd>${fmtDateTime(c.first_seen_at)}</dd>
        <dt>Last observed</dt><dd>${fmtDateTime(c.last_seen_at)} <span class="faint">(${timeAgo(c.last_seen_at)})</span></dd>
        ${Object.keys(c.labels || {}).length ? html`<dt>Labels</dt><dd>${labelsTags(c.labels)}</dd>` : ""}
      </dl></div></div>
      <div class="card"><div class="card-head"><h2>Certificate</h2></div><div class="card-body"><dl class="kv">
        <dt>Subject</dt><dd>${c.subject || "—"}</dd>
        <dt>Alternative names</dt><dd>${c.sans && c.sans.length ? c.sans.map((s) => html`<span class="tag">${s}</span>`) : "—"}</dd>
        <dt>Issuer</dt><dd>${c.issuer || "—"}</dd>
        <dt>Serial</dt><dd class="mono">${c.serial || "—"}</dd>
        <dt>SHA-256</dt><dd class="mono">${c.fingerprint_sha256 || "—"}</dd>
        <dt>Key</dt><dd>${c.key_algorithm ? `${c.key_algorithm}${c.key_size ? ` ${c.key_size}-bit` : ""}` : "—"}</dd>
        <dt>Signature</dt><dd>${c.signature_algorithm || "—"}</dd>
        <dt>Flags</dt><dd>${c.is_ca ? html`<span class="tag">CA</span>` : ""}${c.self_signed ? html`<span class="tag">self-signed</span>` : ""}${!c.is_ca && !c.self_signed ? "—" : ""}</dd>
      </dl></div></div>
    </div>
    <div class="grid grid-2 mt">
      <div class="card"><div class="card-head"><h2>History</h2></div><div class="card-body">
        ${events.length ? html`<ul class="timeline">${events.map((e) => html`<li><span class="dot ${eventDot[e.type] || ""}"></span>
          <div><strong>${e.type}</strong> <span class="when">${fmtDateTime(e.created_at)}</span><div class="muted">${e.message}</div>
          ${e.not_after ? html`<div class="faint">valid until ${fmtDate(e.not_after)}</div>` : ""}</div></li>`)}</ul>`
          : html`<p class="muted">No history yet.</p>`}
      </div></div>
      <div class="card"><div class="card-head"><h2>Chain (${(c.pem_chain || []).length})</h2>
        ${c.pem_chain && c.pem_chain.length ? html`<button class="btn sm" data-action="copy" data-text="${c.pem_chain.join("")}">${icon("copy")} Copy</button>` : ""}</div>
        <div class="card-body">${c.pem_chain && c.pem_chain.length ? html`<pre class="code">${c.pem_chain.join("\n")}</pre>` : html`<p class="muted">Not available.</p>`}</div>
      </div>
    </div>`);

  pageActions.scan = async (el) => {
    el.disabled = true;
    try { await api("POST", `/monitors/${c.source_id}/scan`); toast("Scan complete"); route(); }
    catch (err) { toast(err.message, "error"); el.disabled = false; }
  };
}

// ---------------------------------------------------------------------------
// Monitors
// ---------------------------------------------------------------------------

const INTERVALS = [[300, "Every 5 minutes"], [900, "Every 15 minutes"], [3600, "Every hour"], [21600, "Every 6 hours"],
  [43200, "Every 12 hours"], [86400, "Every day"]];

function intervalSelect(name, value) {
  const opts = INTERVALS.filter(([s]) => s >= (state.meta?.min_monitor_interval_seconds || 60));
  if (!opts.some(([s]) => s === value)) opts.push([value, `Every ${fmtInterval(value)}`]);
  return html`<select name="${name}">${opts.map(([s, l]) => html`<option value="${s}" ${s === value ? "selected" : ""}>${l}</option>`)}</select>`;
}

async function pageMonitors() {
  const monitors = await api("GET", "/monitors");
  setView(html`
    <div class="page-head">
      <div><h1>Monitors</h1><p>TLS endpoints scanned directly by the Validthru server.</p></div>
      <div class="actions">
        <button class="btn" data-action="bulk">Bulk import</button>
        <button class="btn primary" data-action="add">${icon("plus")} Add monitor</button>
      </div>
    </div>
    <div class="card">
      ${monitors.length ? html`<div class="table-wrap"><table>
        <thead><tr><th>Status</th><th>Monitor</th><th>Expires</th><th class="num">Days</th><th>Interval</th><th>Last scan</th><th></th></tr></thead>
        <tbody>${monitors.map((m) => {
          const c = m.certificate;
          return html`<tr>
            <td>${!m.enabled ? html`<span class="pill">paused</span>` : c ? statusPill(c.status) : html`<span class="pill pending">pending</span>`}</td>
            <td><div class="truncate"><strong>${c ? html`<a href="#/certificates/${c.id}">${m.name}</a>` : m.name}</strong></div>
              <div class="sub mono truncate">${m.protocol !== "tls" ? `${m.protocol}://` : ""}${m.host}:${m.port}${m.server_name ? ` (SNI ${m.server_name})` : ""}</div>
              ${c && c.last_error ? html`<div class="sub truncate" title="${c.last_error}">⚠ ${c.last_error}</div>` : ""}</td>
            <td class="nowrap">${c ? fmtDate(c.not_after) : "—"}</td>
            <td class="num">${c ? daysCell(c) : ""}</td>
            <td>${fmtInterval(m.interval_seconds)}</td>
            <td class="nowrap" title="${fmtDateTime(m.last_scan_at)}">${timeAgo(m.last_scan_at)}</td>
            <td class="right nowrap">
              <button class="btn sm" data-action="scan" data-id="${m.id}">Scan</button>
              <button class="btn sm" data-action="edit" data-id="${m.id}">Edit</button>
              <button class="btn sm danger" data-action="delete" data-id="${m.id}" data-name="${m.name}">Delete</button>
            </td></tr>`;
        })}</tbody></table></div>`
        : html`<div class="empty"><h3>No monitors yet</h3>
          <p>Add websites, APIs, mail servers or any TLS endpoint reachable from this server. Validthru checks expiry, chain trust and hostname validity.</p>
          <button class="btn primary" data-action="add">${icon("plus")} Add monitor</button></div>`}
    </div>`);

  const byId = Object.fromEntries(monitors.map((m) => [String(m.id), m]));
  pageActions.add = () => monitorForm();
  pageActions.edit = (el) => monitorForm(byId[el.dataset.id]);
  pageActions.bulk = bulkImportForm;
  pageActions.scan = async (el) => {
    el.disabled = true;
    el.textContent = "Scanning…";
    try {
      const c = await api("POST", `/monitors/${el.dataset.id}/scan`);
      toast(c.last_error ? `Scan failed: ${c.last_error}` : "Scan complete", c.last_error ? "error" : "");
    } catch (err) { toast(err.message, "error"); }
    route();
  };
  pageActions.delete = async (el) => {
    if (!(await confirmDialog("Delete monitor", `Delete "${el.dataset.name}" and its certificate history?`))) return;
    try { await api("DELETE", `/monitors/${el.dataset.id}`); toast("Monitor deleted"); route(); }
    catch (err) { toast(err.message, "error"); }
  };
}

function monitorForm(m) {
  const edit = !!m;
  m = m || { name: "", host: "", port: 443, server_name: "", protocol: "tls", interval_seconds: 3600, enabled: true, labels: {} };
  const protocols = state.meta?.protocols || ["tls"];
  openModal({
    title: edit ? "Edit monitor" : "Add monitor",
    body: html`<form data-form="monitor" id="monitor-form">
      ${edit ? html`<div class="row-fields">
          <label class="field"><span>Host</span><input type="text" name="host" value="${m.host}" required></label>
          <label class="field"><span>Port</span><input type="number" name="port" value="${m.port}" min="1" max="65535" required></label>
        </div>` : html`<label class="field"><span>Endpoint</span>
          <input type="text" name="target" placeholder="example.com, api.example.com:8443 or https://example.com" required>
          <small>Hostname, host:port or URL. Port defaults to 443.</small></label>`}
      <label class="field"><span>Name</span><input type="text" name="name" value="${m.name}" placeholder="Defaults to the hostname"></label>
      <div class="row-fields">
        <label class="field"><span>Check interval</span>${intervalSelect("interval_seconds", m.interval_seconds)}</label>
        <label class="field"><span>Protocol</span><select name="protocol">${protocols.map((p) => html`<option value="${p}" ${p === m.protocol ? "selected" : ""}>${p === "tls" ? "TLS (direct)" : `${p.toUpperCase()} STARTTLS`}</option>`)}</select></label>
      </div>
      <label class="field"><span>SNI / hostname to verify</span><input type="text" name="server_name" value="${m.server_name}" placeholder="Defaults to host">
        <small>Set when connecting by IP or to a load balancer serving many names.</small></label>
      <label class="field"><span>Labels</span><textarea name="labels" rows="2" placeholder="env=prod&#10;team=platform">${formatLabels(m.labels)}</textarea>
        <small>One key=value per line. Labels can be used to route webhook notifications.</small></label>
      <label class="check mt"><input type="checkbox" name="enabled" ${m.enabled ? "checked" : ""}> Enabled</label>
    </form>`,
    foot: html`<button class="btn" data-action="modal-close">Cancel</button>
      <button class="btn primary" type="submit" form="monitor-form">${edit ? "Save" : "Add monitor"}</button>`,
    actions: {
      "form:monitor": (form) => submitting(form, async () => {
        const body = {
          name: form.name.value.trim(), server_name: form.server_name.value.trim(), protocol: form.protocol.value,
          interval_seconds: parseInt(form.interval_seconds.value, 10), enabled: form.enabled.checked,
          labels: parseLabels(form.labels.value),
        };
        if (edit) { body.host = form.host.value.trim(); body.port = parseInt(form.port.value, 10); } else { body.target = form.target.value.trim(); }
        await api(edit ? "PUT" : "POST", edit ? `/monitors/${m.id}` : "/monitors", body);
        closeModal();
        toast(edit ? "Monitor saved" : "Monitor added; first scan starting");
        route();
      }),
    },
  });
}

function bulkImportForm() {
  openModal({
    title: "Bulk import monitors",
    body: html`<form data-form="bulk" id="bulk-form">
      <label class="field"><span>Endpoints</span>
        <textarea name="targets" rows="10" placeholder="example.com&#10;api.example.com:8443&#10;smtp://mail.example.com" required></textarea>
        <small>One per line. Lines starting with # are ignored.</small></label>
      <div class="row-fields">
        <label class="field"><span>Check interval</span>${intervalSelect("interval_seconds", 3600)}</label>
        <label class="field"><span>Labels</span><input type="text" name="labels" placeholder="env=prod, team=web"></label>
      </div>
      <div id="bulk-result"></div>
    </form>`,
    foot: html`<button class="btn" data-action="modal-close">Close</button>
      <button class="btn primary" type="submit" form="bulk-form">Import</button>`,
    actions: {
      "form:bulk": (form) => submitting(form, async () => {
        const res = await api("POST", "/monitors/bulk", {
          targets: form.targets.value.split("\n"), interval_seconds: parseInt(form.interval_seconds.value, 10),
          labels: parseLabels(form.labels.value),
        });
        const failed = res.results.filter((r) => r.error);
        $("#bulk-result").innerHTML = esc(html`<div class="callout ${failed.length ? "" : "info"} mt">
          Imported ${res.created} monitor${res.created === 1 ? "" : "s"}.
          ${failed.length ? html`<br>${failed.length} skipped:<br>${failed.map((f) => html`<span class="mono">${f.target}</span>: ${f.error}<br>`)}` : ""}</div>`);
        if (res.created) toast(`Imported ${res.created} monitors`);
        if (!failed.length) { closeModal(); route(); }
      }),
    },
  });
}

// ---------------------------------------------------------------------------
// Agents
// ---------------------------------------------------------------------------

async function pageAgents() {
  const agents = await api("GET", "/agents");
  setView(html`
    <div class="page-head">
      <div><h1>Agents</h1><p>Lightweight collectors that report certificates from private hosts and internal networks.</p></div>
      <div class="actions"><button class="btn primary" data-action="add">${icon("plus")} Add agent</button></div>
    </div>
    <div class="card">
      ${agents.length ? html`<div class="table-wrap"><table>
        <thead><tr><th>Status</th><th>Agent</th><th>Host</th><th>Version</th><th class="num">Certificates</th><th>Last report</th><th></th></tr></thead>
        <tbody>${agents.map((a) => html`<tr>
          <td>${!a.last_seen_at ? html`<span class="pill pending">never connected</span>` : a.online ? html`<span class="pill online"><span class="dot ok"></span>online</span>` : html`<span class="pill critical"><span class="dot critical"></span>offline</span>`}</td>
          <td><strong><a href="#/certificates?source=agent&source_id=${a.id}">${a.name}</a></strong><div>${labelsTags(a.labels)}</div></td>
          <td>${a.hostname || html`<span class="faint">—</span>`}<div class="sub">${a.os ? `${a.os}/${a.arch}` : ""}${a.last_ip ? ` · ${a.last_ip}` : ""}</div></td>
          <td class="mono">${a.version || "—"}</td>
          <td class="num">${a.certificate_count}</td>
          <td class="nowrap" title="${fmtDateTime(a.last_seen_at)}">${timeAgo(a.last_seen_at)}</td>
          <td class="right nowrap">
            <button class="btn sm" data-action="setup" data-id="${a.id}">Setup</button>
            <button class="btn sm" data-action="edit" data-id="${a.id}">Edit</button>
            <button class="btn sm danger" data-action="delete" data-id="${a.id}" data-name="${a.name}">Delete</button>
          </td></tr>`)}</tbody></table></div>`
        : html`<div class="empty"><h3>No agents yet</h3>
          <p>Agents run on your internal hosts, read certificate files and scan endpoints the server cannot reach, then report to Validthru over HTTPS.</p>
          <button class="btn primary" data-action="add">${icon("plus")} Add agent</button></div>`}
    </div>`);

  const byId = Object.fromEntries(agents.map((a) => [String(a.id), a]));
  pageActions.add = () => agentForm();
  pageActions.edit = (el) => agentForm(byId[el.dataset.id]);
  pageActions.setup = async (el) => {
    const a = byId[el.dataset.id];
    if (!(await confirmDialog("Generate new token", `Showing setup instructions requires generating a new token for "${a.name}". The old token stops working immediately.`, { confirmLabel: "Generate token", danger: false }))) return;
    try { const res = await api("POST", `/agents/${a.id}/rotate-token`); agentTokenModal(a, res.token); }
    catch (err) { toast(err.message, "error"); }
  };
  pageActions.delete = async (el) => {
    if (!(await confirmDialog("Delete agent", `Delete "${el.dataset.name}"? All certificates it reported will be removed and its token revoked.`))) return;
    try { await api("DELETE", `/agents/${el.dataset.id}`); toast("Agent deleted"); route(); }
    catch (err) { toast(err.message, "error"); }
  };
}

function agentForm(a) {
  const edit = !!a;
  openModal({
    title: edit ? "Edit agent" : "Add agent",
    body: html`<form data-form="agent" id="agent-form">
      <label class="field"><span>Name</span><input type="text" name="name" value="${a ? a.name : ""}" placeholder="e.g. dc1-web-01" required></label>
      <label class="field"><span>Labels</span><textarea name="labels" rows="3" placeholder="env=prod&#10;site=dc1">${formatLabels(a ? a.labels : {})}</textarea>
        <small>Applied to every certificate this agent reports. Server-side labels override labels set in the agent config.</small></label>
    </form>`,
    foot: html`<button class="btn" data-action="modal-close">Cancel</button>
      <button class="btn primary" type="submit" form="agent-form">${edit ? "Save" : "Create agent"}</button>`,
    actions: {
      "form:agent": (form) => submitting(form, async () => {
        const body = { name: form.name.value.trim(), labels: parseLabels(form.labels.value) };
        if (edit) {
          await api("PUT", `/agents/${a.id}`, body);
          closeModal(); toast("Agent saved"); route();
        } else {
          const res = await api("POST", "/agents", body);
          agentTokenModal(res.agent, res.token);
        }
      }),
    },
  });
}

function agentTokenModal(agent, tok) {
  const origin = state.meta?.base_url || location.origin;
  const yaml = `server_url: ${origin}
token: ${tok}
interval: 1h

# Certificate files and directories on this host.
paths:
  - /etc/ssl/certs/myapp.pem
  - path: /etc/nginx/ssl
    recursive: true

# TLS endpoints reachable from this host (internal services).
endpoints:
  - address: 10.0.0.12:8443
    server_name: internal.example.lan

# Private CAs used to verify the chains of discovered certificates.
trust:
  ca_files: []
`;
  const docker = `docker run -d --name validthru-agent --restart unless-stopped \\
  -v /etc/validthru/agent.yaml:/etc/validthru/agent.yaml:ro \\
  -v /etc/ssl:/etc/ssl:ro \\
  ghcr.io/aarondennis07/validthru-agent:latest`;
  openModal({
    title: `Set up "${agent.name}"`,
    wide: true,
    body: html`
      <div class="callout">Copy the token now. It is shown only once; you can generate a new one later from the agent list.</div>
      <label class="field"><span>Agent token</span>
        <div class="secret-box"><code>${tok}</code><button class="btn" data-action="copy" data-text="${tok}">${icon("copy")} Copy</button></div></label>
      <h3 class="mt">1. Create <code>/etc/validthru/agent.yaml</code></h3>
      <pre class="code mt">${yaml}</pre>
      <div class="actions mt"><button class="btn sm" data-action="copy" data-text="${yaml}">${icon("copy")} Copy config</button></div>
      <h3 class="mt">2. Run the agent</h3>
      <p class="muted">Install the <code>validthru-agent</code> binary and enable the bundled systemd unit:</p>
      <pre class="code">sudo install -m 0755 validthru-agent /usr/local/bin/
sudo validthru-agent -config /etc/validthru/agent.yaml -check
sudo systemctl enable --now validthru-agent</pre>
      <p class="muted mt">Or with Docker (mount the directories holding your certificates):</p>
      <pre class="code">${docker}</pre>
      <p class="hint mt">Use <code>validthru-agent -dry-run</code> to preview what will be reported.</p>`,
    foot: html`<button class="btn primary" data-action="done">Done</button>`,
    actions: { done: () => { closeModal(); route(); } },
  });
}

// ---------------------------------------------------------------------------
// Webhooks
// ---------------------------------------------------------------------------

const EVENT_INFO = {
  "certificate.expiring": "Crossed one of the expiry thresholds",
  "certificate.expired": "Passed its expiry date",
  "certificate.invalid": "Untrusted chain or hostname mismatch",
  "certificate.error": "Endpoint unreachable or file unreadable",
  "certificate.renewed": "A new certificate replaced the old one",
  "certificate.recovered": "A previous problem was resolved",
  "agent.offline": "An agent stopped reporting",
  "agent.recovered": "An offline agent is reporting again",
};
const FORMAT_LABEL = { json: "Generic JSON (signed)", slack: "Slack", discord: "Discord", teams: "Microsoft Teams", googlechat: "Google Chat" };

async function pageWebhooks() {
  const [hooks, deliveries] = await Promise.all([api("GET", "/webhooks"), api("GET", "/deliveries?limit=50")]);
  setView(html`
    <div class="page-head">
      <div><h1>Webhooks</h1><p>Send notifications to Slack, Teams, Discord or any HTTP endpoint when conditions are met.</p></div>
      <div class="actions"><button class="btn primary" data-action="add">${icon("plus")} Add webhook</button></div>
    </div>
    <div class="card">
      ${hooks.length ? html`<div class="table-wrap"><table>
        <thead><tr><th>Webhook</th><th>Format</th><th>Conditions</th><th>Filters</th><th>Status</th><th></th></tr></thead>
        <tbody>${hooks.map((w) => html`<tr>
          <td><strong>${w.name}</strong><div class="sub mono truncate">${safeHost(w.url)}</div></td>
          <td>${FORMAT_LABEL[w.format] || w.format}</td>
          <td><div class="truncate">${w.events.map((e) => html`<span class="tag">${e.replace("certificate.", "cert.")}</span>`)}</div>
            ${w.events.includes("certificate.expiring") ? html`<div class="sub">at ${w.expiry_thresholds.join(", ")} days</div>` : ""}</td>
          <td>${webhookFilterSummary(w)}</td>
          <td>${w.enabled ? html`<span class="pill ok">enabled</span>` : html`<span class="pill">disabled</span>`}</td>
          <td class="right nowrap">
            <button class="btn sm" data-action="test" data-id="${w.id}">Send test</button>
            <button class="btn sm" data-action="edit" data-id="${w.id}">Edit</button>
            <button class="btn sm danger" data-action="delete" data-id="${w.id}" data-name="${w.name}">Delete</button>
          </td></tr>`)}</tbody></table></div>`
        : html`<div class="empty"><h3>No webhooks yet</h3>
          <p>Webhooks notify you when certificates approach expiry, become invalid, fail to be checked, or when agents go offline.</p>
          <button class="btn primary" data-action="add">${icon("plus")} Add webhook</button></div>`}
    </div>
    <div class="card mt">
      <div class="card-head"><h2>Delivery log</h2><button class="btn sm" data-action="reload">${icon("refresh")} Refresh</button></div>
      ${deliveries.length ? deliveriesTable(deliveries, true) : html`<div class="empty"><p>No deliveries yet.</p></div>`}
    </div>`);

  pageActions.add = () => webhookForm();
  pageActions.edit = async (el) => {
    try { webhookForm(await api("GET", `/webhooks/${el.dataset.id}`)); } catch (err) { toast(err.message, "error"); }
  };
  pageActions.reload = route;
  pageActions.test = async (el) => {
    el.disabled = true;
    try {
      const r = await api("POST", `/webhooks/${el.dataset.id}/test`);
      toast(r.ok ? `Test delivered (HTTP ${r.status_code})` : `Test failed: ${r.error}`, r.ok ? "" : "error");
      route();
    } catch (err) { toast(err.message, "error"); el.disabled = false; }
  };
  pageActions.delete = async (el) => {
    if (!(await confirmDialog("Delete webhook", `Delete "${el.dataset.name}" and its delivery history?`))) return;
    try { await api("DELETE", `/webhooks/${el.dataset.id}`); toast("Webhook deleted"); route(); }
    catch (err) { toast(err.message, "error"); }
  };
  addDeliveryActions();
}

function safeHost(u) { try { const x = new URL(u); return `${x.protocol}//${x.host}${x.pathname.length > 1 ? "/…" : ""}`; } catch { return u; } }

function webhookFilterSummary(w) {
  const parts = [];
  if (w.filter_source) parts.push(html`<span class="tag">${w.filter_source}s only</span>`);
  for (const [k, v] of Object.entries(w.filter_labels || {})) parts.push(html`<span class="tag">${k}=${v}</span>`);
  if (w.filter_match) parts.push(html`<span class="tag mono">${w.filter_match}</span>`);
  return parts.length ? parts : html`<span class="faint">all</span>`;
}

function deliveriesTable(ds, withActions) {
  return html`<div class="table-wrap"><table>
    <thead><tr><th>Time</th><th>Webhook</th><th>Event</th><th>Status</th><th class="num">Attempts</th><th>Response</th>${withActions ? html`<th></th>` : ""}</tr></thead>
    <tbody>${ds.map((d) => html`<tr>
      <td class="nowrap" title="${fmtDateTime(d.created_at)}">${timeAgo(d.created_at)}</td>
      <td>${d.webhook_name}</td>
      <td class="mono">${d.event_type}</td>
      <td><span class="pill ${d.status}">${d.status}</span></td>
      <td class="num">${d.attempts}</td>
      <td><div class="truncate" title="${d.last_error}">${d.response_code ? `HTTP ${d.response_code}` : ""} ${d.last_error ? html`<span class="muted">${d.last_error}</span>` : ""}</div>
        ${d.status === "pending" && d.attempts > 0 ? html`<div class="sub">next retry ${timeAgo(d.next_attempt_at)}</div>` : ""}</td>
      ${withActions ? html`<td class="right nowrap"><button class="btn sm" data-action="view-delivery" data-id="${d.id}">Payload</button>
        ${d.status !== "pending" ? html`<button class="btn sm" data-action="retry-delivery" data-id="${d.id}">Redeliver</button>` : ""}</td>` : ""}
    </tr>`)}</tbody></table></div>`;
}

function addDeliveryActions() {
  pageActions["view-delivery"] = async (el) => {
    try {
      const d = await api("GET", `/deliveries/${el.dataset.id}`);
      let pretty = d.payload;
      try { pretty = JSON.stringify(JSON.parse(d.payload), null, 2); } catch { /* keep raw */ }
      openModal({ title: `Delivery #${d.id}`, wide: true, body: html`<dl class="kv">
          <dt>Event</dt><dd class="mono">${d.event_type} · ${d.event_id}</dd>
          <dt>Status</dt><dd><span class="pill ${d.status}">${d.status}</span> after ${d.attempts} attempt(s)</dd>
          ${d.last_error ? html`<dt>Last error</dt><dd>${d.last_error}</dd>` : ""}
        </dl><h3 class="mt">Payload (generic JSON form)</h3><pre class="code mt">${pretty}</pre>` });
    } catch (err) { toast(err.message, "error"); }
  };
  pageActions["retry-delivery"] = async (el) => {
    try { await api("POST", `/deliveries/${el.dataset.id}/retry`); toast("Redelivery queued"); setTimeout(route, 1500); }
    catch (err) { toast(err.message, "error"); }
  };
}

function webhookForm(w) {
  const edit = !!w;
  w = w || {
    name: "", url: "", format: "slack", events: ["certificate.expiring", "certificate.expired", "certificate.invalid", "certificate.error", "certificate.recovered", "agent.offline"],
    expiry_thresholds: [30, 14, 7, 1], filter_source: "", filter_labels: {}, filter_match: "", headers: {}, enabled: true, secret: "",
  };
  const events = state.meta?.events || Object.keys(EVENT_INFO);
  const formats = state.meta?.formats || Object.keys(FORMAT_LABEL);
  openModal({
    title: edit ? "Edit webhook" : "Add webhook",
    wide: true,
    body: html`<form data-form="webhook" id="webhook-form">
      <div class="row-fields">
        <label class="field"><span>Name</span><input type="text" name="name" value="${w.name}" placeholder="e.g. #ops-alerts" required></label>
        <label class="field"><span>Format</span><select name="format">${formats.map((f) => html`<option value="${f}" ${f === w.format ? "selected" : ""}>${FORMAT_LABEL[f] || f}</option>`)}</select></label>
      </div>
      <label class="field"><span>URL</span><input type="url" name="url" value="${w.url}" placeholder="https://hooks.slack.com/services/…" required></label>

      <fieldset><legend>When to notify</legend>
        <div class="checks">${events.map((e) => html`<label class="check"><input type="checkbox" name="events" value="${e}" ${w.events.includes(e) ? "checked" : ""}>
          <span><span class="mono">${e}</span><span class="desc">${EVENT_INFO[e] || ""}</span></span></label>`)}</div>
        <label class="field mt"><span>Expiry thresholds (days)</span><input type="text" name="expiry_thresholds" value="${w.expiry_thresholds.join(", ")}" placeholder="30, 14, 7, 1">
          <small>One notification per certificate as each threshold is crossed.</small></label>
      </fieldset>

      <fieldset><legend>Only for certificates matching</legend>
        <div class="row-fields">
          <label class="field"><span>Source</span><select name="filter_source">
            <option value="" ${!w.filter_source ? "selected" : ""}>Monitors and agents</option>
            <option value="monitor" ${w.filter_source === "monitor" ? "selected" : ""}>Monitors only</option>
            <option value="agent" ${w.filter_source === "agent" ? "selected" : ""}>Agents only</option></select></label>
          <label class="field"><span>Labels (all must match)</span><input type="text" name="filter_labels" value="${Object.entries(w.filter_labels).map(([k, v]) => `${k}=${v}`).join(", ")}" placeholder="env=prod"></label>
        </div>
        <label class="field"><span>Name patterns</span><input type="text" name="filter_match" value="${w.filter_match}" placeholder="*.example.com, !*.staging.example.com">
          <small>Comma-separated globs matched against names, SANs and locations. Prefix with ! to exclude.</small></label>
      </fieldset>

      <fieldset><legend>Delivery</legend>
        <label class="field"><span>Signing secret</span>
          <div class="secret-box"><input type="text" name="secret" value="${w.secret}" placeholder="${edit ? "" : "Generated automatically"}" autocomplete="off">
          <button class="btn" type="button" data-action="gen-secret">Generate</button></div>
          <small>Requests carry <code>X-Validthru-Signature: t=…,v1=HMAC-SHA256(secret, "t.body")</code>.</small></label>
        <label class="field"><span>Extra headers</span><textarea name="headers" rows="2" placeholder="Authorization: Bearer …">${Object.entries(w.headers).map(([k, v]) => `${k}: ${v}`).join("\n")}</textarea></label>
        <label class="check mt"><input type="checkbox" name="enabled" ${w.enabled ? "checked" : ""}> Enabled</label>
      </fieldset>
    </form>`,
    foot: html`<button class="btn" data-action="modal-close">Cancel</button>
      <button class="btn primary" type="submit" form="webhook-form">${edit ? "Save" : "Create webhook"}</button>`,
    actions: {
      "gen-secret": () => {
        const b = new Uint8Array(24);
        crypto.getRandomValues(b);
        $("#webhook-form [name=secret]").value = `whsec_${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")}`;
      },
      "form:webhook": (form) => submitting(form, async () => {
        const thresholds = form.expiry_thresholds.value.split(/[,\s]+/).filter(Boolean).map((x) => {
          const n = Number(x);
          if (!Number.isInteger(n)) throw new Error(`Invalid threshold "${x}"`);
          return n;
        });
        const body = {
          name: form.name.value.trim(), url: form.url.value.trim(), format: form.format.value,
          events: $$("[name=events]:checked", form).map((c) => c.value), expiry_thresholds: thresholds,
          filter_source: form.filter_source.value, filter_labels: parseLabels(form.filter_labels.value),
          filter_match: form.filter_match.value.trim(), headers: parseHeaders(form.headers.value), enabled: form.enabled.checked,
        };
        const secret = form.secret.value.trim();
        if (edit || secret) body.secret = secret;
        await api(edit ? "PUT" : "POST", edit ? `/webhooks/${w.id}` : "/webhooks", body);
        closeModal();
        toast(edit ? "Webhook saved" : "Webhook created. Use \"Send test\" to verify it.");
        route();
      }),
    },
  });
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

async function pageSettings() {
  const [settings, users, tokens] = await Promise.all([api("GET", "/settings"), api("GET", "/users"), api("GET", "/tokens")]);
  setView(html`
    <div class="page-head"><div><h1>Settings</h1><p>Thresholds, accounts and API access.</p></div></div>
    <div class="grid grid-2">
      <div class="card"><div class="card-head"><h2>Status thresholds</h2></div><div class="card-body">
        <form data-form="settings">
          <div class="row-fields">
            <label class="field"><span>Warning (days)</span><input type="number" name="warning_days" min="1" max="3650" value="${settings.warning_days}" required></label>
            <label class="field"><span>Critical (days)</span><input type="number" name="critical_days" min="1" max="3650" value="${settings.critical_days}" required></label>
          </div>
          <p class="hint">Controls the dashboard status. Webhook thresholds are configured per webhook.</p>
          <button class="btn primary mt" type="submit">Save</button>
        </form>
      </div></div>
      <div class="card"><div class="card-head"><h2>Change password</h2></div><div class="card-body">
        <form data-form="password">
          <label class="field"><span>Current password</span><input type="password" name="current_password" autocomplete="current-password" required></label>
          <label class="field"><span>New password</span><input type="password" name="new_password" autocomplete="new-password" minlength="8" required></label>
          <button class="btn primary mt" type="submit">Update password</button>
        </form>
      </div></div>
    </div>
    <div class="card mt"><div class="card-head"><h2>Users</h2><button class="btn sm" data-action="add-user">${icon("plus")} Add user</button></div>
      <div class="table-wrap"><table><thead><tr><th>Username</th><th>Created</th><th></th></tr></thead>
      <tbody>${users.map((u) => html`<tr><td><strong>${u.username}</strong>${u.id === state.user.id ? html` <span class="tag">you</span>` : ""}</td>
        <td>${fmtDate(u.created_at)}</td>
        <td class="right">${u.id !== state.user.id ? html`<button class="btn sm danger" data-action="delete-user" data-id="${u.id}" data-name="${u.username}">Delete</button>` : ""}</td></tr>`)}</tbody></table></div>
    </div>
    <div class="card mt"><div class="card-head"><h2>API tokens</h2><button class="btn sm" data-action="add-token">${icon("plus")} Create token</button></div>
      ${tokens.length ? html`<div class="table-wrap"><table><thead><tr><th>Name</th><th>Prefix</th><th>Created</th><th>Last used</th><th></th></tr></thead>
        <tbody>${tokens.map((t) => html`<tr><td><strong>${t.name}</strong></td><td class="mono">${t.prefix}…</td><td>${fmtDate(t.created_at)}</td>
          <td>${timeAgo(t.last_used_at)}</td>
          <td class="right"><button class="btn sm danger" data-action="delete-token" data-id="${t.id}" data-name="${t.name}">Revoke</button></td></tr>`)}</tbody></table></div>`
        : html`<div class="empty"><p>API tokens authenticate scripts and automation (<code>Authorization: Bearer vtk_…</code>).</p></div>`}
    </div>
    <div class="card mt"><div class="card-head"><h2>About</h2></div><div class="card-body"><dl class="kv">
      <dt>Version</dt><dd class="mono">${state.meta.version} (${state.meta.commit})</dd>
      <dt>Source</dt><dd><a href="https://github.com/AaronDennis07/Validthru" target="_blank" rel="noopener noreferrer">github.com/AaronDennis07/Validthru</a></dd>
    </dl></div></div>`);

  pageForms.settings = (form) => submitting(form, async () => {
    state.settings = await api("PUT", "/settings", { warning_days: parseInt(form.warning_days.value, 10), critical_days: parseInt(form.critical_days.value, 10) });
    toast("Settings saved");
  });
  pageForms.password = (form) => submitting(form, async () => {
    await api("PUT", "/me/password", { current_password: form.current_password.value, new_password: form.new_password.value });
    form.reset();
    toast("Password updated; other sessions were signed out");
  });
  pageActions["add-user"] = () => openModal({
    title: "Add user",
    body: html`<form data-form="user" id="user-form">
      <label class="field"><span>Username</span><input type="text" name="username" required autocomplete="off"></label>
      <label class="field"><span>Password</span><input type="password" name="password" minlength="8" required autocomplete="new-password"></label>
      <p class="hint">All users have full administrative access.</p></form>`,
    foot: html`<button class="btn" data-action="modal-close">Cancel</button><button class="btn primary" type="submit" form="user-form">Add user</button>`,
    actions: {
      "form:user": (form) => submitting(form, async () => {
        await api("POST", "/users", { username: form.username.value.trim(), password: form.password.value });
        closeModal(); toast("User added"); route();
      }),
    },
  });
  pageActions["delete-user"] = async (el) => {
    if (!(await confirmDialog("Delete user", `Delete user "${el.dataset.name}"?`))) return;
    try { await api("DELETE", `/users/${el.dataset.id}`); toast("User deleted"); route(); } catch (err) { toast(err.message, "error"); }
  };
  pageActions["add-token"] = () => openModal({
    title: "Create API token",
    body: html`<form data-form="token" id="token-form">
      <label class="field"><span>Name</span><input type="text" name="name" placeholder="e.g. backup-script" required></label></form>`,
    foot: html`<button class="btn" data-action="modal-close">Cancel</button><button class="btn primary" type="submit" form="token-form">Create</button>`,
    actions: {
      "form:token": (form) => submitting(form, async () => {
        const res = await api("POST", "/tokens", { name: form.name.value.trim() });
        openModal({
          title: "API token created",
          body: html`<div class="callout">Copy the token now. It will not be shown again.</div>
            <div class="secret-box"><code>${res.token}</code><button class="btn" data-action="copy" data-text="${res.token}">${icon("copy")} Copy</button></div>`,
          foot: html`<button class="btn primary" data-action="done">Done</button>`,
          actions: { done: () => { closeModal(); route(); } },
        });
      }),
    },
  });
  pageActions["delete-token"] = async (el) => {
    if (!(await confirmDialog("Revoke token", `Revoke "${el.dataset.name}"? Clients using it will lose access immediately.`, { confirmLabel: "Revoke" }))) return;
    try { await api("DELETE", `/tokens/${el.dataset.id}`); toast("Token revoked"); route(); } catch (err) { toast(err.message, "error"); }
  };
}

// ---------------------------------------------------------------------------

boot().catch((err) => {
  $("#app").innerHTML = esc(html`<div class="auth"><div class="card"><div class="card-body">
    <h2>Cannot reach the Validthru server</h2><p class="muted">${err.message}</p></div></div></div>`);
});
