/* ═══════════════════════════════════════════════════
   Aegis SOC — Common Utilities  v1.0.0
   Standalone resume project — NOT SIT-System FYP
   ═══════════════════════════════════════════════════ */

const API_BASE    = "http://127.0.0.1:8000";
const SESSION_KEY = "aegis_soc_session";   /* Namespaced — no collision with other localhost projects */
const REFRESH_MS  = 10000;
const APP_VERSION = "1.0.0";

/* ── Clear legacy keys from previous builds ───────── */
(function purgeLegacyKeys() {
  const legacy = [
    "aegis_session_v1",  /* old key from earlier build */
    "aegis_session",
    "session",
    "sit_session",
    "sit_admin_session",
    "sit_token",
    "admin_session",
    "token",
    "auth_token",
    "user_session",
    "ids_session",
  ];
  legacy.forEach(k => {
    try { localStorage.removeItem(k); } catch (_) {}
  });
})();

/* ── Session / Auth helpers ───────────────────────── */
function isLoggedIn() {
  return localStorage.getItem(SESSION_KEY) === "aegis_soc_authenticated";
}

function requireAuth() {
  if (!isLoggedIn()) {
    window.location.replace("login.html");
    return false;
  }
  return true;
}

function setSession() {
  localStorage.setItem(SESSION_KEY, "aegis_soc_authenticated");
}

function clearSession() {
  localStorage.removeItem(SESSION_KEY);
}

function logout() {
  clearSession();
  window.location.replace("login.html");
}

/* ── Safe value helpers ───────────────────────────── */
function safeStr(v, fallback) {
  if (fallback === undefined) fallback = "—";
  if (v === null || v === undefined) return fallback;
  const s = String(v).trim();
  return s.length ? s : fallback;
}

function safeNum(v, fallback) {
  if (fallback === undefined) fallback = 0;
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

function fmtScore(v) {
  return safeNum(v, 0).toFixed(1);
}

function fmtTime(v) {
  const raw = safeStr(v, "");
  if (!raw || raw === "—") return "—";
  const d = new Date(raw);
  if (isNaN(d.getTime())) return raw;
  return d.toLocaleString("en-US", {
    month: "short", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
    hour12: false,
  });
}

function escHtml(v) {
  const d = document.createElement("div");
  d.textContent = safeStr(v, "");
  return d.innerHTML;
}

/* ── Badge HTML ───────────────────────────────────── */
function badgeHtml(level) {
  const map = {
    LOW:      "badge-low",
    MEDIUM:   "badge-medium",
    HIGH:     "badge-high",
    CRITICAL: "badge-critical",
  };
  const key = safeStr(level, "").toUpperCase();
  const cls = map[key] || "badge-neutral";
  return `<span class="badge ${cls}">${escHtml(key || level)}</span>`;
}

/* ── API fetch ────────────────────────────────────── */
async function apiFetch(path, opts) {
  opts = opts || {};
  const res = await fetch(API_BASE + path, opts);
  if (!res.ok) throw new Error("HTTP " + res.status + " — " + path);
  return res.json();
}

/* ── API status pill ──────────────────────────────── */
async function refreshApiStatus(elId) {
  const el = document.getElementById(elId);
  if (!el) return;
  el.textContent = "Checking...";
  el.className   = "status-pill status-checking";
  try {
    const h  = await apiFetch("/health");
    const ok = safeStr(h && h.mysql, "").toLowerCase() === "connected";
    el.textContent = ok ? "API Online" : "API Degraded";
    el.className   = "status-pill " + (ok ? "status-online" : "status-degraded");
  } catch (_) {
    el.textContent = "API Offline";
    el.className   = "status-pill status-offline";
  }
}

/* ── Last updated ─────────────────────────────────── */
function setUpdated(elId) {
  const el = document.getElementById(elId);
  if (!el) return;
  const t = new Date();
  el.textContent = "Updated " + t.toLocaleTimeString("en-US", {
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  });
}

/* ── Empty state helper ───────────────────────────── */
function renderEmpty(container, title, text) {
  if (!container) return;
  container.innerHTML =
    '<div class="empty-state">' +
    '<div class="empty-icon"><svg fill="none" stroke="currentColor" stroke-width="1.6" viewBox="0 0 24 24">' +
    '<path stroke-linecap="round" stroke-linejoin="round" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"/>' +
    "</svg></div>" +
    '<div class="empty-title">' + escHtml(title) + "</div>" +
    '<div class="empty-text">'  + escHtml(text)  + "</div>" +
    "</div>";
}

/* ── Loading row helper ───────────────────────────── */
function renderLoading(container) {
  if (!container) return;
  container.innerHTML =
    '<div class="loading-row"><div class="spin"></div><span>Loading data...</span></div>';
}

/* ── Expose globals ───────────────────────────────── */
window.logout      = logout;
window.isLoggedIn  = isLoggedIn;
window.requireAuth = requireAuth;
window.setSession  = setSession;
