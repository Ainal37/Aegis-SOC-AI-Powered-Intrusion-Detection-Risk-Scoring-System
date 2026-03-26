/* ═══════════════════════════════════════════════════
   Aegis SOC — Alerts Page
   Filter, fetch, and render the full alert inventory
   ═══════════════════════════════════════════════════ */

requireAuth();

let allAlerts    = [];
let refreshTimer = null;

/* ── Boot ─────────────────────────────────────────── */
document.addEventListener("DOMContentLoaded", () => {
  const btnApply   = document.getElementById("btnApply");
  const btnReset   = document.getElementById("btnReset");
  const btnRefresh = document.getElementById("btnRefresh");

  if (btnApply)   btnApply.addEventListener("click",   applyFilters);
  if (btnReset)   btnReset.addEventListener("click",   resetFilters);
  if (btnRefresh) btnRefresh.addEventListener("click", () => loadAlerts(true));

  /* Enter key on filter inputs */
  ["filterLevel", "filterCategory", "filterSearch"].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.addEventListener("keydown", e => { if (e.key === "Enter") applyFilters(); });
  });

  loadAlerts();
  refreshTimer = setInterval(() => loadAlerts(false), REFRESH_MS);
});

/* ── Load alerts ──────────────────────────────────── */
async function loadAlerts(silent = false) {
  await refreshApiStatus("apiStatus");

  if (!silent) {
    const tbody = document.getElementById("alertsBody");
    if (tbody && !allAlerts.length) renderLoading(tbody.parentElement);
  }

  try {
    const data  = await apiFetch("/alerts");
    allAlerts   = Array.isArray(data) ? data : [];
    applyFilters();
    setUpdated("lastUpdated");
  } catch (err) {
    console.error("Alerts load error:", err);
    setCount(0, true);
  }
}

/* ── Apply filters ────────────────────────────────── */
function applyFilters() {
  const level    = (document.getElementById("filterLevel")?.value    || "").trim().toUpperCase();
  const category = (document.getElementById("filterCategory")?.value || "").trim().toLowerCase();
  const search   = (document.getElementById("filterSearch")?.value   || "").trim().toLowerCase();

  let filtered = allAlerts;

  if (level)    filtered = filtered.filter(a => safeStr(a?.risk_level, "").toUpperCase() === level);
  if (category) filtered = filtered.filter(a => safeStr(a?.category, "").toLowerCase().includes(category));
  if (search) {
    filtered = filtered.filter(a =>
      safeStr(a?.src_ip, "").includes(search) ||
      safeStr(a?.dest_ip, "").includes(search) ||
      safeStr(a?.signature, "").toLowerCase().includes(search)
    );
  }

  renderAlertsTable(filtered);
  setCount(filtered.length, false);
}

/* ── Reset filters ────────────────────────────────── */
function resetFilters() {
  const ids = ["filterLevel", "filterCategory", "filterSearch"];
  ids.forEach(id => {
    const el = document.getElementById(id);
    if (el) el.value = "";
  });
  applyFilters();
}

/* ── Render table ─────────────────────────────────── */
function renderAlertsTable(alerts) {
  const tbody   = document.getElementById("alertsBody");
  const emptyEl = document.getElementById("alertsEmpty");
  if (!tbody) return;

  if (!alerts.length) {
    tbody.innerHTML = "";
    if (emptyEl) {
      emptyEl.classList.remove("hidden");
      const hasFilters = ["filterLevel","filterCategory","filterSearch"].some(id => {
        const el = document.getElementById(id);
        return el && el.value.trim();
      });
      renderEmpty(
        emptyEl,
        hasFilters ? "No matching alerts" : "No alerts recorded",
        hasFilters
          ? "Try adjusting or resetting the active filters."
          : "System is monitoring for Suricata events."
      );
    }
    return;
  }

  if (emptyEl) emptyEl.classList.add("hidden");

  tbody.innerHTML = alerts.map(a => {
    const time  = fmtTime(a?.timestamp || a?.created_at);
    const src   = safeStr(a?.src_ip);
    const sp    = a?.src_port  ? `:${a.src_port}`  : "";
    const dst   = safeStr(a?.dest_ip);
    const dp    = a?.dest_port ? `:${a.dest_port}` : "";
    const etype = safeStr(a?.event_type, "");
    const sig   = safeStr(a?.signature, etype || "—");
    const cat   = safeStr(a?.category, "—");
    const score = fmtScore(a?.risk_score);
    const level = safeStr(a?.risk_level, "—");
    const expl  = safeStr(a?.explanation, "—");

    const cls = level === "CRITICAL" ? "badge-critical" :
                level === "HIGH"     ? "badge-high"     :
                level === "MEDIUM"   ? "badge-medium"   :
                level === "LOW"      ? "badge-low"      : "badge-neutral";

    return `<tr>
      <td class="td-primary">${escHtml(time)}</td>
      <td class="cell-mono">${escHtml(src + sp)}</td>
      <td class="cell-mono">${escHtml(dst + dp)}</td>
      <td class="cell-sig" title="${escHtml(sig)}">${escHtml(sig)}</td>
      <td style="color:var(--text-2);font-size:.78rem">${escHtml(cat)}</td>
      <td style="text-align:right;font-weight:700;color:var(--text-1);font-variant-numeric:tabular-nums">${escHtml(score)}</td>
      <td><span class="badge ${cls}">${escHtml(level)}</span></td>
      <td class="cell-expl" title="${escHtml(expl)}">${escHtml(expl)}</td>
    </tr>`;
  }).join("");
}

/* ── Update count bar ─────────────────────────────── */
function setCount(n, error) {
  const el = document.getElementById("alertCount");
  if (!el) return;
  if (error) {
    el.textContent = "Unable to load alerts — check backend connection";
    el.style.color = "var(--critical)";
    return;
  }
  el.style.color = "";
  el.textContent = `${n} alert${n !== 1 ? "s" : ""} shown`;
}
