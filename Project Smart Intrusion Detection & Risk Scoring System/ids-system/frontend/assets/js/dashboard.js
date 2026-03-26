/* ═══════════════════════════════════════════════════
   Aegis SOC — Dashboard
   Loads and renders all dashboard sections.
   Backend response shapes:
     /dashboard/summary       → DashboardSummary object
     /dashboard/risk-distribution → { distribution: [{risk_level,count},...], by_category: [{category,count},...] }
     /dashboard/top-attackers → [{src_ip, alert_count, max_risk_score, dominant_risk_level}, ...]
     /alerts/recent           → Alert array
     /alerts/high-risk        → Alert array
   ═══════════════════════════════════════════════════ */

requireAuth();

let isReloading = false;

/* ── Boot ─────────────────────────────────────────── */
document.addEventListener("DOMContentLoaded", () => {
  const btn = document.getElementById("btnReload");
  if (btn) btn.addEventListener("click", handleReload);

  loadDashboard();
  setInterval(loadDashboard, REFRESH_MS);
});

/* ── Main loader ──────────────────────────────────── */
async function loadDashboard() {
  await refreshApiStatus("apiStatus");
  try {
    const [summary, dist, attackers, recent, highRisk] = await Promise.all([
      apiFetch("/dashboard/summary").catch(() => null),
      apiFetch("/dashboard/risk-distribution").catch(() => null),
      apiFetch("/dashboard/top-attackers").catch(() => null),
      apiFetch("/alerts/recent").catch(() => null),
      apiFetch("/alerts/high-risk").catch(() => null),
    ]);

    renderSummaryCards(summary, attackers);
    renderRiskDist(dist);
    renderTopAttackers(attackers);
    renderCategories(dist);
    renderHighRiskFeed(highRisk);
    renderRecentAlerts(recent);
    setUpdated("lastUpdated");
  } catch (err) {
    console.error("Dashboard load error:", err);
  }
}

/* ── Summary cards ────────────────────────────────── */
function renderSummaryCards(summary, attackers) {
  const set = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  };

  set("totalAlerts",   safeNum(summary?.total_alerts, 0));
  set("criticalCount", safeNum(summary?.critical_count, 0));
  set("highCount",     safeNum(summary?.high_count, 0));

  const ips = Array.isArray(attackers) ? attackers : [];
  set("uniqueAttackers", ips.length);

  const topScore = ips.reduce((max, a) => {
    const s = safeNum(a?.max_risk_score, 0);
    return s > max ? s : max;
  }, 0);
  set("topScore", topScore > 0 ? topScore.toFixed(1) : "—");
}

/* ── Risk distribution bars ───────────────────────── */
function renderRiskDist(dist) {
  const el = document.getElementById("riskDist");
  if (!el) return;

  /*
   * Backend returns:
   *   { distribution: [{risk_level: "LOW", count: 3}, ...], by_category: [...] }
   */
  const distArr = Array.isArray(dist?.distribution) ? dist.distribution : [];
  const byLevel = {};
  distArr.forEach(item => {
    if (item?.risk_level) byLevel[String(item.risk_level).toUpperCase()] = safeNum(item.count, 0);
  });

  const defs = [
    { key: "CRITICAL", label: "Critical", color: "var(--critical)" },
    { key: "HIGH",     label: "High",     color: "var(--high)" },
    { key: "MEDIUM",   label: "Medium",   color: "var(--medium)" },
    { key: "LOW",      label: "Low",      color: "var(--low)" },
  ];
  const rows     = defs.map(d => ({ ...d, count: safeNum(byLevel[d.key], 0) }));
  const maxCount = Math.max(...rows.map(r => r.count), 1);

  el.innerHTML = '<div class="risk-bars">' +
    rows.map(r => {
      const pct = Math.round((r.count / maxCount) * 100);
      return `<div class="risk-bar-row">
        <span class="risk-bar-label">${escHtml(r.label)}</span>
        <div class="risk-bar-track">
          <div class="risk-bar-fill" style="width:${pct}%;background:${r.color}"></div>
        </div>
        <span class="risk-bar-count">${r.count}</span>
      </div>`;
    }).join("") + "</div>";
}

/* ── Top attacker IPs ─────────────────────────────── */
function renderTopAttackers(attackers) {
  const el = document.getElementById("topAttackers");
  if (!el) return;

  const list = Array.isArray(attackers) ? attackers.slice(0, 6) : [];
  if (!list.length) {
    renderEmpty(el, "No attackers detected", "System is monitoring for new activity.");
    return;
  }

  el.innerHTML = '<div class="attacker-list">' +
    list.map((a, i) => {
      const ip    = safeStr(a?.src_ip);
      const score = safeNum(a?.max_risk_score, 0);
      const cnt   = safeNum(a?.alert_count, 0);
      const cls   = score >= 75 ? "badge-critical" :
                    score >= 50 ? "badge-high"     :
                    score >= 25 ? "badge-medium"   : "badge-low";
      return `<div class="attacker-row">
        <span class="attacker-rank">${i + 1}</span>
        <span class="attacker-ip">${escHtml(ip)}</span>
        <span class="attacker-meta">
          <span class="badge ${cls}">${score.toFixed(1)}</span>
          <span>${cnt} evt${cnt !== 1 ? "s" : ""}</span>
        </span>
      </div>`;
    }).join("") + "</div>";
}

/* ── Category breakdown ───────────────────────────── */
function renderCategories(dist) {
  const el = document.getElementById("catBreakdown");
  if (!el) return;

  /*
   * Backend returns by_category: [{category: "Port Scan", count: 5}, ...]
   */
  const raw     = Array.isArray(dist?.by_category) ? dist.by_category : [];
  const entries = raw
    .map(e => ({ label: safeStr(e?.category, "(unknown)"), count: safeNum(e?.count, 0) }))
    .filter(e => e.count > 0)
    .sort((a, b) => b.count - a.count)
    .slice(0, 8);

  if (!entries.length) {
    renderEmpty(el, "No category data", "Categories appear as alerts are ingested.");
    return;
  }

  const maxCnt = Math.max(...entries.map(e => e.count), 1);
  el.innerHTML = '<div class="category-list">' +
    entries.map(e => {
      const pct = Math.round((e.count / maxCnt) * 100);
      return `<div class="category-row">
        <span class="category-label" title="${escHtml(e.label)}">${escHtml(e.label)}</span>
        <div class="category-bar-wrap">
          <div class="category-track">
            <div class="category-fill" style="width:${pct}%"></div>
          </div>
          <span class="category-count">${e.count}</span>
        </div>
      </div>`;
    }).join("") + "</div>";
}

/* ── High-risk feed ───────────────────────────────── */
function renderHighRiskFeed(alerts) {
  const el = document.getElementById("highRiskFeed");
  if (!el) return;

  const list = Array.isArray(alerts) ? alerts.slice(0, 6) : [];
  if (!list.length) {
    renderEmpty(el, "No high-risk incidents", "No HIGH or CRITICAL alerts right now.");
    return;
  }

  el.innerHTML = '<div class="feed-list">' +
    list.map(a => {
      const sig   = safeStr(a?.signature || a?.event_type, "Unknown");
      const src   = safeStr(a?.src_ip);
      const dst   = safeStr(a?.dest_ip);
      const score = safeNum(a?.risk_score, 0).toFixed(1);
      const level = safeStr(a?.risk_level, "—");
      const cls   = level === "CRITICAL" ? "badge-critical" :
                    level === "HIGH"     ? "badge-high"     : "badge-medium";
      return `<div class="feed-row">
        <div class="feed-left">
          <div class="feed-sig" title="${escHtml(sig)}">${escHtml(sig)}</div>
          <div class="feed-meta">
            <span>${escHtml(src)}</span><span>→</span><span>${escHtml(dst)}</span>
          </div>
        </div>
        <div class="feed-right">
          <span class="feed-score">${score}</span>
          <span class="badge ${cls}">${escHtml(level)}</span>
        </div>
      </div>`;
    }).join("") + "</div>";
}

/* ── Recent alerts table ──────────────────────────── */
function renderRecentAlerts(alerts) {
  const tbody   = document.getElementById("recentBody");
  const emptyEl = document.getElementById("recentEmpty");
  if (!tbody) return;

  const list = Array.isArray(alerts) ? alerts : [];

  if (!list.length) {
    tbody.innerHTML = "";
    if (emptyEl) {
      emptyEl.classList.remove("hidden");
      renderEmpty(emptyEl, "No recent alerts", "System is monitoring for new Suricata events.");
    }
    return;
  }
  if (emptyEl) emptyEl.classList.add("hidden");

  tbody.innerHTML = list.map(a => {
    const time  = fmtTime(a?.timestamp || a?.created_at);
    const src   = safeStr(a?.src_ip);
    const sp    = a?.src_port  ? `:${a.src_port}`  : "";
    const dst   = safeStr(a?.dest_ip);
    const dp    = a?.dest_port ? `:${a.dest_port}` : "";
    const sig   = safeStr(a?.signature || a?.event_type, "—");
    const score = safeNum(a?.risk_score, 0).toFixed(1);
    const level = safeStr(a?.risk_level, "—");
    const expl  = safeStr(a?.explanation, "—");
    const cls   = level === "CRITICAL" ? "badge-critical" :
                  level === "HIGH"     ? "badge-high"     :
                  level === "MEDIUM"   ? "badge-medium"   :
                  level === "LOW"      ? "badge-low"      : "badge-neutral";
    return `<tr>
      <td class="td-primary">${escHtml(time)}</td>
      <td class="cell-mono">${escHtml(src + sp)}</td>
      <td class="cell-mono">${escHtml(dst + dp)}</td>
      <td class="cell-sig" title="${escHtml(sig)}">${escHtml(sig)}</td>
      <td style="text-align:right;font-variant-numeric:tabular-nums;color:var(--text-1);font-weight:700">${escHtml(score)}</td>
      <td><span class="badge ${cls}">${escHtml(level)}</span></td>
      <td class="cell-expl" title="${escHtml(expl)}">${escHtml(expl)}</td>
    </tr>`;
  }).join("");
}

/* ── Reload logs ──────────────────────────────────── */
async function handleReload() {
  if (isReloading) return;
  isReloading = true;

  const btn = document.getElementById("btnReload");
  if (btn) { btn.disabled = true; btn.textContent = "Reloading..."; }

  try {
    await apiFetch("/logs/reload", { method: "POST" });
    await loadDashboard();
  } catch (err) {
    console.error("Reload failed:", err);
  } finally {
    isReloading = false;
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = `<svg fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round"
          d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0l3.181 3.183a8.25 8.25 0 0013.803-3.7M4.031 9.865a8.25 8.25 0 0113.803-3.7l3.181 3.182m0-4.991v4.99"/>
      </svg> Reload Logs`;
    }
  }
}
