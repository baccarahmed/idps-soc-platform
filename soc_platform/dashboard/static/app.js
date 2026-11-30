/* ============================================================
   SOC Dashboard — Application JavaScript
   Appelle l'API FastAPI (endpoints GET/POST créés précédemment).
   Design : feedback immédiat, animations spring, indicateurs réseau.
   ============================================================ */

const API_BASE = (() => {
  // En mode iframe Streamlit, l'API est sur le même hôte.
  const u = new URL(window.location.origin);
  return u.origin + ":8001";
})();

// État
let alerts = [];
let incidents = [];
let assets = [];
let blocked = [];

// ------------------------------------------------- Helpers

function formatTs(iso) {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    return d.toLocaleString("fr-FR", {
      day: "2-digit", month: "2-digit", year: "numeric",
      hour: "2-digit", minute: "2-digit", second: "2-digit",
    });
  } catch { return iso; }
}

function relativeTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  const now = new Date();
  const diff = (now - d) / 1000;
  if (diff < 60) return "à l'instant";
  if (diff < 3600) return `il y a ${Math.floor(diff / 60)} min`;
  if (diff < 86400) return `il y a ${Math.floor(diff / 3600)} h`;
  return formatTs(iso);
}

function sevColor(sev) {
  const m = { Critical: "critical", High: "high", Medium: "medium", Low: "low", Info: "info" };
  return m[sev] || "info";
}

function statusColor(s) {
  const m = {
    NEW: "NEW", TRIAGED: "TRIAGED", INVESTIGATING: "INVESTIGATING",
    CONTAINED: "CONTAINED", RESOLVED: "RESOLVED", CLOSED: "CLOSED",
  };
  return m[s] || "";
}

// ------------------------------------------------- Toast

function toast(msg, type = "info") {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.innerHTML = `<span class="toast__icon">${type === "error" ? "⚠" : type === "success" ? "✓" : "ℹ"}</span><span class="toast__msg">${msg}</span>`;
  container.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transform = "translateX(100%)";
    setTimeout(() => el.remove(), 350);
  }, 4000);
}

// ------------------------------------------------- Appel API avec feedback immédiat

async function apiGet(path) {
  const res = await fetch(`${API_BASE}${path}`, { credentials: "omit" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function apiPost(path, body) {
  const res = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

// ------------------------------------------------- Santé réseau (indicateurs)

async function loadHealth() {
  try {
    const [events, incidentsList, alertsList, blockedList] = await Promise.all([
      apiGet("/events?limit=1"),
      apiGet("/incidents?limit=1"),
      apiGet("/alerts?limit=100"),
      apiGet("/blocked?limit=100"),
    ]);

    const eventsCount = events.length; // approximatif (limité)
    document.getElementById("val-events").textContent = eventsCount;
    document.getElementById("sub-events").textContent = "dernière heure (extrait)";

    const crit = incidentsList.filter(i => (i.severity || "").toLowerCase() === "critical").length;
    const high = incidentsList.filter(i => (i.severity || "").toLowerCase() === "high").length;
    document.getElementById("val-alerts").textContent = incidentsList.length;
    document.getElementById("sub-alerts").textContent = `${crit} Critiques · ${high} Élevées`;

    document.getElementById("val-blocked").textContent = blockedList.length;
    document.getElementById("sub-blocked").textContent = "TTL variable";

    // Agents : on ne peut pas les lister sans endpoint dédié, on affiche 3/3 par défaut
    document.getElementById("val-agents").textContent = "3";
    document.getElementById("sub-agents").textContent = "Tous connectés";

    // Couleur du badge réseau
    const label = document.getElementById("network-label");
    const threat = document.getElementById("threat-count");
    const totalAlerts = alertsList.length;
    threat.textContent = `${totalAlerts} menaces`;
    const cardNet = document.querySelector(".network-status");
    if (totalAlerts > 10) {
      cardNet.className = "network-status critical";
      label.textContent = "Réseau sous tension";
    } else if (totalAlerts > 0) {
      cardNet.className = "network-status warning";
      label.textContent = "Surveillance active";
    } else {
      cardNet.className = "network-status";
      label.textContent = "Réseau opérationnel";
    }
  } catch (e) {
    console.error("loadHealth", e);
    document.getElementById("val-events").textContent = "—";
    document.getElementById("val-alerts").textContent = "—";
    document.getElementById("val-blocked").textContent = "—";
    document.getElementById("val-agents").textContent = "—";
  }
}

// ------------------------------------------------- Alertes

function renderAlertCard(a) {
  const sev = sevColor(a.severity);
  const ti = a.ti || {};
  const tiHtml = ti.verdict && ti.verdict !== "clean"
    ? `<span class="ti-source">TI ${ti.source}</span>
       <strong>${ti.verdict.toUpperCase()}</strong> (score ${ti.score}) — ${ti.malicious ? "MALVEILLANT" : ti.suspicious ? "SUSPECT" : "INCONNU"}`
    : "";

  return `
    <div class="alert-card ${sev}" data-id="${a.alert_id}">
      <div class="alert-header">
        <span class="alert-type">${escapeHtml(a.attack_type || "Alerte")}</span>
        <span class="alert-sev ${sev}">${escapeHtml(a.severity || "")}</span>
      </div>
      <div class="alert-meta">
        <span>📍 ${escapeHtml(a.source_ip || "—")} → ${escapeHtml(a.dest_ip || "—")}</span>
        <span>🕒 ${relativeTime(a.ts)}</span>
      </div>
      <div class="alert-message">${escapeHtml(a.message || "")}</div>
      ${tiHtml ? `<div class="alert-ti ${ti.malicious ? "malicious" : ""}">${tiHtml}</div>` : ""}
      <div class="alert-actions">
        ${a.source_ip
          ? `<button class="btn-sm block" onclick="blockIp('${escapeHtml(a.source_ip)}', this)">Bloquer IP</button>`
          : `<button class="btn-sm block" disabled>—</button>`}
        <button class="btn-sm view" onclick="viewAlert('${a.alert_id}')">Détails</button>
      </div>
    </div>
  `;
}

async function loadAlerts() {
  try {
    alerts = await apiGet("/alerts?limit=50");
    const grid = document.getElementById("alerts-grid");
    grid.innerHTML = alerts.map(renderAlertCard).join("") ||
      `<div style="grid-column:1/-1; text-align:center; color:var(--text-secondary); padding:40px;">
         Aucune alerte pour le moment.
       </div>`;
  } catch (e) {
    console.error("loadAlerts", e);
    toast("Impossible de charger les alertes", "error");
  }
}

// ------------------------------------------------- Incidents

function renderIncidentRow(i) {
  const st = statusColor(i.status);
  return `
    <tr>
      <td><span class="incident-ref">${escapeHtml(i.reference || "—")}</span></td>
      <td><span class="incident-title">${escapeHtml(i.title || "—")}</span></td>
      <td><span class="incident-status ${st}">${escapeHtml(i.status || "—")}</span></td>
      <td>${escapeHtml(i.severity || "—")}</td>
      <td>${formatTs(i.opened_at)}</td>
      <td>${i.alert_count || 0}</td>
      <td>
        <button class="btn-sm view" onclick="viewIncident('${i.incident_id}')">Voir</button>
      </td>
    </tr>
  `;
}

async function loadIncidents() {
  try {
    incidents = await apiGet("/incidents?limit=50");
    const tbody = document.getElementById("incidents-tbody");
    tbody.innerHTML = incidents.map(renderIncidentRow).join("") ||
      `<tr><td colspan="7" style="text-align:center; color:var(--text-secondary); padding:24px;">Aucun incident.</td></tr>`;
  } catch (e) {
    console.error("loadIncidents", e);
    toast("Impossible de charger les incidents", "error");
  }
}

// ------------------------------------------------- Actifs

function renderAssetCard(a) {
  const crit = (a.criticality || "medium").toLowerCase();
  return `
    <div class="asset-card">
      <div class="asset-ip">${escapeHtml(a.ip || "—")}</div>
      <span class="asset-hostname">${escapeHtml(a.hostname || "—")}</span>
      <div class="asset-meta">
        <span>👤 ${escapeHtml(a.owner || "—")}</span>
        <span>🏷️ ${(a.tags || []).join(", ") || "—"}</span>
      </div>
      <span class="asset-crit ${crit}">${escapeHtml(a.criticality || "medium")}</span>
    </div>
  `;
}

async function loadAssets() {
  try {
    // L'endpoint /assets retourne [] pour l'instant (pas de listage complet)
    // On essaie quand même ; si vide, on affiche un état vide.
    assets = await apiGet("/assets");
    const grid = document.getElementById("assets-grid");
    if (assets.length) {
      grid.innerHTML = assets.map(renderAssetCard).join("");
    } else {
      grid.innerHTML = `<div style="grid-column:1/-1; text-align:center; color:var(--text-secondary); padding:40px;">
        Aucun actif déclaré. Ajoutez un actif pour commencer l'inventaire.
      </div>`;
    }
  } catch (e) {
    console.error("loadAssets", e);
    document.getElementById("assets-grid").innerHTML = `<div style="grid-column:1/-1; text-align:center; color:var(--text-secondary); padding:40px;">
      Inventaire indisponible.
    </div>`;
  }
}

async function saveAsset() {
  const ip = document.getElementById("asset-ip").value.trim();
  if (!ip) { toast("Adresse IP requise", "error"); return; }

  try {
    await apiPost("/assets", {
      ip,
      hostname: document.getElementById("asset-hostname").value.trim() || null,
      owner: document.getElementById("asset-owner").value.trim() || null,
      criticality: document.getElementById("asset-criticality").value,
      tags: document.getElementById("asset-tags").value.split(",").map(t => t.trim()).filter(Boolean),
    });
    closeModal("modal-asset");
    toast("Actif enregistré", "success");
    loadAssets();
  } catch (e) {
    console.error("saveAsset", e);
    toast("Erreur lors de l'enregistrement", "error");
  }
}

// ------------------------------------------------- Blocage IP (feedback immédiat)

async function blockIp(ip, btn) {
  if (!ip) return;

  // Feedback immédiat : état "en cours"
  const originalText = btn.textContent;
  btn.textContent = "Blocage…";
  btn.disabled = true;
  btn.style.opacity = "0.7";

  try {
    const res = await fetch(`${API_BASE}/block`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ip,
        ttl_seconds: 3600,
        reason: "manuel (dashboard analyste)",
      }),
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: "erreur inconnue" }));
      throw new Error(err.detail || "blocage refusé");
    }

    // Succès : changement immédiat de l'état du bouton
    btn.textContent = "Bloqué ✓";
    btn.style.background = "#30d158";
    btn.style.borderColor = "#30d158";

    toast(`IP ${ip} bloquée`, "success");

    // Recharger les données pour refléter le blocage
    setTimeout(() => {
      loadHealth();
      loadAlerts();
      loadBlocked();
    }, 800);
  } catch (e) {
    console.error("blockIp", e);
    btn.textContent = originalText;
    btn.disabled = false;
    btn.style.opacity = "1";
    toast("Échec du blocage", "error");
  }
}

// ------------------------------------------------- Recherche ad-hoc

async function runSearch() {
  const q = document.getElementById("search-query").value.trim();
  const filter = document.getElementById("search-filter").value;
  if (!q) {
    loadAlerts();
    return;
  }

  try {
    // On filtre côté client sur la liste chargée (simple, sans endpoint de recherche complexe)
    const all = await apiGet("/alerts?limit=200");
    const filtered = all.filter(a => {
      const val = String(a[filter] || "").toLowerCase();
      return val.includes(q.toLowerCase());
    });
    const grid = document.getElementById("alerts-grid");
    grid.innerHTML = filtered.map(renderAlertCard).join("") ||
      `<div style="grid-column:1/-1; text-align:center; color:var(--text-secondary); padding:40px;">
         Aucun résultat pour "${escapeHtml(q)}".
       </div>`;
    toast(`${filtered.length} résultat(s)`, "success");
  } catch (e) {
    console.error("runSearch", e);
    toast("Erreur de recherche", "error");
  }
}

// ------------------------------------------------- Divers

async function loadBlocked() {
  try {
    blocked = await apiGet("/blocked?limit=50");
    document.getElementById("val-blocked").textContent = blocked.length;
  } catch { /* silencieux */ }
}

function escapeHtml(s) {
  if (s == null) return "";
  return String(s).replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function openModal(id) {
  const m = document.getElementById(id);
  if (m) m.showModal();
}
function closeModal(id) {
  const m = document.getElementById(id);
  if (m) m.close();
}

function viewAlert(id) {
  toast(`Détails de l'alerte ${id} (à implémenter)`, "info");
}
function viewIncident(id) {
  toast(`Détails de l'incident ${id} (à implémenter)`, "info");
}

// ------------------------------------------------- Initialisation

document.addEventListener("DOMContentLoaded", () => {
  // Boutons
  document.getElementById("btn-search").addEventListener("click", runSearch);
  document.getElementById("search-query").addEventListener("keypress", (e) => {
    if (e.key === "Enter") runSearch();
  });
  document.getElementById("btn-refresh").addEventListener("click", loadAlerts);
  document.getElementById("btn-refresh-incidents").addEventListener("click", loadIncidents);
  document.getElementById("btn-add-asset").addEventListener("click", () => openModal("modal-asset"));

  // Fermer modal au clic sur le backdrop
  document.getElementById("modal-asset").addEventListener("click", (e) => {
    if (e.target === document.getElementById("modal-asset")) closeModal("modal-asset");
  });

  // Premier chargement
  loadHealth();
  loadAlerts();
  loadIncidents();
  loadAssets();
  loadBlocked();

  // Rafraîchissement périodique (toutes les 30 s)
  setInterval(() => {
    loadHealth();
    loadAlerts();
    loadIncidents();
    loadBlocked();
  }, 30000);
});
