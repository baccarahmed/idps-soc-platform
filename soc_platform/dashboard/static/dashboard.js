/* ==========================================================================
   IDPS / SOC — Console Analyste
   Logique d'interface : navigation, fetch API, rendu des 4 vues, Chart.js,
   éditeur de règles YAML.
   ========================================================================== */

(() => {
  'use strict';

  // ------------------------------------------------------------------ Config
  const API_BASE = ''; // même origine
  // SECURITE (P0-2) : la clé API n'est plus lue depuis window.SOC_API_KEY
  (injection supprimée dans app.py pour éviter l'exposition de la clé au
  navigateur). La clé est demandée à l'analyste au premier appel et stockée
  uniquement en mémoire (variable de closure, jamais exposée sur window,
  jamais écrite dans localStorage/sessionStorage).
  let apiKey = null;

  function ensureApiKey() {
    if (apiKey) return apiKey;
    const key = prompt('Clé API SOC requise pour accéder aux données :');
    if (!key || !key.trim()) {
      throw new Error('Clé API manquante. Accès refusé.');
    }
    apiKey = key.trim();
    return apiKey;
  }

  // ------------------------------------------------------------------ Éléments DOM
  const navItems = document.querySelectorAll('.nav-item');
  const views = document.querySelectorAll('.view');
  const pageTitle = document.getElementById('pageTitle');
  const pageSubtitle = document.getElementById('pageSubtitle');
  const menuToggle = document.getElementById('menuToggle');
  const sidebar = document.getElementById('sidebar');
  const btnRefresh = document.getElementById('btnRefresh');

  // Métriques
  const statEls = {
    events: document.getElementById('stat-events'),
    alertsCritical: document.getElementById('stat-alerts-critical'),
    incidents: document.getElementById('stat-incidents'),
    sensors: document.getElementById('stat-sensors'),
  };

  // Tableaux
  const threatsTbody = document.getElementById('table-recent-threats');
  const rulesTbody = document.getElementById('table-rules');
  const eventsTbody = document.getElementById('table-events');
  const eventsBadge = document.getElementById('badge-events-count');

  // Éditeur de règles
  const codeYaml = document.getElementById('code-yaml');
  const btnSaveRule = document.getElementById('btnSaveRule');
  const btnCancelRule = document.getElementById('btnCancelRule');
  const btnToggleRule = document.getElementById('btnToggleRule');

  // Filtres événements
  const searchInput = document.getElementById('searchEvents');
  const filterType = document.getElementById('filterType');
  const filterSeverity = document.getElementById('filterSeverity');
  const btnApplyFilters = document.getElementById('btnApplyFilters');

  // Chart.js
  const ctxEvents = document.getElementById('canvas-events');
  let chartEvents = null;

  // ------------------------------------------------------------------ État
  let currentView = 'overview';
  let selectedRuleId = null;
  let allEvents = [];
  let allRules = [];
  let allAlerts = [];

  // ------------------------------------------------------------------ Helpers
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function escapeHtml(text) {
    if (text == null) return '';
    const div = document.createElement('div');
    div.textContent = String(text);
    return div.innerHTML;
  }

  function formatTs(iso) {
    if (!iso) return '–';
    const d = new Date(iso);
    return d.toLocaleString('fr-FR', {
      day: '2-digit', month: '2-digit', year: 'numeric',
      hour: '2-digit', minute: '2-digit',
    });
  }

  function formatRelative(iso) {
    if (!iso) return '–';
    const d = new Date(iso);
    const now = new Date();
    const s = Math.floor((now - d) / 1000);
    if (s < 60) return `il y a ${s}s`;
    const m = Math.floor(s / 60);
    if (m < 60) return `il y a ${m}min`;
    const h = Math.floor(m / 60);
    if (h < 24) return `il y a ${h}h`;
    return `il y a ${Math.floor(h / 24)}j`;
  }

  function sevClass(sev) {
    const s = (sev || '').toLowerCase();
    if (s === 'critical') return 'sev-critical';
    if (s === 'high') return 'sev-high';
    if (s === 'medium') return 'sev-medium';
    if (s === 'low') return 'sev-low';
    return 'sev-info';
  }

  function sevLabel(sev) {
    const map = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
    return map[(sev || '').toLowerCase()] || (sev || '–');
  }

  function statusChip(ok) {
    return ok
      ? '<span class="status-chip status-online-chip">● En ligne</span>'
      : '<span class="status-chip status-offline-chip">● Hors ligne</span>';
  }

  // ------------------------------------------------------------------ Fetch API
  async function apiFetch(path, opts = {}) {
    const headers = {
      'X-API-Key': ensureApiKey(),
      'Accept': 'application/json',
      ...opts.headers,
    };
    const res = await fetch(`${API_BASE}${path}`, { ...opts, headers });
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      throw new Error(`HTTP ${res.status} ${txt}`);
    }
    const ct = res.headers.get('content-type') || '';
    if (ct.includes('application/json')) return res.json();
    return res.text();
  }

  // ------------------------------------------------------------------ Navigation
  function setView(id) {
    currentView = id;
    views.forEach((v) => {
      v.classList.toggle('active-view', v.dataset.view === id);
      v.setAttribute('aria-hidden', v.dataset.view !== id);
    });
    navItems.forEach((li) => {
      li.classList.toggle('active', li.dataset.view === id);
    });

    const titles = {
      overview: ['Vue d'ensemble', 'Surveillance en temps réel de la plateforme SOC'],
      sensors: ['Santé des capteurs', 'État de chaque capteur IDPS déployé sur le terrain'],
      rules: ['Éditeur de règles', 'Déclarations de corrélation IDPS (YAML)'],
      events: ['Événements et recherche', 'Rejouez, filtrez et enquêtez sur les événements normalisés'],
    };
    const [t, s] = titles[id];
    pageTitle.textContent = t;
    pageSubtitle.textContent = s;

    if (id === 'overview') renderOverview();
    if (id === 'sensors') renderSensors();
    if (id === 'rules') renderRules();
    if (id === 'events') loadEvents();
  }

  navItems.forEach((li) => {
    li.addEventListener('click', () => setView(li.dataset.view));
  });

  menuToggle.addEventListener('click', () => {
    sidebar.classList.toggle('open');
  });

  btnRefresh.addEventListener('click', () => {
    if (currentView === 'overview') renderOverview();
    if (currentView === 'events') loadEvents();
  });

  // ------------------------------------------------------------------ Overview
  async function renderOverview() {
    try {
      const [health, stats, alerts] = await Promise.all([
        apiFetch('/health/detailed'),
        apiFetch('/stats/overview'),
        apiFetch('/alerts?limit=10'),
      ]);

      statEls.events.textContent = stats.events_count ?? '–';
      statEls.alertsCritical.textContent = stats.alerts_critical ?? '–';
      statEls.incidents.textContent = stats.incidents_open ?? '–';
      statEls.sensors.textContent = stats.sensors_online ?? '–';

      const hOk = health.postgres === 'ok' && health.redis === 'ok';
      const dot = document.querySelector('.status-dot');
      const txt = document.querySelector('.status-text');
      dot.className = `status-dot status-${hOk ? 'ok' : 'degraded'}`;
      txt.textContent = hOk ? 'Systèmes opérationnels' : 'Système dégradé';

      drawTimeline(stats.timeline || []);
      renderThreats(alerts || []);
    } catch (err) {
      console.error('renderOverview', err);
      statEls.events.textContent = '–';
      statEls.alertsCritical.textContent = '–';
      statEls.incidents.textContent = '–';
      statEls.sensors.textContent = '–';
      threatsTbody.innerHTML = `<tr><td colspan="5" class="empty-state">Impossible de charger les données</td></tr>`;
    }
  }

  function drawTimeline(points) {
    const canvas = ctxEvents;
    if (!canvas) return;

    if (!chartEvents) {
      chartEvents = new Chart(ctx, {
        type: 'line',
        data: { labels: [], datasets: [] },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: { duration: 0 },
          plugins: { legend: { display: false }, title: { display: false } },
          scales: {
            x: { display: false },
            y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' } },
          },
        },
      });
    }

    if (!points || points.length === 0) {
      chartEvents.data.labels = [];
      chartEvents.data.datasets = [];
      chartEvents.update();
      return;
    }

    const labels = points.map((p) => p.x || p.hour || '');
    const values = points.map((p) => p.y || p.count || 0);

    chartEvents.data.labels = labels;
    chartEvents.data.datasets = [
      {
        label: 'Événements',
        data: values,
        borderColor: varCss('--accent'),
        backgroundColor: 'rgba(59, 130, 246, 0.1)',
        borderWidth: 2,
        pointRadius: 0,
        tension: 0.4,
        fill: true,
      },
    ];
    chartEvents.update();
  }

  function varCss(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  function renderThreats(alerts) {
    allAlerts = alerts || [];
    if (!allAlerts.length) {
      threatsTbody.innerHTML = `<tr><td colspan="5" class="empty-state">Aucune alerte récente</td></tr>`;
      return;
    }
    threatsTbody.innerHTML = allAlerts.map((a) => `
      <tr>
        <td>${formatTs(a.first_seen)}</td>
        <td>${escapeHtml(a.attack_type || a.rule_id || '–')}</td>
        <td>${escapeHtml(a.source_ip || '–')}</td>
        <td><span class="sev-chip ${sevClass(a.severity)}">${sevLabel(a.severity)}</span></td>
        <td>${statusChip(true)}</td>
      </tr>
    `).join('');
  }

  // ------------------------------------------------------------------ Sensors
  async function renderSensors() {
    const grid = document.getElementById('sensor-grid');
    grid.innerHTML = '<div class="empty-state">Chargement des capteurs…</div>';

    try {
      const events = await apiFetch('/events?limit=500');
      const agents = {};
      (events || []).forEach((e) => {
        const aid = e.agent_id || 'agent-inconnu';
        if (!agents[aid]) {
          agents[aid] = { id: aid, events: 0, lastSeen: null };
        }
        agents[aid].events++;
        const t = new Date(e.timestamp || e.ts || 0);
        if (!agents[aid].lastSeen || t > new Date(agents[aid].lastSeen)) {
          agents[aid].lastSeen = t;
        }
      });

      const ids = Object.keys(agents);
      if (!ids.length) {
        grid.innerHTML = '<div class="empty-state">Aucun capteur détecté</div>';
        return;
      }

      grid.innerHTML = ids.map((aid) => {
        const a = agents[aid];
        return `
          <div class="sensor-card">
            <div class="sensor-header">
              <div class="sensor-name">${escapeHtml(aid)}</div>
              ${statusChip(true)}
            </div>
            <div class="sensor-metric">${a.events}</div>
            <div class="sensor-label">Événements reçus</div>
            <div class="sensor-footer">
              <span>Dernière activité</span>
              <span>${formatRelative(a.lastSeen)}</span>
            </div>
          </div>
        `;
      }).join('');
    } catch (err) {
      console.error('renderSensors', err);
      grid.innerHTML = '<div class="empty-state">Impossible de charger les capteurs</div>';
    }
  }

  // ----------------------------------------------------------------- - Règles YAML
  async function renderRules() {
    const tbody = document.getElementById('table-rules');
    tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Chargement des règles…</td></tr>';

    try {
      allRules = await apiFetch('/rules');
      tbody.innerHTML = allRules.map((r) => `
        <tr data-id="${escapeHtml(r.id)}">
          <td><code>${escapeHtml(r.id)}</code></td>
          <td>${escapeHtml(r.type)}</td>
          <td><span class="sev-chip ${sevClass(r.severity)}">${sevLabel(r.severity)}</span></td>
          <td>${statusChip(r.enabled)}</td>
          <td><button class="btn-icon select-rule" title="Éditer ${escapeHtml(r.id)}">📝</button></td>
        </tr>
      `).join('');

      tbody.querySelectorAll('.select-rule').forEach((btn) => {
        btn.addEventListener('click', (e) => {
          const id = e.currentTarget.closest('tr').dataset.id;
          selectRule(id);
        });
      });
    } catch (err) {
      console.error('renderRules', err);
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Erreur de chargement</td></tr>';
    }
  }

  function selectRule(id) {
    selectedRuleId = id;
    const rule = allRules.find((r) => r.id === id);
    if (!rule) return;

    const yaml = [
      `id: ${rule.id}`,
      `name: "${rule.name}"`,
      `type: ${rule.type}`,
      `severity: ${rule.severity}`,
      `enabled: ${rule.enabled}`,
      `window_seconds: ${rule.window_seconds || 60}`,
      `threshold: ${rule.threshold || 1}`,
      `group_by: ${JSON.stringify(rule.group_by || ['src_ip'])}`,
      `mitre: ${JSON.stringify(rule.mitre || [])}`,
      `playbook: ${rule.playbook || 'null'}`,
      `# Éditez ci-dessous puis cliquez sur Enregistrer`,
    ].join('\n');

    codeYaml.textContent = yaml;
    btnSaveRule.disabled = false;
    btnCancelRule.style.display = 'inline-flex';
    btnToggleRule.textContent = rule.enabled ? 'Désactiver' : 'Activer';
    btnToggleRule.className = rule.enabled ? 'btn-danger btn-sm' : 'btn-primary btn-sm';

    document.querySelector('[data-view="rules"]').scrollIntoView({ behavior: 'smooth' });
  }

  async function saveRule() {
    if (!selectedRuleId) return;
    const yamlText = codeYaml.textContent;
    try {
      // Parser le YAML simple ligne par ligne (clé: valeur)
      const parsed = {};
      yamlText.split('\n').forEach((line) => {
        const idx = line.indexOf(':');
        if (idx > 0) {
          const key = line.slice(0, idx).trim();
          let val = line.slice(idx + 1).trim();
          if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1);
          else if (val === 'true') val = true;
          else if (val === 'false') val = false;
          else if (!isNaN(Number(val))) val = Number(val);
          else if (val.startsWith('[')) val = JSON.parse(val);
          parsed[key] = val;
        }
      });

      const updated = await apiFetch(`/rules/${selectedRuleId}`, {
        method: 'PUT',
        body: JSON.stringify(parsed),
      });
      alert(`Règle "${selectedRuleId}" enregistrée avec succès.`);
      renderRules();
      selectRule(selectedRuleId);
    } catch (err) {
      console.error('saveRule', err);
      alert(`Erreur lors de l'enregistrement : ${err.message}`);
    }
  }

  async function toggleRule() {
    if (!selectedRuleId) return;
    const rule = allRules.find((r) => r.id === selectedRuleId);
    if (!rule) return;

    try {
      const updated = await apiFetch(`/rules/${selectedRuleId}`, {
        method: 'PUT',
        body: JSON.stringify({ enabled: !rule.enabled }),
      });
      renderRules();
      selectRule(selectedRuleId);
    } catch (err) {
      console.error('toggleRule', err);
      alert(`Erreur lors du basculement : ${err.message}`);
    }
  }

  btnSaveRule.addEventListener('click', saveRule);
  btnCancelRule.addEventListener('click', () => {
    selectedRuleId = null;
    codeYaml.textContent = 'Sélectionnez une règle à gauche pour l\'éditer.';
    btnSaveRule.disabled = true;
    btnCancelRule.style.display = 'none';
    btnToggleRule.textContent = 'Désactiver';
    btnToggleRule.className = 'btn-danger btn-sm';
  });
  btnToggleRule.addEventListener('click', toggleRule);

  // ------------------------------------------------------------------ Événements
  async function loadEvents() {
    try {
      const data = await apiFetch('/events?limit=100');
      allEvents = data || [];
      renderEventsTable(allEvents);
    } catch (err) {
      console.error('loadEvents', err);
      eventsTbody.innerHTML = '<tr><td colspan="8" class="empty-state">Impossible de charger les événements</td></tr>';
      eventsBadge.textContent = '0';
    }
  }

  function renderEventsTable(list) {
    eventsBadge.textContent = list.length;
    if (!list.length) {
      eventsTbody.innerHTML = '<tr><td colspan="8" class="empty-state">Aucun événement</td></tr>';
      return;
    }
    eventsTbody.innerHTML = list.map((e) => `
      <tr>
        <td>${formatTs(e.timestamp)}</td>
        <td>${escapeHtml(e.agent_id || '–')}</td>
        <td>${escapeHtml(e.event_type || '–')}</td>
        <td>${escapeHtml(e.source_ip || '–')}</td>
        <td>${escapeHtml(e.dest_ip || '–')}:${e.dest_port || '–'}</td>
        <td>${escapeHtml(e.protocol || '–')}</td>
        <td><span class="sev-chip ${sevClass(e.severity)}">${sevLabel(e.severity)}</span></td>
        <td>${escapeHtml(e.rule_id || '–')}</td>
      </tr>
    `).join('');
  }

  function applyFilters() {
    const q = (searchInput.value || '').toLowerCase();
    const t = filterType.value;
    const s = filterSeverity.value;
    const filtered = allEvents.filter((e) => {
      const text = `${e.agent_id || ''} ${e.event_type || ''} ${e.source_ip || ''} ${e.dest_ip || ''} ${e.rule_id || ''}`.toLowerCase();
      const typeOk = !t || e.event_type === t;
      const sevOk = !s || (e.severity || '').toLowerCase() === s.toLowerCase();
      return (!q || text.includes(q)) && typeOk && sevOk;
    });
    renderEventsTable(filtered);
  }

  btnApplyFilters.addEventListener('click', applyFilters);
  searchInput.addEventListener('input', () => {
    if (searchInput.value.length === 0 || searchInput.value.length > 2) applyFilters();
  });

  // ------------------------------------------------------------------ Initialisation
  document.addEventListener('DOMContentLoaded', () => {
    setView('overview');
    setInterval(() => {
      if (document.visibilityState === 'visible') {
        if (currentView === 'overview') renderOverview();
        if (currentView === 'events') loadEvents();
      }
    }, 30000);
  });

})();
