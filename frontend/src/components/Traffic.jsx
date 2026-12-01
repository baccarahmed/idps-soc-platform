import { useState, useEffect, useCallback, useMemo, memo } from 'react';
import { Line, Bar, Doughnut } from 'react-chartjs-2';
import {
  AlertCircle,
  ShieldAlert,
  Layers,
  Database,
  User,
  BarChart3,
  Clock,
  Zap,
  Monitor,
  Play,
  Download,
  RadioTower,
  ShieldCheck,
  Target,
} from 'lucide-react';
import { apiFetch, endpoints, invalidateApiCache } from '../api';
import { useThreatData } from '../hooks';
import { formatScore, formatTrend, levelStyle } from '../threatPresentation';
import {
  FreshnessBadge,
  exportToCSV,
  SEVERITY_COLORS,
  useDebounce,
  matchesEventFilters,
  agentIdFromSegment,
} from '../utils.jsx';
import { useSOCFilters } from '../store.jsx';
import { usePerformanceLog } from '../performance';

const CHART_COLORS = ['#00ff41', '#00cc33', '#0080ff', '#ff3333', '#8b5cf6', '#38bdf8', '#f472b6', '#94a3b8'];

const VERDICT_COLORS = {
  malicious: '#ef4444',
  suspicious: '#f59e0b',
  clean: '#22c55e',
  info: '#38bdf8',
  error: '#94a3b8',
  non_renseigne: '#64748b',
};

const baseChartOptions = {
  responsive: true,
  maintainAspectRatio: false,
  animation: { duration: 0 },
  plugins: {
    legend: { display: true, position: 'bottom', labels: { color: '#94a3b8', font: { size: 11 }, padding: 16 } },
    title: { display: false },
  },
};

const donutOptions = {
  ...baseChartOptions,
  cutout: '75%',
  plugins: {
    ...baseChartOptions.plugins,
    legend: { display: false },
    tooltip: {
      enabled: true,
      callbacks: {
        label: (ctx) => `${ctx.label}: ${ctx.raw} (${ctx.parsed}%)`,
      },
    },
  },
};

const barOptions = {
  ...baseChartOptions,
  scales: {
    x: { type: 'category', ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { display: false } },
    y: { type: 'linear', beginAtZero: true, ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { color: 'rgba(255,255,255,0.03)' } },
  },
};

const horizontalBarOptions = {
  ...baseChartOptions,
  indexAxis: 'y',
  scales: {
    x: { type: 'linear', beginAtZero: true, ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { color: 'rgba(255,255,255,0.03)' } },
    y: { type: 'category', ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { display: false } },
  },
};

const lineOptions = {
  ...baseChartOptions,
  scales: {
    x: { type: 'category', ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { color: 'rgba(255,255,255,0.03)' } },
    y: { type: 'linear', beginAtZero: true, ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { color: 'rgba(255,255,255,0.03)' } },
  },
};

/* ---------------------------------------------------------------- Carte KPI statique */
const StatCard = ({ label, value, sublabel, icon: Icon, color, className, lastUpdated }) => (
  <div className={`card stat-card ${className || ''}`}>
    <div className="stat-header">
      <div>
        <span className="stat-label">{label}</span>
        <span style={{ fontSize: 11, color: 'var(--text-dim)', fontWeight: 600, marginLeft: 10 }}>{sublabel}</span>
      </div>
      {lastUpdated && <FreshnessBadge lastUpdated={lastUpdated} />}
    </div>
    <div className="stat-body">
      <div className="stat-value">{value}</div>
      {Icon && <Icon size={20} style={{ color: color || 'var(--text-muted)', filter: color ? 'drop-shadow(0 0 8px currentColor)' : 'none' }} className="text-muted" />}
    </div>
    {/* Aucune tendance n'est affichée : le backend ne fournit pas de comparaison temporelle. */}
  </div>
);

/* ---------------------------------------------------------------- Carte graphique */
const GraphCard = ({ title, children, className, lastUpdated, unavailable }) => (
  <div className={`card chart-card ${className || ''}`}>
    <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
      <span className="card-label">{title}</span>
      {lastUpdated && <FreshnessBadge lastUpdated={lastUpdated} />}
    </div>
    <div className="chart-placeholder">
      {unavailable ? (
        <div className="empty-state" style={{ padding: 40, fontSize: 13, color: 'var(--text-muted)' }}>
          Indicateur indisponible
        </div>
      ) : children}
    </div>
  </div>
);

/* ---------------------------------------------------------------- Carte vide */
const EmptyChart = ({ message }) => (
  <div className="empty-state" style={{ padding: 40 }}>
    {message.includes('TI')
      ? <Target size={32} style={{ color: 'var(--accent)', marginBottom: 12 }} aria-hidden="true" />
      : <BarChart3 size={32} style={{ color: 'var(--text-dim)', marginBottom: 12 }} aria-hidden="true" />}
    <div style={{ fontSize: 13, color: 'var(--text-muted)', marginTop: 8 }}>{message}</div>
  </div>
);

/* ---------------------------------------------------------------- Carte compacte de l'indicateur de menace */
const ThreatCompactCard = ({ agentId, setView }) => {
  const { indicator, loading, error, empty } = useThreatData({
    agentId,
    withVectors: false,
  });

  if (loading) {
    return (
      <div className="card threat-compact" role="status">
        <span className="card-label">Indicateur de menace</span>
        <span className="text-muted">Chargement…</span>
      </div>
    );
  }
  if (error) {
    return (
      <div className="card threat-compact" role="alert">
        <span className="card-label">Indicateur de menace</span>
        <span className="text-muted" title={error}>Indicateur indisponible</span>
      </div>
    );
  }
  if (empty || !indicator) {
    return (
      <div className="card threat-compact">
        <span className="card-label">Indicateur de menace</span>
        <span className="text-muted">Aucun signal sur 24 h</span>
      </div>
    );
  }

  const style = levelStyle(indicator.level, indicator.level_label);
  return (
    <button
      type="button"
      className="card threat-compact"
      onClick={() => setView?.('threatIntelligence')}
      aria-label="Ouvrir la vue détaillée de l'indicateur de menace"
    >
      <span className="card-label">Indicateur de menace</span>
      <span className="threat-compact-score">{formatScore(indicator.score)}</span>
      <span className="threat-compact-level">
        <span className={`risk-chip risk-${style.tone}`}>{style.label}</span>
        <span className="threat-compact-trend">{formatTrend(indicator.trend)}</span>
      </span>
      <span className="threat-compact-cta">Voir le détail →</span>
    </button>
  );
};

/* ---------------------------------------------------------------- Bandeau d'isolement de mode */
const ModeIsolationBanner = ({ mode }) => {
  const isRealtime = mode === 'realtime';
  return (
    <div className={`mode-isolation-banner ${mode}`}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
        {isRealtime ? (
          <>
            <Clock size={16} style={{ color: 'var(--accent)' }} />
            <span style={{ color: 'var(--accent)', fontWeight: 700, fontSize: 13 }}>
              MODE TEMPS RÉEL — TRAFIC LIVE
            </span>
          </>
        ) : (
          <>
            <Play size={16} style={{ color: 'var(--simulation)' }} />
            <span style={{ color: 'var(--simulation)', fontWeight: 700, fontSize: 13 }}>
              MODE SIMULATION — DONNÉES SYNTHÉTIQUES
            </span>
          </>
        )}
      </div>
      <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 4 }}>
        {isRealtime
          ? 'Ce tableau affiche exclusivement les événements, alertes et segments du trafic réseau réel capturé par les agents IDPS.'
          : 'Ce tableau affiche exclusivement les données simulées pour l\'entraînement et les tests du modèle IA.'}
      </div>
    </div>
  );
};

/* ---------------------------------------------------------------- Message d'isolement pour le mode simulation */
const SimulationOnlyMessage = ({ onModeChange }) => (
  <div className="empty-state" style={{ padding: 80, textAlign: 'center' }}>
    <Clock size={64} style={{ color: 'var(--simulation)', marginBottom: 20 }} />
    <h3 style={{ fontSize: 18, fontWeight: 700, color: 'var(--text)', marginBottom: 10 }}>
      Mode Simulation — Trafic réel désactivé
    </h3>
    <p style={{ fontSize: 13.5, color: 'var(--text-muted)', marginBottom: 24, maxWidth: 500, marginLeft: 'auto', marginRight: 'auto' }}>
      Cette vue affiche uniquement le trafic réseau réel capturé par les agents IDPS.<br />
      En mode Simulation, utilisez le panneau "Simulation & Entraînement IA" pour générer et visualiser des données synthétiques.
    </p>
    <div style={{ display: 'flex', gap: 12, justifyContent: 'center' }}>
      <button
        className="btn-primary btn-sm"
        onClick={async () => {
          // Bascule via la couche API : cookie, CSRF et erreurs sont gérés centralement.
          try {
            await apiFetch(endpoints.modeSwitch, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ mode: 'simulation' }),
            });
            if (onModeChange) onModeChange('simulation');
          } catch (err) {
            console.error('Bascule de mode impossible', err);
          }
        }}
      >
        <Play size={14} style={{ marginRight: 6 }} />
        Passer en mode Simulation
      </button>
    </div>
  </div>
);

// --------------------------------------------------------------------------- Sous-composants extraits (memo)
// Déclarés au niveau du module pour éviter leur recréation à chaque rendu de Traffic.

const SkeletonLoader = () => (
  <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)', padding: 'var(--space-4)' }}>
    <div className="skeleton skeleton-text w-75" />
    <div className="skeleton skeleton-text w-50" />
    <div className="skeleton skeleton-table" />
    <div className="skeleton skeleton-table" />
    <div className="skeleton skeleton-table" />
  </div>
);

const AlertFeed = memo(({ alerts, loading, error }) => {
  if (loading) return <SkeletonLoader />;
  if (error) {
    return (
      <div className="empty-state" style={{ padding: 'var(--space-4)' }}>
        <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>Flux d’alertes indisponible : {error}</div>
      </div>
    );
  }
  if (!alerts || alerts.length === 0) {
    return (
      <div className="alert-feed">
        <div className="empty-state" style={{ padding: 'var(--space-4)' }}>
          <ShieldCheck size={24} style={{ color: 'var(--ok)', marginBottom: 12 }} aria-hidden="true" />
          <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>Aucune alerte récente</div>
        </div>
      </div>
    );
  }
  return (
    <div className="alert-feed">
      {alerts.map((a, i) => {
        const createdAt = a.created_at || a.timestamp;
        return (
          <div
            key={a.alert_id || a.id || createdAt || `alerte-${i}`}
            className={`alert-item ${a.alert_id ? 'new' : ''} ${(a.severity || '').toLowerCase() === 'critical' ? 'critical' : ''}`}
          >
            <div className="alert-dot" />
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>
                {a.rule_name || a.message || a.rule_id || 'Alerte'}
              </div>
              <div className="alert-meta">
                {a.source_ip || '–'} → {a.dest_ip || '–'} · {a.severity || 'Info'} ·
                {createdAt ? new Date(createdAt).toLocaleString('fr-FR') : '–'}
              </div>
            </div>
            <span className={`sev-chip sev-${(a.severity || 'info').toLowerCase()}`}>
              {a.severity || 'Info'}
            </span>
          </div>
        );
      })}
    </div>
  );
});

/** Distinguish a private IPv4 address from an external one without inventing a segment. */
const isPrivateIp = (ip) => {
  const parts = String(ip || '').split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
};

const TopAssets = memo(({ attackers, loading, onBlockIP }) => {
  if (loading) return <SkeletonLoader />;
  if (!attackers || attackers.length === 0) {
    return (
      <div className="empty-state" style={{ padding: 'var(--space-4)' }}>
        <RadioTower size={24} style={{ color: 'var(--text-dim)', marginBottom: 12 }} aria-hidden="true" />
        <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>Aucun actif impacté</div>
      </div>
    );
  }
  return (
    <div className="card table-card">
      <div className="card-header">
        <span className="card-label">Actifs les plus impactés</span>
        <span className="card-badge badge-info">{attackers.length}</span>
      </div>
      <div className="table-wrap">
        <table className="data-table data-table-dense">
          <thead>
            <tr>
              <th>IP</th>
              <th>Type</th>
              <th># Alertes</th>
              <th>Sév. max</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {attackers.map((a) => (
              <tr key={a.ip}>
                <td className="text-mono">{a.ip}</td>
                <td>{isPrivateIp(a.ip) ? 'Interne' : 'Externe'}</td>
                <td>{a.alert_count}</td>
                <td>
                  <span className={`sev-chip sev-${(a.max_severity || 'info').toLowerCase()}`}>
                    {a.max_severity || 'Info'}
                  </span>
                </td>
                <td>
                  <button
                    type="button"
                    className="btn-primary btn-sm focus-ring"
                    aria-label={`Bloquer l'IP ${a.ip}`}
                    onClick={() => onBlockIP(a.ip)}
                  >
                    Bloquer
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
});

export default function Traffic({ mode = 'realtime', onModeChange, setView }) {
  // Filtres partagés avec Events (store global) — debounce pour éviter
  // une requête par frappe clavier.
  const { filters } = useSOCFilters();
  const activeFilters = useDebounce(filters, 300);
  const activeAgentId = agentIdFromSegment(activeFilters.segment) || 'agent-live-1';

  const [data, setData] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [alertsFeed, setAlertsFeed] = useState([]);
  const [feedLoading, setFeedLoading] = useState(false);
  const [feedError, setFeedError] = useState(null);
  const [, setSaving] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);

  // Log de performance — mesure le temps de rendu du composant Traffic
  usePerformanceLog('Traffic');

  // ============================================================================
  // MODE TEMPS RÉEL — Données live uniquement (agents IDPS + agent live Kali)
  // ============================================================================

  // Toutes les valeurs agrégées viennent du backend : aucun KPI n'est déduit
  // d'un échantillon tronqué d'événements (limite HTTP à 500).
  const load = useCallback(async () => {
    if (mode === 'simulation') {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    const isStatsPath = (path) => path.includes('/stats/');
    const withAgent = (path) => {
      if (isStatsPath(path)) return path;
      const qIndex = path.indexOf('?');
      const pathname = qIndex >= 0 ? path.slice(0, qIndex) : path;
      const search = qIndex >= 0 ? path.slice(qIndex + 1) : '';
      const params = new URLSearchParams(search);
      if (!params.has('agent_id')) params.append('agent_id', activeAgentId);
      const qs = params.toString();
      return qs ? `${pathname}?${qs}` : pathname;
    };
    const requests = {
      overview: apiFetch(withAgent(endpoints.statsOverview)),
      alertsBySeverity: apiFetch(withAgent(endpoints.statsAlertsBySeverity)),
      protocols: apiFetch(withAgent(endpoints.statsProtocols)),
      topSourceIpsEvents: apiFetch(withAgent(endpoints.statsTopSourceIpsEvents(20))),
      alertsByAttackType: apiFetch(withAgent(endpoints.statsAlertsByAttackType)),
      topAttackers: apiFetch(withAgent(endpoints.statsTopAttackers(20))),
      topDestPorts: apiFetch(withAgent(endpoints.statsTopDestPorts(20))),
      topDestIps: apiFetch(withAgent(endpoints.statsTopDestIps(20))),
      enrichments: apiFetch(withAgent(endpoints.statsEnrichments)),
      attacksOverTime: apiFetch(withAgent(endpoints.statsAttacksOverTime(24))),
    };
    const keys = Object.keys(requests);
    const settled = await Promise.allSettled(keys.map((key) => requests[key]));
    const aggregated = {};
    const failed = [];
    settled.forEach((result, index) => {
      if (result.status === 'fulfilled') {
        aggregated[keys[index]] = result.value;
      } else {
        failed.push({ key: keys[index], message: result.reason?.message || 'Erreur inconnue' });
      }
    });
    const asArray = (value) => (Array.isArray(value) ? value : []);
    setData({
      overview: aggregated.overview && typeof aggregated.overview === 'object' ? aggregated.overview : null,
      alertsBySeverity: asArray(aggregated.alertsBySeverity),
      protocols: asArray(aggregated.protocols),
      alertsByAttackType: asArray(aggregated.alertsByAttackType),
      topSourceIpsEvents: asArray(aggregated.topSourceIpsEvents),
      topAttackers: asArray(aggregated.topAttackers),
      topDestPorts: asArray(aggregated.topDestPorts),
      topDestIps: asArray(aggregated.topDestIps),
      enrichments: asArray(aggregated.enrichments),
      attacksOverTime: asArray(aggregated.attacksOverTime),
      failed,
    });
    if (failed.length < keys.length) setLastUpdated(new Date());
    setError(failed.length === keys.length ? 'Aucun indicateur n’a pu être chargé depuis l’API SOC.' : null);
    setLoading(false);
  }, [mode, activeAgentId]);

  const loadFeed = useCallback(async () => {
    if (mode === 'simulation') {
      setFeedLoading(false);
      return;
    }
    setFeedLoading(true);
    setFeedError(null);
    try {
      // Le flux utilise la table Alert : ses champs (created_at, rule_name)
      // sont ceux réellement sérialisés par le backend.
      const alerts = await apiFetch(`/alerts?agent_id=${encodeURIComponent(activeAgentId)}&limit=10`);
      const normalized = (Array.isArray(alerts) ? alerts : []).map((a) => ({
        ...a,
        timestamp: a.created_at || a.timestamp,
        event_type: a.rule_name || a.message || 'alerte',
      }));
      setAlertsFeed(normalized.filter((e) => matchesEventFilters(e, activeFilters)));
    } catch (err) {
      setAlertsFeed([]);
      setFeedError(err.message);
    } finally {
      setFeedLoading(false);
    }
  }, [mode, activeAgentId, activeFilters]);

  useEffect(() => {
    if (mode === 'simulation') {
      setLoading(false);
      setFeedLoading(false);
      return undefined;
    }

    const refreshAll = () => {
      load();
      loadFeed();
    };
    let pollId;
    const startPolling = () => {
      window.clearInterval(pollId);
      pollId = window.setInterval(refreshAll, 30000);
    };
    refreshAll();
    startPolling();

    const onVisibilityChange = () => {
      if (document.hidden) {
        window.clearInterval(pollId);
      } else {
        refreshAll();
        startPolling();
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);

    return () => {
      window.clearInterval(pollId);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [load, loadFeed, mode]);

  const memoized = useMemo(() => {
    const {
      overview,
      alertsBySeverity,
      protocols,
      alertsByAttackType,
      topAttackers,
      enrichments,
      attacksOverTime,
      topDestPorts,
      topDestIps,
    } = data || {};

    const totalEvents = overview?.total_events ?? null;
    const totalAlerts = overview?.total_alerts ?? null;
    const totalIncidents = overview?.total_incidents ?? null;
    const totalBlocked = overview?.total_blocked ?? null;
    const failedKeys = new Set((data?.failed || []).map((entry) => entry.key));
    const uniqueAttackers = failedKeys.has('topAttackers') ? null : (topAttackers || []).length;
    const uniqueDestPorts = failedKeys.has('topDestPorts') ? null : (topDestPorts || []).length;
    const maliciousObservables = failedKeys.has('enrichments')
      ? null
      : (enrichments || [])
        .filter((e) => e.verdict === 'malicious')
        .reduce((acc, e) => acc + (e.count || 0), 0);

    const severityChartData = {
      labels: (alertsBySeverity || []).map((a) => a.severity || 'Info'),
      datasets: [{
        label: 'Alertes',
        data: (alertsBySeverity || []).map((a) => a.count),
        backgroundColor: (alertsBySeverity || []).map((a) => SEVERITY_COLORS[a.severity] || '#94a3b8'),
        borderColor: '#fff',
        borderWidth: 2,
      }],
    };

    const protocolsChartData = {
      labels: (protocols || []).map((p) => p.protocol || 'inconnu'),
      datasets: [{
        label: 'Événements',
        data: (protocols || []).map((p) => p.count),
        backgroundColor: (protocols || []).map((_, i) => CHART_COLORS[i % CHART_COLORS.length]),
        borderColor: '#fff',
        borderWidth: 2,
      }],
    };

    const attackTypeChartData = {
      labels: (alertsByAttackType || []).map((a) => a.attack_type || 'inconnu'),
      datasets: [{
        label: 'Alertes',
        data: (alertsByAttackType || []).map((a) => a.count),
        backgroundColor: '#ef4444',
      }],
    };

    const attackersChartData = {
      labels: (topAttackers || []).map((a) => a.ip),
      datasets: [{
        label: 'Alertes',
        data: (topAttackers || []).map((a) => a.alert_count),
        backgroundColor: (topAttackers || []).map((a) => SEVERITY_COLORS[a.max_severity] || '#94a3b8'),
      }],
    };

    const portsChartData = {
      labels: (topDestPorts || []).map((p) => String(p.port)),
      datasets: [{
        label: 'Événements',
        data: (topDestPorts || []).map((p) => p.count),
        backgroundColor: '#00ff41',
      }],
    };

    const timelineChartData = {
      labels: (attacksOverTime || []).map((t) => (t.hour ? t.hour.slice(-5) : '')),
      datasets: [{
        label: 'Alertes',
        data: (attacksOverTime || []).map((t) => t.count),
        borderColor: '#00ff41',
        backgroundColor: 'rgba(0, 255, 65, 0.1)',
        borderWidth: 2,
        pointRadius: 0,
        tension: 0.4,
        fill: true,
      }],
    };

    const enrichmentsChartData = {
      labels: (enrichments || []).map((e) => e.verdict || 'non_renseigne'),
      datasets: [{
        label: 'Observables',
        data: (enrichments || []).map((e) => e.count),
        backgroundColor: (enrichments || []).map((e) => VERDICT_COLORS[e.verdict] || '#64748b'),
        borderColor: '#fff',
        borderWidth: 2,
      }],
    };

    return {
      overview,
      alertsBySeverity,
      protocols,
      alertsByAttackType,
      topAttackers,
      enrichments,
      attacksOverTime,
      topDestPorts,
      topDestIps,
      totalEvents,
      totalAlerts,
      totalIncidents,
      totalBlocked,
      uniqueAttackers,
      uniqueDestPorts,
      maliciousObservables,
      severityChartData,
      protocolsChartData,
      attackTypeChartData,
      attackersChartData,
      portsChartData,
      timelineChartData,
      enrichmentsChartData,
      failedKeys,
    };
  }, [data]);

  const {
    overview,
    alertsBySeverity,
    protocols,
    alertsByAttackType,
    topAttackers,
    enrichments,
    attacksOverTime,
    topDestPorts,
    totalEvents,
    totalAlerts,
    totalIncidents,
    totalBlocked,
    uniqueAttackers,
    uniqueDestPorts,
    maliciousObservables,
    severityChartData,
    protocolsChartData,
    attackTypeChartData,
    attackersChartData,
    portsChartData,
    timelineChartData,
    enrichmentsChartData,
    failedKeys,
  } = memoized;

  // Returns anticipés APRÈS tous les hooks (règle des hooks React :
  // le nombre de hooks appelés doit être identique à chaque rendu).

  // En mode simulation, affichage du message d'isolement (pas de données temps réel)
  if (mode === 'simulation') {
    return (
      <section>
        <ModeIsolationBanner mode="simulation" />
        <SimulationOnlyMessage onModeChange={onModeChange} />
      </section>
    );
  }

  if (error) {
    return (
      <div className="error-banner">
        <AlertCircle size={20} />
        <span>{error}</span>
      </div>
    );
  }

  // Les agrégats sont calculés côté API et ne peuvent pas recevoir les filtres
  // texte/protocole du tableau Événements ; l'informer évite une fausse impression.
  const hasAdvancedFilters = Object.entries(activeFilters).some(
    ([key, value]) => Boolean(value) && key !== 'segment',
  );

  const handleBlockIP = async (ip) => {
    if (window.confirm(`Bloquer l'IP ${ip} ?`)) {
      setSaving(true);
      try {
        const result = await apiFetch('/block', {
          method: 'POST',
          body: JSON.stringify({ ip, ttl_seconds: 3600, reason: 'manuel' }),
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
          },
        });
        if (result.blocked) {
          invalidateApiCache('GET:/threat/');
          window.alert(`IP ${ip} bloquée avec succès`);
        }
      } catch (err) {
        setError(err.message);
        window.alert("Erreur lors du blocage: " + err.message);
      } finally {
        setSaving(false);
      }
    }
  };

  return (
    <section>
      <ModeIsolationBanner mode="realtime" />
      <div className="page-header">
        <div>
          <p>Indicateurs de trafic, attaques, attaquants, ports, protocoles et enrichissement Threat Intelligence (données live uniquement).</p>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          {lastUpdated && <FreshnessBadge lastUpdated={lastUpdated} />}
          <button
            className="btn-primary btn-sm"
            onClick={() => {
              const all = [
                ...(overview ? [{ type: 'overview', ...overview }] : []),
                ...(alertsBySeverity || []).map((a) => ({ type: 'alerts_by_severity', ...a })),
                ...(topAttackers || []).map((a) => ({ type: 'top_attackers', ...a })),
                ...(topDestPorts || []).map((p) => ({ type: 'top_dest_ports', ...p })),
              ];
              if (all.length) exportToCSV(all, `trafic_reel_${new Date().toISOString().slice(0, 10)}.csv`);
            }}
            disabled={!overview || !overview.total_events}
          >
            <Download size={14} aria-hidden="true" /> Exporter CSV
          </button>
        </div>
      </div>
      {loading && <div style={{ padding: 8, fontSize: 12, color: 'var(--text-muted)' }}>Chargement…</div>}

      {/* KPI Cards — valeurs agrégées par l'API, « – » si l'agrégat a échoué */}
      <div className="grid grid-7" style={{ marginBottom: 24 }}>
        <StatCard label="Événements (total)" value={totalEvents ?? '–'} badge="Total" badgeClass="badge-info" icon={Layers} className="stat-card fade-up-1" lastUpdated={lastUpdated} />
        <StatCard label="Alertes totales" value={totalAlerts ?? '–'} badge="Détectées" badgeClass="badge-warning" icon={AlertCircle} className="stat-card fade-up-2" lastUpdated={lastUpdated} />
        <StatCard label="Incidents (total)" value={totalIncidents ?? '–'} badge="Tous statuts" badgeClass="badge-critical" icon={ShieldAlert} className="stat-card fade-up-3" lastUpdated={lastUpdated} />
        <StatCard label="IP bloquées" value={totalBlocked ?? '–'} badge="Bloquées" badgeClass="badge-ok" icon={Database} className="stat-card fade-up-4" lastUpdated={lastUpdated} />
        <StatCard label="Attaquants (top 20)" value={uniqueAttackers ?? '–'} badge="Sources" badgeClass="badge-info" icon={User} className="stat-card fade-up-5" lastUpdated={lastUpdated} />
        <StatCard label="Ports ciblés (top 20)" value={uniqueDestPorts ?? '–'} badge="Ports" badgeClass="badge-info" icon={BarChart3} className="stat-card fade-up-6" lastUpdated={lastUpdated} />
        <StatCard label="Observables malveillants" value={maliciousObservables ?? '–'} badge="TI" badgeClass="badge-critical" icon={Clock} className="stat-card fade-up-7" lastUpdated={lastUpdated} />
      </div>

      <div style={{ marginBottom: 24 }}>
        <ThreatCompactCard agentId={activeAgentId} setView={setView} />
      </div>

      {hasAdvancedFilters && (
        <div className="sampling-note" role="note" style={{ marginBottom: 16 }}>
          Les indicateurs sont agrégés par l’API pour l’agent sélectionné. Les filtres texte,
          protocole et type s’appliquent uniquement au flux d’alertes ci-dessous.
        </div>
      )}

      {/* Graphiques */}
      <div className="grid grid-3 fade-up" style={{ marginBottom: 24 }}>
        <GraphCard title="Alertes par sévérité (Temps Réel)" lastUpdated={lastUpdated} unavailable={failedKeys.has('alertsBySeverity')}>
          {(alertsBySeverity && alertsBySeverity.length > 0) ? (
            <Doughnut data={severityChartData} options={donutOptions} />
          ) : (
            <EmptyChart message="Aucune donnée de sévérité" />
          )}
        </GraphCard>

        <GraphCard title="Événements par protocole (Temps Réel)" lastUpdated={lastUpdated} unavailable={failedKeys.has('protocols')}>
          {(protocols && protocols.length > 0) ? (
            <Doughnut data={protocolsChartData} options={donutOptions} />
          ) : (
            <EmptyChart message="Aucun protocole détecté" />
          )}
        </GraphCard>

        <GraphCard title="Verdicts Threat Intelligence (Temps Réel)" lastUpdated={lastUpdated} unavailable={failedKeys.has('enrichments')}>
          {(enrichments && enrichments.length > 0) ? (
            <Doughnut data={enrichmentsChartData} options={donutOptions} />
          ) : (
            <EmptyChart message="Aucun verdict TI" />
          )}
        </GraphCard>

        <GraphCard title="Top types d'attaque (Temps Réel)" lastUpdated={lastUpdated} unavailable={failedKeys.has('alertsByAttackType')}>
          {(alertsByAttackType && alertsByAttackType.length > 0) ? (
            <Bar data={attackTypeChartData} options={barOptions} />
          ) : (
            <EmptyChart message="Aucun type d'attaque" />
          )}
        </GraphCard>

        <GraphCard title="Top IP sources (attaquants Temps Réel)" lastUpdated={lastUpdated} unavailable={failedKeys.has('topAttackers')}>
          {(topAttackers && topAttackers.length > 0) ? (
            <Bar data={attackersChartData} options={horizontalBarOptions} />
          ) : (
            <EmptyChart message="Aucun attaquant détecté" />
          )}
        </GraphCard>

        <GraphCard title="Top ports destination (Temps Réel)" lastUpdated={lastUpdated} unavailable={failedKeys.has('topDestPorts')}>
          {(topDestPorts && topDestPorts.length > 0) ? (
            <Bar data={portsChartData} options={horizontalBarOptions} />
          ) : (
            <EmptyChart message="Aucun port ciblé" />
          )}
        </GraphCard>

        <GraphCard title="Alertes par heure (24h Temps Réel)" lastUpdated={lastUpdated} unavailable={failedKeys.has('attacksOverTime')}>
          {(attacksOverTime && attacksOverTime.length > 0) ? (
            <Line data={timelineChartData} options={lineOptions} />
          ) : (
            <EmptyChart message="Aucune alerte sur 24h" />
          )}
        </GraphCard>
      </div>

      {/* Feed en direct + Actifs impactés */}
      <div className="grid grid-2 fade-up" style={{ marginTop: 24 }}>
        <div className="card table-card">
          <div className="card-header">
            <span className="card-label">Flux d’alertes récent (Temps Réel)</span>
            <span className="card-badge badge-warning">{alertsFeed.length}</span>
          </div>
          <AlertFeed alerts={alertsFeed} loading={feedLoading} error={feedError} />
        </div>
        <TopAssets attackers={topAttackers} loading={loading} onBlockIP={handleBlockIP} />
      </div>
    </section>
  );
}
