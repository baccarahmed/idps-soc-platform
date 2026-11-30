/* ------------------------------------------------------------------ */
/*  ThreatIntelligence.jsx — Indicateur de menace explicable (v1)     */
/*  Score lisible + facteurs + vecteurs d'attaque + contexte SOC        */
/* ------------------------------------------------------------------ */

import { useMemo } from 'react';
import { Doughnut, Line } from 'react-chartjs-2';
import {
  AlertCircle,
  ArrowDownRight,
  ArrowUpRight,
  Clock,
  Info,
  Minus,
  RefreshCw,
  ShieldAlert,
  Wifi,
} from 'lucide-react';
import { apiFetch, endpoints } from '../api';
import { useAggregate, useThreatData, withAgentId } from '../hooks';
import { usePerformanceLog } from '../performance';
import { useSOCFilters } from '../store.jsx';
import { agentIdFromSegment, FreshnessBadge, SEVERITY_COLORS } from '../utils.jsx';
import {
  factorBars,
  formatPercent,
  formatRate,
  formatScore,
  formatTrend,
  levelStyle,
  sortVectors,
  vectorEventType,
  vectorTone,
} from '../threatPresentation';

const HOURS = 24;
const MAX_VECTORS = 10;
const REFRESH_MS = 30000;

const gaugeOptions = {
  responsive: true,
  maintainAspectRatio: false,
  animation: { duration: 0 },
  rotation: -90,
  circumference: 180,
  cutout: '78%',
  plugins: {
    legend: { display: false },
    tooltip: {
      callbacks: {
        label: (context) => `${context.parsed} / 100`,
      },
    },
  },
};

const lineOptions = {
  responsive: true,
  maintainAspectRatio: false,
  animation: { duration: 0 },
  plugins: { legend: { display: false } },
  scales: {
    x: { ticks: { color: '#94a3b8', font: { size: 10 } }, grid: { display: false } },
    y: {
      beginAtZero: true,
      ticks: { color: '#94a3b8', font: { size: 10 }, precision: 0 },
      grid: { color: 'rgba(255,255,255,0.03)' },
    },
  },
};

const donutOptions = {
  responsive: true,
  maintainAspectRatio: false,
  animation: { duration: 0 },
  cutout: '62%',
  plugins: { legend: { display: false } },
};

const VERDICT_PALETTE = ['#ef4444', '#f59e0b', '#22c55e', '#38bdf8', '#94a3b8'];
const VERDICT_LABELS = {
  malicious: 'Malveillant',
  suspicious: 'Suspect',
  clean: 'Propre',
  info: 'Information',
  non_renseigne: 'Non renseigné',
};

const LoadingPanel = ({ label, table = false }) => (
  <div className={table ? 'card table-card' : 'card stat-card'} role="status">
    <div className="card-header"><span className="card-label">{label}</span></div>
    <div className="empty-state" style={{ padding: 32 }}>
      <div className="skeleton skeleton-text w-75" />
      <div className="skeleton skeleton-text w-50" />
      {table && <div className="skeleton skeleton-table" />}
      <span className="text-muted">Chargement…</span>
    </div>
  </div>
);

const ErrorPanel = ({ label, message, table = false }) => (
  <div className={table ? 'card table-card' : 'card stat-card'} role="alert">
    <div className="card-header"><span className="card-label">{label}</span></div>
    <div className="empty-state" style={{ padding: 28 }}>
      <AlertCircle size={20} style={{ color: 'var(--critical)' }} aria-hidden="true" />
      <span className="text-muted" title={message}>Données indisponibles : {message}</span>
    </div>
  </div>
);

const EmptyPanel = ({ label, message, table = false }) => (
  <div className={table ? 'card table-card' : 'card stat-card'}>
    <div className="card-header"><span className="card-label">{label}</span></div>
    <div className="empty-state" style={{ padding: 32 }}>
      <Info size={20} aria-hidden="true" />
      <span className="text-muted">{message}</span>
    </div>
  </div>
);

/* ------------------------------------------------------------------ Jauge */
function ThreatGauge({ indicator, loading, error, lastUpdated, onRefresh }) {
  if (loading) return <LoadingPanel label="Indicateur de menace" />;
  if (error) return <ErrorPanel label="Indicateur de menace" message={error} />;
  if (!indicator) return <EmptyPanel label="Indicateur de menace" message="Aucun signal sur la fenêtre analysée." />;

  const style = levelStyle(indicator.level, indicator.level_label);
  const bars = factorBars(indicator.factors);
  const trend = Number(indicator.trend) || 0;
  const TrendIcon = trend > 0 ? ArrowUpRight : trend < 0 ? ArrowDownRight : Minus;
  const score = Number(indicator.score) || 0;
  const gaugeData = {
    labels: ['Score', 'Reste'],
    datasets: [
      {
        data: [score, Math.max(0, 100 - score)],
        backgroundColor: [style.color, 'rgba(148, 163, 184, 0.12)'],
        borderWidth: 0,
      },
    ],
  };
  const quality = indicator.data_quality || {};

  return (
    <div className="card threat-hero">
      <div className="card-header">
        <span className="card-label">Indicateur de menace · formule v{indicator.formula_version || 'v1'}</span>
        <div className="threat-hero-actions">
          {lastUpdated && <FreshnessBadge lastUpdated={lastUpdated} />}
          <button
            type="button"
            className="btn-icon focus-ring"
            title="Recalculer l'indicateur"
            aria-label="Recalculer l'indicateur"
            onClick={onRefresh}
          >
            <RefreshCw size={15} aria-hidden="true" />
          </button>
        </div>
      </div>

      <div className="threat-hero-body">
        <div className="threat-gauge" aria-hidden="true">
          <Doughnut data={gaugeData} options={gaugeOptions} />
        </div>
        <div className="threat-hero-readout" role="status" aria-live="polite">
          <span className="threat-score">{formatScore(indicator.score)}</span>
          <span className={`risk-chip risk-${style.tone}`}>{style.label}</span>
          <span className="threat-trend">
            <TrendIcon size={16} aria-hidden="true" /> {formatTrend(indicator.trend)}
          </span>
          <span className="threat-confidence">
            Confiance : {formatPercent(indicator.confidence)}
            {Number(indicator.confidence) < 0.75 ? ' · à interpréter avec prudence' : ''}
          </span>
          <span className="text-muted threat-window">
            Fenêtre de {indicator.window_hours || HOURS} h · {quality.alerts ?? 0} alertes ·{' '}
            {quality.events ?? 0} événements · {quality.enrichments ?? 0} enrichissements
          </span>
        </div>
      </div>

      {Array.isArray(indicator.warnings) && indicator.warnings.length > 0 && (
        <ul className="threat-warnings">
          {indicator.warnings.map((warning) => (
            <li key={warning}><AlertCircle size={13} aria-hidden="true" /> {warning}</li>
          ))}
        </ul>
      )}

      <details className="threat-details">
        <summary>Explication du score ({bars.length} facteurs)</summary>
        <p className="text-muted">
          Chaque facteur apporte sa contribution en points ; leur somme est égale au score affiché.
        </p>
        <ul className="threat-factor-list">
          {bars.map((factor) => (
            <li key={factor.key} className="threat-factor">
              <span className="threat-factor-label">{factor.label}</span>
              <span className="threat-factor-track" aria-hidden="true">
                <span
                  className="threat-factor-fill"
                  style={{ width: `${factor.width}%`, background: factor.color }}
                />
              </span>
              <span className="threat-factor-value">
                {factor.available === false ? 'Non disponible' : `${factor.contributionLabel} pts`}
              </span>
            </li>
          ))}
        </ul>
      </details>
    </div>
  );
}

/* --------------------------------------------------------- Vecteurs d'attaque */
function ThreatVectors({ vectors, loading, error, onDrill }) {
  if (loading) return <LoadingPanel label="Vecteurs d'attaque" table />;
  if (error) return <ErrorPanel label="Vecteurs d'attaque" message={error} table />;

  const ordered = sortVectors(vectors).slice(0, MAX_VECTORS);
  if (ordered.length === 0) {
    return <EmptyPanel label="Vecteurs d'attaque" message="Aucun vecteur d'attaque sur la fenêtre analysée." table />;
  }

  const max = Math.max(1, ...ordered.map((vector) => vector.alert_count || 0));
  return (
    <div className="card table-card threat-vectors-card">
      <div className="card-header">
        <span className="card-label">Vecteurs d'attaque (top {MAX_VECTORS})</span>
        <span className="text-muted">Cliquer une ligne pour filtrer les événements</span>
      </div>
      <ul className="threat-vector-list">
        {ordered.map((vector) => {
          const type = vectorEventType(vector);
          const tone = vectorTone(vector.severity);
          const trend = Number(vector.trend) || 0;
          return (
            <li key={vector.id}>
              <button
                type="button"
                className="threat-vector-row"
                disabled={!type}
                onClick={() => onDrill(vector)}
                title={`${vector.tactic || 'Tactique inconnue'} · ${(vector.techniques || []).join(', ') || 'aucune technique'}`}
              >
                <span className="threat-vector-bar" aria-hidden="true">
                  <span
                    className="threat-vector-fill"
                    style={{ width: `${Math.max(4, Math.round(((vector.alert_count || 0) / max) * 100))}%` }}
                  />
                </span>
                <span className="threat-vector-main">
                  <span className="threat-vector-title">{vector.label || vector.id}</span>
                  <span className="threat-vector-meta">
                    <span className={`risk-chip risk-${tone}`}>{vector.severity || 'Info'}</span>
                    {vector.tactic && <span className="threat-vector-tactic">{vector.tactic}</span>}
                    {(vector.techniques || []).length > 0 && (
                      <span className="threat-vector-techniques">{(vector.techniques || []).join(', ')}</span>
                    )}
                  </span>
                </span>
                <span className="threat-vector-count">{vector.alert_count || 0} alertes</span>
                <span className="threat-vector-trend">{formatTrend(trend)}</span>
                <span className="threat-vector-fp">
                  FP {formatRate(vector.false_positive_rate_percent)}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/* ------------------------------------------------------------------ Contexte */
function ThreatContext({ agentId }) {
  const timeline = useAggregate(withAgentId(endpoints.statsAttacksOverTime(HOURS), agentId));
  const ti = useAggregate(withAgentId(endpoints.statsEnrichments, agentId));
  const assets = useAggregate(withAgentId(endpoints.statsCriticalAssetsAttacks(5), agentId));

  const timelineRows = Array.isArray(timeline.data) ? timeline.data : [];
  const tiRows = Array.isArray(ti.data) ? ti.data : [];
  const assetRows = Array.isArray(assets.data) ? assets.data : [];

  const timelineData = useMemo(() => ({
    labels: timelineRows.map((row) => String(row.hour || '').slice(11, 16)),
    datasets: [{
      label: 'Événements',
      data: timelineRows.map((row) => row.count || 0),
      borderColor: 'var(--accent)',
      backgroundColor: 'rgba(0, 255, 65, 0.08)',
      tension: 0.2,
      pointRadius: 2,
      fill: true,
    }],
  }), [timelineRows]);

  const tiData = useMemo(() => ({
    labels: tiRows.map((row) => VERDICT_LABELS[row.verdict] || row.verdict),
    datasets: [{
      data: tiRows.map((row) => row.count || 0),
      backgroundColor: tiRows.map((row, index) => VERDICT_PALETTE[index % VERDICT_PALETTE.length]),
      borderWidth: 0,
    }],
  }), [tiRows]);

  const totalEvents = timelineRows.reduce((sum, row) => sum + (row.count || 0), 0);

  return (
    <div className="grid grid-3 threat-context">
      <div className="card chart-card">
        <div className="card-header"><span className="card-label">Événements sur 24 h</span></div>
        <div className="chart-placeholder">
          {timeline.loading ? (
            <LoadingPanel label="Événements sur 24 h" />
          ) : timeline.error ? (
            <ErrorPanel label="Événements sur 24 h" message={timeline.error} />
          ) : timelineRows.length === 0 ? (
            <EmptyPanel label="Événements sur 24 h" message="Aucun événement sur la fenêtre." />
          ) : (
            <>
              <Line data={timelineData} options={lineOptions} />
              <span className="threat-context-summary">{totalEvents} événements agrégés</span>
            </>
          )}
        </div>
      </div>

      <div className="card chart-card">
        <div className="card-header"><span className="card-label">Verdicts threat intelligence</span></div>
        <div className="chart-placeholder">
          {ti.loading ? (
            <LoadingPanel label="Verdicts threat intelligence" />
          ) : ti.error ? (
            <ErrorPanel label="Verdicts threat intelligence" message={ti.error} />
          ) : tiRows.length === 0 ? (
            <EmptyPanel label="Verdicts threat intelligence" message="Aucun verdict TI disponible." />
          ) : (
            <>
              <Doughnut data={tiData} options={donutOptions} />
              <ul className="threat-legend">
                {tiRows.map((row, index) => (
                  <li key={row.verdict}>
                    <span className="threat-legend-dot" style={{ background: VERDICT_PALETTE[index % VERDICT_PALETTE.length] }} aria-hidden="true" />
                    {VERDICT_LABELS[row.verdict] || row.verdict} · {row.count}
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      </div>

      <div className="card table-card">
        <div className="card-header"><span className="card-label">Actifs critiques ciblés</span></div>
        {assets.loading ? (
          <LoadingPanel label="Actifs critiques ciblés" table />
        ) : assets.error ? (
          <ErrorPanel label="Actifs critiques ciblés" message={assets.error} table />
        ) : assetRows.length === 0 ? (
          <EmptyPanel label="Actifs critiques ciblés" message="Aucun actif critique ciblé." table />
        ) : (
          <table className="data-table-dense">
            <thead><tr><th>Actif</th><th>Alertes</th><th>Sévérité</th></tr></thead>
            <tbody>
              {assetRows.map((row) => (
                <tr key={row.ip}>
                  <td title={row.ip}>{row.hostname || row.ip}</td>
                  <td>{row.alert_count}</td>
                  <td style={{ color: SEVERITY_COLORS[row.max_severity] || 'var(--text-muted)' }}>
                    {row.max_severity || 'Info'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

/* --------------------------------------------------------------------- Vue */
export default function ThreatIntelligence({ mode = 'realtime', setView, onModeChange }) {
  const { filters, setFilters } = useSOCFilters();
  const agentId = mode === 'simulation'
    ? null
    : agentIdFromSegment(filters.segment) || 'agent-live-1';
  const { indicator, vectors, loading, error, partialError, empty, lastUpdated, reload } =
    useThreatData({ hours: HOURS, agentId, limit: MAX_VECTORS, enabled: mode !== 'simulation' });

  usePerformanceLog('ThreatIntelligence');

  const handleDrillDown = (vector) => {
    const type = vectorEventType(vector);
    if (!type) return;
    setFilters({ type });
    setView?.('events');
  };

  const handleModeSwitch = async () => {
    try {
      await apiFetch(endpoints.modeSwitch, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'realtime' }),
      });
      onModeChange?.('realtime');
    } catch (err) {
      console.error('Retour au temps réel impossible', err);
    }
  };

  return (
    <section className="threat-page">
      <div className="page-header">
        <div>
          <h2>Indicateur de menace</h2>
          <p>
            Score explicable calculé à partir des signaux déjà présents dans la plateforme,
            avec constitution détaillée et vecteurs d'attaque associés.
          </p>
        </div>
        <div className="threat-page-actions">
          <span className={`risk-chip ${mode === 'simulation' ? 'risk-medium' : 'risk-low'}`}>
            {mode === 'simulation' ? <Wifi size={12} aria-hidden="true" /> : <ShieldAlert size={12} aria-hidden="true" />}
            {mode === 'simulation' ? 'Simulation' : 'Données temps réel'}
          </span>
          {lastUpdated && <FreshnessBadge lastUpdated={lastUpdated} />}
        </div>
      </div>

      {mode === 'simulation' ? (
        <div className="empty-state" role="status" style={{ padding: 64 }}>
          <Clock size={40} aria-hidden="true" />
          <h3>Indicateur indisponible en simulation</h3>
          <p className="text-muted">
            Le score agrège les alertes réellement persistées. Revenez en temps réel pour le consulter.
          </p>
          <button type="button" className="btn-primary btn-sm" onClick={handleModeSwitch}>
            Revenir au temps réel
          </button>
        </div>
      ) : (
        <>
          {partialError && (
            <div className="error-banner" role="alert">
              <AlertCircle size={18} aria-hidden="true" />
              <span>{partialError}</span>
            </div>
          )}
          {error && (
            <div className="error-banner" role="alert">
              <AlertCircle size={18} aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}
          {empty ? (
            <EmptyPanel label="Indicateur de menace" message="Aucun signal sur la fenêtre de 24 h." />
          ) : (
            <>
              <ThreatGauge
                indicator={indicator}
                loading={loading}
                error={error}
                lastUpdated={lastUpdated}
                onRefresh={reload}
              />
              <div style={{ marginTop: 24 }}>
                <ThreatVectors
                  vectors={vectors}
                  loading={loading}
                  error={error}
                  onDrill={handleDrillDown}
                />
              </div>
              <div style={{ marginTop: 24 }}>
                <ThreatContext agentId={agentId} />
              </div>
            </>
          )}
        </>
      )}
    </section>
  );
}
