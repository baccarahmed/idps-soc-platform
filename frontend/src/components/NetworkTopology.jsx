/* ------------------------------------------------------------------ */
/*  NetworkTopology.jsx — Indicateurs de topologie réseau (P2)        */
/*  Topologie source→dest, Est-Ouest/Nord-Sud, Mouvement latéral,     */
/*  Score de risque par IP                                            */
/* ------------------------------------------------------------------ */

import { AlertCircle, ArrowRight, Share2 } from 'lucide-react';
import { endpoints } from '../api';
import { useAggregate } from '../hooks';
import { SEVERITY_COLORS } from '../utils.jsx';
import { usePerformanceLog } from '../performance';

const RISK_COLORS = {
  critical: 'var(--critical)',
  high: 'var(--sev-high)',
  medium: 'var(--warn)',
  low: 'var(--sev-low)',
};

const RISK_LABELS = {
  critical: 'Critique',
  high: 'Élevé',
  medium: 'Moyen',
  low: 'Faible',
};

const _fmt = (value, suffix = '') => (value == null || value === '' ? '–' : `${value}${suffix}`);

const LoadingState = ({ label, table = false }) => (
  <div className={table ? 'card table-card' : 'card stat-card'} role="status">
    <div className="card-header"><span className="card-label">{label}</span></div>
    <div className={table ? 'empty-state' : 'stat-body'} style={table ? { padding: 40 } : undefined}>
      {table ? 'Chargement…' : <div className="stat-value">–</div>}
    </div>
  </div>
);

const ErrorState = ({ label, message, table = false }) => (
  <div className={table ? 'card table-card' : 'card stat-card'} role="alert">
    <div className="card-header">
      <span className="card-label">{label}</span>
      <AlertCircle size={15} style={{ color: 'var(--critical)' }} aria-hidden="true" />
    </div>
    <div className={table ? 'empty-state' : 'stat-body'} style={table ? { padding: 20 } : undefined}>
      {table ? (
        <div style={{ fontSize: 13, color: 'var(--text-muted)' }} title={message}>Indicateur indisponible</div>
      ) : (
        <div className="stat-value">–</div>
      )}
    </div>
  </div>
);

const RiskChip = ({ level }) => {
  const key = RISK_LABELS[level] ? level : 'low';
  return (
    <span className={`risk-chip risk-${key}`}>
      {RISK_LABELS[key]}
    </span>
  );
};

/* ================================================================== */
/*  P2-1 : Topologie réseau source → destination                      */
/* ================================================================== */
const NetworkTopologyCard = () => {
  const { data, loading, error } = useAggregate(endpoints.statsNetworkFlows(24, 30));

  if (loading) return <LoadingState label="Topologie réseau" table />;
  if (error) return <ErrorState label="Topologie réseau" message={error} table />;

  const rows = Array.isArray(data) ? data : [];
  const totalFlows = rows.reduce((sum, flow) => sum + (Number(flow.event_count) || 0), 0);
  const maxCount = Math.max(...rows.map((flow) => Number(flow.event_count) || 0), 1);

  return (
    <div className="card table-card">
      <div className="card-header">
        <span className="card-label">Topologie réseau (flux source → dest)</span>
        <span className="card-badge badge-info">{rows.length}</span>
      </div>
      <div className="table-wrap" style={{ maxHeight: 400, overflow: 'auto' }}>
        <table className="data-table data-table-dense">
          <thead>
            <tr>
              <th>Source IP</th>
              <th>Destination IP</th>
              <th>Événements</th>
              <th>Volume</th>
              <th>Sév. max</th>
            </tr>
          </thead>
          <tbody>
            {rows.length ? (
              rows.map((flow) => {
                const count = Number(flow.event_count) || 0;
                const severityColor = SEVERITY_COLORS[flow.max_severity] || '#94a3b8';
                return (
                  <tr key={`${flow.source_ip}->${flow.dest_ip}`}>
                    <td className="text-mono">{flow.source_ip}</td>
                    <td className="text-mono">{flow.dest_ip}</td>
                    <td className="text-mono">{count}</td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <div
                          style={{
                            height: 6,
                            flex: 1,
                            background: 'rgba(0, 255, 65, 0.15)',
                            borderRadius: 3,
                            overflow: 'hidden',
                          }}
                        >
                          <div
                            style={{
                              height: '100%',
                              width: `${Math.min(100, (count / maxCount) * 100)}%`,
                              background: severityColor,
                              boxShadow: `0 0 8px ${severityColor}`,
                            }}
                          />
                        </div>
                        <span style={{ fontSize: 11, color: 'var(--text-dim)', minWidth: 28 }}>
                          {totalFlows ? `${((count / totalFlows) * 100).toFixed(1)} %` : '0,0 %'}
                        </span>
                      </div>
                    </td>
                    <td>
                      <span className={`sev-chip sev-${(flow.max_severity || 'info').toLowerCase()}`}>
                        {flow.max_severity || 'Info'}
                      </span>
                    </td>
                  </tr>
                );
              })
            ) : (
              <tr>
                <td colSpan="5" className="empty-state">Aucun flux réseau détecté</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};

/* ================================================================== */
/*  P2-2 : Trafic Est-Ouest vs Nord-Sud                               */
/* ================================================================== */
const TrafficDirectionCard = () => {
  const { data, loading, error } = useAggregate(endpoints.statsTrafficDirection(24));

  if (loading) return <LoadingState label="Direction trafic" />;
  if (error) return <ErrorState label="Direction trafic" message={error} />;

  const ew = data?.east_west_percent ?? null;
  const ns = data?.north_south_percent ?? null;
  const ewColor = ew == null ? 'var(--text-muted)' : ew > 50 ? 'var(--sev-high)' : 'var(--sev-low)';
  const nsColor = ns == null ? 'var(--text-muted)' : ns > 50 ? 'var(--sev-high)' : 'var(--sev-low)';

  return (
    <div className="card stat-card">
      <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <span className="card-label">Direction trafic</span>
        <span style={{ fontSize: 11, color: 'var(--text-dim)' }}>Est-Ouest / Nord-Sud</span>
      </div>
      <div className="stat-body" style={{ display: 'flex', gap: 20 }}>
        <div style={{ flex: 1, textAlign: 'center' }}>
          <div className="card-value" style={{ color: ewColor }}>{_fmt(ew, '%')}</div>
          <Share2 size={16} style={{ color: 'var(--text-dim)' }} />
          <div style={{ fontSize: 11, color: 'var(--text-dim)', marginTop: 4 }}>
            Est-Ouest<br />{_fmt(data?.east_west_events)} évts
          </div>
        </div>
        <div style={{ flex: 1, textAlign: 'center' }}>
          <div className="card-value" style={{ color: nsColor }}>{_fmt(ns, '%')}</div>
          <ArrowRight size={16} style={{ color: 'var(--text-dim)' }} />
          <div style={{ fontSize: 11, color: 'var(--text-dim)', marginTop: 4 }}>
            Nord-Sud<br />{_fmt(data?.north_south_events)} évts
          </div>
        </div>
      </div>
      <div className="card-trend trend-neutral">
        {data?.total_events != null ? `Total : ${data.total_events} événements (24h)` : '–'}
      </div>
    </div>
  );
};

/* ================================================================== */
/*  P2-3 : Mouvement latéral                                          */
/* ================================================================== */
const LateralMovementCard = () => {
  const { data, loading, error } = useAggregate(endpoints.statsLateralMovement(24, 10));

  if (loading) return <LoadingState label="Mouvement latéral" table />;
  if (error) return <ErrorState label="Mouvement latéral" message={error} table />;

  const rows = Array.isArray(data) ? data : [];
  const criticalCount = rows.filter((row) => row.risk_level === 'critical').length;

  return (
    <div className="card table-card">
      <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <span className="card-label">Mouvement latéral (IP source → multiples dest)</span>
        {criticalCount > 0 ? (
          <span className="card-badge badge-critical">{criticalCount} critique(s)</span>
        ) : (
          <span className="card-badge badge-ok">{rows.length}</span>
        )}
      </div>
      <div className="table-wrap" style={{ maxHeight: 300, overflow: 'auto' }}>
        <table className="data-table data-table-dense">
          <thead>
            <tr>
              <th>IP Source</th>
              <th>Dest uniques</th>
              <th>Événements</th>
              <th>Sév. max</th>
              <th>Niveau risque</th>
            </tr>
          </thead>
          <tbody>
            {rows.length ? (
              rows.map((row) => (
                <tr key={row.source_ip}>
                  <td className="text-mono">{row.source_ip}</td>
                  <td className="text-mono">{_fmt(row.unique_destinations)}</td>
                  <td className="text-mono">{_fmt(row.event_count)}</td>
                  <td>
                    <span className={`sev-chip sev-${(row.max_severity || 'info').toLowerCase()}`}>
                      {row.max_severity || 'Info'}
                    </span>
                  </td>
                  <td><RiskChip level={row.risk_level} /></td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan="5" className="empty-state">Aucun mouvement latéral détecté</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};

/* ================================================================== */
/*  P2-4 : Score de risque par IP source                              */
/* ================================================================== */
const RiskScoreTableCard = () => {
  const { data, loading, error } = useAggregate(endpoints.statsRiskScore(24, 10));

  if (loading) return <LoadingState label="Score de risque" table />;
  if (error) return <ErrorState label="Score de risque" message={error} table />;

  const rows = Array.isArray(data) ? data : [];
  return (
    <div className="card table-card">
      <div className="card-header">
        <span className="card-label">Score de risque par IP source</span>
        <span className="card-badge badge-info">{rows.length}</span>
      </div>
      <div className="table-wrap" style={{ maxHeight: 300, overflow: 'auto' }}>
        <table className="data-table data-table-dense">
          <thead>
            <tr>
              <th>IP Source</th>
              <th># Alertes</th>
              <th>Sév. max</th>
              <th>Facteur crit.</th>
              <th>Score risque</th>
              <th>Niveau</th>
            </tr>
          </thead>
          <tbody>
            {rows.length ? (
              rows.map((row) => (
                <tr key={row.source_ip}>
                  <td className="text-mono">{row.source_ip}</td>
                  <td className="text-mono">{_fmt(row.alert_count)}</td>
                  <td>
                    <span className={`sev-chip sev-${(row.max_severity || 'info').toLowerCase()}`}>
                      {row.max_severity || 'Info'}
                    </span>
                  </td>
                  <td className="text-mono">{_fmt(row.criticality_factor == null ? null : Number(row.criticality_factor).toFixed(1))}</td>
                  <td
                    className="text-mono"
                    style={{ fontWeight: 600, color: RISK_COLORS[row.risk_level] || 'var(--text-muted)' }}
                  >
                    {_fmt(row.risk_score)}
                  </td>
                  <td><RiskChip level={row.risk_level} /></td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan="6" className="empty-state">Aucun score de risque calculé</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};

/* ================================================================== */
/*  Composant principal                                               */
/* ================================================================== */
export default function NetworkTopology() {
  usePerformanceLog('NetworkTopology');

  return (
    <section>
      <div className="page-header">
        <p>Flux source→destination, trafic Est-Ouest/Nord-Sud, mouvement latéral et score de risque.</p>
      </div>

      <div className="grid grid-2" style={{ marginBottom: 24 }}>
        <TrafficDirectionCard />
        <NetworkTopologyCard />
        <LateralMovementCard />
        <RiskScoreTableCard />
      </div>
    </section>
  );
}
