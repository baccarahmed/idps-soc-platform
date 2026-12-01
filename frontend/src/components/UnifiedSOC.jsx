import { Doughnut } from 'react-chartjs-2';
import { Activity, Download, GitMerge, Server, ShieldAlert } from 'lucide-react';
import { endpoints } from '../api';
import { useAggregate } from '../hooks';
import { usePerformanceLog } from '../performance';
import { periodToHours, useSOCFilters } from '../store.jsx';
import { exportToJSON, FreshnessBadge } from '../utils.jsx';
import PeriodSelect from './PeriodSelect';

/**
 * Vue SOC unifié (TP2) : rapproche le NIDS (réseau) et le HIDS (hôte) dans un
 * même écran, avec les alertes produites par la règle de corrélation hybride
 * `hybrid_nids_hids`. C'est la démonstration visible que les deux capteurs
 * alimentent le même pipeline.
 */

const NIDS_COLOR = '#00ff41';
const HIDS_COLOR = '#8b5cf6';

const splitData = (nids, hids) => ({
  labels: ['NIDS (réseau)', 'HIDS (hôte)'],
  datasets: [
    {
      data: [nids, hids],
      backgroundColor: [NIDS_COLOR, HIDS_COLOR],
      borderColor: 'transparent',
      borderWidth: 0,
    },
  ],
});

const splitOptions = {
  responsive: true,
  maintainAspectRatio: false,
  animation: { duration: 0 },
  plugins: { legend: { display: true, position: 'bottom' } },
  cutout: '68%',
};

export default function UnifiedSOC() {
  const { filters } = useSOCFilters();
  const hours = periodToHours(filters.period);
  const { data, loading, error } = useAggregate(endpoints.statsSocUnified(hours));

  usePerformanceLog('UnifiedSOC');

  const header = (
    <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
      <div>
        <p>
          Vision consolidée des détections réseau (NIDS) et hôte (HIDS), et des
          chaînes corrélées entre les deux capteurs.
        </p>
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <PeriodSelect id="unified-period" />
        <button
          type="button"
          className="btn btn-ghost focus-ring"
          onClick={() => exportToJSON(data ?? {}, `soc-unifie-${hours}h.json`)}
          disabled={!data}
        >
          <Download size={15} aria-hidden="true" />
          Exporter JSON
        </button>
      </div>
    </div>
  );

  if (loading && !data) {
    return (
      <section>
        {header}
        <div className="empty-state" role="status" style={{ padding: 40 }}>
          Chargement de la vue unifiée…
        </div>
      </section>
    );
  }

  if (error) {
    return (
      <section>
        {header}
        <div className="error-banner" role="alert">
          <ShieldAlert size={20} aria-hidden="true" />
          <span>{error}</span>
        </div>
      </section>
    );
  }

  const nids = data?.nids ?? { total: 0, by_type: {} };
  const hids = data?.hids ?? { total: 0, by_type: {} };
  const hybrid = data?.hybrid ?? { alerts: 0, source_ips: [] };
  const totals = data?.totals ?? { events: 0, alerts: 0 };

  if (totals.events === 0 && totals.alerts === 0) {
    return (
      <section>
        {header}
        <div className="empty-state" style={{ padding: 40 }}>
          <Activity size={32} style={{ color: 'var(--text-dim)', marginBottom: 12 }} aria-hidden="true" />
          <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>
            Aucun événement sur la période.
          </div>
        </div>
      </section>
    );
  }

  return (
    <section>
      {header}
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h2 style={{ margin: 0 }}>SOC unifié ({hours} h)</h2>
          <p>{totals.events.toLocaleString('fr-FR')} événements agrégés</p>
        </div>
        <FreshnessBadge lastUpdated={new Date()} />
      </div>

      <div className="sensor-grid">
        <div className="card stat-card">
          <div className="card-header">
            <span className="card-label">Événements NIDS</span>
            <Activity size={16} style={{ color: NIDS_COLOR }} aria-hidden="true" />
          </div>
          <div className="stat-body">
            <div className="stat-value">{nids.total.toLocaleString('fr-FR')}</div>
          </div>
        </div>
        <div className="card stat-card">
          <div className="card-header">
            <span className="card-label">Événements HIDS</span>
            <Server size={16} style={{ color: HIDS_COLOR }} aria-hidden="true" />
          </div>
          <div className="stat-body">
            <div className="stat-value">{hids.total.toLocaleString('fr-FR')}</div>
          </div>
        </div>
        <div className="card stat-card">
          <div className="card-header">
            <span className="card-label">Alertes hybrides</span>
            <GitMerge size={16} style={{ color: 'var(--critical)' }} aria-hidden="true" />
          </div>
          <div className="stat-body">
            <div className="stat-value" style={{ color: hybrid.alerts ? 'var(--critical)' : 'var(--text-muted)' }}>
              {hybrid.alerts.toLocaleString('fr-FR')}
            </div>
          </div>
          <div className="card-trend trend-neutral">Corrélation NIDS → HIDS</div>
        </div>
      </div>

      <div className="grid grid-2" style={{ marginTop: 16 }}>
        <div className="card chart-card">
          <div className="card-header">
            <span className="card-label">Répartition NIDS / HIDS</span>
          </div>
          <div style={{ height: 240 }}>
            <Doughnut data={splitData(nids.total, hids.total)} options={splitOptions} />
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-label">Sources des alertes hybrides</span>
          </div>
          <div className="card-body">
            {Array.isArray(hybrid.source_ips) && hybrid.source_ips.length > 0 ? (
              <ul style={{ margin: 0, paddingLeft: 18 }}>
                {hybrid.source_ips.map((ip) => (
                  <li key={ip} className="font-mono" style={{ marginBottom: 6 }}>
                    {ip}
                  </li>
                ))}
              </ul>
            ) : (
              <p style={{ margin: 0, color: 'var(--text-muted)', fontSize: 13 }}>
                Aucune chaîne hybride détectée sur la période.
              </p>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
