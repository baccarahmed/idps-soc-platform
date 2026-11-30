/* ------------------------------------------------------------------ */
/*  SOCIndicators.jsx — Indicateurs SOC critiques (Phase P1)          */
/*  MTTD, MTTR, Taux de faux positifs, Couverture MITRE, Actifs CRIT  */
/* ------------------------------------------------------------------ */

import { useEffect, useState } from 'react';
import { AlertCircle, Brain, Clock, ShieldAlert, Target, XCircle } from 'lucide-react';
import { apiFetch, endpoints } from '../api';
import { useAggregate } from '../hooks';
import { usePerformanceLog } from '../performance';
import {
  formatMlAccuracy,
  formatMlTrainingTime,
  mlTrainingDetail,
  mlTrainingLabel,
  mlTrainingModelLabel,
} from '../mlTraining';

const _fmt = (value, suffix = '') => (value == null || value === '' ? '–' : `${value}${suffix}`);

/**
 * État de l'entraînement IA, rafraîchi périodiquement : l'entraînement est
 * asynchrone côté API, la carte doit donc refléter running → completed/error
 * sans que l'analyste recharge la page.
 */
function useMlTrainingStatus() {
  const [state, setState] = useState({ data: null, loading: true, error: null });

  useEffect(() => {
    let mounted = true;
    const load = async () => {
      try {
        const data = await apiFetch(endpoints.mlStatus);
        if (mounted) setState({ data, loading: false, error: null });
      } catch (err) {
        if (mounted) setState({ data: null, loading: false, error: err.message });
      }
    };
    load();
    const timer = setInterval(load, 10000);
    return () => {
      mounted = false;
      clearInterval(timer);
    };
  }, []);

  return state;
}

/* ================================================================== */
/*  États partagés : chargement et indisponibilité                      */
/* ================================================================== */
const LoadingCard = ({ label }) => (
  <div className="card stat-card" role="status">
    <div className="card-header"><span className="card-label">{label}</span></div>
    <div className="stat-body"><div className="stat-value">–</div></div>
    <div className="card-trend trend-neutral">Chargement…</div>
  </div>
);

const ErrorCard = ({ label, message }) => (
  <div className="card stat-card" role="alert">
    <div className="card-header">
      <span className="card-label">{label}</span>
      <AlertCircle size={15} style={{ color: 'var(--critical)' }} aria-hidden="true" />
    </div>
    <div className="stat-body"><div className="stat-value">–</div></div>
    <div className="card-trend trend-neutral" title={message}>Indicateur indisponible</div>
  </div>
);

const ErrorTable = ({ label, message }) => (
  <div className="card table-card" role="alert">
    <div className="card-header"><span className="card-label">{label}</span></div>
    <div className="empty-state" style={{ padding: 20 }}>
      <AlertCircle size={18} style={{ color: 'var(--critical)' }} aria-hidden="true" />
      <div style={{ fontSize: 13, color: 'var(--text-muted)', marginTop: 8 }} title={message}>
        Indicateur indisponible
      </div>
    </div>
  </div>
);

/* ================================================================== */
/*  P1-1 : MTTD (Mean Time To Detect)                                 */
/* ================================================================== */
const MTTDCard = () => {
  const { data, loading, error } = useAggregate(endpoints.statsMttd(24));

  if (loading) return <LoadingCard label="MTTD" />;
  if (error) return <ErrorCard label="MTTD" message={error} />;

  const mttd = data?.mttd_minutes ?? null;
  const color = mttd == null
    ? 'var(--text-muted)'
    : mttd <= 15 ? 'var(--ok)' : mttd <= 60 ? 'var(--warn)' : 'var(--critical)';
  return (
    <div className="card stat-card">
      <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <span className="card-label">MTTD</span>
        <span style={{ fontSize: 11, color: 'var(--text-dim)' }}>Détection (24h)</span>
      </div>
      <div className="stat-body">
        <div className="stat-value" style={{ color }}>{_fmt(mttd, ' min')}</div>
        <Clock size={20} style={{ color }} className="text-muted" />
      </div>
      <div className="card-trend trend-neutral">
        {data?.matched_alerts != null ? `${data.matched_alerts} / ${data.total_alerts} alertes analysées` : '–'}
      </div>
    </div>
  );
};

/* ================================================================== */
/*  P1-2 : MTTR (Mean Time To Respond)                                */
/* ================================================================== */
const MTTRCard = () => {
  const { data, loading, error } = useAggregate(endpoints.statsMttr(24));

  if (loading) return <LoadingCard label="MTTR" />;
  if (error) return <ErrorCard label="MTTR" message={error} />;

  const mttr = data?.mttr_minutes ?? null;
  const color = mttr == null
    ? 'var(--text-muted)'
    : mttr <= 30 ? 'var(--ok)' : mttr <= 120 ? 'var(--warn)' : 'var(--critical)';
  return (
    <div className="card stat-card">
      <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <span className="card-label">MTTR</span>
        <span style={{ fontSize: 11, color: 'var(--text-dim)' }}>Réponse (24h)</span>
      </div>
      <div className="stat-body">
        <div className="stat-value" style={{ color }}>{_fmt(mttr, ' min')}</div>
        <ShieldAlert size={20} style={{ color }} className="text-muted" />
      </div>
      <div className="card-trend trend-neutral">
        {data?.blocked_alerts != null ? `${data.blocked_alerts} / ${data.total_block_alerts} blocages` : '–'}
      </div>
    </div>
  );
};

/* ================================================================== */
/*  P1-3 : Taux de faux positifs                                      */
/* ================================================================== */
const FalsePositiveRateCard = () => {
  const { data, loading, error } = useAggregate(endpoints.statsFalsePositiveRate(24));

  if (loading) return <LoadingCard label="Faux positifs" />;
  if (error) return <ErrorCard label="Faux positifs" message={error} />;

  const rate = data?.false_positive_rate_percent ?? null;
  const color = rate == null
    ? 'var(--text-muted)'
    : rate <= 10 ? 'var(--ok)' : rate <= 30 ? 'var(--warn)' : 'var(--critical)';
  return (
    <div className="card stat-card">
      <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <span className="card-label">Faux positifs</span>
        <span style={{ fontSize: 11, color: 'var(--text-dim)' }}>Taux (24h)</span>
      </div>
      <div className="stat-body">
        <div className="stat-value" style={{ color }}>{_fmt(rate, '%')}</div>
        <XCircle size={20} style={{ color }} className="text-muted" />
      </div>
      <div className="card-trend trend-neutral">
        {data?.false_positives != null ? `${data.false_positives} / ${data.total_alerts} alertes` : '–'}
      </div>
    </div>
  );
};

/* ================================================================== */
/*  P1-4 : Couverture MITRE ATT&CK                                    */
/* ================================================================== */
const MitreCoverageCard = () => {
  const { data, loading, error } = useAggregate(endpoints.statsMitreCoverage());

  if (loading) return <LoadingCard label="Couverture MITRE" />;
  if (error || data?.error) return <ErrorCard label="Couverture MITRE" message={error || data.error} />;

  const rate = data?.mitre_coverage_percent ?? null;
  const color = rate == null
    ? 'var(--text-muted)'
    : rate >= 50 ? 'var(--ok)' : rate >= 25 ? 'var(--warn)' : 'var(--critical)';
  return (
    <div className="card stat-card">
      <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <span className="card-label">Couverture MITRE</span>
        <span style={{ fontSize: 11, color: 'var(--text-dim)' }}>ATT&amp;CK</span>
      </div>
      <div className="stat-body">
        <div className="stat-value" style={{ color }}>{_fmt(rate, '%')}</div>
        <Target size={20} style={{ color }} className="text-muted" />
      </div>
      <div className="card-trend trend-neutral">
        {data?.detected_techniques != null ? `${data.detected_techniques} / ${data.reference_techniques} techniques` : '–'}
      </div>
    </div>
  );
};

/* ================================================================== */
/*  P1-5 : Top actifs critiques attaqués (une seule occurrence)        */
/* ================================================================== */
const CriticalAssetsAttacksCard = () => {
  const { data, loading, error } = useAggregate(endpoints.statsCriticalAssetsAttacks(10));

  if (loading) return <LoadingCard label="Actifs critiques attaqués" />;
  if (error) return <ErrorTable label="Actifs critiques attaqués" message={error} />;

  const rows = Array.isArray(data) ? data : [];
  return (
    <div className="card table-card">
      <div className="card-header">
        <span className="card-label">Actifs critiques attaqués</span>
        <span className="card-badge badge-critical">{rows.length}</span>
      </div>
      <div className="table-wrap">
        <table className="data-table data-table-dense">
          <thead>
            <tr>
              <th>IP</th>
              <th>Hôte</th>
              <th># Alertes</th>
              <th>Sév. max</th>
            </tr>
          </thead>
          <tbody>
            {rows.length ? (
              rows.map((a) => (
                <tr key={a.ip}>
                  <td className="text-mono">{a.ip}</td>
                  <td>{a.hostname || '–'}</td>
                  <td className="text-mono">{a.alert_count}</td>
                  <td>
                    <span className={`sev-chip sev-${(a.max_severity || 'info').toLowerCase()}`}>
                      {a.max_severity || 'Info'}
                    </span>
                  </td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan="4" className="empty-state">Aucun actif critique attaqué</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};

/* ================================================================== */
/*  Résultat d'entraînement IA (partagé avec le panneau Simulation)   */
/* ================================================================== */
const MLTrainingResultCard = () => {
  const { data, loading, error } = useMlTrainingStatus();

  if (loading) return <LoadingCard label="Entraînement IA" />;
  if (error) return <ErrorCard label="Entraînement IA" message={error} />;

  const status = data?.status || 'idle';
  const accuracy = formatMlAccuracy(data?.accuracy);
  const detail = mlTrainingDetail(data);
  const model = mlTrainingModelLabel(data?.model_type);
  const timestamp = formatMlTrainingTime(
    data?.completed_at || data?.started_at,
    true
  );

  return (
    <div className="card training-result-card">
      <div className="card-header">
        <span className="card-label">Entraînement IA — dernier résultat</span>
        <span role="status" aria-atomic="true" className={`train-status ${status}`}>
          {mlTrainingLabel(status)}
        </span>
      </div>
      <div className="training-result-body">
        <div className="training-result-main">
          <Brain size={22} style={{ color: 'var(--simulation)' }} aria-hidden="true" />
          <div>
            <div className="training-result-value">{status === 'idle' ? '–' : accuracy}</div>
            <div className="training-result-caption">Précision du modèle</div>
          </div>
        </div>
        <dl className="training-result-meta">
          <div>
            <dt>Modèle</dt>
            <dd>{model}</dd>
          </div>
          <div>
            <dt>Horodatage</dt>
            <dd className="text-mono">{timestamp}</dd>
          </div>
          {detail && (
            <div className="training-result-detail">
              <dt>Détail</dt>
              <dd>{detail}</dd>
            </div>
          )}
        </dl>
      </div>
      <div className="card-trend trend-neutral">{data?.message || '–'}</div>
    </div>
  );
};

/* ================================================================== */
/*  Composant principal                                               */
/* ================================================================== */
export default function SOCIndicators() {
  usePerformanceLog('SOCIndicators');

  return (
    <section>
      <div className="page-header">
        <p>MTTD, MTTR, taux de faux positifs, couverture MITRE, résultat d'entraînement IA et actifs critiques.</p>
      </div>

      <div className="grid grid-4" style={{ marginBottom: 24 }}>
        <MTTDCard />
        <MTTRCard />
        <FalsePositiveRateCard />
        <MitreCoverageCard />
      </div>

      <div style={{ marginBottom: 24 }}>
        <MLTrainingResultCard />
      </div>

      <CriticalAssetsAttacksCard />

      <div className="empty-state" style={{ padding: 24, marginTop: 24, textAlign: 'center', border: '1px dashed var(--border)', borderRadius: 'var(--radius)', background: 'var(--surface)' }}>
        <AlertCircle size={14} style={{ color: 'var(--text-muted)', marginRight: 6 }} aria-hidden="true" />
        <span style={{ color: 'var(--text-muted)', fontSize: 12 }}>
          MTTD, MTTR et taux de faux positifs nécessitent des alertes avec horodatages de détection et de réponse.
          Générez du trafic ou importez un dataset pour alimenter ces métriques.
        </span>
      </div>
    </section>
  );
}
