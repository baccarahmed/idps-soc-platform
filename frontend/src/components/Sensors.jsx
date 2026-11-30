import { useState, useEffect } from 'react';
import { Wifi, ShieldAlert, RadioTower } from 'lucide-react';
import { apiFetch, endpoints } from '../api';
import { FreshnessBadge } from '../utils.jsx';
import { usePerformanceLog } from '../performance';

const SEGMENT_COLORS = {
  'Segment-A': '#3b82f6',
  'Segment-B': '#00ff41',
  'Segment-C': '#f59e0b',
  'Segment-Live': '#8b5cf6',
  'Segment-Replay': '#ef4444',
  'Segment-Inconnu': '#94a3b8',
};

/** État déduit de la dernière activité réellement renvoyée par /stats/sensors. */
const sensorStatus = (lastSeen) => {
  // `tone` sélectionne une classe CSS dont les couleurs viennent des tokens.
  if (!lastSeen) return { label: 'Aucune activité', tone: 'muted' };
  const ageMinutes = (Date.now() - new Date(lastSeen).getTime()) / 60000;
  if (!Number.isFinite(ageMinutes) || ageMinutes < 0) return { label: 'Horodatage invalide', tone: 'muted' };
  if (ageMinutes <= 5) return { label: 'En ligne', tone: 'ok' };
  if (ageMinutes <= 30) return { label: 'Inactif', tone: 'warn' };
  return { label: 'Hors ligne', tone: 'critical' };
};

export default function Sensors() {
  const [sensors, setSensors] = useState([]);
  const [ingestion, setIngestion] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);

  // Log de performance
  usePerformanceLog('Sensors');

  const load = async () => {
    setLoading(true);
    try {
      // Endpoint d'agrégation backend : évite de récupérer 500 événements bruts côté client.
      // Le backend retourne déjà les agents agrégés (id, events, lastSeen, segment).
      const [agents, queueState] = await Promise.all([
        apiFetch(endpoints.statsSensors),
        apiFetch('/health/worker').catch(() => null),
      ]);
      const agentsList = Array.isArray(agents) ? agents : [];
      setSensors(agentsList);
      setIngestion(queueState && typeof queueState === 'object' ? queueState : null);
      setLastUpdated(new Date());
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    const id = setInterval(load, 30000);
    return () => clearInterval(id);
  }, []);

  if (error) {
    return (
      <div className="error-banner">
        <ShieldAlert size={20} />
        <span>{error}</span>
      </div>
    );
  }

  if (loading) {
    return <div className="empty-state" style={{ padding: 40 }}>Chargement des capteurs…</div>;
  }

  if (!sensors.length) {
    return (
      <div className="empty-state" style={{ padding: 40 }}>
        <RadioTower size={32} style={{ color: 'var(--text-dim)', marginBottom: 12 }} aria-hidden="true" />
        <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>Aucun capteur détecté</div>
      </div>
    );
  }

  const pendingCount = Number(ingestion?.lag || 0) + Number(ingestion?.pending_messages || 0);
  const liveCapturePending = Boolean(
    ingestion && (Number(ingestion.lag) > 0 || Number(ingestion.pending_messages) > 0),
  );

  return (
    <section>
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <p>État de chaque capteur IDPS déployé sur le terrain, organisé par segment réseau.</p>
        </div>
        {lastUpdated && <FreshnessBadge lastUpdated={lastUpdated} />}
      </div>
      {liveCapturePending && (
        <div className="sampling-note" role="status" style={{ marginBottom: 16 }}>
          Capture réelle active sur <code>eth0</code> — {pendingCount.toLocaleString('fr-FR')} événements
          en attente de persistance dans la file SOC. Le tableau se mettra à jour lorsque le worker
          aura rattrapé ce retard.
        </div>
      )}
      <div className="sensor-grid">
        {sensors.map((a) => {
          const color = SEGMENT_COLORS[a.segment] ?? '#6366f1';
          const lastSeenAge = a.lastSeen
            ? (Date.now() - new Date(a.lastSeen).getTime()) / 60000
            : Number.POSITIVE_INFINITY;
          const status = a.id === 'agent-live-1' && liveCapturePending && lastSeenAge > 5
            ? { label: 'Capture active · en attente', tone: 'warn' }
            : sensorStatus(a.lastSeen);
          return (
            <div key={a.id} className="sensor-card">
              <div className="sensor-header">
                <div className="sensor-name">{a.id}</div>
                <span className={`status-chip status-${status.tone}-chip`}>
                  ● {status.label}
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 8 }}>
                <span
                  style={{
                    display: 'inline-block',
                    width: 8,
                    height: 8,
                    borderRadius: '50%',
                    backgroundColor: color,
                    boxShadow: `0 0 10px ${color}`,
                  }}
                ></span>
                <span style={{ fontSize: 12, color: color, fontWeight: 600 }}>
                  {a.segment}
                </span>
              </div>
              <div className="sensor-metric">{a.events}</div>
              <div className="sensor-label">Événements reçus</div>
              <div className="sensor-footer">
                <span>Dernière activité</span>
                <span>
                  {a.lastSeen ? new Date(a.lastSeen).toLocaleString('fr-FR') : '–'}
                </span>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
