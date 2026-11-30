import { useState, useEffect, useCallback, useMemo } from 'react';
import {
  Brain,
  Play,
  Clock,
  AlertTriangle,
  ShieldAlert,
  Database,
  Cpu,
  Activity,
  BarChart3,
  RefreshCw,
  Zap,
  Settings,
  TrendingUp,
  TrendingDown,
} from 'lucide-react';
import { apiFetch, endpoints, invalidateApiCache } from '../api';
import { formatMlScore } from '../utils.jsx';
import {
  buildMlTrainingReport,
  formatMlAccuracy,
  mlTrainingDecisionLabel,
  mlTrainingDetail,
  mlTrainingLabel,
  mlTrainingModelLabel,
  formatMlTrainingTime,
} from '../mlTraining';
import { Doughnut, Bar, Line } from 'react-chartjs-2';
import { usePerformanceLog } from '../performance';

const TRAINING_SAMPLES = 3000;
const GENERATION_COUNT = 25;
const DECISION_LABELS = {
  block: 'Bloqué',
  alert: 'Alerte',
  monitor: 'Surveillé',
};

/**
 * SimulationPanel — Affichage du MODE SIMULATION & ENTRAÎNEMENT IA.
 *
 * Ce panel permet à l'analyste SOC de :
 *  1. Générer du trafic synthétique (événements simulés)
 *  2. Déclencher l'entraînement des modèles ML (RandomForest, Ensemble)
 *  3. Suivre l'état d'avancement de l'entraînement et lire son rapport
 *  4. Visualiser les KPI et graphiques de tous les agents de simulation
 *    (rejeu pcap et trafic généré depuis cette page)
 *
 * Origine des valeurs affichées :
 *  - Constantes statiques d'interface : libellés, couleurs, seuils de rapport,
 *    TRAINING_SAMPLES (demande d'entraînement) et GENERATION_COUNT (demande de
 *    génération). Elles ne sont jamais présentées comme un résultat mesuré.
 *  - Données instantanées du backend : /ml/status (entraînement + rapport),
 *    /mode (mode API), /events pour agent-1/2/3 et agent-sim-1 (KPI et
 *    graphiques), rafraîchis toutes les 10 s. Le cache apiFetch a un TTL de
 *    10 s, soit au plus un cycle de fraîcheur.
 *  - Données synthétiques explicites : le tableau « Flux d'événements simulés
 *    récents » affiche les événements renvoyés par POST /simulation/generate.
 *    Ils sont générés aléatoirement côté serveur (dont le Score ML) et ne
 *    proviennent pas du modèle entraîné ni d'une capture réelle.
 */
export default function SimulationPanel() {
  const [events, setEvents] = useState([]);
  const [simEvents, setSimEvents] = useState([]);
  const [trainingStatus, setTrainingStatus] = useState({
    status: 'idle',
    progress: 0,
    message: 'Entraînement IA non démarré',
    accuracy: null,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [simError, setSimError] = useState(null);
  const [generatedCount, setGeneratedCount] = useState(null);
  const [requestedSamples, setRequestedSamples] = useState(null);
  const [backendMode, setBackendMode] = useState(null);
  const [uploadedFile, setUploadedFile] = useState(null);
  const [datasetId, setDatasetId] = useState(null);
  const [uploadMessage, setUploadMessage] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [createAlerts, setCreateAlerts] = useState(false);

  // Log de performance
  usePerformanceLog('SimulationPanel');

  const fetchStatus = useCallback(async () => {
    try {
      const [mlRes, modeRes] = await Promise.all([
        apiFetch(endpoints.mlStatus),
        apiFetch(endpoints.mode),
      ]);
      setTrainingStatus(mlRes);
      setBackendMode(modeRes);
      setError(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  // Événements de simulation : rejeu pcap (agent-1/2/3) et trafic généré par
  // le bouton « Générer » (agent-sim-1). Source commune à tous les graphiques,
  // y compris la timeline horaire.
  const fetchSimEvents = useCallback(async () => {
    try {
      const [a1, a2, a3, sim] = await Promise.all([
        apiFetch('/events?agent_id=agent-1&limit=200'),
        apiFetch('/events?agent_id=agent-2&limit=200'),
        apiFetch('/events?agent_id=agent-3&limit=200'),
        apiFetch('/events?agent_id=agent-sim-1&limit=200'),
      ]);
      const all = [...(a1 || []), ...(a2 || []), ...(a3 || []), ...(sim || [])];
      setSimEvents(all);
      setSimError(null);
    } catch (err) {
      setSimEvents([]);
      setSimError(err.message);
    }
  }, []);

  useEffect(() => {
    fetchStatus();
    fetchSimEvents();
    const id = setInterval(() => {
      fetchStatus();
      fetchSimEvents();
    }, 10000);
    return () => clearInterval(id);
  }, [fetchStatus, fetchSimEvents]);

  const handleGenerate = async () => {
    setLoading(true);
    try {
      const data = await apiFetch(endpoints.simulationGenerate, {
        method: 'POST',
        body: JSON.stringify({ count: GENERATION_COUNT, create_alerts: createAlerts }),
        headers: { 'Content-Type': 'application/json' },
      });
      invalidateApiCache();
      setEvents(data.events || []);
      // `inserted` est le nombre réellement persisté ; `generated` n'est que
      // la quantité demandée (égale à GENERATION_COUNT).
      setGeneratedCount(data.inserted ?? data.generated ?? (data.events || []).length);
      fetchSimEvents();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleTrain = async (modelType = 'ensemble') => {
    setLoading(true);
    try {
      const body = { model_type: modelType, n_samples: TRAINING_SAMPLES };
      if (datasetId) {
        body.dataset_id = datasetId;
      }
      const data = await apiFetch(endpoints.mlTrain, {
        method: 'POST',
        body: JSON.stringify(body),
        headers: { 'Content-Type': 'application/json' },
      });
      invalidateApiCache('GET:/ml/status');
      setRequestedSamples(TRAINING_SAMPLES);
      setTrainingStatus((prev) => ({ ...prev, status: 'running', progress: 0, message: data.message }));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setUploadMessage(null);
    try {
      const formData = new FormData();
      formData.append('file', file);
      const data = await apiFetch(endpoints.mlUpload, {
        method: 'POST',
        body: formData,
        // Ne pas définir Content-Type : le navigateur met le boundary multipart automatiquement
      });
      setUploadedFile(file);
      setDatasetId(data.dataset_id);
      setUploadMessage(`Fichier uploadé : ${data.filename} (${data.size} octets)`);
      setError(null);
    } catch (err) {
      setUploadMessage(null);
      setError(err.message);
    } finally {
      setUploading(false);
    }
  };

  const isTraining = trainingStatus.status === 'running';
  const accuracy = trainingStatus.accuracy ?? null;
  const trainingReport = useMemo(
    () => buildMlTrainingReport(trainingStatus),
    [trainingStatus],
  );
  const trainingProgress = Math.min(100, Math.max(0, Number(trainingStatus.progress) || 0));
  const trainingLabel = mlTrainingLabel(trainingStatus.status);
  const backendModeLabel = backendMode?.mode
    ? backendMode.mode === 'simulation'
      ? 'SIMULATION ACTIVE'
      : 'MODE API : TEMPS RÉEL'
    : 'MODE API INCONNU';

  // Ligne synthétique du résultat d'entraînement, affichée en tête du flux
  // d'événements simulés : l'analyste voit le résultat sans changer de vue.
  const trainingRow = useMemo(() => {
    if (!trainingStatus || trainingStatus.status === 'idle') return null;
    return {
      key: 'training-result',
      time: formatMlTrainingTime(
        trainingStatus.completed_at || trainingStatus.started_at
      ),
      model: mlTrainingModelLabel(trainingStatus.model_type),
      detail: mlTrainingDetail(trainingStatus),
      status: trainingStatus.status,
      decision: mlTrainingDecisionLabel(trainingStatus.status),
      accuracy: trainingStatus.accuracy,
    };
  }, [trainingStatus]);

  // Calcul des stats de tous les agents de simulation — mémoïsé
  const {
    simSeverityCounts,
    simProtocols,
    simTopSrc,
    simTotalEvents,
    simTotalAlerts,
    simUniqueSrcIps,
    simUniqueProtocols,
    simAttackTypes,
    simTimeline,
  } = useMemo(() => {
    const simSeverityMap = {};
    const simProtocolMap = {};
    const simSrcIpMap = {};
    const simAttackMap = {};
    const simHourMap = new Array(24).fill(0);
    for (const e of simEvents) {
      const sev = e.severity || 'Info';
      simSeverityMap[sev] = (simSeverityMap[sev] || 0) + 1;
      // Les agents pcap renvoient « tcp », le générateur « TCP » : on
      // normalise pour éviter deux catégories identiques dans le graphique.
      const proto = (e.protocol || 'inconnu').toString().toLowerCase();
      simProtocolMap[proto] = (simProtocolMap[proto] || 0) + 1;
      const sip = e.source_ip || 'N/A';
      simSrcIpMap[sip] = (simSrcIpMap[sip] || 0) + 1;
      const atk = e.attack_type || e.event_type || 'Normal';
      simAttackMap[atk] = (simAttackMap[atk] || 0) + 1;
      if (e.timestamp) {
        const hour = new Date(e.timestamp).getUTCHours();
        if (!Number.isNaN(hour)) simHourMap[hour] += 1;
      }
    }
    const simSeverityCounts = Object.entries(simSeverityMap).reduce((acc, [k, v]) => { acc[k] = v; return acc; }, {});
    const simProtocols = Object.entries(simProtocolMap).map(([protocol, count]) => ({ protocol, count }));
    const simTopSrc = Object.entries(simSrcIpMap).map(([ip, count]) => ({ ip, count })).sort((a, b) => b.count - a.count).slice(0, 10);
    const simAttackTypes = Object.entries(simAttackMap)
      .map(([type, count]) => ({ type, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);
    const simTimeline = simHourMap;
    const simTotalEvents = simEvents.length;
    const simTotalAlerts = simEvents.filter((e) => e.severity && e.severity !== 'Info').length;
    const simTimelineHasData = simTimeline.some((v) => v > 0);

    return {
      simSeverityCounts,
      simProtocols,
      simTopSrc,
      simTotalEvents,
      simTotalAlerts,
      simUniqueSrcIps: Object.keys(simSrcIpMap).length,
      simUniqueProtocols: Object.keys(simProtocolMap).length,
      simAttackTypes,
      simTimeline: simTimelineHasData ? simTimeline : null,
    };
  }, [simEvents]);

  // Return anticipé APRÈS tous les hooks (règle des hooks React)
  if (loading) {
    return (
      <div className="sim-panel empty-state" style={{ padding: 60 }}>
        <Brain size={48} style={{ color: 'var(--simulation)', marginBottom: 16 }} />
        <div style={{ fontSize: 14, color: 'var(--text-muted)' }}>Initialisation du mode Simulation…</div>
      </div>
    );
  }

  return (
    <section className="sim-panel">
      {/* Bandeau d'isolement de mode */}
      <div className={`mode-isolation-banner simulation`}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <Play size={16} style={{ color: 'var(--simulation)' }} />
          <span style={{ color: 'var(--simulation)', fontWeight: 700, fontSize: 13 }}>
            MODE SIMULATION — DONNÉES SYNTHÉTIQUES
          </span>
        </div>
        <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 4 }}>
          Ce tableau affiche exclusivement les données simulées : trafic des agents
          Docker (rejeu pcap), trafic généré depuis cette page et entraînement du
          modèle IA. Aucun trafic réseau réel.
        </div>
      </div>

      {/* Section : Trafic des agents de simulation (Docker) */}
      <div className="card table-card" style={{ marginBottom: 24 }}>
        <div className="card-header">
          <span className="card-label">Trafic des agents de simulation</span>
          <span className="card-badge badge-info">{simTotalEvents} événements</span>
        </div>
        <div style={{ padding: '20px 24px' }}>
          <div className="grid grid-4" style={{ marginBottom: 20 }}>
            <StatMini label="Événements" value={simTotalEvents} />
            <StatMini label="Événements non Info" value={simTotalAlerts} />
            <StatMini label="IP sources" value={simUniqueSrcIps} />
            <StatMini label="Protocoles" value={simUniqueProtocols} />
          </div>
          <div className="grid grid-3">
            <GraphCard title="Sévérité (simulation)">
              {Object.keys(simSeverityCounts).length > 0 ? (
                <Doughnut
                  data={{
                    labels: Object.keys(simSeverityCounts),
                    datasets: [{
                      label: 'Événements',
                      data: Object.values(simSeverityCounts),
                      backgroundColor: ['#ef4444', '#f97316', '#f59e0b', '#3b82f6', '#38bdf8'],
                      borderColor: '#fff',
                      borderWidth: 2,
                    }],
                  }}
                  options={{
                    responsive: true,
                    maintainAspectRatio: false,
                    animation: { duration: 0 },
                    plugins: { legend: { display: true, position: 'bottom', labels: { color: '#94a3b8', font: { size: 11 } } } },
                  }}
                />
              ) : (
                <EmptyChart message="Aucune donnée de simulation" />
              )}
            </GraphCard>
            <GraphCard title="Protocoles (simulation)">
              {simProtocols.length > 0 ? (
                <Doughnut
                  data={{
                    labels: simProtocols.map((p) => p.protocol),
                    datasets: [{
                      label: 'Événements',
                      data: simProtocols.map((p) => p.count),
                      backgroundColor: ['#00ff41', '#0080ff', '#ff3333', '#8b5cf6', '#38bdf8', '#f472b6', '#94a3b8'],
                      borderColor: '#fff',
                      borderWidth: 2,
                    }],
                  }}
                  options={{
                    responsive: true,
                    maintainAspectRatio: false,
                    animation: { duration: 0 },
                    plugins: { legend: { display: true, position: 'bottom', labels: { color: '#94a3b8', font: { size: 11 } } } },
                  }}
                />
              ) : (
                <EmptyChart message="Aucun protocole simulé" />
              )}
            </GraphCard>
            <GraphCard title="Top IP sources (simulation)">
              {simTopSrc.length > 0 ? (
                <Bar
                  data={{
                    labels: simTopSrc.map((s) => s.ip),
                    datasets: [{
                      label: 'Événements',
                      data: simTopSrc.map((s) => s.count),
                      backgroundColor: '#8b5cf6',
                    }],
                  }}
                  options={{
                    responsive: true,
                    maintainAspectRatio: false,
                    animation: { duration: 0 },
                    indexAxis: 'y',
                    plugins: { legend: { display: false } },
                    scales: { x: { beginAtZero: true, ticks: { color: '#94a3b8', font: { size: 10 } } } },
                  }}
                />
              ) : (
                <EmptyChart message="Aucune IP source simulée" />
              )}
            </GraphCard>
          </div>
        </div>
      </div>

      {/* En-tête du mode Simulation */}
      <div className="sim-header">
        <div className="sim-header-left">
          <Brain size={26} style={{ color: 'var(--simulation)', marginRight: 10 }} />
          <div>
            <p style={{ fontSize: 13, color: 'var(--text-muted)' }}>
              Générez du trafic synthétique, entraînez les modèles ML et validez
              la détection avant déploiement en trafic réel.
            </p>
          </div>
        </div>
        <div className="sim-header-right">
          <span className={`mode-badge mode-badge-simulation`}>
            <Brain size={12} aria-hidden="true" /> MODE SIMULATION
          </span>
        </div>
      </div>

      {/* Erreur */}
      {(error || simError) && (
        <div className="error-banner" role="alert">
          <AlertTriangle size={18} />
          <span>{error || simError}</span>
        </div>
      )}

      {/* Ligne 1 : Contrôles d'entraînement */}
      <div className="grid grid-3" style={{ marginBottom: 24 }}>
        <div className="card train-card">
          <div className="card-header">
            <span className="card-label">Entraînement Modèle IA</span>
            <span className={`train-status ${isTraining ? 'running' : 'idle'}`}>
              {trainingLabel}
            </span>
          </div>
          <div className="train-body">
            <div className="train-row">
              <span className="train-row-label">Type de modèle</span>
              <span className="train-row-value">
                {trainingStatus.model_type
                  ? mlTrainingModelLabel(trainingStatus.model_type)
                  : 'Aucun entraînement demandé'}
              </span>
            </div>
            <div className="train-row">
              <span className="train-row-label">Échantillons</span>
              <span className="train-row-value">
                {requestedSamples == null ? 'Aucun entraînement demandé' : `${requestedSamples.toLocaleString('fr-FR')} demandés`}
              </span>
            </div>
            <div className="train-row">
              <span className="train-row-label">Statut</span>
              <span className="train-row-value">{trainingStatus.message}</span>
            </div>
            {accuracy !== null && (
              <div className="train-row">
                <span className="train-row-label">Exactitude</span>
                <span className="train-row-value train-accuracy">{formatMlAccuracy(accuracy)}</span>
              </div>
            )}

            {/* Sélecteur de dataset CSV intégré au bloc d'entraînement */}
            <div className="train-row upload-row" style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid var(--border)' }}>
              <span className="train-row-label">Dataset CSV</span>
              <div className="train-row-value">
                <label
                  htmlFor="dataset-file"
                  className="upload-label"
                  style={{ display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}
                >
                  <Activity size={14} style={{ color: 'var(--simulation)' }} />
                  <span>Sélectionner un fichier CSV</span>
                </label>
                <input
                  id="dataset-file"
                  type="file"
                  accept=".csv"
                  onChange={handleUpload}
                  style={{ display: 'none' }}
                />
              </div>
            </div>

            {uploadedFile && (
              <div className="train-row">
                <span className="train-row-label">Fichier</span>
                <span className="train-row-value" style={{ fontSize: 11, color: 'var(--text-muted)', wordBreak: 'break-all' }}>
                  {uploadedFile.name}
                </span>
              </div>
            )}
            {uploading && (
              <div className="train-row">
                <span className="train-row-label">État</span>
                <span className="train-row-value" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  Envoi du fichier au SOC…
                </span>
              </div>
            )}
            {uploadMessage && (
              <div className="train-row">
                <span className="train-row-label">Message</span>
                <span className="train-row-value" style={{ fontSize: 11, color: 'var(--ok)', wordBreak: 'break-all' }}>
                  {uploadMessage}
                </span>
              </div>
            )}

            <div className="train-progress">
              <div
                className="train-progress-bar"
                style={{
                  width: `${trainingProgress}%`,
                  background: isTraining
                    ? 'var(--simulation)'
                    : trainingStatus.status === 'completed' ? 'var(--ok)' : 'var(--text-dim)',
                }}
              />
            </div>
            <div className="train-actions">
              <button
                className={`btn-primary btn-sm ${isTraining ? 'btn-disabled' : ''}`}
                onClick={() => handleTrain('ensemble')}
                disabled={isTraining}
              >
                <Play size={14} style={{ marginRight: 6 }} />
                {datasetId
                  ? isTraining
                    ? 'Ré-entraîner'
                    : 'Entraîner sur ce dataset'
                  : isTraining
                    ? 'Ré-entraîner'
                    : 'Entraîner Ensemble'}
              </button>
              <button
                className="btn-outline btn-sm"
                onClick={() => handleTrain('randomforest')}
                disabled={isTraining || datasetId !== null}
              >
                <Cpu size={14} style={{ marginRight: 6 }} />
                RandomForest
              </button>
            </div>

            {/* Rapport d'efficacité renvoyé par GET /ml/status après l'entraînement */}
            {trainingReport && (
              <section className="train-report" aria-label="Rapport d'efficacité de l'entraînement">
                <div className="train-report-head">
                  <span className="train-report-title">
                    <BarChart3 size={14} aria-hidden="true" />
                    Rapport d'entraînement
                  </span>
                  <span className={`train-report-rating rating-${trainingReport.ratingKey}`}>
                    {trainingReport.rating}
                  </span>
                </div>
                <div className="train-report-grid">
                  {[
                    { label: 'Exactitude', value: trainingReport.accuracy },
                    { label: 'Précision', value: trainingReport.precision },
                    { label: 'Rappel', value: trainingReport.recall },
                    { label: 'F1', value: trainingReport.f1 },
                  ].map((metric) => (
                    <div className="train-report-metric" key={metric.label}>
                      <span className="train-report-metric-label">{metric.label}</span>
                      <span className="train-report-metric-value">
                        {formatMlAccuracy(metric.value)}
                      </span>
                    </div>
                  ))}
                </div>
                <div className="train-report-foot">
                  {trainingReport.volume && <span>{trainingReport.volume}</span>}
                  {trainingReport.duration !== '–' && (
                    <span>Durée : {trainingReport.duration}</span>
                  )}
                </div>
              </section>
            )}
          </div>
        </div>

        {/* Carte de génération de trafic */}
        <div className="card gen-card">
          <div className="card-header">
            <span className="card-label">Générateur de trafic synthétique</span>
            <span className="gen-count">
              {generatedCount == null ? 'Aucune génération' : `${generatedCount} générés`}
            </span>
          </div>
          <div className="gen-body">
            <div className="gen-actions">
              <button
                className="btn-primary btn-sm"
                onClick={handleGenerate}
                disabled={loading}
              >
                <RefreshCw size={14} style={{ marginRight: 6 }} />
                Générer {GENERATION_COUNT} événements
              </button>
            </div>
            <div className="gen-info">
              <p style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 8 }}>
                Les événements générés sont purement synthétiques. Ils ne
                proviennent d'aucune capture réseau réelle.
              </p>
              <div style={{ marginTop: 8, display: 'flex', alignItems: 'center', gap: 8 }}>
                <input
                  id="create-alerts"
                  type="checkbox"
                  checked={createAlerts}
                  onChange={(e) => setCreateAlerts(e.target.checked)}
                  style={{ accentColor: 'var(--simulation)' }}
                />
                <label htmlFor="create-alerts" style={{ fontSize: 11, color: 'var(--text-muted)', cursor: 'pointer' }}>
                  Créer des alertes SOC (alimente MTTD/MTTR/FPR)
                </label>
              </div>
            </div>
          </div>
        </div>

        {/* Carte d'état du mode */}
        <div className="card info-card">
          <div className="card-header">
            <span className="card-label">État du Mode</span>
            <span className="mode-badge mode-badge-active">{backendModeLabel}</span>
          </div>
          <div className="info-body">
            <div className="info-row">
              <ShieldAlert size={16} style={{ color: 'var(--simulation)', marginRight: 8 }} />
              <span>
                {backendMode?.mode === 'simulation'
                  ? 'Vue Simulation · API en simulation'
                  : backendMode?.mode === 'realtime'
                    ? 'Vue Simulation · API en temps réel'
                    : 'Vue Simulation · mode API inconnu'}
              </span>
            </div>
            <div className="info-row">
              <Database size={16} style={{ color: 'var(--sev-low)', marginRight: 8 }} />
              <span>Données synthétiques uniquement</span>
            </div>
            <div className="info-row">
              <Zap size={16} style={{ color: 'var(--warn)', marginRight: 8 }} />
              <span>Pas de capture réseau live</span>
            </div>
          </div>
        </div>
      </div>

      {/* Ligne 2 : Graphiques dérivés des événements de simulation retournés par l'API (cohérence C-03) */}
      <div className="grid grid-3" style={{ marginBottom: 24 }}>
        <GraphCard title="Répartition des événements simulés par sévérité">
          {Object.keys(simSeverityCounts).length > 0 ? (
            <Doughnut
              data={{
                labels: Object.keys(simSeverityCounts),
                datasets: [{
                  label: 'Événements',
                  data: Object.values(simSeverityCounts),
                  backgroundColor: ['#ef4444', '#f97316', '#f59e0b', '#3b82f6', '#38bdf8'],
                  borderColor: '#fff',
                  borderWidth: 2,
                }],
              }}
              options={{
                responsive: true,
                maintainAspectRatio: false,
                animation: { duration: 0 },
                plugins: {
                  legend: { display: true, position: 'bottom', labels: { color: '#94a3b8', font: { size: 11 } } },
                },
              }}
            />
          ) : (
            <EmptyChart message="Aucune donnée de simulation" />
          )}
        </GraphCard>

        <GraphCard title="Top types d'attaque simulés">
          {simAttackTypes.length > 0 ? (
            <Bar
              data={{
                labels: simAttackTypes.map((a) => a.type),
                datasets: [{
                  label: 'Nombre',
                  data: simAttackTypes.map((a) => a.count),
                  backgroundColor: '#8b5cf6',
                  borderColor: '#fff',
                  borderWidth: 2,
                }],
              }}
              options={{
                responsive: true,
                maintainAspectRatio: false,
                animation: { duration: 0 },
                scales: {
                  y: { beginAtZero: true, ticks: { color: '#94a3b8', font: { size: 10 } } },
                },
                plugins: {
                  legend: { display: false },
                },
              }}
            />
          ) : (
            <EmptyChart message="Aucun type d'attaque observé" />
          )}
        </GraphCard>

        <GraphCard title="Activité simulée par heure (UTC)">
          {simTimeline ? (
            <Line
              data={{
                labels: Array.from({ length: 24 }, (_, i) => `${i.toString().padStart(2, '0')}h`),
                datasets: [{
                  label: 'Événements',
                  data: simTimeline,
                  borderColor: '#8b5cf6',
                  backgroundColor: 'rgba(139, 92, 246, 0.1)',
                  borderWidth: 2,
                  pointRadius: 0,
                  tension: 0.4,
                  fill: true,
                }],
              }}
              options={{
                responsive: true,
                maintainAspectRatio: false,
                animation: { duration: 0 },
                scales: {
                  x: { ticks: { color: '#94a3b8', font: { size: 10 } } },
                  y: { beginAtZero: true, ticks: { color: '#94a3b8', font: { size: 10 } } },
                },
                plugins: {
                  legend: { display: false },
                },
              }}
            />
          ) : (
            <EmptyChart message="Aucun horodatage disponible" />
          )}
        </GraphCard>
      </div>

      {/* Ligne 3 : Table des événements simulés récents */}
      <div className="card table-card" style={{ marginBottom: 0 }}>
        <div className="card-header">
          <span className="card-label">Flux d'événements simulés récents</span>
          <span className="card-badge badge-info">{events.length + (trainingRow ? 1 : 0)}</span>
        </div>
        <div className="table-wrap">
          <table className="data-table data-table-dense">
            <thead>
              <tr>
                <th>Heure</th>
                <th>IP Source</th>
                <th>Type d'Attaque</th>
                <th>Sévérité</th>
                <th>Décision</th>
                <th>Score ML</th>
              </tr>
            </thead>
            <tbody>
              {!trainingRow && events.length === 0 ? (
                <tr>
                  <td colSpan="6" className="empty-row">
                    Aucun événement simulé. Cliquez sur « Générer {GENERATION_COUNT} événements ».
                  </td>
                </tr>
              ) : (
                <>
                  {trainingRow && (
                    <tr key={trainingRow.key} className="row-training">
                      <td className="text-mono">{trainingRow.time}</td>
                      <td className="text-mono">IA / ML</td>
                      <td>
                        <div className="training-cell">
                          <Brain size={13} style={{ color: 'var(--simulation)' }} aria-hidden="true" />
                          <span>Entraînement {trainingRow.model}</span>
                        </div>
                        {trainingRow.detail && (
                          <div className="training-cell-detail">{trainingRow.detail}</div>
                        )}
                      </td>
                      <td>
                        <span className="sev-chip sev-info">Info</span>
                      </td>
                      <td>
                        <span className={`decision-${trainingRow.status}`}>
                          {trainingRow.decision}
                        </span>
                      </td>
                      <td className="text-mono">{formatMlScore(trainingRow.accuracy, 3)}</td>
                    </tr>
                  )}
                  {events.slice(0, 10).map((e) => (
                    <tr key={`${e.timestamp}-${e.ip_source}`}>
                      <td className="text-mono">
                        {new Date(
                          e.timestamp_unix
                            ? e.timestamp_unix * 1000
                            : new Date(e.timestamp).getTime()
                        ).toLocaleTimeString('fr-FR')}
                      </td>
                      <td className="text-mono">{e.ip_source}</td>
                      <td>{e.attack_type}</td>
                      <td>
                        <span className={`sev-chip sev-${e.severity.toLowerCase()}`}>
                          {e.severity}
                        </span>
                      </td>
                      <td>
                        <span className={`decision-${e.decision}`}>
                          {DECISION_LABELS[e.decision] || e.decision || '–'}
                        </span>
                      </td>
                      <td className="text-mono">{formatMlScore(e.ml_score, 3)}</td>
                    </tr>
                  ))}
                </>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}

/* ---------------------------------------------------------------- Sous-composant GraphCard */
function GraphCard({ title, children }) {
  return (
    <div className="card chart-card">
      <div className="card-header">
        <span className="card-label">{title}</span>
      </div>
      <div className="chart-placeholder">{children}</div>
    </div>
  );
}

/* ---------------------------------------------------------------- Sous-composant StatMini */
function StatMini({ label, value }) {
  return (
    <div className="card" style={{ padding: '16px 20px' }}>
      <div style={{ fontSize: 11, color: 'var(--text-muted)', fontWeight: 600, marginBottom: 6 }}>{label}</div>
      <div style={{ fontSize: 22, fontWeight: 700, color: 'var(--simulation)' }}>{value}</div>
    </div>
  );
}

/* ---------------------------------------------------------------- Sous-composant EmptyChart */
function EmptyChart({ message }) {
  return (
    <div className="empty-state" style={{ padding: 40 }}>
      <BarChart3 size={32} style={{ color: 'var(--text-dim)', marginBottom: 12 }} aria-hidden="true" />
      <div style={{ fontSize: 13, color: 'var(--text-muted)', marginTop: 8 }}>{message}</div>
    </div>
  );
}
