import { useState, useEffect, useCallback } from 'react';
import { AlertCircle, Download, Info, RefreshCw, RotateCcw, Search } from 'lucide-react';
import { apiFetch, invalidateApiCache } from '../api';
import {
  FreshnessBadge,
  exportToCSV,
  SEGMENT_MAP,
  useDebounce,
  matchesEventFilters,
  agentIdFromSegment,
  formatMlScore,
} from '../utils.jsx';
import { useSOCFilters } from '../store.jsx';
import { usePerformanceLog } from '../performance';

export default function Events() {
  const [events, setEvents] = useState([]);
  const [segments, setSegments] = useState([]);
  // Filtres partagés avec Traffic via le store global (cohérence C-01).
  const { filters, setFilters, resetFilters } = useSOCFilters();
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [page, setPage] = useState(1);
  const [hasMore, setHasMore] = useState(false);
  const PAGE_SIZE = 50;

  // Log de performance
  usePerformanceLog('Events');

  const debouncedFilters = useDebounce(filters, 300);

  // Toute modification de filtre ramène à la première page avant le rechargement
  // : évite une requête inutile sur l'ancienne page.
  const updateFilters = useCallback((patch) => {
    setFilters(patch);
    setPage(1);
  }, [setFilters]);

  // Un seul chargement initial : `load` dépend de la page et des filtres
  // debouncés. L'ancien double effet (bruts + debouncés) lançait deux requêtes
  // au montage et pouvait boucler.
  // La pagination est calculée côté serveur : on demande PAGE_SIZE + 1 lignes
  // pour savoir s'il existe une page suivante, sans compter sur un filtrage
  // client tronqué.
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const offset = (page - 1) * PAGE_SIZE;
      const params = new URLSearchParams({
        limit: String(PAGE_SIZE + 1),
        offset: String(offset),
      });
      if (debouncedFilters.segment) {
        const agentId = agentIdFromSegment(debouncedFilters.segment);
        if (agentId) params.set('agent_id', agentId);
      }
      if (debouncedFilters.type) params.set('event_type', debouncedFilters.type);
      if (debouncedFilters.severity) params.set('severity', debouncedFilters.severity);
      if (debouncedFilters.sourceIp) params.set('source_ip', debouncedFilters.sourceIp);

      const data = await apiFetch(`/events?${params.toString()}`);
      const rows = Array.isArray(data) ? data : [];
      setHasMore(rows.length > PAGE_SIZE);
      setEvents(rows.slice(0, PAGE_SIZE));

      const segSet = new Set();
      rows.forEach((e) => {
        const aid = e.agent_id || 'agent-inconnu';
        segSet.add(SEGMENT_MAP[aid] || 'Segment-Inconnu');
      });
      setSegments([...segSet].sort());
      setLastUpdated(new Date());
      setError(null);
    } catch (err) {
      setError(err.message);
      setEvents([]);
      setHasMore(false);
    } finally {
      setLoading(false);
    }
  }, [page, debouncedFilters]);

  useEffect(() => {
    load();
    const id = window.setInterval(load, 30000);
    return () => window.clearInterval(id);
  }, [load]);

  // Les filtres que le backend ne prend pas encore en charge (texte libre,
  // destination, protocole, règle, heure) affinent la page chargée.
  const filtered = events.filter((e) => matchesEventFilters(e, filters));

  const activeFilterCount = Object.values(filters).filter((value) => value && String(value).trim()).length;

  const resetAllFilters = useCallback(() => {
    resetFilters();
    setPage(1);
  }, [resetFilters]);

  const handleBlockIP = async (ip) => {
    if (!window.confirm(`Bloquer l'IP ${ip} ?`)) return;
    try {
      await apiFetch('/block', {
        method: 'POST',
        body: JSON.stringify({ ip, ttl_seconds: 3600, reason: 'manuel' }),
        headers: { 'Content-Type': 'application/json' },
      });
      // Le blocage modifie l'état affiché : les lectures mises en cache
      // doivent être rechargées immédiatement.
      invalidateApiCache();
      load();
    } catch (err) {
      setError(err.message);
      window.alert(`Erreur lors du blocage : ${err.message}`);
    }
  };

  return (
    <section>
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <p>Rejouez, filtrez et enquêtez sur les événements normalisés.</p>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          {lastUpdated && <FreshnessBadge lastUpdated={lastUpdated} />}
          <button
            className="btn-primary btn-sm"
            onClick={() => exportToCSV(filtered, `evenements_${new Date().toISOString().slice(0, 10)}.csv`)}
            disabled={!filtered.length}
          >
            <Download size={14} aria-hidden="true" /> Exporter CSV
          </button>
        </div>
      </div>
      {error && <div className="error-banner"><AlertCircle size={20} /><span>{error}</span></div>}
      <div className="card filter-card">
        <div className="filter-bar">
          <div className="filter-field filter-field--search">
            <label htmlFor="searchEvents">Recherche rapide</label>
            <div className="search-wrap">
              <Search size={16} aria-hidden="true" />
              <input
                type="search"
                id="searchEvents"
                aria-label="Rechercher un événement (IP, type, règle)"
                placeholder="Rechercher une IP, un type, une règle…"
                value={filters.q}
                onChange={(e) => updateFilters({ q: e.target.value })}
              />
            </div>
          </div>
          <div className="filter-grid">
            <div className="filter-field">
              <label htmlFor="filterHour">Heure</label>
              <div className="search-wrap">
                <input
                  type="text"
                  id="filterHour"
                  inputMode="numeric"
                  aria-label="Filtrer par heure (0 à 23)"
                  placeholder="0–23"
                  value={filters.hour}
                  onChange={(e) => updateFilters({ hour: e.target.value })}
                />
              </div>
            </div>
            <div className="filter-field">
              <label htmlFor="filterSegment">Segment</label>
              <select
                className="select"
                id="filterSegment"
                value={filters.segment}
                onChange={(e) => updateFilters({ segment: e.target.value })}
              >
                <option value="">Tous les segments</option>
                {segments.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
            <div className="filter-field">
              <label htmlFor="filterType">Type d'événement</label>
              <select
                className="select"
                id="filterType"
                value={filters.type}
                onChange={(e) => updateFilters({ type: e.target.value })}
              >
                <option value="">Tous les types</option>
                {Array.from(new Set((events || []).map((e) => e.event_type).filter(Boolean))).map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
            <div className="filter-field">
              <label htmlFor="filterProtocol">Protocole</label>
              <select
                className="select"
                id="filterProtocol"
                value={filters.protocol}
                onChange={(e) => updateFilters({ protocol: e.target.value })}
              >
                <option value="">Tous les protocoles</option>
                {Array.from(new Set((events || []).map((e) => e.protocol).filter(Boolean))).map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            </div>
            <div className="filter-field">
              <label htmlFor="filterSeverity">Sévérité</label>
              <select
                className="select"
                id="filterSeverity"
                value={filters.severity}
                onChange={(e) => updateFilters({ severity: e.target.value })}
              >
                <option value="">Toutes les sévérités</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Info">Info</option>
              </select>
            </div>
            <div className="filter-field">
              <label htmlFor="filterSourceIp">IP source</label>
              <div className="search-wrap">
                <input
                  type="search"
                  id="filterSourceIp"
                  aria-label="Filtrer par adresse IP source"
                  placeholder="192.168.1.10"
                  value={filters.sourceIp}
                  onChange={(e) => updateFilters({ sourceIp: e.target.value })}
                />
              </div>
            </div>
            <div className="filter-field">
              <label htmlFor="filterDestIp">IP destination</label>
              <div className="search-wrap">
                <input
                  type="search"
                  id="filterDestIp"
                  aria-label="Filtrer par adresse IP de destination"
                  placeholder="10.0.0.5"
                  value={filters.destIp}
                  onChange={(e) => updateFilters({ destIp: e.target.value })}
                />
              </div>
            </div>
            <div className="filter-field">
              <label htmlFor="filterRule">Règle</label>
              <div className="search-wrap">
                <input
                  type="search"
                  id="filterRule"
                  aria-label="Filtrer par identifiant de règle"
                  placeholder="dns_tunneling"
                  value={filters.ruleId}
                  onChange={(e) => updateFilters({ ruleId: e.target.value })}
                />
              </div>
            </div>
          </div>
          <div className="filter-footer">
            <span className="filter-summary">
              {activeFilterCount > 0 ? (
                <span className="filter-count">
                  {activeFilterCount} filtre{activeFilterCount > 1 ? 's' : ''} actif{activeFilterCount > 1 ? 's' : ''}
                </span>
              ) : (
                <span>Aucun filtre actif</span>
              )}
              <span>· recherche et filtres appliqués automatiquement</span>
            </span>
            <div className="filter-actions">
              <button
                className="btn-outline btn-sm"
                onClick={resetAllFilters}
                disabled={!activeFilterCount}
                title="Effacer tous les filtres"
              >
                <RotateCcw size={13} aria-hidden="true" /> Réinitialiser
              </button>
              <button className="btn-outline btn-sm" onClick={load} title="Rafraîchir les événements">
                <RefreshCw size={13} aria-hidden="true" /> Rafraîchir
              </button>
            </div>
          </div>
        </div>
      </div>
      <div className="card table-card">
        <div className="card-header">
          <span className="card-label">Événements normalisés</span>
          <span className="card-badge">{filtered.length}</span>
        </div>
        <div className="table-wrap" aria-busy={loading}>
          <table className="data-table data-table-dense">
            <thead>
              <tr>
                <th>Horodatage</th>
                <th>Segment</th>
                <th>Agent</th>
                <th>Type d'événement</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Protocole</th>
                <th>Sévérité</th>
                <th
                  title="Identifiant de la règle de détection ou de corrélation associée à l'événement (ex. dns_tunneling). « – » signifie qu'aucune règle n'est renseignée."
                >
                  Règle <Info className="th-help" size={13} aria-hidden="true" />
                </th>
                <th>Score ML</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length ? (
                filtered.map((e) => {
                  const aid = e.agent_id || 'agent-inconnu';
                  const seg = SEGMENT_MAP[aid] || 'Segment-Inconnu';
                  return (
                    <tr key={`${e.timestamp}-${aid}-${e.source_ip}`}>
                      <td className="text-mono">{e.timestamp ? new Date(e.timestamp).toLocaleString('fr-FR') : '–'}</td>
                      <td>{seg}</td>
                      <td>{aid}</td>
                      <td>{e.event_type || '–'}</td>
                      <td className="text-mono">
                        {e.source_ip || '–'}:{e.source_port || '–'}
                      </td>
                      <td className="text-mono">
                        {e.dest_ip || '–'}:{e.dest_port || '–'}
                      </td>
                      <td>{e.protocol || '–'}</td>
                      <td>
                        <span className={`sev-chip sev-${(e.severity || 'info').toLowerCase()}`}>
                          {e.severity || 'Info'}
                        </span>
                      </td>
                      <td>{e.rule_id ? <span className="rule-tag">{e.rule_id}</span> : '–'}</td>
                      <td className="text-mono">{formatMlScore(e.ml_score)}</td>
                      <td>
                        <button className="btn-primary btn-sm focus-ring" onClick={() => handleBlockIP(e.source_ip)}>
                          Bloquer
                        </button>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan="11">
                    <div className="empty-state">
                      <span>
                        {activeFilterCount > 0
                          ? 'Aucun événement ne correspond aux filtres actifs.'
                          : 'Aucun événement chargé.'}
                      </span>
                      {activeFilterCount > 0 && (
                        <button className="btn-outline btn-sm" onClick={resetAllFilters}>
                          Réinitialiser les filtres
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
      <div className="card filter-card table-footer">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16 }}>
          <span style={{ fontSize: 13, color: 'var(--text-dim)' }}>
            Page {page} &bull; {filtered.length} événement{filtered.length > 1 ? 's' : ''} affiché
            {filtered.length > 1 ? 's' : ''} sur {events.length} chargés
          </span>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <button
              className="btn-outline btn-sm"
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={page <= 1}
            >
              Précédent
            </button>
            <button
              className="btn-primary btn-sm"
              onClick={() => setPage((p) => p + 1)}
              disabled={!hasMore}
            >
              Suivant
            </button>
          </div>
        </div>
      </div>
      {loading && <div style={{ padding: 8, fontSize: 12, color: 'var(--text-muted)' }}>Chargement…</div>}
    </section>
  );
}
