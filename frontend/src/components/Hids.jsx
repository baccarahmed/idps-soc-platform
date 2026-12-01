import { createElement } from 'react';
import { Download, KeyRound, Server, ShieldAlert, ShieldCheck, UserPlus } from 'lucide-react';
import { endpoints } from '../api';
import { useAggregate } from '../hooks';
import { usePerformanceLog } from '../performance';
import { periodToHours, useSOCFilters } from '../store.jsx';
import { exportToJSON, FreshnessBadge } from '../utils.jsx';
import PeriodSelect from './PeriodSelect';

/**
 * Vue HIDS (équivalent de l'onglet Wazuh, TP2).
 *
 * Affiche les événements hôte remontés par `scripts/hids_agent.py` :
 * authentification SSH, création de comptes, modification de sudoers,
 * webshells, intégrité fichier et erreurs Apache. Aucun graphique lourd :
 * l'analyste lit d'abord des compteurs et la liste des hôtes concernés.
 */

const CARDS = [
  { key: 'auth_failures', label: 'Échecs SSH', icon: KeyRound, tone: 'var(--critical)' },
  { key: 'auth_successes', label: 'Connexions réussies', icon: ShieldCheck, tone: 'var(--ok)' },
  { key: 'accounts_created', label: 'Comptes créés', icon: UserPlus, tone: 'var(--warn)' },
  { key: 'sudoers_changes', label: 'Modifications sudoers', icon: ShieldAlert, tone: 'var(--critical)' },
  { key: 'webshells', label: 'Webshells', icon: ShieldAlert, tone: 'var(--critical)' },
  { key: 'file_changes', label: 'Altérations FIM', icon: ShieldCheck, tone: 'var(--warn)' },
  { key: 'apache_errors', label: 'Erreurs Apache', icon: Server, tone: 'var(--info)' },
];

export default function Hids() {
  const { filters } = useSOCFilters();
  const hours = periodToHours(filters.period);
  const { data, loading, error } = useAggregate(endpoints.statsHidsOverview(hours));

  usePerformanceLog('Hids');

  const header = (
    <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
      <div>
        <p>
          Détections hôte (auth.log, intégrité fichier, webshells) remontées par
          l’agent HIDS, sur la période sélectionnée.
        </p>
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <PeriodSelect id="hids-period" />
        <button
          type="button"
          className="btn btn-ghost focus-ring"
          onClick={() => exportToJSON(data ?? {}, `hids-${hours}h.json`)}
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
          Chargement des événements HIDS…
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

  const categories = data?.categories ?? {};
  const hosts = Array.isArray(data?.hosts) ? data.hosts : [];
  const total = data?.total ?? 0;

  return (
    <section>
      {header}
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h2 style={{ margin: 0 }}>Alertes HIDS ({hours} h)</h2>
          <p>{total.toLocaleString('fr-FR')} événement(s) hôte agrégé(s)</p>
        </div>
        <FreshnessBadge lastUpdated={new Date()} />
      </div>

      {total === 0 ? (
        <div className="empty-state" style={{ padding: 40 }}>
          <ShieldCheck size={32} style={{ color: 'var(--text-dim)', marginBottom: 12 }} aria-hidden="true" />
          <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>
            Aucun événement HIDS sur la période.
          </div>
        </div>
      ) : (
        <>
          <div className="sensor-grid">
            {CARDS.map(({ key, label, icon, tone }) => (
              <div key={key} className="card stat-card">
                <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span className="card-label">{label}</span>
                  {createElement(icon, { size: 16, style: { color: tone }, 'aria-hidden': 'true' })}
                </div>
                <div className="stat-body">
                  <div className="stat-value" style={{ color: categories[key] ? tone : 'var(--text-muted)' }}>
                    {(categories[key] ?? 0).toLocaleString('fr-FR')}
                  </div>
                </div>
              </div>
            ))}
          </div>

          <div className="card" style={{ marginTop: 16 }}>
            <div className="card-header">
              <span className="card-label">Hôtes concernés</span>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Hôte</th>
                    <th scope="col">Événements</th>
                  </tr>
                </thead>
                <tbody>
                  {hosts.map((row) => (
                    <tr key={row.host}>
                      <td className="font-mono">{row.host}</td>
                      <td>{Number(row.count).toLocaleString('fr-FR')}</td>
                    </tr>
                  ))}
                  {hosts.length === 0 && (
                    <tr>
                      <td colSpan={2} style={{ color: 'var(--text-muted)' }}>
                        Aucun hôte identifié dans les événements.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </section>
  );
}
