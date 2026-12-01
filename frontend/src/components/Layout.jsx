import { useEffect, useState } from 'react';
import {
  Search,
  RotateCcw,
  RefreshCw,
  Menu,
  ChevronRight,
  Layout as LayoutIcon,
  ExternalLink,
} from 'lucide-react';
import ModeToggle from './ModeToggle';
import Sidebar, { useSidebar } from './Sidebar';
import { apiFetch, endpoints } from '../api';

export default function Layout({ children, view, mode, setView, onResetView, onSearch, onModeChange, onRefresh }) {
  const { collapsed, drawerOpen, toggle } = useSidebar();
  const [health, setHealth] = useState(null);
  const [healthError, setHealthError] = useState(null);

  // Même calcul que dans App.jsx : la vue affichée peut être la simulation
  // lorsque le mode est basculé depuis la topbar.
  const activeView = mode === 'simulation' && view === 'traffic' ? 'simulation' : view;

  useEffect(() => {
    let mounted = true;
    const loadHealth = async () => {
      try {
        const data = await apiFetch(endpoints.health);
        if (mounted) {
          setHealth(data);
          setHealthError(null);
        }
      } catch (err) {
        if (mounted) {
          setHealth(null);
          setHealthError(err.message);
        }
      }
    };
    loadHealth();
    const id = window.setInterval(loadHealth, 60000);
    return () => {
      mounted = false;
      window.clearInterval(id);
    };
  }, []);

  const healthTone = healthError || !health ? 'degraded' : health.status === 'ok' ? 'ok' : 'down';
  const healthLabel = healthError
    ? 'Santé API indisponible'
    : !health
      ? 'Vérification de la santé…'
      : health.status === 'ok'
        ? 'Systèmes opérationnels'
        : health.status === 'degraded'
          ? 'Service dégradé'
          : `Statut API : ${health.status}`;
  const healthDetails = healthError
    ? healthError
    : health
      ? `PostgreSQL : ${health.postgres || '–'} · Redis : ${health.redis || '–'}`
      : 'Interrogation de /health/detailed';

  return (
    <div className="app-shell">
      {/* Barre latérale flottante — état et navigation pilotés par Sidebar. */}
      <Sidebar
        view={activeView}
        onNavigate={setView}
        onResetView={onResetView}
        onSearch={onSearch}
      />

      <div className={`main-wrapper ${collapsed ? 'main-wrapper--sidebar-collapsed' : ''}`}>
        <header className="topbar">
          {/* Zone gauche : bascule + fil d'Ariane */}
          <div className="topbar-start">
            <button
              type="button"
              className="menu-toggle focus-ring"
              onClick={toggle}
              aria-label={drawerOpen ? 'Fermer le menu' : 'Ouvrir le menu'}
              aria-expanded={drawerOpen || !collapsed}
            >
              <Menu size={16} aria-hidden="true" />
            </button>
            <nav className="breadcrumb" aria-label="Fil d'Ariane">
              <span className="breadcrumb-root">SOC</span>
              <ChevronRight size={13} className="breadcrumb-sep" aria-hidden="true" />
              <span className="breadcrumb-current" aria-current="page">{viewTitles[activeView]}</span>
            </nav>
          </div>

          {/* Zone centre : titre contextualisé */}
          <div className="topbar-center">
            <h1 className="topbar-title">{viewTitles[activeView]}</h1>
            <div className="topbar-subtitle">{viewSubtitles[activeView]}</div>
          </div>

          {/* Zone droite : statut puis actions groupées */}
          <div className="topbar-right">
            <div className="topbar-cluster" role="status" aria-live="polite" title={healthDetails}>
              <span className={`status-dot status-${healthTone}`} aria-hidden="true" />
              <span className="status-text">{healthLabel}</span>
            </div>

            <span className="topbar-divider" aria-hidden="true" />

            <div className="topbar-cluster">
              <button
                type="button"
                className="btn-icon focus-ring"
                title="Recherche (Ctrl+K)"
                aria-label="Rechercher"
                onClick={onSearch}
              >
                <Search size={16} aria-hidden="true" />
              </button>
              <button
                type="button"
                className="btn-icon focus-ring"
                title="Actualiser"
                aria-label="Actualiser les données"
                onClick={onRefresh}
              >
                <RefreshCw size={16} aria-hidden="true" />
              </button>
              <a
                href="http://localhost:8501"
                target="_blank"
                rel="noopener noreferrer"
                className="btn-ghost btn-sm"
                aria-label="Ouvrir le dashboard Streamlit dans un nouvel onglet"
              >
                <LayoutIcon size={13} aria-hidden="true" />
                <span>Streamlit</span>
                <ExternalLink size={11} aria-hidden="true" />
              </a>
            </div>

            <ModeToggle onModeChange={onModeChange} />

            <span className="topbar-divider" aria-hidden="true" />

            <button
              type="button"
              className="btn-reset-view focus-ring"
              onClick={onResetView}
              title="Revenir à l'analyse du trafic en mode temps réel"
            >
              <RotateCcw size={13} aria-hidden="true" />
              <span>Réinitialiser la vue</span>
            </button>
          </div>
        </header>

        <main className="main" id="contenu-principal">{children}</main>
      </div>
    </div>
  );
}

const viewTitles = {
  sensors: 'Santé des capteurs',
  rules: 'Éditeur de règles',
  events: 'Événements',
  traffic: 'Analyse du trafic',
  socIndicators: 'Indicateurs SOC',
  networkTopology: 'Topologie réseau',
  threatIntelligence: 'Indicateur de menace',
  hids: 'Détections hôte (HIDS)',
  unifiedSoc: 'SOC unifié',
  simulation: 'Simulation et entraînement IA',
};

const viewSubtitles = {
  sensors: 'État de chaque capteur IDPS déployé sur le terrain',
  rules: 'Déclarations de corrélation IDPS (YAML)',
  events: 'Rejouez, filtrez et enquêtez sur les événements normalisés',
  traffic: 'Indicateurs, graphiques et tableaux de trafic réseau',
  socIndicators: 'MTTD, MTTR, faux positifs, couverture MITRE, actifs critiques',
  networkTopology: 'Flux source→dest, Est-Ouest/Nord-Sud, mouvement latéral, score de risque',
  threatIntelligence: 'Score explicable, facteurs pondérés et vecteurs d’attaque',
  hids: 'Authentification, intégrité fichier, webshells et comptes système',
  unifiedSoc: 'Corrélation NIDS + HIDS et chaînes d’attaque multi-capteurs',
  simulation: 'Trafic synthétique des agents Docker et entraînement des modèles ML',
};
