// AUTH_DISABLED : mode developpement isolé. Le backend n'exige ni clé API,
// ni rôle, et le frontend accède directement au tableau de bord sans écran
// de login. Le cookie de session n'est donc pas vérifié côté navigateur.
// Le rôle est déterminé côté serveur depuis la clé authentifiée ; aucune
// valeur côté client (VITE_USER_ROLE inclus) ne peut l'influencer.
import { useState, useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import Login from './components/Login';
import Layout from './components/Layout';
import CommandPalette from './components/CommandPalette';
import Sensors from './components/Sensors';
import Rules from './components/Rules';
import Events from './components/Events';
import Traffic from './components/Traffic';
import SimulationPanel from './components/SimulationPanel';
import SOCIndicators from './components/SOCIndicators';
import NetworkTopology from './components/NetworkTopology';
import ThreatIntelligence from './components/ThreatIntelligence';
import Hids from './components/Hids';
import UnifiedSOC from './components/UnifiedSOC';
import ModeToggle from './components/ModeToggle';
import { SidebarProvider } from './components/Sidebar';
import { setModeFilter } from './api';
import { SOCFiltersProvider } from './store.jsx';

const VIEWS = {
  sensors: Sensors,
  rules: Rules,
  events: Events,
  traffic: Traffic,
  simulation: SimulationPanel,
  socIndicators: SOCIndicators,
  networkTopology: NetworkTopology,
  threatIntelligence: ThreatIntelligence,
  hids: Hids,
  unifiedSoc: UnifiedSOC,
};

export default function App() {
  const [view, setView] = useState('traffic');
  const [mode, setMode] = useState('realtime'); // 'realtime' | 'simulation'
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);

  // AUTH_DISABLED : accès direct, aucune clé API requise.
  // L'écran de login reste en place pour le mode authentifié.
  const authenticated = true;

  // Détermine la vue active selon le mode
  // Si mode=simulation et que l'utilisateur est sur 'traffic', on affiche SimulationPanel
  const activeView = mode === 'simulation' && view === 'traffic' ? 'simulation' : view;
  const ViewComponent = VIEWS[activeView];

  // Aucune session n'est ouverte en AUTH_DISABLED : cette action ne fait que
  // réinitialiser la vue et le mode. Elle n'est pas présentée comme une déconnexion.
  const handleResetView = () => {
    setView('traffic');
    setMode('realtime');
  };

  // Rafraîchissement sans rechargement de page : remontage React des vues.
  const handleRefresh = () => {
    setRefreshKey((key) => key + 1);
  };

  const handleSearch = () => {
    setPaletteOpen(true);
  };

  const closePalette = () => {
    setPaletteOpen(false);
  };

  const handleNavigate = (id) => {
    setView(id);
    closePalette();
  };

  const handleAction = (id) => {
    if (id === 'reset-view') {
      handleResetView();
      closePalette();
    }
  };

  const handleModeChange = (newMode) => {
    setMode(newMode);
  };

  // Raccourci clavier : Cmd+K / Ctrl+K pour ouvrir la palette
  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        setPaletteOpen(true);
      }
      if (e.key === 'Escape' && paletteOpen) {
        closePalette();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [paletteOpen]);

  // Propager le mode courant vers la couche API pour le filtrage agent_id
  useEffect(() => {
    setModeFilter(mode);
  }, [mode]);

  return (
    <Router future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <SidebarProvider>
        {authenticated ? (
          <Layout
            view={view}
            setView={setView}
            onResetView={handleResetView}
            onSearch={handleSearch}
            mode={mode}
            onModeChange={handleModeChange}
            onRefresh={handleRefresh}
          >
            <SOCFiltersProvider key={refreshKey}>
              <ViewComponent
                mode={mode}
                onModeChange={handleModeChange}
                setView={setView}
              />
            </SOCFiltersProvider>
            <CommandPalette
              open={paletteOpen}
              onClose={closePalette}
              onNavigate={handleNavigate}
              onAction={handleAction}
            />
          </Layout>
        ) : (
          <Routes>
            <Route path="/" element={<Login onLogin={() => {}} />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        )}
      </SidebarProvider>
    </Router>
  );
}
