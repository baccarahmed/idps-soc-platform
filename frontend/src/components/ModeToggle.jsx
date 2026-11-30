import { useState, useEffect, useCallback } from 'react';
import { Play, Clock, Brain, Cpu, AlertTriangle, ShieldAlert } from 'lucide-react';
import { apiFetch, endpoints } from '../api';

/**
 * ModeToggle — Bouton de bascule entre deux modes d'affichage du SOC :
 *
 *  1. "realtime"   — Trafic réel (Live Agent) : capture réseau, alertes live
 *  2. "simulation" — Simulation & Entraînement IA : données synthétiques,
 *                     contrôles d'entraînement ML, métriques de modèle
 *
 * Affiche une barre visuelle avec deux états et un indicateur actif.
 * Le bouton est placé dans la topbar à côté du lien Streamlit.
 */
export default function ModeToggle({ onModeChange }) {
  const [mode, setMode] = useState('realtime');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const MODES = {
    realtime: {
      label: 'Temps Réel',
      sub: 'Live Agent',
      icon: Clock,
      color: 'var(--accent)',
      glow: 'rgba(0, 255, 65, 0.35)',
      badge: 'LIVE',
    },
    simulation: {
      label: 'Simulation',
      sub: 'IA & Entraînement',
      icon: Brain,
      color: 'var(--simulation)',
      glow: 'rgba(139, 92, 246, 0.35)',
      badge: 'SIM',
    },
  };

  const fetchMode = useCallback(async () => {
    try {
      const data = await apiFetch(endpoints.mode);
      if (data && data.mode) {
        setMode(data.mode);
      }
    } catch (err) {
      // En mode démo sans backend, on garde l'état local
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    fetchMode();
  }, [fetchMode]);

  const handleSwitch = async () => {
    const target = mode === 'realtime' ? 'simulation' : 'realtime';
    setLoading(true);
    try {
      await apiFetch(endpoints.modeSwitch, {
        method: 'POST',
        body: JSON.stringify({ mode: target }),
        headers: { 'Content-Type': 'application/json' },
      });
      setMode(target);
      if (onModeChange) onModeChange(target);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const current = MODES[mode];
  const other = mode === 'realtime' ? MODES.simulation : MODES.realtime;

  return (
    <div className="mode-toggle-wrapper">
      {/* Indicateur de mode actuel (puce à gauche) */}
      <div className={`mode-pill mode-pill-active ${mode}`}>
        <current.icon size={14} style={{ marginRight: 6 }} />
        <span className="mode-pill-label">{current.label}</span>
        <span className="mode-pill-badge">
          <span className={`mode-dot ${mode}`} aria-hidden="true" />
          {current.badge}
        </span>
      </div>

      {/* Bouton de bascule central */}
      <button
        className="mode-switch-btn focus-ring"
        onClick={handleSwitch}
        disabled={loading}
        title={`Basculer vers ${other.label}`}
        aria-label={`Basculer vers le mode ${other.label}`}
      >
        {loading ? (
          <div className="mode-switch-loading" />
        ) : (
          <>
            <ArrowIcon direction={mode === 'realtime' ? 'right' : 'left'} />
            <span className="mode-switch-text">
              {mode === 'realtime' ? '→ Simulation IA' : '← Trafic Réel'}
            </span>
          </>
        )}
      </button>

      {/* Indicateur de mode cible (puce à droite, plus discrète) */}
      <div className={`mode-pill mode-pill-inactive ${other === 'realtime' ? 'realtime' : 'simulation'}`}>
        <span className="mode-pill-badge">
          <span className={`mode-dot ${other === 'realtime' ? 'realtime' : 'simulation'}`} aria-hidden="true" />
          {other.badge}
        </span>
        <span className="mode-pill-label">{other.label}</span>
        <other.icon size={14} style={{ marginLeft: 6 }} />
      </div>

      {error && (
        <div className="mode-toggle-error">
          <AlertTriangle size={12} style={{ marginRight: 4 }} />
          {error}
        </div>
      )}
    </div>
  );
}

function ArrowIcon({ direction = 'right', size = 10 }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      className="mode-switch-arrow"
    >
      {direction === 'right' ? (
        <>
          <line x1="5" y1="12" x2="19" y2="12" />
          <polyline points="12 5 19 12 12 19" />
        </>
      ) : (
        <>
          <line x1="19" y1="12" x2="5" y2="12" />
          <polyline points="12 5 5 12 12 19" />
        </>
      )}
    </svg>
  );
}
