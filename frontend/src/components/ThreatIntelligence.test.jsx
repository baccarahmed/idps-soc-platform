// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';

vi.mock('../api', async () => {
  const actual = await vi.importActual('../api');
  return { ...actual, apiFetch: vi.fn() };
});
vi.mock('react-chartjs-2', () => ({ Doughnut: () => null, Line: () => null }));

import { apiFetch } from '../api';
import { SOCFiltersProvider, useSOCFilters } from '../store.jsx';
import ThreatIntelligence from './ThreatIntelligence';

const indicator = {
  score: 51.6,
  level: 'eleve',
  level_label: 'Élevé',
  trend: 3.5,
  confidence: 0.85,
  formula_version: 'v1',
  window_hours: 24,
  data_quality: { alerts: 20, events: 100, enrichments: 5 },
  factors: [
    { key: 'severity', label: 'Pression de sévérité', contribution: 15.0, available: true },
    { key: 'trend', label: 'Tendance (fenêtre précédente)', contribution: 3.5, available: true },
  ],
  warnings: ['Signal indisponible : score de détection IA.'],
};

const vectors = [
  {
    id: 'dns_tunneling',
    label: 'Tunneling DNS',
    raw_types: ['DNS Tunneling'],
    alert_count: 10,
    previous_count: 6,
    trend: 4,
    severity: 'Critical',
    tactic: 'Command and Control',
    techniques: ['T1071.004'],
    false_positive_rate_percent: 20,
  },
  {
    id: 'port_scan',
    label: 'Scan de ports',
    raw_types: ['port_scan'],
    alert_count: 4,
    previous_count: 5,
    trend: -1,
    severity: 'Medium',
    tactic: 'Reconnaissance',
    techniques: ['T1046'],
    false_positive_rate_percent: null,
  },
];

const FilterProbe = () => {
  const { filters } = useSOCFilters();
  return <output data-testid="applied-type">{filters.type}</output>;
};

const renderView = (props = {}) => {
  const setView = vi.fn();
  const onModeChange = vi.fn();
  render(
    <SOCFiltersProvider>
      <FilterProbe />
      <ThreatIntelligence setView={setView} onModeChange={onModeChange} {...props} />
    </SOCFiltersProvider>,
  );
  return { setView, onModeChange };
};

beforeEach(() => {
  apiFetch.mockImplementation(async (path) => {
    if (path.includes('/threat/indicator')) return indicator;
    if (path.includes('/threat/vectors')) return { vectors };
    if (path.includes('/stats/attacks-over-time')) return [{ hour: '2026-11-27 10:00', count: 4 }];
    if (path.includes('/stats/enrichments')) return [{ verdict: 'malicious', count: 1 }];
    if (path.includes('/stats/critical-assets-attacks')) {
      return [{ ip: '10.0.0.9', hostname: 'srv-critique', alert_count: 2, max_severity: 'Critical' }];
    }
    return {};
  });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('ThreatIntelligence', () => {
  it('affiche explicitement un état de chargement', () => {
    apiFetch.mockImplementation(() => new Promise(() => {}));
    renderView();
    expect(screen.getAllByRole('status').length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Chargement/).length).toBeGreaterThan(0);
  });

  it('présente score, niveau, tendance, facteurs et vecteurs en texte', async () => {
    renderView();
    expect(await screen.findByText('51,6 / 100')).toBeTruthy();
    expect(screen.getByText('Élevé')).toBeTruthy();
    expect(screen.getAllByText('+3,5 pts').length).toBeGreaterThan(0);
    expect(screen.getByText(/Confiance : 85 %/)).toBeTruthy();
    expect(screen.getByText('Signal indisponible : score de détection IA.')).toBeTruthy();

    fireEvent.click(screen.getByText(/Explication du score/));
    expect(screen.getByText('Pression de sévérité')).toBeTruthy();
    expect(screen.getByText('+15,0 pts')).toBeTruthy();

    expect(screen.getByText('Tunneling DNS')).toBeTruthy();
    expect(screen.getByText(/FP 20,0 %/)).toBeTruthy();
    expect(screen.getByText('4 événements agrégés')).toBeTruthy();
    expect(screen.getByText('srv-critique')).toBeTruthy();
  });

  it('filtre les événements avec la casse réelle puis ouvre Events', async () => {
    const { setView } = renderView();
    await screen.findByText('Tunneling DNS');

    const row = screen.getByText('Tunneling DNS').closest('button');
    fireEvent.click(row);

    expect(screen.getByTestId('applied-type').textContent).toBe('DNS Tunneling');
    expect(setView).toHaveBeenCalledWith('events');
  });

  it('signale un échec réseau sans afficher de score trompeur', async () => {
    apiFetch.mockRejectedValue(new Error('API indisponible'));
    renderView();
    expect((await screen.findAllByRole('alert')).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/API indisponible/).length).toBeGreaterThan(0);
    expect(screen.queryByText('51,6 / 100')).toBeNull();
  });

  it('affiche un état vide explicite quand la fenêtre ne contient aucun signal', async () => {
    apiFetch.mockImplementation(async (path) => {
      if (path.includes('/threat/indicator')) return null;
      if (path.includes('/threat/vectors')) return { vectors: [] };
      return [];
    });
    renderView();
    expect(await screen.findByText('Aucun signal sur la fenêtre de 24 h.')).toBeTruthy();
  });

  it('refuse de présenter un score calculé sur du trafic simulé', async () => {
    renderView({ mode: 'simulation' });
    expect(await screen.findByText('Indicateur indisponible en simulation')).toBeTruthy();
    expect(apiFetch).not.toHaveBeenCalled();
  });
});
