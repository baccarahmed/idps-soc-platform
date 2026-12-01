// @vitest-environment jsdom
import { createElement } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

vi.mock('../api', async () => {
  const actual = await vi.importActual('../api');
  return { ...actual, apiFetch: vi.fn() };
});
vi.mock('react-chartjs-2', () => ({ Doughnut: () => null }));

import { apiFetch } from '../api';
import { SOCFiltersProvider, periodToHours } from '../store.jsx';
import Hids from './Hids';
import UnifiedSOC from './UnifiedSOC';

const hidsPayload = {
  window_hours: 24,
  total: 9,
  counts: { ssh_auth_failure: 5, webshell_php: 1, file_integrity: 3 },
  categories: {
    auth_failures: 5,
    auth_successes: 1,
    accounts_created: 1,
    sudoers_changes: 0,
    webshells: 1,
    file_changes: 3,
    apache_errors: 1,
  },
  hosts: [{ host: 'web-01', count: 9 }],
};

const unifiedPayload = {
  window_hours: 24,
  nids: { total: 12, by_type: { port_scan: 12 } },
  hids: { total: 9, by_type: { ssh_auth_failure: 9 } },
  hybrid: { alerts: 2, source_ips: ['198.51.100.66'] },
  totals: { events: 21, alerts: 2 },
};

const renderView = (Component) =>
  render(<SOCFiltersProvider>{createElement(Component)}</SOCFiltersProvider>);

beforeEach(() => {
  apiFetch.mockImplementation(async (path) => {
    if (path.includes('/stats/hids/overview')) return hidsPayload;
    if (path.includes('/stats/soc/unified')) return unifiedPayload;
    return {};
  });
  URL.createObjectURL = vi.fn(() => 'blob:test');
  URL.revokeObjectURL = vi.fn();
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('periodToHours', () => {
  it('convertit les périodes autorisées et retombe sur 24 h', () => {
    expect(periodToHours('24')).toBe(24);
    expect(periodToHours('168')).toBe(168);
    expect(periodToHours('720')).toBe(720);
    expect(periodToHours('')).toBe(24);
    expect(periodToHours('9999')).toBe(24);
  });
});

describe('Hids', () => {
  it('affiche un état de chargement', () => {
    apiFetch.mockImplementation(() => new Promise(() => {}));
    renderView(Hids);
    expect(screen.getAllByRole('status').length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Chargement/).length).toBeGreaterThan(0);
  });

  it('présente les catégories HIDS et les hôtes', async () => {
    renderView(Hids);
    expect(await screen.findByText('web-01')).toBeTruthy();
    expect(screen.getByText('Échecs SSH')).toBeTruthy();
    expect(screen.getByText('Webshells')).toBeTruthy();
    expect(screen.getByText('Alertes HIDS (24 h)')).toBeTruthy();
  });

  it('propage la période choisie dans la requête', async () => {
    renderView(Hids);
    await screen.findByText('web-01');
    fireEvent.change(screen.getByLabelText('Période'), { target: { value: '168' } });
    await waitFor(() =>
      expect(apiFetch).toHaveBeenCalledWith(expect.stringContaining('/stats/hids/overview?hours=168')),
    );
  });

  it('exporte les données en JSON', async () => {
    renderView(Hids);
    await screen.findByText('web-01');
    fireEvent.click(screen.getByRole('button', { name: /Exporter JSON/ }));
    expect(URL.createObjectURL).toHaveBeenCalled();
  });

  it('affiche un état vide explicite', async () => {
    apiFetch.mockResolvedValue({ ...hidsPayload, total: 0, counts: {}, hosts: [] });
    renderView(Hids);
    expect(await screen.findByText('Aucun événement HIDS sur la période.')).toBeTruthy();
  });

  it('signale une erreur API', async () => {
    apiFetch.mockRejectedValue(new Error('API indisponible'));
    renderView(Hids);
    expect((await screen.findAllByRole('alert')).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/API indisponible/).length).toBeGreaterThan(0);
  });
});

describe('UnifiedSOC', () => {
  it('présente la répartition NIDS / HIDS et les alertes hybrides', async () => {
    renderView(UnifiedSOC);
    expect(await screen.findByText('Alertes hybrides')).toBeTruthy();
    expect(screen.getByText('198.51.100.66')).toBeTruthy();
    expect(screen.getByText(/21 événements agrégés/)).toBeTruthy();
  });

  it('affiche un état vide explicite', async () => {
    apiFetch.mockResolvedValue({
      ...unifiedPayload,
      nids: { total: 0, by_type: {} },
      hids: { total: 0, by_type: {} },
      hybrid: { alerts: 0, source_ips: [] },
      totals: { events: 0, alerts: 0 },
    });
    renderView(UnifiedSOC);
    expect(await screen.findByText('Aucun événement sur la période.')).toBeTruthy();
  });
});
