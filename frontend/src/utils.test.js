import { describe, it, expect } from 'vitest';
import {
  matchesEventFilters,
  agentIdFromSegment,
  formatMlScore,
  SEGMENT_MAP,
} from './utils.jsx';
import { EMPTY_FILTERS } from './store.jsx';

const sample = {
  agent_id: 'agent-live-1',
  event_type: 'port_scan',
  source_ip: '192.168.1.10',
  dest_ip: '10.0.0.5',
  protocol: 'TCP',
  rule_id: 'port_scan',
  severity: 'Critical',
  timestamp: '2026-11-24T14:32:00Z',
};

describe('agentIdFromSegment', () => {
  it('résout un segment connu vers son agent', () => {
    expect(agentIdFromSegment('Segment-Live')).toBe('agent-live-1');
    expect(agentIdFromSegment('Segment-A')).toBe('agent-1');
  });

  it('retourne null pour un segment vide ou inconnu', () => {
    expect(agentIdFromSegment('')).toBeNull();
    expect(agentIdFromSegment('Segment-Inexistant')).toBeNull();
  });

  it('couvre toutes les valeurs de SEGMENT_MAP', () => {
    Object.values(SEGMENT_MAP).forEach((name) => {
      expect(agentIdFromSegment(name)).not.toBeNull();
    });
  });
});

describe('matchesEventFilters', () => {
  it('accepte tous les événements quand aucun filtre n’est actif', () => {
    expect(matchesEventFilters(sample, EMPTY_FILTERS)).toBe(true);
  });

  it('filtre par sévérité sans tenir compte de la casse', () => {
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, severity: 'critical' })).toBe(true);
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, severity: 'High' })).toBe(false);
  });

  it('filtre par segment via SEGMENT_MAP', () => {
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, segment: 'Segment-Live' })).toBe(true);
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, segment: 'Segment-A' })).toBe(false);
  });

  it('filtre par type, protocole et IP source', () => {
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, type: 'port_scan' })).toBe(true);
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, protocol: 'tcp' })).toBe(true);
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, sourceIp: '192.168.1' })).toBe(true);
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, sourceIp: '10.0.0' })).toBe(false);
  });

  it('filtre par recherche textuelle sur plusieurs champs', () => {
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, q: 'port_scan' })).toBe(true);
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, q: '10.0.0.5' })).toBe(true);
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, q: 'introuvable' })).toBe(false);
  });

  it('applique plusieurs filtres simultanément (ET logique)', () => {
    const filters = { ...EMPTY_FILTERS, severity: 'Critical', protocol: 'TCP', segment: 'Segment-Live' };
    expect(matchesEventFilters(sample, filters)).toBe(true);
    expect(matchesEventFilters(sample, { ...filters, protocol: 'UDP' })).toBe(false);
  });

  it('filtre par heure locale exacte, sans confondre jour, minutes ou secondes', () => {
    const hour = new Date(sample.timestamp).getHours();
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, hour: String(hour) })).toBe(true);
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, hour: '99' })).toBe(false);
    expect(matchesEventFilters(sample, { ...EMPTY_FILTERS, hour: 'abc' })).toBe(false);
  });

  it('gère un événement sans horodatage ni champs optionnels', () => {
    const minimal = { severity: 'Info' };
    expect(matchesEventFilters(minimal, EMPTY_FILTERS)).toBe(true);
    expect(matchesEventFilters(minimal, { ...EMPTY_FILTERS, hour: '14' })).toBe(false);
  });
});

describe('formatMlScore', () => {
  it('formate un score numérique avec la précision demandée', () => {
    expect(formatMlScore(0.8731)).toBe('0.87');
    expect(formatMlScore(0.8731, 3)).toBe('0.873');
  });

  it('accepte un score reçu sous forme de chaîne', () => {
    expect(formatMlScore('0.8731', 3)).toBe('0.873');
  });

  it('affiche un tiret pour les valeurs absentes ou invalides', () => {
    expect(formatMlScore(null)).toBe('–');
    expect(formatMlScore(undefined)).toBe('–');
    expect(formatMlScore('')).toBe('–');
    expect(formatMlScore('abc')).toBe('–');
  });
});
