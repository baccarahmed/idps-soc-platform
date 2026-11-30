import { describe, expect, it } from 'vitest';
import {
  factorBars,
  formatPercent,
  formatRate,
  formatScore,
  formatTrend,
  levelStyle,
  sortVectors,
  vectorEventType,
} from './threatPresentation';

describe('présentation de l’indicateur de menace', () => {
  it('affiche le score, le niveau et la tendance en texte explicite', () => {
    expect(formatScore(51.6)).toBe('51,6 / 100');
    expect(formatScore(null)).toBe('– / 100');
    expect(formatTrend(3.5)).toBe('+3,5 pts');
    expect(formatTrend(-2)).toBe('−2,0 pts');
    expect(formatTrend(0)).toBe('Stable');
    expect(formatTrend(null)).toBe('Stable');
    expect(formatPercent(0.85)).toBe('85 %');
    expect(formatRate(20)).toBe('20,0 %');
    expect(levelStyle('eleve', 'Élevé')).toMatchObject({ tone: 'high', label: 'Élevé' });
    expect(levelStyle('inconnu').label).toBe('Faible');
  });

  it('trie les facteurs par contribution et rend les signaux absents lisibles', () => {
    const bars = factorBars([
      { key: 'severity', label: 'Sévérité', contribution: 9.0, available: true },
      { key: 'ml', label: 'IA', contribution: 7.5, available: false },
      { key: 'trend', label: 'Tendance', contribution: -3.2, available: true },
    ]);
    expect(bars.map((bar) => bar.key)).toEqual(['severity', 'ml', 'trend']);
    expect(bars[0].contributionLabel).toBe('+9,0');
    expect(bars[2].contributionLabel).toBe('−3,2');
    expect(bars[2].width).toBeGreaterThan(0);
  });

  it('trie les vecteurs par volume puis tendance', () => {
    const vectors = [
      { id: 'port_scan', alert_count: 2, trend: 2 },
      { id: 'udp_flood', alert_count: 5, trend: 0 },
      { id: 'syn_flood', alert_count: 5, trend: 4 },
    ];
    expect(sortVectors(vectors).map((vector) => vector.id)).toEqual([
      'syn_flood',
      'udp_flood',
      'port_scan',
    ]);
  });

  it('utilise la casse observée pour le drill-down vers les événements', () => {
    expect(vectorEventType({
      id: 'dns_tunneling',
      raw_types: ['DNS Tunneling', 'dns_tunneling'],
    })).toBe('DNS Tunneling');
    expect(vectorEventType({ id: 'port_scan', raw_types: [] })).toBe('port_scan');
  });
});
