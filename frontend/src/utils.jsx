/**
 * Utilitaires partagés — IDPS / SOC Frontend
 * Centralise les composants et fonctions dupliqués dans plusieurs fichiers.
 * Conformité AGENTS.md : pas de duplication de code.
 */

import React, { useEffect, useState } from 'react';

/* ---------------------------------------------------------------- Constantes partagées */

export const SEVERITY_COLORS = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#f59e0b',
  Low: '#3b82f6',
  Info: '#38bdf8',
};

export const SEGMENT_MAP = {
  'agent-1': 'Segment-A',
  'agent-2': 'Segment-B',
  'agent-3': 'Segment-C',
  'idps-agent': 'Segment-Replay',
  'agent-live-1': 'Segment-Live',
  'agent-realtime-1': 'Segment-Live',
};

/* ---------------------------------------------------------------- Utilitaires */

export function hexToRgb(hex) {
  const result = /^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(hex);
  return result
    ? `${parseInt(result[1], 16)}, ${parseInt(result[2], 16)}, ${parseInt(result[3], 16)}`
    : '59, 130, 246';
}

/** Retourne l'ID d'agent correspondant à un libellé de segment, ou null. */
export function agentIdFromSegment(segment) {
  if (!segment) return null;
  return Object.entries(SEGMENT_MAP).find(([, name]) => name === segment)?.[0] || null;
}

/**
 * Formate un score ML pour les tableaux.
 * Accepte un nombre ou une chaîne (selon les sources de l'API) et affiche
 * « – » pour les valeurs absentes ou invalides, au lieu de faire planter
 * `.toFixed()` sur une chaîne.
 */
export function formatMlScore(value, digits = 2) {
  if (value === null || value === undefined || value === '') return '–';
  const number = Number(value);
  return Number.isFinite(number) ? number.toFixed(digits) : '–';
}

/**
 * Filtre partagé d'événements — utilisé à la fois par Events (tableau)
 * et Traffic (KPI + graphiques) pour garantir une cohérence stricte C-01.
 */
export function matchesEventFilters(e, filters = {}) {
  const text = `${e.agent_id || ''} ${e.event_type || ''} ${e.source_ip || ''} ${e.dest_ip || ''} ${e.rule_id || ''}`.toLowerCase();
  // L'heure est affichée en heure locale (toLocaleString). On compare donc
  // l'heure locale de l'horodatage, et non une sous-chaîne de la date qui
  // pourrait correspondre au jour, aux minutes ou aux secondes.
  const hourOk = !filters.hour
    || Boolean(e.timestamp && new Date(e.timestamp).getHours() === Number(filters.hour));
  const typeOk = !filters.type || e.event_type === filters.type;
  const sevOk = !filters.severity || (e.severity || '').toLowerCase() === filters.severity.toLowerCase();
  const segOk = !filters.segment || (SEGMENT_MAP[e.agent_id] || 'Segment-Inconnu') === filters.segment;
  const sourceIpOk = !filters.sourceIp || (e.source_ip || '').toLowerCase().includes(filters.sourceIp.toLowerCase());
  const destIpOk = !filters.destIp || (e.dest_ip || '').toLowerCase().includes(filters.destIp.toLowerCase());
  const protocolOk = !filters.protocol || (e.protocol || '').toLowerCase().includes(filters.protocol.toLowerCase());
  const ruleOk = !filters.ruleId || (e.rule_id || '').toLowerCase().includes(filters.ruleId.toLowerCase());
  return (!filters.q || text.includes(filters.q.toLowerCase()))
    && hourOk && typeOk && sevOk && segOk && sourceIpOk && destIpOk && protocolOk && ruleOk;
}

/** Debounce partagé : évite les requêtes sur chaque frappe clavier. */
export function useDebounce(value, delay = 300) {
  const [debouncedValue, setDebouncedValue] = useState(value);
  useEffect(() => {
    const handler = setTimeout(() => setDebouncedValue(value), delay);
    return () => clearTimeout(handler);
  }, [value, delay]);
  return debouncedValue;
}

/**
 * Télécharge un objet JSON dans le navigateur (export de livrable TP).
 * @param {unknown} data - Données sérialisables.
 * @param {string} filename - Nom du fichier téléchargé.
 */
export function exportToJSON(data, filename) {
  const blob = new Blob([JSON.stringify(data, null, 2)], {
    type: 'application/json;charset=utf-8;',
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.setAttribute('href', url);
  link.setAttribute('download', filename);
  link.style.visibility = 'hidden';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function exportToCSV(data, filename) {
  if (!data || !data.length) return;
  const headers = Object.keys(data[0]);
  const rows = data.map((row) =>
    headers
      .map((h) => {
        const cell = row[h];
        const s = String(cell == null ? '' : cell);
        return s.includes(',"') || s.includes('\n') || s.includes('"')
          ? '"' + s.replace(/"/g, '""') + '"'
          : s;
      })
      .join(',')
  );
  const csv = [headers.join(','), ...rows].join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.setAttribute('href', url);
  link.setAttribute('download', filename);
  link.style.visibility = 'hidden';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
}

/* ---------------------------------------------------------------- Composant FreshnessBadge */

export const FreshnessBadge = ({ lastUpdated }) => {
  if (!lastUpdated) return null;
  const now = new Date();
  const seconds = Math.floor((now - new Date(lastUpdated)) / 1000);
  const label =
    seconds < 60
      ? 'à l\'instant'
      : seconds < 3600
        ? `il y a ${Math.floor(seconds / 60)} min`
        : `il y a ${Math.floor(seconds / 3600)} h`;
  return (
    <span className="freshness-badge">
      <span className="freshness-dot" aria-hidden="true" />
      <span className="freshness-label">Données {label}</span>
    </span>
  );
};
