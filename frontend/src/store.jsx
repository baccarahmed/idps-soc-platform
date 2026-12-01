/**
 * Store global léger (React Context) — filtres partagés entre les vues SOC.
 *
 * Objectif (critère C-01) : un filtre appliqué dans Events doit être reflété
 * dans Traffic, sans dépendance externe (Zustand/Redux non autorisés par
 * la règle "pas de nouvelle dépendance" du design system).
 */

import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';

export const EMPTY_FILTERS = Object.freeze({
  q: '',
  hour: '',
  segment: '',
  type: '',
  severity: '',
  sourceIp: '',
  destIp: '',
  protocol: '',
  ruleId: '',
  // Période d'analyse partagée par les vues HIDS et SOC unifié (TP2).
  period: '24',
});

/**
 * Périodes proposées par le sélecteur global. La valeur est le nombre
 * d'heures sous forme de chaîne (compatible avec un <select> contrôlé).
 */
export const PERIOD_OPTIONS = Object.freeze([
  { value: '24', label: '24 h' },
  { value: '72', label: '72 h' },
  { value: '168', label: '7 j' },
  { value: '720', label: '30 j' },
]);

const ALLOWED_PERIOD_HOURS = new Set(PERIOD_OPTIONS.map((option) => Number(option.value)));

/**
 * Convertit la période du store en heures exploitables par l'API.
 * Toute valeur absente ou hors catalogue retombe sur 24 h : l'interface ne
 * peut donc jamais envoyer une fenêtre arbitraire au backend.
 */
export function periodToHours(period) {
  const hours = Number(period);
  return ALLOWED_PERIOD_HOURS.has(hours) ? hours : 24;
}

const SOCFiltersContext = createContext(null);

export function SOCFiltersProvider({ children }) {
  const [filters, setFiltersState] = useState(EMPTY_FILTERS);

  /** Fusion partielle : setFilters({ severity: 'Critical' }). */
  const setFilters = useCallback((next) => {
    setFiltersState((prev) => (typeof next === 'function' ? { ...prev, ...next(prev) } : { ...prev, ...next }));
  }, []);

  const resetFilters = useCallback(() => setFiltersState(EMPTY_FILTERS), []);

  const value = useMemo(
    () => ({ filters, setFilters, resetFilters }),
    [filters, setFilters, resetFilters],
  );

  return <SOCFiltersContext.Provider value={value}>{children}</SOCFiltersContext.Provider>;
}

export function useSOCFilters() {
  const ctx = useContext(SOCFiltersContext);
  if (!ctx) {
    throw new Error('useSOCFilters doit être utilisé à l’intérieur de SOCFiltersProvider');
  }
  return ctx;
}
