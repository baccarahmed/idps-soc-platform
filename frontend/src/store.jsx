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
});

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
