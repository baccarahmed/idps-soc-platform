/**
 * Hooks partagés de chargement des agrégats SOC.
 *
 * `useAggregate` était dupliqué dans SOCIndicators et NetworkTopology ; il est
 * centralisé ici pour garantir les mêmes états loading/empty/error partout.
 * `useThreatData` charge les deux endpoints read-only de l'indicateur de
 * menace avec les filtres partagés (fenêtre + agent) et un polling 30 s.
 */

import { useCallback, useEffect, useState } from 'react';
import { apiFetch, endpoints } from './api';

export function useAggregate(endpoint) {
  const [state, setState] = useState({ data: null, loading: true, error: null });

  useEffect(() => {
    let mounted = true;
    setState({ data: null, loading: true, error: null });
    apiFetch(endpoint)
      .then((data) => {
        if (mounted) setState({ data, loading: false, error: null });
      })
      .catch((err) => {
        if (mounted) setState({ data: null, loading: false, error: err.message });
      });
    return () => {
      mounted = false;
    };
  }, [endpoint]);

  return state;
}

/** Ajoute explicitement l'agent aux endpoints /stats/* (non injectés par apiFetch). */
export function withAgentId(path, agentId) {
  if (!agentId) return path;
  const url = new URL(path, 'http://localhost');
  url.searchParams.set('agent_id', agentId);
  return url.pathname + url.search;
}

const INITIAL_THREAT_STATE = {
  indicator: null,
  vectors: [],
  loading: true,
  error: null,
  partialError: null,
  empty: false,
  lastUpdated: null,
};

/**
 * Charge `/threat/indicator` et `/threat/vectors`.
 *
 * Une réussite partielle n'est pas confondue avec un échec total : les données
 * disponibles restent affichées et l'autre endpoint est signalé séparément.
 */
export function useThreatData({
  hours = 24,
  agentId = null,
  limit = 10,
  enabled = true,
  withVectors = true,
} = {}) {
  const [state, setState] = useState(INITIAL_THREAT_STATE);
  const [refreshNonce, setRefreshNonce] = useState(0);
  const reload = useCallback(() => setRefreshNonce((value) => value + 1), []);

  useEffect(() => {
    if (!enabled) {
      setState({ ...INITIAL_THREAT_STATE, loading: false, empty: true });
      return undefined;
    }

    let mounted = true;
    const load = async () => {
      setState((previous) => ({
        ...previous,
        loading: !previous.lastUpdated,
        error: null,
        partialError: null,
      }));
      const [indicatorResult, vectorsResult] = await Promise.allSettled([
        apiFetch(endpoints.threatIndicator(hours, agentId)),
        withVectors
          ? apiFetch(endpoints.threatVectors(hours, agentId, limit))
          : Promise.resolve({ vectors: [] }),
      ]);
      if (!mounted) return;

      const failures = [];
      let indicator = null;
      if (indicatorResult.status === 'fulfilled') {
        indicator = indicatorResult.value || null;
      } else {
        failures.push(`Indicateur : ${indicatorResult.reason?.message || 'erreur inconnue'}`);
      }

      let vectors = [];
      if (vectorsResult.status === 'fulfilled') {
        vectors = Array.isArray(vectorsResult.value?.vectors) ? vectorsResult.value.vectors : [];
      } else {
        failures.push(`Vecteurs : ${vectorsResult.reason?.message || 'erreur inconnue'}`);
      }

      setState({
        indicator,
        vectors,
        loading: false,
        error: failures.length === 2 ? failures.join(' · ') : null,
        partialError: failures.length === 1 ? failures[0] : null,
        empty: failures.length < 2 && !indicator && vectors.length === 0,
        lastUpdated: failures.length < 2 ? new Date() : null,
      });
    };

    load();
    const pollId = window.setInterval(() => {
      if (!document.hidden) load();
    }, 30000);
    const onVisibilityChange = () => {
      if (!document.hidden) load();
    };
    document.addEventListener('visibilitychange', onVisibilityChange);

    return () => {
      mounted = false;
      window.clearInterval(pollId);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [hours, agentId, limit, enabled, withVectors, refreshNonce]);

  return { ...state, reload };
}
