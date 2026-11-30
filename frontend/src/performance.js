/**
 * Module de mesure de performance — User Timing API
 * Permet de mesurer FCP, LCP et temps de rendu des composants clés.
 * Les marques sont visibles dans Chrome DevTools > Performance > User Timing.
 */

/**
 * Marque un point dans le temps avec un nom donne.
 * @param {string} name - Nom de la marque (ex: 'Traffic:render-start')
 */
export function mark(name) {
  if (typeof performance !== 'undefined' && performance.mark) {
    performance.mark(name);
  }
}

/**
 * Mesure le temps ecoule entre deux marques et enregistre le resultat.
 * @param {string} name - Nom de la mesure (ex: 'Traffic:full-render')
 * @param {string} startMark - Nom de la marque de debut
 * @param {string} endMark - Nom de la marque de fin
 */
export function measure(name, startMark, endMark) {
  if (typeof performance !== 'undefined' && performance.measure) {
    try {
      performance.measure(name, startMark, endMark);
      const entry = performance.getEntriesByName(name, 'measure').pop();
      if (entry) {
        console.log('[Perf] ' + name + ': ' + entry.duration.toFixed(2) + ' ms');
      }
    } catch (e) {
      // Marque de debut introuvable, ignorer silencieusement
    }
  }
}

import { useEffect, useRef } from 'react';

/**
 * Hook pour mesurer le temps de rendu reel d'un composant (render -> commit).
 * Le temps est capture pendant la phase de rendu puis mesure dans useEffect
 * (apres le commit DOM). On ne mesure PAS l'intervalle entre deux rendus
 * (qui inclurait l'attente du polling et donnerait des faux positifs).
 * Usage : usePerformanceLog('NomComposant')
 * @param {string} componentName - Nom du composant a mesurer
 */
export function usePerformanceLog(componentName) {
  const renderStartRef = useRef(0);
  // Phase de rendu : horodatage a chaque rendu du composant
  renderStartRef.current = performance.now();

  useEffect(function () {
    // Phase de commit : le DOM est a jour, on mesure la duree render -> commit
    const duration = performance.now() - renderStartRef.current;
    if (duration >= 0) {
      console.log('[Perf] ' + componentName + ':render: ' + duration.toFixed(2) + ' ms');
    }
  });
}
