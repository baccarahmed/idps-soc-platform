import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './index.css';
import { mark, measure } from './performance';
import { initMonitoring, SentryErrorBoundary } from './sentry';

// Enregistrement des composants Chart.js (requis par Chart.js v3+ et
// react-chartjs-2 v5). Sans cela, "category" n'est pas une echelle enregistree.
import { registerables } from 'chart.js';
import { Chart } from 'chart.js';
Chart.register(...registerables);

// --------------------------------------------------------------------------- Mesure de performance au demarrage (FCP / LCP)
// Les resultats sont visibles dans la console ([Perf]) et dans
// Chrome DevTools > Performance > User Timing.
mark('app:bootstrap-start');

if (typeof PerformanceObserver !== 'undefined') {
  try {
    // First Contentful Paint : premier contenu affiche a l'ecran
    const paintObserver = new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) {
        if (entry.name === 'first-contentful-paint') {
          console.log('[Perf] FCP: ' + entry.startTime.toFixed(2) + ' ms');
          paintObserver.disconnect();
        }
      }
    });
    paintObserver.observe({ type: 'paint', buffered: true });

    // Largest Contentful Paint : plus grand element affiche (cible < 2500 ms)
    const lcpObserver = new PerformanceObserver((list) => {
      const entries = list.getEntries();
      const last = entries[entries.length - 1];
      if (last) {
        console.log('[Perf] LCP: ' + last.startTime.toFixed(2) + ' ms');
      }
    });
    lcpObserver.observe({ type: 'largest-contentful-paint', buffered: true });
  } catch {
    // PerformanceObserver non supporte : ignorer silencieusement
  }
}

// Monitoring Sentry-compatible : gestionnaires globaux + Error Boundary.
initMonitoring();

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <SentryErrorBoundary>
      <App />
    </SentryErrorBoundary>
  </React.StrictMode>,
);

mark('app:bootstrap-end');
measure('app:bootstrap', 'app:bootstrap-start', 'app:bootstrap-end');
