/**
 * Point d'entrée explicite du monitoring (alias historique).
 * L'initialisation réelle est faite dans main.jsx via initMonitoring().
 */
import { initMonitoring } from './sentry';

export function initSentry() {
  return initMonitoring();
}

export { SentryErrorBoundary, monitoring, Sentry } from './sentry';
