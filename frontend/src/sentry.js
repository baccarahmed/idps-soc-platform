/**
 * Monitoring frontend — client Sentry-compatible SANS dépendance SDK.
 *
 * Conforme à la règle du design system : aucune nouvelle dépendance npm.
 * Les événements sont envoyés directement à l'endpoint `/api/<project>/store/`
 * de Sentry via fetch, dès que VITE_SENTRY_DSN est défini.
 *
 * Fonctionnalités :
 *   - captureException / captureMessage / addBreadcrumb / setTag
 *   - gestionnaires globaux `error` et `unhandledrejection`
 *   - file d'attente avec flush différé (non bloquant pour l'analyste)
 *   - Error Boundary React (UI ne crash pas sur erreur de rendu)
 */

import React from 'react';

const DSN = String(import.meta.env.VITE_SENTRY_DSN || '').trim();
const MODE = import.meta.env.MODE || 'development';
const RELEASE = import.meta.env.VITE_SENTRY_RELEASE || 'local-dev';

/** Destination Sentry dérivée du DSN (format https://clé@host/project). */
const CONFIG = (() => {
  if (!DSN) return null;
  try {
    const url = new URL(DSN);
    const publicKey = url.username;
    const projectId = url.pathname.replace(/^\/+|\/+$/g, '');
    if (!publicKey || !projectId) return null;
    return {
      endpoint: `${url.protocol}//${url.host}/api/${projectId}/store/`,
      auth: `Sentry sentry_version=7, sentry_client=soc-frontend/1.0, sentry_key=${publicKey}`,
    };
  } catch {
    return null;
  }
})();

const ENABLED = Boolean(CONFIG);
const MAX_BREADCRUMBS = 30;
const MAX_QUEUE = 50;

let breadcrumbs = [];
let queue = [];
let flushTimer = null;
let installed = false;
let tags = { app: 'idps-soc', view: 'unknown' };

function makeId() {
  const bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Conversion d'une stack trace JS en frames Sentry (format minimal). */
function parseStack(stack) {
  if (!stack || typeof stack !== 'string') return [];
  return stack
    .split('\n')
    .slice(1)
    .map((line) => {
      const match = line.match(/at\s+(.+?)\s+\((.+):(\d+):(\d+)\)\s*$/) || line.match(/at\s+(.+):(\d+):(\d+)\s*$/);
      if (!match) return null;
      if (match.length === 5) {
        return { function: match[1], filename: match[2], lineno: Number(match[3]), colno: Number(match[4]) };
      }
      return { filename: match[1], lineno: Number(match[2]), colno: Number(match[3]) };
    })
    .filter(Boolean);
}

function buildEvent(errorOrMessage, context = {}) {
  const isError = errorOrMessage instanceof Error;
  const level = context.level || 'error';
  const event = {
    event_id: makeId(),
    timestamp: new Date().toISOString(),
    level,
    platform: 'javascript',
    logger: 'frontend.soc',
    release: RELEASE,
    environment: MODE,
    tags: { ...tags, ...(context.tags || {}) },
    extra: {
      ...(context.extra || {}),
      breadcrumbs: { values: breadcrumbs.slice() },
    },
    request: { url: typeof window !== 'undefined' ? window.location.href : '' },
  };
  if (isError) {
    event.exception = {
      values: [{
        type: errorOrMessage.name || 'Error',
        value: errorOrMessage.message || String(errorOrMessage),
        stacktrace: { frames: parseStack(errorOrMessage.stack) },
      }],
    };
  } else {
    event.message = String(errorOrMessage);
  }
  return event;
}

async function send(event) {
  if (!CONFIG) return;
  try {
    await fetch(CONFIG.endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Sentry-Auth': CONFIG.auth,
      },
      body: JSON.stringify(event),
      keepalive: true,
    });
  } catch {
    // Le monitoring ne doit jamais perturber le triage SOC : échec silencieux.
  }
}

function scheduleFlush() {
  if (flushTimer !== null) return;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    const pending = queue.splice(0, queue.length);
    pending.forEach((event) => { void send(event); });
  }, 500);
}

const monitoring = {
  /** Capture une exception (Error ou toute valeur rejetée). */
  captureException(error, context) {
    if (!ENABLED) return;
    queue.push(buildEvent(error, context));
    if (queue.length > MAX_QUEUE) queue.shift();
    scheduleFlush();
  },

  /** Capture un message avec niveau (info | warning | error). */
  captureMessage(message, level = 'info', context = {}) {
    if (!ENABLED) return;
    queue.push(buildEvent(message, { ...context, level }));
    if (queue.length > MAX_QUEUE) queue.shift();
    scheduleFlush();
  },

  /** Ajoute un fil d'Ariane (ring buffer) au prochain événement. */
  addBreadcrumb(crumb) {
    breadcrumbs.push({ timestamp: new Date().toISOString(), ...crumb });
    if (breadcrumbs.length > MAX_BREADCRUMBS) breadcrumbs.shift();
  },

  /** Ajoute/remplace un tag global envoyé avec tous les événements. */
  setTag(key, value) {
    tags = { ...tags, [key]: value };
  },
};

/** Alias historique pour compatibilité avec la configuration précédente. */
const Sentry = monitoring;

/**
 * Installe les gestionnaires globaux une seule fois.
 * À appeler depuis main.jsx avant le rendu React.
 */
export function initMonitoring() {
  if (installed) return monitoring;
  installed = true;

  if (typeof window !== 'undefined') {
    window.addEventListener('error', (event) => {
      monitoring.addBreadcrumb({ category: 'error', message: String(event.message || 'erreur globale'), level: 'error' });
      monitoring.captureException(event.error || event.message, {
        tags: { category: 'global' },
        extra: { filename: event.filename, lineno: event.lineno, colno: event.colno },
      });
    });

    window.addEventListener('unhandledrejection', (event) => {
      monitoring.captureException(event.reason, {
        tags: { category: 'promise' },
        extra: { type: 'unhandledrejection' },
      });
    });

    window.addEventListener('beforeunload', () => {
      const pending = queue.splice(0, queue.length);
      pending.forEach((event) => { void send(event); });
    });

    // Vue courante : mise à jour automatique des tags à chaque changement de titre.
    monitoring.setTag('current_view', document.querySelector('h1')?.textContent?.trim() || 'unknown');
  }

  if (ENABLED) {
    monitoring.captureMessage('Monitoring frontend initialisé', 'info', { tags: { category: 'lifecycle' } });
  }
  return monitoring;
}

/**
 * Error Boundary React : remplace l'arbre en erreur par un message French
 * au lieu d'un écran blanc, et remonte l'erreur au monitoring.
 */
export class SentryErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  componentDidCatch(error, info) {
    monitoring.captureException(error, {
      tags: { category: 'react', severity: 'critical' },
      extra: { componentStack: info?.componentStack || '' },
    });
  }

  render() {
    if (this.state.hasError) {
      if (this.props.fallback) return this.props.fallback;
      return React.createElement(
        'div',
        { className: 'error-boundary', role: 'alert' },
        React.createElement('h2', null, 'Une erreur est survenue'),
        React.createElement('p', null, "L'affichage de cette vue a été interrompu. Les autres vues restent disponibles."),
        React.createElement(
          'button',
          { type: 'button', onClick: () => this.setState({ hasError: false }) },
          'Réessayer',
        ),
      );
    }
    return this.props.children;
  }
}

export { monitoring, Sentry };
export default monitoring;
