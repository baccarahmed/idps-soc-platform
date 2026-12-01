/**
 * Couche d'appel API vers le backend FastAPI SOC.
 *
 * SECURITE (P0-3) : l'authentification repose sur un cookie HttpOnly
 * (soc_api_key) defini par le backend via POST /auth/login. Le cookie est
 * inaccessible au JavaScript (HttpOnly, SameSite=lax) et envoye
 * automatiquement par le navigateur avec credentials: 'include'.
 *
 * Le header X-API-Key reste supporte cote backend pour la retro-compatibilite
 * (curl, agents, tests), mais le frontend ne l'utilise plus.
 *
 * Aucune cle n'est stockee dans localStorage.
 *
 * SECURITE (H2) : protection CSRF en double-submit cookie. Un cookie
 * csrf_token (non HttpOnly, Secure/SameSite=lax) est defini par le backend a
 * l'authentification. Pour toute requete mutante (POST/PUT/DELETE/PATCH), le
 * frontend lit ce cookie et l'envoie dans l'en-tete X-CSRF-Token.
 */

const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:8001';

// Clé API SOC pour l'authentification par header X-API-Key (BNF03).
// Le backend l'accepte en alternative du cookie HttpOnly soc_api_key.
// Aucune valeur par defaut : si VITE_API_KEY n'est pas definie, l'authentification
// repose uniquement sur le cookie HttpOnly defini par POST /auth/login.
const API_KEY = import.meta.env.VITE_API_KEY || '';

// --------------------------------------------------------------------------- Mode d'isolation (Simulation vs Temps Réel)
// currentMode contrôle quel agent_id est injecté automatiquement dans les
// appels API pour isoler les données affichées entre les deux modes :
//   * 'realtime' : agent-live-1 (capture réseau réelle sur eth0)
//   * 'simulation' : aucun filtre automatique (SimulationPanel gère lui-même
//                   l'agrégation des agents Docker agent-1/2/3)
let currentMode = 'realtime';

export function setModeFilter(mode) {
  currentMode = mode;
}

export function getModeFilter() {
  return currentMode;
}

// --------------------------------------------------------------------------- Rôle utilisateur (RBAC)
// Le rôle n'est plus une preuve d'identité côté client : le backend le déduit
// de la clé authentifiée (SOC_ROLE_KEYS / SOC_DEFAULT_ROLE). La valeur locale
// sert uniquement à l'affichage et n'est plus envoyée dans les requêtes
// (suppression de l'en-tête X-User-Role, auparavant contrôlable par le client).
let currentRole = 'analyst';

export function setUserRole(role) {
  currentRole = role || 'analyst';
}

export function getUserRole() {
  return currentRole;
}

// --------------------------------------------------------------------------- Cache de requêtes (déduplication + TTL)
// Évite les appels HTTP redondants pour une même URL dans une fenêtre courte.
// Utile quand plusieurs composants montent simultanément ou lors de polling.
const requestCache = new Map();
const CACHE_TTL_MS = 10 * 1000; // 10 secondes

function getCacheKey(path, opts = {}) {
  return `${opts.method || 'GET'}:${path}`;
}

function cacheGet(key) {
  const entry = requestCache.get(key);
  if (!entry) return null;
  if (Date.now() - entry.timestamp > CACHE_TTL_MS) {
    requestCache.delete(key);
    return null;
  }
  return entry.promise;
}

/**
 * Invalide le cache des lectures après une mutation réussie.
 * @param {string} [prefix] - Préfixe de clé (ex. 'GET:/events') ; tout le cache si omis.
 */
export function invalidateApiCache(prefix) {
  if (!prefix) {
    requestCache.clear();
    return;
  }
  for (const key of requestCache.keys()) {
    if (key.startsWith(prefix)) requestCache.delete(key);
  }
}

function cacheSet(key, promise) {
  requestCache.set(key, { promise, timestamp: Date.now() });
  // En cas d'echec, retirer immediatement l'entree pour permettre une nouvelle tentative.
  promise.catch(() => {
    if (requestCache.get(key)?.promise === promise) {
      requestCache.delete(key);
    }
  });
  promise.finally(() => {
    setTimeout(() => {
      if (requestCache.get(key)?.promise === promise) {
        requestCache.delete(key);
      }
    }, CACHE_TTL_MS);
  });
}

// Agents par mode
const MODE_AGENT_IDS = {
  realtime: 'agent-live-1',
  simulation: null,
};

/**
 * Injecte automatiquement le paramètre agent_id dans l'URL selon le mode
 * courant, sauf si l'URL contient déjà un paramètre agent_id explicite.
 *
 * Les endpoints d'agrégation globale (`/stats/*`) ne sont pas filtrés
 * automatiquement car ce sont des indicateurs SOC transversaux : filtrer sur
 * un seul agent masquerait les données des autres capteurs et donnerait
 * l'impression que la page "Indicateurs SOC" est vide.
 */
function injectAgentId(path) {
  const agentId = MODE_AGENT_IDS[currentMode];
  if (!agentId) return path; // pas de filtre automatique en mode simulation

  const isStatsEndpoint = path.includes('/stats/');
  if (isStatsEndpoint) return path;

  // Utiliser URLSearchParams pour éviter les doubles '?' quand le chemin
  // contient déjà des paramètres de requête (ex: /events?limit=100).
  const qIndex = path.indexOf('?');
  const pathname = qIndex >= 0 ? path.slice(0, qIndex) : path;
  const search = qIndex >= 0 ? path.slice(qIndex + 1) : '';
  const params = new URLSearchParams(search);
  if (!params.has('agent_id')) {
    params.append('agent_id', agentId);
  }
  const qs = params.toString();
  return qs ? `${pathname}?${qs}` : pathname;
}

/**
 * Lit un cookie par son nom depuis document.cookie.
 * @returns {string|null} la valeur du cookie ou null.
 */
function getCookie(name) {
  if (typeof document === 'undefined') return null;
  const escaped = name.replace(/([.$?*|{}()[\]\\/])/g, '\\$1');
  const match = document.cookie.match(new RegExp('(?:^|; )' + escaped + '=([^;]*)'));
  return match ? decodeURIComponent(match[1]) : null;
}

/**
 * Appel API générique avec authentification X-API-Key.
 * Le backend accepte X-API-Key en alternative du cookie HttpOnly soc_api_key.
 * @param {Function} onUnauthorized - Callback appelé en cas de 401/403.
 */
export async function apiFetch(path, opts = {}, onUnauthorized) {
  const method = (opts && opts.method) || 'GET';
  // Aucun en-tête de rôle : le backend dérive le rôle de la clé/cookie.
  const headers = {
    'Accept': 'application/json',
    ...opts.headers,
  };

  // Header X-API-Key uniquement si une clé est configurée (variable d'env VITE_API_KEY).
  // Sinon, l'authentification repose sur le cookie HttpOnly soc_api_key defini par
  // le backend lors de POST /auth/login.
  if (API_KEY) {
    headers['X-API-Key'] = API_KEY;
  }

  // H2 : pour toute requete mutante, envoyer le token CSRF lu depuis le
  // cookie csrf_token (double-submit cookie). Le cookie est defini par le
  // backend lors de POST /auth/login et est non-HttpOnly pour etre lisible ici.
  const isMutating = ['POST', 'PUT', 'DELETE', 'PATCH'].includes(method);
  if (isMutating) {
    const csrfToken = getCookie('csrf_token');
    if (csrfToken) {
      headers['X-CSRF-Token'] = csrfToken;
    }
  }
  const isReadOnly = method === 'GET';
  const resolvedPath = injectAgentId(path);

  // Pipeline complet : fetch + verification HTTP + parsing JSON.
  // C'est le resultat PARSE qui est mis en cache (pas l'objet Response,
  // dont le body ne peut etre lu qu'une seule fois).
  const doFetch = async () => {
    let res;
    try {
      res = await fetch(`${API_BASE}${resolvedPath}`, {
        ...opts,
        credentials: 'include',
        headers,
      });
    } catch (err) {
      // Erreur réseau (DNS, refus de connexion, CORS, etc.) : pas de réponse HTTP.
      throw new Error(`Erreur réseau : impossible de joindre ${API_BASE}${path}. Vérifiez que l'API SOC tourne sur le bon port.`);
    }

    if (res.status === 401 || res.status === 403) {
      // Le cookie HttpOnly est géré par le navigateur (inaccessible en JS) ;
      // aucune clé locale à supprimer. Le cookie invalide est remplacé au
      // prochain appel POST /auth/login.
      // Événement global pour notifier l'application (redirection vers le login).
      if (typeof window !== 'undefined') {
        window.dispatchEvent(new CustomEvent('soc:unauthorized'));
      }
      if (typeof onUnauthorized === 'function') {
        onUnauthorized();
      }
      throw new Error("Non autorisé (401/403) : veuillez vous connecter via l'écran de login avec votre clé API.");
    }
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      throw new Error(`Erreur HTTP ${res.status} : ${txt || res.statusText}`);
    }

    const ct = res.headers.get('content-type') || '';
    if (ct.includes('application/json')) return res.json();
    return res.text();
  };

  if (isReadOnly) {
    const key = getCacheKey(resolvedPath, opts);
    const cached = cacheGet(key);
    if (cached) return cached;
    const promise = doFetch();
    cacheSet(key, promise);
    return promise;
  }
  return doFetch();
}

/**
 * Endpoints utilisés par le dashboard.
 */
export const endpoints = {
  health: '/health/detailed',
  statsOverview: '/stats/overview',
  statsTimeline: (hours = 24) => `/stats/timeline?hours=${hours}`,
  statsSensors: '/stats/sensors',
  statsSegments: '/stats/segments',
  statsAlertsBySeverity: '/stats/alerts-by-severity',
  // Nouveaux endpoints d'agregation trafic (Phase 1 backend)
  statsProtocols: '/stats/protocols',
  statsTopDestPorts: (limit = 20) => `/stats/top-dest-ports?limit=${limit}`,
  statsTopSourceIpsEvents: (limit = 20) => `/stats/top-source-ips-events?limit=${limit}`,
  statsAlertsByAttackType: '/stats/alerts-by-attack-type',
  statsTopAttackers: (limit = 20) => `/stats/top-attackers?limit=${limit}`,
  statsEnrichments: '/stats/enrichments',
  // --- Vues HIDS / SOC unifié (Option B, TP2) ---
  statsHidsOverview: (hours = 24) => `/stats/hids/overview?hours=${hours}`,
  statsSocUnified: (hours = 24) => `/stats/soc/unified?hours=${hours}`,
  statsAttacksOverTime: (hours = 24) => `/stats/attacks-over-time?hours=${hours}`,
  statsTopDestIps: (limit = 20) => `/stats/top-dest-ips?limit=${limit}`,
  alerts: (limit = 10) => `/alerts?limit=${limit}`,
  events: (limit = 100) => `/events?limit=${limit}`,
  eventsBySegment: (agentId, limit = 100) => `/events?limit=${limit}&agent_id=${encodeURIComponent(agentId)}`,
  rules: '/rules',
  ruleToggle: (id) => `/rules/${id}`,
  ruleUpdate: (id) => `/rules/${id}`,
  blockPending: '/block/pending',
  blockApprove: (id) => `/block/${id}/approve`,
  blockReject: (id) => `/block/${id}/reject`,
  blockIP: () => '/block',
  alertFeedback: (id) => `/alerts/${id}/feedback`,
  // Nouveaux endpoints P1 — Indicateurs SOC critiques
  statsMttd: (hours = 24) => `/stats/mttd?hours=${hours}`,
  statsMttr: (hours = 24) => `/stats/mttr?hours=${hours}`,
  statsFalsePositiveRate: (hours = 24) => `/stats/false-positive-rate?hours=${hours}`,
  statsMitreCoverage: () => '/stats/mitre-coverage',
  statsCriticalAssetsAttacks: (limit = 10) => `/stats/critical-assets-attacks?limit=${limit}`,
  // Nouveaux endpoints P2 — Topologie réseau et contexte
  statsNetworkFlows: (hours = 24, limit = 50) => `/stats/network-flows?hours=${hours}&limit=${limit}`,
  statsTrafficDirection: (hours = 24) => `/stats/traffic-direction?hours=${hours}`,
  statsLateralMovement: (hours = 24, limit = 20) => `/stats/lateral-movement?hours=${hours}&limit=${limit}`,
  statsRiskScore: (hours = 24, limit = 20) => `/stats/risk-score?hours=${hours}&limit=${limit}`,
  // --- Indicateur de menace explicable (v1) ---
  threatIndicator: (hours = 24, agentId = null) =>
    `/threat/indicator?hours=${hours}${agentId ? `&agent_id=${encodeURIComponent(agentId)}` : ''}`,
  threatVectors: (hours = 24, agentId = null, limit = 10) =>
    `/threat/vectors?hours=${hours}&limit=${limit}${agentId ? `&agent_id=${encodeURIComponent(agentId)}` : ''}`,
  threatCatalog: '/threat/catalog',
  // --- Mode dashboard (Simulation vs Temps Réel) ---
  mode: '/mode',
  modeSwitch: '/mode/switch',
  // --- Entraînement IA (ML) ---
  mlTrain: '/ml/train',
  mlUpload: '/ml/upload-dataset',
  mlStatus: '/ml/status',
  // --- Génération trafic simulé ---
  simulationGenerate: '/simulation/generate',
};
