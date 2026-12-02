# Rapport d'Architecture et d'Analyse Système — Plateforme SOC IDPS (idps_project_v2)

**Document académique — Version 1.0**  
**Date :** 01 décembre 2026  
**Langue :** français  
**Domaine :** Cybersécurité — Security Operations Center (SOC) — Détection d'intrusion (IDPS)

---

## 1. Résumé exécutif

Le présent rapport constitue une analyse académique et technique complète de la plateforme **IDPS SOC v2**, une application web orientée analyste de sécurité destinée au triage, à l'investigation et à la corrélation d'événements de sécurité réseau et hôte. Le système repose sur une architecture **frontend React 18 + Vite** communiquant avec un **backend FastAPI** via plus de 40 endpoints REST agrégés.

L'analyse couvre l'architecture logicielle, l'architecture UI/UX (design system cyberpunk OLED), l'architecture API et les échanges de données, le modèle de sécurité, ainsi qu'une évaluation critique des forces et faiblesses du système. Des recommandations concrètes et une roadmap d'amélioration sont proposées en conclusion.

---

## 2. Introduction et contexte

### 2.1 Présentation du produit

La plateforme IDPS SOC v2 est une **Security Operations Center (SOC)** destinée aux analystes de cybersécurité. Ses priorités déclarées, consignées dans le document de conception (`AGENTS.md`), sont :

- **Vitesse de triage** : accès rapide aux indicateurs critiques et aux alertes.
- **Densité d'information** : affichage simultané de nombreux indicateurs sans surcharge visuelle.
- **Confiance (trust)** : fraîcheur des données, états explicites, gestion des erreurs.
- **Zéro bruit visuel** : interface épurée, animations limitées, pas d'emoji, couleur sobre.

L'interface est exclusivement en **français**.

### 2.2 Stack technique

| Couche | Technologie | Version / rôle |
|--------|-------------|----------------|
| Frontend | React 18 + Vite | Interface utilisateur monolithique (SPA) |
| Graphiques | Chart.js via `react-chartjs-2` | Donut, Bar, Line pour indicateurs SOC |
| Icônes | `lucide-react` | Icônes vectorielles cohérentes |
| Gestion d'état | React Context (`store.jsx`, `Sidebar.jsx`) | Filtres partagés, état de navigation |
| Appels API | `fetch` natif (`api.js`) | Couche d'abstraction avec cache TTL |
| Styling | CSS custom properties (`index.css`) | Design system à base de tokens |
| Monitoring | Sentry-compatible (`sentry.js`) | Gestion globale d'erreurs + Error Boundary |
| Performance | `performance.js` | Mesure FCP/LCP et temps de rendu par composant |
| Backend (cible) | FastAPI | Port 8001, >40 endpoints REST agrégés |

### 2.3 Périmètre d'analyse

Les fichiers suivants ont été audités en intégralité :

```
frontend/src/
├── App.jsx                    # Orchestrateur, routage, vues, mode réel/simulation
├── api.js                     # Couche API, authentification, CSRF, cache, 40+ endpoints
├── main.jsx                   # Point d'entrée, enregistrement Chart.js, monitoring Sentry
├── store.jsx                  # Store global des filtres SOC (Critère C-01)
├── index.css                  # Design system (tokens CSS, thème cyberpunk OLED)
├── utils.jsx                  # Utilitaires partagés (SEVERITY_COLORS, SEGMENT_MAP, filtres)
├── hooks.js                   # Hooks personnalisés (useAggregate, useThreatData, withAgentId)
├── threatPresentation.js      # Présentation des indicateurs de menace (scores, facteurs)
├── performance.js             # Mesure de performance (FCP, LCP, usePerformanceLog)
├── sentry.js / sentryInit.js  # Monitoring d'erreurs et Error Boundary
└── components/
    ├── Layout.jsx             # Coquille principale, topbar, santé API
    ├── Sidebar.jsx            # Navigation latérale glassmorphism, menu, cookies
    ├── Traffic.jsx            # Vue principale : KPI, graphiques, alertes, blocage IP
    ├── Sensors.jsx            # Santé des capteurs IDPS par segment
    ├── Events.jsx             # Tableau d'événements normalisés avec filtres et pagination
    ├── Rules.jsx              # Éditeur de règles IDPS (YAML), activation/désactivation
    ├── UnifiedSOC.jsx         # Corrélation NIDS + HIDS (TP2)
    ├── NetworkTopology.jsx    # Topologie réseau, Est-Ouest/Nord-Sud, mouvement latéral, risque
    ├── ThreatIntelligence.jsx # Indicateur de menace explicable (score, facteurs, vecteurs)
    ├── Hids.jsx               # Détections hôte (auth, sudoers, webshells, FIM, Apache)
    ├── Login.jsx              # Écran d'authentification (mode authentifié)
    ├── ModeToggle.jsx         # Bascule temps réel / simulation
    ├── CommandPalette.jsx     # Palette de commandes (Ctrl+K)
    ├── PeriodSelect.jsx       # Sélecteur de période partagé
    ├── SimulationPanel.jsx    # Génération de trafic synthétique et entraînement ML
    ├── SOCIndicators.jsx      # Indicateurs SOC critiques (MTTD, MTTR, FP rate, MITRE)
    └── ThreatIntelligence.jsx # (déjà listé)
```

---

## 3. Architecture logicielle

### 3.1 Vue d'ensemble (diagramme Mermaid)

```mermaid
graph TB
    subgraph Client [Navigateur utilisateur]
        direction TB
        Browser[Navigateur web]
        React[React 18 + Vite SPA]
        Store[Store global des filtres SOC]
        API_Layer[Couche API - api.js]
        Cache[Cache de requêtes TTL 10s]
    end

    subgraph Réseau [Réseau]
        HTTPS[HTTPS / HTTP]
    end

    subgraph Serveur [Backend FastAPI - port 8001]
        direction TB
        Auth[Authentification - cookie HttpOnly]
        API[Endpoints REST agrégés]
        DB[(PostgreSQL)]
        Redis[(Redis)]
    end

    Browser --> React
    React --> Store
    React --> API_Layer
    API_Layer --> Cache
    API_Layer --> HTTPS
    HTTPS --> API
    API --> Auth
    API --> DB
    API --> Redis

    style Client fill:#080a0f,stroke:#00ff41,stroke-width:2px
    style Serveur fill:#0a0e27,stroke:#8b5cf6,stroke-width:2px
```

### 3.2 Architecture des composants (hiérarchie React)

```
App (orchestrateur)
├── SidebarProvider (contexte état barre latérale)
│   └── Layout (coquille principale)
│       ├── Sidebar (navigation, menu, profil, recherche)
│       ├── Topbar (statut santé API, mode toggle, actions)
│       │   ├── ModeToggle (réel ↔ simulation)
│       │   └── StatusDot (santé système)
│       └── SOCFiltersProvider (filtres partagés C-01)
│           └── ViewComponent (selon la route active)
│               ├── Traffic (KPI, graphiques, alertes, blocage)
│               ├── Sensors (santé des capteurs)
│               ├── Events (tableau, filtres, pagination)
│               ├── Rules (éditeur YAML des règles IDPS)
│               ├── UnifiedSOC (corrélation NIDS/HIDS)
│               ├── NetworkTopology (flux, Est-Ouest, risque)
│               ├── ThreatIntelligence (score de menace, vecteurs)
│               ├── Hids (détections hôte)
│               ├── SOCIndicators (MTTD, MTTR, MITRE)
│               └── SimulationPanel (trafic synthétique, ML)
└── CommandPalette (recherche globale Ctrl+K)
```

### 3.3 Flux de données (diagramme de séquence)

```mermaid
sequenceDiagram
    participant U as Utilisateur (analyste)
    participant C as Composant React (ex: Traffic)
    participant S as Store SOCFilters
    participant A as Couche API (api.js)
    participant B as Backend FastAPI
    participant DB as PostgreSQL / Redis

    U->>C: Action (filtre, navigation, blocage IP)
    C->>S: Mise à jour des filtres partagés
    C->>A: Requête GET/POST (endpoint + agent_id)
    A->>A: Vérification cache TTL (10s)
    alt Hit cache
        A-->>C: Données cachées
    else Miss cache
        A->>B: Requête HTTP (credentials: include, cookie HttpOnly)
        B->>DB: Requête SQL agrégée
        DB-->>B: Résultat
        B-->>A: JSON agrégé
        A->>A: Mise en cache + parsing JSON
        A-->>C: Données
    end
    C-->>U: Rendu UI (KPI, graphique, table, alerte)
```

### 3.4 Cycle de vie d'une requête dans la couche API

1. **Résolution du chemin** : `injectAgentId(path)` ajoute automatiquement `agent_id` selon le mode (`realtime` → `agent-live-1`, `simulation` → aucun filtre automatique). Les endpoints `/stats/*` ne sont pas filtrés.
2. **Authentification** : header `X-API-Key` si `VITE_API_KEY` est défini ; sinon, le cookie HttpOnly `soc_api_key` est envoyé automatiquement par le navigateur (`credentials: 'include'`).
3. **Protection CSRF** : pour les requêtes mutantes (POST/PUT/DELETE/PATCH), le token `csrf_token` est lu depuis le cookie et envoyé dans l'en-tête `X-CSRF-Token`.
4. **Cache** : les requêtes GET sont dédupliquées via une `Map` avec TTL de 10 secondes. Les échecs invalident l'entrée pour permettre un nouveau essai.
5. **Gestion d'erreur** : 401/403 dispatchent un événement global `soc:unauthorized` ; les erreurs réseau lèvent une exception explicite.

### 3.5 Modes d'exploitation

Le système supporte deux modes mutuellement exclusifs, pilotés par `ModeToggle` et persistés via l'endpoint `/mode/switch` :

| Mode | Agent ID | Source de données | Usage |
|------|----------|-------------------|-------|
| **Temps réel** | `agent-live-1` | Capture réseau live sur `eth0` | Production, triage réel |
| **Simulation** | Aucun (null) | Données synthétiques agents Docker `agent-1/2/3` | Entraînement ML, tests |

En mode simulation, la vue `Traffic` est remplacée par `SimulationPanel`. L'indicateur de menace est indisponible (nécessite des alertes réellement persistées).

---

## 4. Architecture UI/UX et Design System

### 4.1 Charte graphique (tokens CSS)

Le design system est défini dans `frontend/src/index.css` sous la forme de **CSS custom properties** à la racine (`:root`). Il s'inspire de Linear, Datadog, Vercel et CrowdStrike Falcon, avec une esthétique **cyberpunk OLED** (fond proche du noir, accents néon).

#### Tokens de couleur

| Catégorie | Token | Valeur | Usage |
|-----------|-------|--------|-------|
| Fond principal | `--bg` | `#080a0f` | Fond de page (OLED) |
| Surface | `--bg-surface` | `#0a0e27` | Surfaces secondaires |
| Carte | `--bg-card` | `#0c130e` | Cartes, tableaux |
| Bordure | `--border` | `#1f1f1f` | Bordures subtiles 1px |
| Bordure focus | `--border-focus` | `#00ff41` | Focus, hover actif |
| Texte principal | `--text` | `#e0e0e0` | Texte lisible |
| Texte atténué | `--text-muted` | `#94a3b8` | Texte secondaire |
| Texte dim | `--text-dim` | `#64748b` | Métadonnées, labels |
| Accent néon | `--accent` | `#00ff41` | Actions principales, OK |
| Simulation | `--simulation` | `#8b5cf6` | Mode simulation (distinct) |

#### Sévérités (cohérence everywhere)

| Sévérité | Code hex | Token CSS |
|----------|----------|-----------|
| Critical | `#ef4444` | `--sev-critical` / `--critical` |
| High | `#f97316` | `--sev-high` |
| Medium | `#f59e0b` | `--sev-medium` / `--warn` |
| Low | `#3b82f6` | `--sev-low` |
| Info | `#38bdf8` | `--sev-info` / `--info` |

#### Espacement et typographie

- **Espacement** : base 4px / 8px (`--space-1: 4px` à `--space-8: 32px`). Aucun nombre magique.
- **Typographie UI** : `system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`.
- **Typographie mono** : `JetBrains Mono, ui-monospace` (logs, IPs, hashes, timestamps).
- **Chasses** : headings `-0.02em` (tight), body `0` (normal).
- **Rayons** : `--radius: 10px`, `--radius-sm: 6px`, `--radius-lg: 16px`, `--radius-pill: 999px`.

### 4.2 Composants d'interface

| Composant | Rôle | États gérés |
|-----------|------|-------------|
| `StatCard` | KPI numérique avec icône et tendance | Valeur, label, fraîcheur |
| `GraphCard` | Conteneur de graphique Chart.js | Disponible / indisponible / vide |
| `AlertFeed` | Flux d'alertes en direct | Chargement, erreur, vide, alerte critique |
| `DataTable` | Tableau de données dense | Tri, hover, ligne vide |
| `FilterBar` / `FilterGrid` | Filtres de recherche | Débounce 300ms, réinitialisation |
| `ModeIsolationBanner` | Bandeau d'information mode réel/simulation | Visuel distinct par mode |
| `FreshnessBadge` | Indicateur de fraîcheur des données | "à l'instant", "il y a X min/h" |
| `CommandPalette` | Recherche globale (Ctrl+K) | Ouverte/fermée, sélection clavier |
| `Sidebar` | Navigation latérale glassmorphism | Réduite/étendue, tiroir mobile |

### 4.3 Gestion des états (quality bar)

Conformément à la règle de qualité, **chaque composant gère trois états** :

- **Loading** : squelettes CSS (`skeleton-pulse`), texte "Chargement…".
- **Empty** : état vide avec icône et message explicite (ex: "Aucune alerte récente", "Aucun capteur détecté").
- **Error** : bannière d'erreur (`error-banner`) avec icône `AlertCircle` et message lisible.

### 4.4 Accessibilité et performances

- **Accessibilité** : `aria-label`, `aria-current`, `aria-live="polite"` sur les zones de statut, focus rings visibles (`focus-visible`), navigation clavier (Ctrl+K pour palette, Ctrl+B pour sidebar, Échap pour fermer).
- **Performances** : mesure FCP/LCP au bootstrap, `usePerformanceLog` par composant, animation `duration: 0` sur Chart.js au chargement, respect de `prefers-reduced-motion`.
- **Responsive** : breakpoint 767px (tiroir mobile), 1024px (adaptation grilles).

### 4.5 Thèmes

Le système est **dark-first** par défaut. Un mode clair est optionnel (non implémenté activement dans le code audité, mais prévu par le design system). Le basculement entre thèmes n'est pas présent dans l'interface actuelle ; seul le basculement **mode réel / mode simulation** est proposé via `ModeToggle`.

---

## 5. Architecture API et échanges de données

### 5.1 Couche d'abstraction (`api.js`)

Le fichier `api.js` centralise tous les appels vers le backend FastAPI. Il expose :

- `apiFetch(path, opts, onUnauthorized)` : fonction générique avec authentification, CSRF, cache, gestion d'erreurs.
- `endpoints` : objet contenant plus de 40 endpoints organisés par domaine.

### 5.2 Domaines d'endpoints

| Domaine | Endpoints représentatifs | Description |
|---------|-------------------------|-------------|
| Santé système | `/health/detailed`, `/health/worker` | Statut PostgreSQL, Redis, ingestion |
| Statistiques globales | `/stats/overview`, `/stats/timeline`, `/stats/sensors` | KPI, chronologie, capteurs |
| Alertes et sévérité | `/stats/alerts-by-severity`, `/stats/alerts-by-attack-type` | Répartition des alertes |
| Topologie réseau | `/stats/network-flows`, `/stats/traffic-direction`, `/stats/lateral-movement`, `/stats/risk-score` | Flux, Est-Ouest/Nord-Sud, risque |
| Threat Intelligence | `/stats/enrichments`, `/stats/attacks-over-time`, `/stats/critical-assets-attacks` | Verdicts TI, actifs critiques |
| SOC unifié (TP2) | `/stats/soc/unified`, `/stats/hids/overview` | Corrélation NIDS+HIDS, détections hôte |
| Indicateurs SOC critiques | `/stats/mttd`, `/stats/mttr`, `/stats/false-positive-rate`, `/stats/mitre-coverage` | MTTD, MTTR, faux positifs, couverture MITRE |
| Gestion des règles | `/rules`, `/rules/{id}` | Récupération, toggle, mise à jour YAML |
| Blocage IP | `/block`, `/block/pending`, `/block/{id}/approve\|reject` | Blocage manuel d'IP |
| Mode d'exploitation | `/mode`, `/mode/switch` | Basculement temps réel / simulation |
| Entraînement ML | `/ml/train`, `/ml/upload-dataset`, `/ml/status` | Entraînement des modèles IA |
| Simulation | `/simulation/generate` | Génération de trafic synthétique |
| Authentification | `/auth/login` | Connexion, cookie HttpOnly |

### 5.3 Stratégie de cache

- **TTL** : 10 secondes pour toutes les requêtes GET.
- **Déduplication** : plusieurs composants montants simultanément partagent la même promesse en cache.
- **Invalidation** : `invalidateApiCache(prefix)` vide le cache total ou par préfixe (appelée après mutation : blocage IP, mise à jour de règle).
- **Limite** : le cache stocke le résultat *parsé* (JSON), pas l'objet `Response`.

### 5.4 Contrat de données

Les réponses API sont attendues sous forme de **JSON agrégé** côté backend. Le frontend ne fait quasiment aucun calcul d'agrégation ; il consomme des tableaux et objets déjà prêts (ex: `overview.total_events`, `alertsBySeverity[]`, `topAttackers[]`).

---

## 6. Modèle de données et domaines fonctionnels

### 6.1 Domaine « Trafique et alertes » (Traffic)

- **KPI** : `total_events`, `total_alerts`, `total_incidents`, `total_blocked`, `unique_attackers`, `unique_dest_ports`, `malicious_observables`.
- **Graphiques** : alertes par sévérité (donut), événements par protocole (donut), verdicts TI (donut), top types d'attaque (bar), top IP sources (bar horizontal), top ports destination (bar horizontal), alertes par heure (line).
- **Flux temps réel** : polling toutes les 30 secondes, pause quand l'onglet est masqué (`visibilitychange`), reprise à la réactivation.

### 6.2 Domaine « Événements normalisés » (Events)

- **Champs** : horodatage, segment, agent, type d'événement, IP source/port, IP destination/port, protocole, sévérité, règle, score ML, action (bloquer).
- **Filtres** : recherche texte, heure, segment, type, protocole, sévérité, IP source, IP destination, règle.
- **Pagination** : côté serveur, `PAGE_SIZE = 50`, détection `hasMore` via `PAGE_SIZE + 1`.

### 6.3 Domaine « Règles IDPS » (Rules)

- **Format** : déclarations YAML (`id`, `name`, `type`, `severity`, `enabled`, `window_seconds`, `threshold`, `group_by`, `mitre`, `playbook`).
- **Actions** : activer/désactiver une règle, activer/désactiver tout, éditer et enregistrer (confirmation demandée).
- **Parsing** : parsing manuel ligne par ligne (pas de bibliothèque YAML externe).

### 6.4 Domaine « Capteurs » (Sensors)

- **Champs** : `id`, `segment`, `events`, `lastSeen`.
- **États déduits** : En ligne (≤5 min), Inactif (≤30 min), Hors ligne (>30 min), Aucune activité.
- **File d'ingestion** : `lag` et `pending_messages` depuis `/health/worker`.

### 6.5 Domaine « SOC Unifié » (UnifiedSOC / HIDS)

- **NIDS** : événements réseau, par type.
- **HIDS** : authentification SSH, création de comptes, modifications sudoers, webshells, altérations FIM (intégrité fichier), erreurs Apache.
- **Hybride** : alertes de corrélation NIDS → HIDS (`hybrid_nids_hids`), IPs sources impliquées.

### 6.6 Domaine « Threat Intelligence » (ThreatIntelligence)

- **Indicateur de menace** : score 0-100, niveau (critique/élevé/moyen/faible), tendance, confiance, formule versionnée.
- **Facteurs** : décomposition explicable du score (contribution par facteur).
- **Vecteurs d'attaque** : top 10 vecteurs avec tactique, techniques (MITRE), taux de faux positifs, tendance.
- **Contexte** : événements sur 24h, verdicts TI, actifs critiques ciblés.

---

## 7. Architecture de sécurité

### 7.1 Authentification

- **Cookie HttpOnly** : `soc_api_key` défini par le backend via `POST /auth/login`. Inaccessible au JavaScript, envoyé automatiquement avec `credentials: 'include'`.
- **Alternative** : header `X-API-Key` (variable d'environnement `VITE_API_KEY`) pour la rétro-compatibilité (curl, agents, tests).
- **Aucun stockage** : aucune clé dans `localStorage` ni `sessionStorage`.

### 7.2 Autorisation (RBAC)

- Le rôle utilisateur est déduit côté **backend** depuis la clé authentifiée (`SOC_ROLE_KEYS`, `SOC_DEFAULT_ROLE`).
- La valeur locale (`currentRole = 'analyst'`) sert uniquement à l'affichage et **n'est jamais envoyée** dans les requêtes (suppression de l'en-tête `X-User-Role` côté client).

### 7.3 Protection CSRF

- **Double-submit cookie** : cookie `csrf_token` (non HttpOnly, Secure/SameSite=Lax) défini à l'authentification.
- Pour toute requête mutante, le frontend lit ce cookie et l'envoie dans `X-CSRF-Token`.

### 7.4 Mode développement (`AUTH_DISABLED`)

- Commentaire dans `App.jsx` : mode développement isolé, aucun cookie de session vérifié côté navigateur, accès direct au tableau de bord sans écran de login.
- Le rôle est déterminé côté serveur ; aucune valeur côté client ne peut l'influencer.

### 7.5 Analyse critique de la sécurité

**Points forts :**
- Cookie HttpOnly pour la clé de session (protection contre le vol via XSS).
- Protection CSRF double-submit sur les mutations.
- Séparation claire entre authentification (backend) et affichage (frontend).
- Aucun secret côté client.

**Points d'attention :**
- En mode `AUTH_DISABLED`, l'authentification est contournée ; ce mode ne doit jamais être activé en production.
- Le parsing manuel YAML dans `Rules.jsx` (pas de bibliothèque sécurisée) peut présenter un risque si des entrées non fiables sont injectées.
- L'endpoint de blocage IP utilise `window.confirm()` (peu robuste pour une action critique en production).

---

## 8. Analyse critique : forces et faiblesses

### 8.1 Forces (conformité au design system)

| Critère | Évaluation | Preuve |
|---------|-----------|--------|
| Design system cohérent | Excellent | Tous les composants utilisent les tokens CSS de `index.css` ; aucune couleur codée en dur dans les composants (sauf exceptions mineures dans `Traffic.jsx` et `NetworkTopology.jsx`). |
| États loading/empty/error | Excellent | Présents dans `Traffic`, `Events`, `Sensors`, `Rules`, `ThreatIntelligence`, `UnifiedSOC`, `Hids`. |
| Sévérités cohérentes | Excellent | `--sev-critical`, `--sev-high`, etc. utilisés partout via `SEVERITY_COLORS` et les classes `.sev-chip`. |
| Accessibilité de base | Bonne | `aria-label`, `aria-current`, focus rings, navigation clavier. |
| Performance mesurée | Bonne | `usePerformanceLog` par composant, FCP/LCP au bootstrap, animation Chart.js à 0. |
| Cache intelligent | Bonne | Déduplication + TTL 10s, invalidation après mutation. |
| Deux modes d'exploitation | Bonne | Séparation claire réel/simulation avec bannières d'isolation. |

### 8.2 Faiblesses et risques

| Domaine | Faiblesse | Impact | Priorité |
|---------|-----------|--------|----------|
| **Parsing YAML** | Parsing manuel ligne par ligne dans `Rules.jsx` | Risque d'injection, pas de validation de schéma | P0 |
| **Couleurs codées en dur** | Quelques valeurs hex en dur dans `Traffic.jsx` (`#00ff41`, `#ef4444`, etc.) et `NetworkTopology.jsx` | Incohérence possible avec le design system, difficulté de rebranding | P1 |
| **Thème clair** | Non implémenté (dark-first uniquement) | Pas d'option d'accessibilité pour utilisateurs malvoyants | P1 |
| **Tests** | Fichiers `.test.js` et `.test.jsx` présents mais couverture inconnue | Régressions possibles sur les composants critiques | P1 |
| **Documentation API** | Aucun fichier OpenAPI/Swagger côté frontend | Difficulté d'intégration pour nouveaux développeurs | P1 |
| **Gestion d'erreur globale** | `SentryErrorBoundary` présent mais pas de retry automatique | Expérience dégradée en cas d'erreur réseau passagère | P2 |
| **Internationalisation** | Interface en dur en français (pas de i18n) | Impossible de multilinguer sans refactor | P2 |
| **State management** | Aucun Zustand/Redux (par choix de conception) | Le Context API peut poser des problèmes de performance à très grande échelle | P2 |

### 8.3 Conformité aux règles AGENTS.md

| Règle | Statut | Commentaire |
|-------|--------|-------------|
| Dark-first UI, pas de #000 pur | ✅ | `--bg: #080a0f` |
| Tokens CSS dans index.css | ✅ | Tous les tokens définis |
| Chart.js via react-chartjs-2, animation 0 | ✅ | `animation: { duration: 0 }` partout |
| lucide-react pour icônes | ✅ | Partout |
| Animations ≤300ms, ease-out, prefers-reduced-motion | ✅ | Respecté dans index.css |
| Pas de nouvelle dépendance sans demander | ✅ | Stack respectée |
| Chaque composant : loading, empty, error | ✅ | Respecté pour tous les composants audités |
| Contraste AA, clavier, focus rings | ⚠️ | Présent de base, non audité formellement |
| Espacement 4/8px | ✅ | `--space-1` à `--space-8` |
| Headings tight tracking -0.02em | ✅ | `--tracking-tight` |
| Français uniquement | ✅ | Toute l'interface est en français |
| Overview.jsx à retirer | ⚠️ | Fichier présent dans l'arborescence mais non importé dans App.jsx (à confirmer suppression physique) |

---

## 9. Recommandations et roadmap

### 9.1 Recommandations immédiates (P0 — Critique)

1. **Remplacer le parsing YAML manuel** dans `Rules.jsx` par une bibliothèque sécurisée (ex: `js-yaml`) avec validation de schéma JSON Schema.
2. **Audit de sécurité du mode `AUTH_DISABLED`** : s'assurer qu'il est désactivé en production via variable d'environnement et tests CI.
3. **Couvrir les composants critiques par des tests unitaires** : `Traffic`, `Events`, `Rules`, `api.js`.

### 9.2 Recommandations court terme (P1 — 1 à 3 mois)

4. **Centraliser toutes les couleurs** : remplacer les valeurs hex codées en dur dans `Traffic.jsx` et `NetworkTopology.jsx` par les tokens CSS ou les constantes `SEVERITY_COLORS` / `VERDICT_COLORS`.
5. **Implémenter un thème clair (light mode)** : ajouter une classe `.light` ou un attribut `data-theme` sur `:root` avec des tokens surchargés, et un basculeur dans la topbar.
6. **Ajouter une spécification OpenAPI** pour les endpoints backend, générée automatiquement depuis FastAPI, et partagée avec le frontend.
7. **Ajouter une barre de progression / skeletons plus riches** lors du chargement initial des graphiques Chart.js.

### 9.3 Recommandations moyen terme (P2 — 3 à 6 mois)

8. **Migrer vers un state manager plus robuste** si l'application dépasse 15-20 vues concurrentes (garder React Context pour les filtres simples, envisager Zustand pour l'état global complexe).
9. **Implémenter un retry automatique** avec backoff exponentiel dans `apiFetch` pour les erreurs réseau passagères.
10. **Internationalisation (i18n)** : préparer les chaînes de caractères pour une éventuelle version anglaise.

### 9.4 Roadmap synthétique

```
Mois 1   : Sécurité (YAML, AUTH_DISABLED), Tests unitaires P0
Mois 2   : Tokens couleurs 100%, OpenAPI, Thème clair P1
Mois 3   : Retry API, Squelettes enrichis, Accessibilité formelle P1/P2
Mois 4-6 : i18n, State manager évolutif, Monitoring avancé P2
```

---

## 10. Conclusion

La plateforme **IDPS SOC v2** présente une architecture frontend moderne, cohérente et bien documentée, conformément aux exigences du design system SOC. La séparation nette entre la couche d'abstraction API (`api.js`), le store global de filtres (`store.jsx`), et les composants métiers spécialisés (`Traffic`, `Events`, `Rules`, `ThreatIntelligence`, etc.) démontre une bonne modularité.

Les points forts résident dans la cohérence du design system (tokens CSS, sévérités, espacement), la gestion rigoureuse des états (loading/empty/error), et la stratégie de cache TTL qui limite les appels redondants vers le backend.

Les principaux axes d'amélioration concernent la **sécurité** (parsing YAML, mode développement), la **cohérence visuelle** (élimination des couleurs en dur, thème clair), et la **qualité logicielle** (couverture de tests, spécification API).

Avec les recommandations de la section 9, le système pourra évoluer vers une plateforme SOC de niveau production, tout en conservant son identité visuelle cyberpunk OLED et sa orientation analyste.

---

**Fin du rapport.**  
*Rapport généré le 01 décembre 2026 — Analyse basée sur l'audit complet du codebase frontend `frontend/src/` et du document de conception `AGENTS.md`.*
