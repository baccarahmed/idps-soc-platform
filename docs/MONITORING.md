# Monitoring — Plateforme SOC IDPS

Ce document décrit le dispositif de monitoring frontend mis en place lors de la
Phase 2 du plan de correction.

## 1. Erreurs frontend — client Sentry-compatible (sans dépendance)

**Fichier :** `frontend/src/sentry.js`

Conformément à la règle du design system (aucune nouvelle dépendance npm sans
accord), le client implémenté envoie directement les événements à l'endpoint
`/api/<project_id>/store/` de Sentry via `fetch`.

### Activation

Créer `frontend/.env.local` :

```env
VITE_SENTRY_DSN=https://<cle_publique>@<organisation>.ingest.sentry.io/<project_id>
VITE_SENTRY_RELEASE=v2.0.0
```

- Sans `VITE_SENTRY_DSN` : le monitoring est **inactif** (aucun appel réseau,
  aucun impact sur le temps de triage).
- Avec un DSN : les erreurs React, les `unhandledrejection` et les exceptions
  globales sont capturées et envoyées par lots (flush après 500 ms).

### Fonctionnalités

| Fonction | Rôle |
|----------|------|
| `captureException(err, ctx)` | Envoie une exception avec stack trace convertie en frames Sentry |
| `captureMessage(msg, level)` | Envoie un message avec niveau `info`/`warning`/`error` |
| `addBreadcrumb(crumb)` | Ring buffer de 30 entrées joint au prochain événement |
| `setTag(key, value)` | Tag global (vue courante, environnement, release) |
| `initMonitoring()` | Installe les gestionnaires globaux une seule fois |
| `SentryErrorBoundary` | Remplace un arbre React en erreur par un message French avec bouton « Réessayer » |

`initMonitoring()` est appelé dans `frontend/src/main.jsx` avant le rendu, et
`SentryErrorBoundary` enveloppe `<App />`.

### Évolution possible (nécessite accord pour nouvelle dépendance)

Le SDK officiel `@sentry/react` peut être ajouté ultérieurement pour la gestion
des sessions, des replays et des source maps. Le fichier est isolé : une seule
modification de `sentry.js` suffit, aucun composant n'a à changer.

## 2. Performance — Lighthouse CI

**Fichier :** `frontend/.lighthouserc.json`

### Seuils configurés

| Métrique | Seuil |
|----------|-------|
| Performance | ≥ 0.85 |
| Accessibilité | ≥ 0.90 |
| Bonnes pratiques | ≥ 0.90 |
| First Contentful Paint | ≤ 2000 ms |
| Largest Contentful Paint | ≤ 2500 ms |
| Cumulative Layout Shift | ≤ 0.1 |

### Exécution

L'outil `@lhci/cli` n'est **pas installé** (règle no-new-dependency). Pour lancer
l'audit en local ou en CI, installer d'abord l'outil avec l'accord du responsable
technique :

```bash
cd frontend
npm install --save-dev @lhci/cli
npx lhci autorun --config=.lighthouserc.json
```

Le rapport est téléversé dans le stockage public temporaire de Lighthouse CI.

## 3. Vérification continue recommandée

| Commande | Objectif | Fréquence |
|----------|----------|-----------|
| `npm run lint` | 0 erreur / 0 warning | À chaque commit |
| `npm run test` | 10 tests de filtrage/cohérence | À chaque commit |
| `npm run build` | Build production | À chaque release |
| `npx lhci autorun` | Seuils performance/accessibilité | À chaque PR |
| `curl /health` + endpoints critiques | Disponibilité API | Monitoring infra |

## 4. État des indicateurs SOC

Les valeurs affichées dans `Traffic.jsx` proviennent de deux sources distinctes
et sont explicitement signalées à l'analyste :

- **KPI** : agrégation SQL backend (`/stats/overview`) → total réel, non tronqué.
- **Graphiques** : échantillon des 500 derniers événements, avec note de
  transparence affichée sous les KPI (`sampling-note`) indiquant le pourcentage
  de couverture.
