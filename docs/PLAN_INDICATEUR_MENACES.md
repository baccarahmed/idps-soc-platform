# Plan — Indicateur de menace intelligent et vecteurs d'attaque

Statut : **phases 0, 1, 2, 3 et 4 terminées le 27/11/2026.**
Publié le 27 novembre 2026. Périmètre : frontend React 18 + Vite, backend FastAPI/PostgreSQL-TimescaleDB, sans nouvelle dépendance.

---

## 1. Objectif et périmètre

Deux livrables complémentaires :

1. **Indicateur de menace intelligent** : un score synthétique **explicable** (0–100), un niveau (`Faible`, `Modéré`, `Élevé`, `Critique`), une tendance et la liste des signaux qui ont contribué au score. Il agrège des signaux **déjà présents** dans la plateforme ; il n'introduit pas de nouveau modèle opaque.
2. **Vecteurs d'attaque** : un classement des axes d'attaque (technique MITRE, type d'événement, protocole, direction, mouvement latéral, actifs critiques), avec drill-down vers les événements et alertes correspondants.

Choix assumé : **pas de « boîte noire » IA supplémentaire**. Le score est déterministe, versionné (`v1`) et auditable — condition nécessaire à la confiance d'un analyste SOC. Le score ML existant (`ml_score`) reste l'un des signaux, pas une fin en soi.

---

## 2. État des lieux (analyse du code et des données live)

### 2.1 Ce qui existe déjà

| Domaine | Existant | Fichiers / endpoints |
|---|---|---|
| Schéma événement | `event_type`, `severity`, `rule_id`, `mitre_technique`, `ml_score`, IPs, ports, protocol, `agent_id` | `soc_platform/normalizer/schema.py:17-59` |
| Schéma alerte | `attack_type`, `severity`, `rule_id`, `mitre_technique`, `phase`, `decision`, `blocked`, `ml_score`, `false_positive` (en base) | `soc_platform/db/models.py:158-197`, migration `0006` |
| Corrélation | 8 règles YAML (frequency + sequence), 6 techniques MITRE de production | `soc_platform/config/rules/*.yaml`, `soc_platform/correlation/engine.py` |
| Threat intelligence | `TiClient.check_ip` (VirusTotal, AbuseIPDB, GreyNoise, OTX, MISP), verdicts persistés | `soc_platform/enrichment/ti.py`, `enrichment/manager.py` |
| ML | `MLEnsemble`, score 0–1, seuil 0,75, explications SHAP | `agent/ml_ensemble.py`, `agent/detection.py` |
| Stats API | 58 endpoints dont `/stats/risk-score`, `/stats/mitre-coverage`, `/stats/lateral-movement`, `/stats/enrichments`, `/stats/alerts-by-attack-type`, `/stats/attacks-over-time`, `/stats/network-flows` | `soc_platform/api/server.py:1123-1449` |
| Frontend | 6 vues métier dont `Traffic`, `SOCIndicators`, `NetworkTopology`, filtres partagés `Events ↔ Traffic`, Chart.js enregistré globalement | `frontend/src/App.jsx`, `components/`, `store.jsx`, `main.jsx:8-12` |

### 2.2 Lacunes bloquantes pour un indicateur fiable

| Lacune | Preuve | Impact |
|---|---|---|
| Aucun indicateur synthétique ni vue par vecteur | Aucun endpoint `/threat/*` dans l'OpenAPI (58 chemins) | Il faut créer la couche d'agrégation |
| MITRE quasi inexploitable | `TECHNIQUE_PHASE` ne mappe que `T1110` (`engine.py:62-65`) ; 6 050 alertes sur 6 140 ont `phase = UNKNOWN` | Une vue « par phase » serait vide et trompeuse |
| Couverture MITRE plafonnée | 5 techniques détectées sur 20 de référence = 25 % (`store.py:1027-1041`) | À afficher comme **lacune de couverture**, pas comme 25 % de sécurité |
| Techniques perdues | `pipeline.py:114` ne persiste que `alert.mitre[0]` ; la règle APT en perd 2 | Pas de multi-technique exploitable en base |
| Score de risque incomplet | `get_stats_risk_score` = fréquence × sévérité × criticité cible, sans TI ni ML (`store.py:1271-1325`) et non borné (819 observé) | Ne peut pas être présenté comme un score 0–100 |
| Qualité des données | `attack_type` en doubles cas (`dns_tunneling` / `DNS Tunneling`) ; `ml_score` souvent `null` sur les alertes ; verdict `no_keys_configured` si aucune clé TI | Nécessite normalisation + indicateur de confiance |
| Incohérences mineures | `false_positive` non exposé par `GET /alerts` ; MTTR filtré sur `decision='block'` alors que le pipeline persiste `monitor` ; `q` ignoré par `GET /events` ; `cross_val_score` non importé | À traiter en « quick wins » ou à documenter comme limite |
| Dette frontend | Classes CSS utilisées sans définition (`.chart-placeholder`, `.risk-chip`, `.card-value`, `.card-trend`, `.freshness-badge`) ; `useAggregate` dupliqué ; palette de commandes figée par un test | À corriger avant d'ajouter de nouveaux composants |

### 2.3 Valeurs live relevées (27/11/2026, API `:8001` et PostgreSQL)

```
/stats/overview          : 10 162 événements · 6 140 alertes · 5 925 incidents
/stats/mitre-coverage    : 25,0 % (5 techniques détectées / 20 de référence)
/stats/enrichments       : clean 12 429 · suspicious 3 448 · malicious 529
/stats/alerts-by-attack-type : dns_tunneling 2 108 · syn_flood 1 325 · dns_exfiltration 1 279 …
alerts.phase             : UNKNOWN 6 050 · NULL 83 · EXPLOITATION 7
/stats/false-positive-rate : 0,0 % (84 alertes, 0 marquage humain)
/stats/mttd / mttr       : 0,0 min / 0,74 min (1 seule alerte bloquée)
```

Conclusion : les **signaux existent**, mais leur qualité est inégale. Le plan prévoit donc un indicateur de **confiance** et un état « données insuffisantes » — jamais un chiffre précis fabriqué à partir de données absentes.

---

## 3. Référentiel UI/UX appliqué

Sources : `AGENTS.md`, `design-system/IDPS-SOC/MASTER.md`, recherches `ui-ux-pro-max` vérifiées (`chart` : gauge/bullet, radar, bar classée ; `product` : analytics dashboard ; `ux` : « ne pas transmettre l'information par la couleur seule »).

- **Jauge / bullet** pour un KPI unique avec seuils : valeur numérique et libellé du niveau **toujours visibles à côté**, zones de seuil nommées.
- **Barres horizontales triées** pour classer des catégories (≤ 15) ; valeurs directement étiquetées ; pas de codage par couleur seule.
- **Radar écarté** : 5–8 axes maximum, 2–3 séries, public peu familier, et obligation d'une table de repli. Ici, un classement + une table est plus lisible pour un analyste en triage.
- Dashboard **Data-Dense / Real-Time Monitoring**, dark OLED, grille 4/8 px, `--font-mono` pour IP/hashes/timestamps.
- Icônes **lucide-react** (règle projet) — la recommandation générique Phosphor du skill ne s'applique pas ici (aucune dépendance nouvelle).
- Chart.js : `animation: { duration: 0 }`, `prefers-reduced-motion`, focus clavier révélant les valeurs, table de repli accessible.
- Incohérence à corriger : `MASTER.md:20` annonce `--bg: #000000` alors que `index.css:9` et `AGENTS.md` imposent un quasi-noir (`#080a0f`). **Le code fait foi** ; mettre le document à jour.

---

## 4. Architecture proposée

### 4.1 Modèle de données et formule (backend)

Nouveau module pur (sans dépendance) : `soc_platform/threat/indicator.py`

```
compute_threat_indicator(signals: dict, config: dict) -> {
  score: float,            # 0..100, arrondi à 1 décimale
  level: str,              # faible | modere | eleve | critique
  trend: float,            # delta vs fenêtre précédente, -100..+100
  confidence: float,       # 0..1 : part des signaux réellement renseignés
  factors: [ {key, label, value, weight, contribution} ],
  formula_version: "v1",
  window_hours: 24
}
```

Signaux normalisés dans `[0, 1]` et poids de la v1 :

| Signal | Source | Poids | Traitement si absent |
|---|---|---|---|
| Pression de sévérité | alertes sur la fenêtre (Critical 4, High 3, Medium 2, Low 1) | 0,30 | 0 (et confiance réduite) |
| Verdict TI | `enrichments.verdict/score` (malicious 1, suspicious 0,5, clean 0) | 0,20 | neutre 0,5 + pénalité de confiance |
| Score ML | `MAX/AVG(alerts.ml_score)` | 0,15 | neutre 0,5 + pénalité |
| Criticité des actifs | part des alertes vers un acte `critical`/`high` | 0,15 | 0 |
| Pression latérale | nombre de sources `lateral-movement` normalisé | 0,10 | 0 |
| Étendue MITRE | techniques détectées / référence, plafonnée | 0,10 | 0 |

Ajustement tendance : `±10` maximum selon le delta avec la fenêtre précédente.
Niveaux : `< 25` Faible · `25–50` Modéré · `50–75` Élevé · `≥ 75` Critique.
Propriété testable : **la somme des contributions des facteurs = score** (avant arrondi). C'est ce qui rend l'indicateur explicable.

Catalogue statique éditable : `soc_platform/config/threat_vectors.yaml`

- mapping `event_type / rule_id → {label_fr, famille, tactique MITRE, techniques, phase, protocole attendu}` ;
- normalisation de la casse (`DNS Tunneling` → `dns_tunneling`) ;
- mapping des 6 techniques de production vers une tactique (ex. `T1046`→Reconnaissance, `T1110`→Exploitation, `T1499`→Impact, `T1557`→Command & Control, `T1048.003`→Exfiltration, `T1071.004`→Command & Control) ;
- extension de `TECHNIQUE_PHASE` en cohérence, sans casser le test `test_correlation_engine.py:176-191` qui attend `UNKNOWN` pour la chaîne APT multi-techniques (prévoir un champ `tactic` distinct de `phase`).

Nouveaux endpoints **read-only** (API key + rôle existants) :

| Endpoint | Contenu |
|---|---|
| `GET /threat/indicator?hours=24&agent_id=` | score, niveau, tendance, confiance, facteurs, série horaire, avertissements de qualité |
| `GET /threat/vectors?hours=24&agent_id=&limit=10` | vecteurs classés : libellé, famille, tactique, techniques, count, sévérité max, tendance, top source, top cible, protocole |
| `GET /threat/catalog` | catalogue statique (libellés + mapping MITRE) pour éviter de dupliquer la taxonomie côté frontend |

Implémentation SQL : une seule CTE dans `AsyncEventStore.get_threat_signals()` (`soc_platform/db/store.py`), avec fenêtre 24 h, `GROUP BY` sur colonnes indexées, `LIMIT` borné, et une seconde fenêtre pour la tendance. Aucune migration requise pour la v1.

Quick wins associés (à faire avant ou pendant la phase 1) : exposer `false_positive` dans `_alert_to_dict`, corriger l'import de `cross_val_score`, exposer `q` dans `GET /events`. La persistance multi-techniques (JSONB) et la correction du MTTR sont **phase 2** (migration Alembic).

### 4.2 Frontend

**Point d'entrée unique** : une nouvelle vue `threatIntelligence`, plus une carte compacte dans `Traffic` qui renvoie vers cette vue. Évite de dupliquer les panneaux et les points de navigation.

Nouveau composant `frontend/src/components/ThreatIntelligence.jsx` :

1. **Bandeau indicateur** : jauge `Doughnut` (`cutout: '75%'`, demi-cercle) + **valeur numérique et libellé de niveau en texte** + flèche de tendance + badge de confiance + bouton « Voir le détail » (`<details>`) affichant le tableau des facteurs et la formule v1. Freshness badge et badge `Données temps réel / simulées` issu de `/mode`.
2. **Vecteurs d'attaque** : `Bar` horizontale triée (10 max) avec étiquettes directes ; chaque ligne porte une puce de tactique et un `title` explicatif. Clic sur une barre → `setFilters({ type: vector.event_type })` + `setView('events')` : **réutilisation des filtres partagés**, sans nouvelle page de détail.
3. **Contexte** : timeline multi-vecteurs (`Line`), verdicts TI (`Doughnut` existant), table des sources à risque et des actifs critiques (`.data-table-dense`).
4. **États** : `LoadingCard` / `ErrorCard` / `ErrorTable` (`role="status"` / `role="alert"`), état vide « Aucun signal sur la fenêtre », `aria-live` sur le score, table de repli pour chaque graphique, focus clavier.

Branchements exacts :

- `App.jsx` : importer le composant, ajouter `threatIntelligence` à `VIEWS` ; conserver `view` comme source de vérité ; pas de nouvelle route URL.
- `Sidebar.jsx` : une seule entrée dans la section « Analyse », icône lucide `ShieldAlert` ; `ACTIVE_ENTRY_BY_VIEW` se met à jour automatiquement.
- `Layout.jsx` : ajouter titre + sous-titre, sinon le topbar affiche `undefined`.
- `CommandPalette.jsx` : ajouter la commande **et mettre à jour `CommandPalette.test.jsx:36-51`** qui assert la liste exacte et ordonnée des 8 commandes.
- Données : `apiFetch` avec `agent_id` **explicite** en temps réel (piège : `injectAgentId` exclut `/stats/*` et, par extension, les nouveaux `/threat/*`) ; polling 30 s ; `invalidateApiCache('GET:/threat/')` après toute mutation.

Fondations CSS manquantes à définir une fois pour toutes dans `index.css` (plutôt que des styles inline) : `.chart-placeholder` (hauteur fixe obligatoire avec `maintainAspectRatio: false`), `.risk-chip` + variantes, `.card-value`, `.card-trend`, `.freshness-badge`, `.text-muted`. Repli manuel d'une colonne pour `.grid-2` à ≤ 767 px. Extraire `useAggregate` (actuellement dupliqué dans `SOCIndicators` et `NetworkTopology`) dans un hook partagé.

---

## 5. Plan d'exécution en phases

### Phase 0 — Assainissement et baseline (≈ 0,5 j) — **terminée le 27/11/2026**
- Corriger `MASTER.md` (`--bg`) ; définir les classes CSS manquantes ; corriger `cross_val_score` et exposer `q` dans `/events`.
- Exécuter la baseline : `python3 -m pytest tests -q`, `npm run lint && npm run test && npm run build`.
- **Livrable** : aucun test cassé, design system documenté conforme au code.

**Modifications appliquées** : `design-system/IDPS-SOC/MASTER.md` (source de vérité = `index.css`, `--bg` `#080a0f`, tokens cohérents) ; `frontend/src/index.css` (classes partagées `.card-value`, `.card-trend`, `.text-muted`, `.chart-placeholder`, `.risk-*`, `.freshness-*`, `.skeleton`, `.skeleton-table`) ; `frontend/src/utils.jsx` (badge de fraîcheur sans styles inline, point décoratif masqué aux lecteurs d'écran) ; `agent/ml_ensemble.py` (import `cross_val_score`) ; `soc_platform/api/server.py` + `db/store.py` (paramètre `q` sur `GET /events`, recherche ILIKE échappée sur IP/type/règle/hôte/utilisateur/message/MITRE, longueur limitée à 200 caractères) ; `tests/unit/test_p0_api.py` (2 tests : déclaration OpenAPI et transmission au store).

**Baseline validée** : `python3 -m pytest tests -q` → **382 tests verts** ; `npm run lint` → 0 erreur ; `npm run test` → **26 tests verts** ; `npm run build` → OK. Aucune dépendance ajoutée.

### Phase 1 — Indicateur (≈ 2 j) — **terminée le 27/11/2026**
- `threat/indicator.py` (formule pure v1), `config/threat_vectors.yaml`, `get_threat_signals()` dans le store, `GET /threat/indicator`.
- Tests unitaires Python : bornes 0–100, somme des contributions, neutralité des signaux absents, tendance, cas réel (TI absente → confiance < 1), filtrage `agent_id`, validation `hours`.
- **Validation** : réponse déterministe, `< 200 ms` sur la fenêtre 24 h, OpenAPI à jour.

**Modifications appliquées** : `soc_platform/threat/__init__.py` + `indicator.py` (formule v1 sans E/S : 6 facteurs pondérés, repli neutre 0,5 pour TI/ML, confiance = poids disponible / poids total, seuils 25/50/75, tendance bornée à ±10, facteur « tendance » absorbant le bornage pour garantir somme(contributions) = score) ; `soc_platform/config/threat_vectors.yaml` (9 vecteurs, alias de casse, 6 tactiques MITRE) ; `config/models.py` (`ThreatVector`, `ThreatVectorCatalog` validés Pydantic) ; `config/loader.py` (`load_threat_vectors()` via `_load_documents`) ; `db/store.py` (`AsyncEventStore.get_threat_signals(hours=24, agent_id=None)` : deux fenêtres consécutives, CTE `alert_window` / `event_window` / `lateral_window` / `ti_window` / `ti_stats`, normalisation SQL dans [0, 1], `previous`, compteurs) ; `api/threat_api.py` (`GET /threat/indicator`, `Query(24, ge=1, le=720)`, tendance calculée uniquement si la fenêtre précédente contient des alertes, `generated_at`, `data_quality`) ; `api/server.py` (import + `include_router(threat_router, dependencies=[Security(verify_api_key)])` dans le bloc `store is not None`) ; `tests/unit/` (15 tests formule, 1 test catalogue, 3 tests contrat/forwarding OpenAPI, 1 test authentification et `agent_id`).

**Validation** : `python3 -m pytest tests -q` → **402 tests verts** ; `npm run lint` → 0 erreur ; `npm run test` → **26 tests verts** ; `npm run build` → OK. SQL exécutée sur la base live (TimescaleDB) sans erreur de parse ni de cast `inet` ; requête HTTP in-process sur données live → score **51,6** (`Élevé`), confiance **0,85**, somme des contributions = score ; latence store médiane **82 ms** sur 5 appels (critère < 200 ms respecté). Le signal ML est absent en production (colonnes `ml_score` non renseignées) et fait l'objet d'un avertissement explicite, conformément au repli neutre prévu. Aucune dépendance ajoutée.

### Phase 2 — Vecteurs et qualité MITRE (≈ 2 j) — **terminée le 27/11/2026**
- `GET /threat/vectors`, `GET /threat/catalog` ; normalisation de la casse ; mapping tactique des 6 techniques.
- Persistance de la liste MITRE complète (migration `0007_alerts_mitre_techniques.py`, colonne JSONB) et exposition de `false_positive`.
- Tests SQL sur base temporaire + non-régression sur `test_correlation_engine.py`.
- **Modifications appliquées** : helpers purs `normalize_key`, `normalize_attack_type`, `resolve_tactic`, `build_catalog`, `catalog_index`, `aggregate_vectors` (`soc_platform/threat/vectors.py`) ; `AsyncEventStore.get_threat_vectors()` (deux fenêtres, techniques JSONB avec repli sur la colonne TEXT, faux positifs) ; endpoints `/threat/vectors` et `/threat/catalog` ; migration `0007` additive avec backfill ; ORM `mitre_techniques` et `false_positive` ; double écriture dans le pipeline ; exposition des champs dans `_alert_to_dict` ; tests unitaires, contrat OpenAPI, authentification et `test_correlation_pipeline_regression.py`.
- **Validation** : `python3 -m pytest tests -q` → **419 tests verts** ; non-régression corrélation vérifiée (`APT` reste `UNKNOWN`, `TECHNIQUE_PHASE == {"T1110"}`) ; migration appliquée en base de dev (`0007_alerts_mitre_techniques`, colonnes `mitre_technique|text` et `mitre_techniques|jsonb`) ; test SQL opt-in `SOC_TEST_DB=1 python3 -m pytest tests/integration/test_threat_db.py -q` vert (backfill, double écriture, casse mixte, multi-techniques APT, downgrade/upgrade) ; `dns_tunneling` et `DNS Tunneling` fusionnés en live, vecteur APT avec ses 3 techniques et tactiques dérivées du catalogue.

### Phase 3 — UI (≈ 2 j) — **terminée le 27/11/2026**
- Hook partagé, vue `ThreatIntelligence`, carte compacte dans `Traffic`, câblage App/Sidebar/Layout/Palette, CSS.
- Tests frontend : formule de présentation (niveau ↔ libellé ↔ icône), tri des vecteurs, drill-down vers `Events`, états loading/empty/error, commande palettes mise à jour.
- **Modifications appliquées** : `frontend/src/api.js` (endpoints `/threat/*` avec `agent_id` explicite) ; `frontend/src/hooks.js` (`useAggregate` extrait de `SOCIndicators`/`NetworkTopology`, `useThreatData`, `withAgentId`) ; `frontend/src/threatPresentation.js` (formatage, tri, mapping de niveau, drill-down) ; `frontend/src/components/ThreatIntelligence.jsx` (jauge + valeur/texte, confiance, avertissements, facteurs triés, vecteurs en barres cliquables, contexte TI/timeline/actifs critiques) ; carte compacte dans `Traffic.jsx` avec invalidation du cache `/threat/*` après blocage ; câblage `App.jsx`, `Sidebar.jsx`, `Layout.jsx`, `CommandPalette.jsx` et test de liste exacte ; styles dédiés et responsive dans `index.css`.
- **Validation** : `npm run lint` = 0 erreur ; `npm run test` → **36 tests verts** ; `npm run build` → OK. Contrôle responsive prévu par les media queries 375 / 768 / 1440 px et `prefers-reduced-motion` (animations de graphiques à `duration: 0`).

### Phase 4 — Documentation et recette (≈ 0,5 j) — **terminée le 27/11/2026**
- `README.md`, `docs/USER_GUIDE.md`, nouvelle page `docs/INDICATEUR_MENACES.md` : formule v1, lecture du score, limites de données, procédure de drill-down.
- **Modifications appliquées** : mise à jour des huit vues et des trois endpoints dans `README.md` ; section 4.6 « Indicateur de menace et vecteurs d’attaque » dans `docs/USER_GUIDE.md` ; nouvelle page `docs/INDICATEUR_MENACES.md` (formule, endpoints, migration, limites, recette en sept étapes) ; ce plan mis à jour.
- **Recette analyste** : l’indicateur se lit en une phrase à partir des facteurs affichés (« score X / 100, niveau Y, tendance Z, confiance C % »), dont la somme des contributions redonne X. Étapes détaillées dans `docs/INDICATEUR_MENACES.md` § 6.
- **Exposition HTTP (27/11/2026)** : l’image `soc-soc-api` a été reconstruite puis le conteneur recréé (`docker-compose build soc-api && docker-compose up -d --force-recreate soc-api`) ; un simple redémarrage conservait l’ancien code et renvoyait `404`. Contrôle final : conteneur healthy sur `8001`, `/threat/catalog`, `/threat/indicator` et `/threat/vectors` en `200` avec clé API, chemins présents dans `/openapi.json`. `/threat/vectors?hours=24` renvoie 4 vecteurs live ; `/threat/indicator?hours=24&agent_id=agent-live-1` renvoie un score avec avertissements explicites sur les signaux absents.

---

## 6. Critères d'acceptation

1. `GET /threat/indicator` renvoie `score ∈ [0,100]`, `level`, `trend`, `confidence`, `factors`, `formula_version`, `window_hours` ; la somme des contributions = score ; aucun signal absent n'est compté comme « sûr ».
2. `GET /threat/vectors` renvoie ≤ 10 vecteurs triés, avec libellé français, tactique MITRE, techniques, compteurs et tendance ; la casse est normalisée.
3. L'UI affiche **toujours** valeur + niveau en texte, l'icône de tendance et les facteurs ; le clic sur un vecteur ouvre les événements filtrés ; états vides/erreur/chargement présents.
4. Aucune nouvelle dépendance Python ou npm ; aucun secret dans le frontend ; tous les read-only endpoints restent protégés par la clé API et le rôle.
5. `python3 -m pytest tests -q`, `npm run lint`, `npm run test`, `npm run build` : tout est vert.

---

## 7. Risques et mitigations

| Risque | Mitigation |
|---|---|
| Présenter un score précis sur des données pauvres | Champ `confidence`, état « données insuffisantes », mention explicite des sources absentes (TI sans clé, ML `null`) |
| Phase MITRE vide (98 % `UNKNOWN`) | Utiliser la **tactique** dérivée du catalogue, pas la colonne `phase` ; afficher la couverture 25 % comme lacune |
| Ralentissement sur l'hypertable | Fenêtre 24 h, colonnes indexées, `LIMIT`, cache 10 s, une seule CTE |
| Régression des filtres partagés | Drill-down via le store existant ; aucun nouveau mécanisme de filtrage |
| Palette de commandes cassée | Mettre à jour le test de liste exacte en même temps que le code |
| Désynchronisation App ↔ Sidebar ↔ Layout | Une seule clé `threatIntelligence` ajoutée aux trois fichiers, `view` reste source de vérité |
| Attentes « IA » déçues | Documenter que l'intelligence est dans la **combinaison explicable des signaux**, pas dans un nouveau modèle ; le score ML est un signal pondéré |

---

## 8. Hors périmètre (à arbitrer séparément)

- Intégration OSV.dev / CISA KEV / TAXII-STIX (déclarées dans `requirements-soc.txt` mais non implémentées) : nécessiterait de nouvelles dépendances et un accord explicite.
- Géolocalisation / ASN structurés : données déjà renvoyées par VirusTotal/AbuseIPDB mais stockées dans un JSONB sans colonne dédiée ; migration dédiée à prévoir.
- Refonte globale des vues existantes, passage aux routes URL, thème clair : hors demande.
