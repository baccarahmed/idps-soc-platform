# Indicateur de menace v1 et vecteurs d’attaque

Document de référence de la vue **Indicateur de menace** et des endpoints `GET /threat/*`. Publié le 27 novembre 2026. Aucune dépendance Python ou npm supplémentaire n’a été introduite.

---

## 1. Principe

L’indicateur est **déterministe, versionné (`v1`) et explicable**. Il combine six signaux déjà calculés par la plateforme ; il n’ajoute aucun modèle opaque. Le score ML existant (`ml_score`) reste un signal pondéré parmi d’autres.

Propriété vérifiée par les tests : **la somme des `contribution` des facteurs est égale au `score`**, y compris aux bornes 0 et 100. Le facteur « tendance » absorbe l’éventuel bornage pour maintenir cette égalité.

Un signal absent n’est **jamais** interprété comme « sûr » :

- threat intelligence et ML reçoivent une valeur neutre de `0,5` ;
- les autres signaux reçoivent `0` ;
- la confiance diminue proportionnellement au poids manquant ;
- un avertissement explicite est renvoyé, repris dans l’interface.

---

## 2. Formule v1

| Signal | Poids | Source | Repli si absent |
|---|---:|---|---|
| Pression de sévérité | 0,30 | alertes de la fenêtre (Critical 4 → Low 1), normalisé | 0 |
| Verdicts threat intelligence | 0,20 | enrichissements (`malicious` 1, `suspicious` 0,5, `clean` 0) | 0,5 |
| Score de détection IA | 0,15 | `alerts.ml_score`, normalisé dans [0,1] | 0,5 |
| Actifs critiques ciblés | 0,15 | part des alertes vers un actif `critical`/`high` | 0 |
| Mouvement latéral | 0,10 | sources `lateral-movement` normalisées | 0 |
| Étendue MITRE | 0,10 | techniques détectées / référence, plafonnée | 0 |

La contribution d’un facteur est `poids × 100 × valeur_effective`, arrondie à une décimale.

- **Tendance :** écart avec le score de la fenêtre précédente, plafonné à ±10 points. Elle vaut `0` et déclenche un avertissement lorsqu’aucune alerte n’existe dans la fenêtre précédente.
- **Confiance :** `poids_des_signaux_disponibles / poids_total`. Un score avec confiance `< 0,75` doit être présenté avec prudence.
- **Niveaux :** `< 25` Faible · `25–50` Modéré · `50–75` Élevé · `≥ 75` Critique.

Réponse type de `GET /threat/indicator` (champs principaux) :

```json
{
  "score": 51.6,
  "level": "eleve",
  "level_label": "Élevé",
  "trend": 3.5,
  "confidence": 0.85,
  "factors": [
    { "key": "severity", "label": "Pression de sévérité", "weight": 0.3,
      "value": 0.62, "available": true, "contribution": 18.6 }
  ],
  "warnings": ["Signal indisponible : score de détection IA."],
  "formula_version": "v1",
  "window_hours": 24,
  "data_quality": { "alerts": 20, "events": 102, "enrichments": 15 }
}
```

---

## 3. Endpoints

Tous sont read-only et protégés par la clé API (`X-API-Key` ou cookie HttpOnly), comme les endpoints `/stats/*`.

| Endpoint | Paramètres | Contenu |
|---|---|---|
| `GET /threat/indicator` | `hours` (1–720, défaut 24), `agent_id` | score, niveau, tendance, confiance, facteurs, avertissements, qualité des données |
| `GET /threat/vectors` | `hours`, `agent_id`, `limit` (1–10, défaut 10) | vecteurs agrégés et normalisés |
| `GET /threat/catalog` | aucun | taxonomie statique : libellés, familles, tactiques, techniques, alias de casse |

Exemple :

```bash
curl -H "X-API-Key: $SOC_API_KEY" \
  'http://localhost:8001/threat/indicator?hours=24&agent_id=agent-live-1'
```

`GET /threat/vectors` renvoie pour chaque vecteur : identifiant canonique, libellé français, famille, tactique, techniques, sévérité maximale, nombre d’alertes, tendance, nombre de sources, taux de faux positifs et variantes brutes de `attack_type`. Le taux est `null` quand aucun alert n’a été observé : un `0 %` rassurant n’est pas fabriqué.

La normalisation de casse (`DNS Tunneling` → `dns_tunneling`) et le mapping des techniques vers une tactique sont appliqués côté Python dans `soc_platform/threat/vectors.py`. Les types absents du catalogue sont regroupés sous `unknown`, sans famille inventée.

---

## 4. Migration MITRE et non-régression corrélation

La migration Alembic `0007_alerts_mitre_techniques` ajoute une colonne JSONB `mitre_techniques` et backfill la colonne historique. Elle **ne modifie pas** `alerts.mitre_technique` (TEXT), utilisée par `/stats/mitre-coverage` et le facteur `mitre_breadth`.

Le pipeline de corrélation écrit désormais les deux champs :

- `mitre_technique` : première technique, compatibilité ascendante ;
- `mitre_techniques` : liste complète, y compris les deux techniques supplémentaires de la règle APT.

`TECHNIQUE_PHASE` reste limitée à `T1110 → EXPLOITATION`. La vue affiche une **tactique** issue du catalogue, pas une phase : la règle APT reste en `AttackPhase.UNKNOWN`, comme exigé par `tests/unit/test_correlation_engine.py`. `tests/unit/test_correlation_pipeline_regression.py` fige explicitement ces deux comportements.

Le booléen `false_positive` réutilise la colonne existante ajoutée par la migration `0006` ; aucune nouvelle colonne n’a été créée pour les faux positifs.

---

## 5. Interface analyste

- Une seule nouvelle vue : `threatIntelligence`, accessible depuis la barre latérale, la palette de commandes et une carte compacte dans **Analyse du trafic**.
- Jauge accompagnée de la **valeur numérique, du libellé de niveau, de la tendance signée et de la confiance** : aucune information n’est transmise par la couleur seule.
- `<details>` « Explication du score » : facteurs triés par contribution, en points, avec les signaux indisponibles explicitement marqués.
- Vecteurs : barres horizontales triées par volume, tactique et techniques en texte, taux de faux positifs, sévérité. Les lignes sont des boutons accessibles au clavier.
- Drill-down : clic sur un vecteur → `setFilters({ type: <variante réelle> })` puis `setView('events')`. Le filtre de segment reste partagé.
- États : chargement (`role="status"`), erreur (`role="alert"`), absence de signal, échec partiel d’un endpoint. Polling 30 s, `prefers-reduced-motion` respecté, animations de graphiques désactivées au chargement.
- La vue refuse de présenter un score en mode simulation et propose de revenir au temps réel.

---

## 6. Recette analyste

1. Ouvrir **Indicateur de menace** depuis la barre latérale ou la palette (`Ctrl`/`Cmd` + `K`).
2. Lire à haute voix : « Le score est de X / 100, niveau Y, en hausse/baisse de Z points, avec une confiance de C %. »
3. Déplier « Explication du score » et vérifier que la somme des contributions affichées redonne X.
4. Repérer les avertissements : signal ML absent, aucune fenêtre précédente, confiance faible.
5. Cliquer sur le premier vecteur : la vue Événements doit s’ouvrir avec le filtre `type` prérempli, en conservant le segment courant.
6. Réinitialiser les filtres puis vérifier l’état vide et l’état d’erreur (API arrêtée) : aucun chiffre trompeur ne doit rester affiché.
7. Contrôler l’affichage à 375 / 768 / 1440 px et avec `prefers-reduced-motion: reduce`.

Recette du 27/11/2026 sur les données live : score **51,6** (`Élevé`), confiance **0,85**, somme des contributions égale au score, latence store médiane **82 ms** sur 5 appels. Le signal ML est absent en production et fait l’objet d’un avertissement explicite. La couverture MITRE relevée est de 25 % (5 techniques sur 20) : elle est documentée comme une lacune de couverture.

---

## 7. Validation technique

```bash
python3 -m pytest tests -q
SOC_TEST_DB=1 python3 -m pytest tests/integration/test_threat_db.py -q  # opt-in, base temporaire
cd frontend && npm run lint && npm run test && npm run build
```

Résultats après implémentation : **419 tests Python verts**, test SQL opt-in vert (backfill, double écriture, fusion de casse, multi-techniques APT, downgrade/upgrade), **36 tests frontend verts**, lint et build OK.

Les endpoints sont exposés en HTTP depuis le **27/11/2026**. Un simple `docker restart soc-soc-api-1` ne suffit pas si l’image contient l’ancien code : reconstruire puis recréer le conteneur avec `docker-compose build soc-api && docker-compose up -d --force-recreate soc-api` (ou `docker compose` selon l’installation). Contrôle effectué après reconstruction : `soc-soc-api-1` healthy sur `0.0.0.0:8001`, `GET /threat/catalog`, `GET /threat/indicator` et `GET /threat/vectors` répondent `200` avec `X-API-Key`, et les trois chemins figurent dans `/openapi.json`. Requête live globale sur 24 h : **4 vecteurs** (`syn_flood`, `udp_flood`, `arp_spoofing`, `dns_tunneling`) ; l’indicateur sur `agent-live-1` renvoie un score faible avec une confiance réduite, signalant l’absence de signaux TI/ML pour cet agent.

---

## 8. Limites connues

- `get_stats_risk_score` reste non borné et n’intègre pas TI/ML : il n’a pas été remplacé par l’indicateur v1.
- Le MTTR historique filtre sur `decision='block'` alors que le pipeline persiste `monitor` : indicateur à part, non corrigé dans ce périmètre.
- Aucun verdict TI n’est disponible sans clé configurée ; la confiance et les avertissements le signalent.
- La majorité des alertes historiques ont `phase = UNKNOWN` : la vue s’appuie sur la tactique du catalogue, pas sur cette colonne.
