# IDPS Pédagogique v2 — Guide utilisateur dashboard analyste

> **Destinataire :** analystes SOC, opérateurs de la plateforme IDPS-SOC.  
> **Portée :** tableau de bord analyste (React, port 5173 ; Streamlit transitoire, port 8501) et API FastAPI (port 8001).  
> **Version :** 1.1.0 — Date : 2026-11-24.  
> **Langue :** français.

---

## 1. Prise en main

### 1.1 Accès aux interfaces

| Interface | URL | Rôle | Authentification |
|-----------|-----|------|------------------|
| API FastAPI | http://localhost:8001/docs | Backend REST, endpoints incidents/alertes/blocages/santé | `X-API-Key` (clé `SOC_API_KEY`) ou cookie HttpOnly `soc_api_key` |
| Dashboard analyste (React) | http://localhost:5173 | Interface React/Vite : trafic, événements, capteurs, règles, indicateurs SOC, topologie, simulation | Cookie HttpOnly + jeton CSRF sur les requêtes mutantes |
| Dashboard Streamlit (transitoire) | http://localhost:8501 | Ancienne interface : visualisation, tri, gestion des blocages | Clé API injectée via `SOC_API_KEY` |

Les services Docker sont exposés sur l'hôte via Docker Compose ; le frontend React se lance à part (`cd frontend && npm run dev`). PostgreSQL et Redis restent internes au réseau Docker et ne sont **jamais** publiés sur l'hôte.

**Raccourci :** `Ctrl`/`Cmd` + `K` ouvre la palette de commandes pour naviguer entre les vues sans quitter le clavier. Avec `AUTH_DISABLED=true`, aucune session n'est ouverte : le bouton « Réinitialiser la vue » ramène au trafic temps réel.

### 1.2 Principaux écrans du dashboard

| Écran (frontend React) | Description |
|------------------------|-------------|
| **Analyse du trafic** | KPI, alertes par sévérité, top attaquants/ports/protocoles, enrichissement Threat Intelligence (données réelles uniquement). Remplace l'ancienne « Vue d'ensemble ». |
| **Événements** | Recherche et filtres appliqués côté serveur, pagination, export CSV, blocage manuel d'une IP. |
| **Santé des capteurs** | État et fraîcheur de chaque agent IDPS, regroupés par segment réseau. |
| **Éditeur de règles** | Catalogue YAML : activation, désactivation, modification (écriture réservée à `analyst_senior`/`admin`). |
| **Indicateurs SOC** | MTTD, MTTR, taux de faux positifs, couverture MITRE, actifs critiques. |
| **Topologie réseau** | Flux Est-Ouest/Nord-Sud, mouvement latéral, score de risque par IP. |
| **Indicateur de menace** | Score explicable 0–100, facteurs pondérés, vecteurs d'attaque classés et drill-down vers les événements. |
| **Simulation et entraînement IA** | Trafic synthétique des agents Docker et entraînement des modèles ML (données isolées du trafic réel). |

Les écrans Streamlit historiques (alertes, incidents, blocages SOAR) restent accessibles sur le port 8501 pendant la transition.

### 1.3 Conventions utilisées

| Élément | Valeur | Signification |
|---------|--------|---------------|
| Sévérité | `Info`, `Low`, `Medium`, `High`, `Critical` | Criticité de l'alerte (ordonnée croissante). |
| Statut alerte | `nouveau`, `en cours`, `résolu`, `faux positif` | Cycle de traitement par l'analyste. |
| Statut incident | `NEW`, `IN_PROGRESS`, `CONTAINED`, `RESOLVED`, `FALSE_POSITIVE` | Cycle de vie SOAR. |
| Décision | `monitor`, `block`, `drop`, `allow` | Action préconisée par le moteur de détection. |
| Couleur alerte | Verte / Jaune / Orange / Rouge | `Info/Low` → `Critical`. |

---

## 2. Santé du SIEM

### 2.1 Endpoints de santé

| Endpoint | URL | Ce qu'il vérifie |
|----------|-----|------------------|
| `/health` | `GET http://localhost:8001/health` | Disponibilité générale de l'API. |
| `/health/detailed` | `GET http://localhost:8001/health/detailed` | Connectivité Postgres (TimescaleDB) et Redis. |
| `/health/worker` | `GET http://localhost:8001/health/worker` | File de traitement : taille du DLQ et messages en attente. |
| `/readyz` | `GET http://localhost:8001/readyz` | Disponibilité à servir le trafic (200) ou non (503). |

Exemple de réponse `/health/detailed` (contrat réel) :

```json
{
  "status": "ok",
  "postgres": "ok",
  "redis": "ok",
  "timestamp": "2026-11-24T10:00:00+00:00"
}
```

`status` vaut `ok` uniquement si Postgres **et** Redis répondent ; sinon `degraded`. Chaque composant vaut `ok` ou `indisponible`. Ce endpoint ne remonte ni latence, ni état Suricata, ni backlog : utiliser `/health/worker` pour la file.

### 2.2 Interprétation des voyants

| Composant | `ok` | Dégradé | Action analyste |
|-----------|------|----------|-----------------|
| Postgres (`postgres`) | `SELECT 1` répond | `indisponible` | Vérifier `docker compose logs postgres` et l'espace disque TimescaleDB. |
| Redis (`redis`) | `PING` répond | `indisponible` | Vérifier `docker compose logs redis` et la mémoire Redis. |
| File (`/health/worker`) | `status: ok`, `dlq_size: 0` | `degraded` (DLQ non vide) ou `indisponible` | Vérifier le worker de consommation, redémarrer `soc-api`. |

### 2.3 Que faire en cas de dégradation

1. Consulter les logs structurés JSON de `soc-api` : `docker compose logs soc-api --since 1h`.
2. Vérifier `/health/detailed` pour identifier le composant dégradé (Postgres ou Redis), puis `/health/worker` pour la file.
3. Si un worker est en panne, redémarrer le service : `docker compose restart soc-api`.
4. Si PostgreSQL est indisponible, vérifier la rétention TimescaleDB et l'espace disque.

---

## 3. Incidents et alertes

### 3.1 Cycle de vie d'une alerte

```
nouveau  →  en cours  →  résolu
                    ↘
                    faux positif
```

- **nouveau** : alerte créée par le moteur de corrélation, non encore traitée.
- **en cours** : l'analyste a pris en charge l'alerte.
- **résolu** : incident confirmé et traité (blocage appliqué, menace neutralisée).
- **faux positif** : alerte invalidée, aucune action corrective requise.

### 3.2 Console des alertes

L'analyste peut filtrer les alertes par :
- sévérité (`Critical`, `High`, `Medium`, `Low`, `Info`) ;
- règle de corrélation (`syn_flood`, `ssh_bruteforce`, `port_scan`, ...) ;
- adresse IP source ;
- période (fenêtre glissante) ;
- statut (`nouveau`, `en cours`, `résolu`, `faux positif`).

### 3.3 Blocages SOAR (BlockedIP)

Lorsqu'un playbook SOAR déclenche `block_ip`, l'adresse source est ajoutée à la table `blocked_ips` avec :
- un **TTL obligatoire** (`expires_at`) : 3600 s (1 h) pour les règles standard, 86400 s (24 h) pour les chaînes APT critiques ;
- une contrainte d'intégrité : `expires_at > blocked_at` ;
- l'interdiction de bloquer une IP loopback, link-local, multicast ou broadcast.

Les playbooks livrés suivent le graphe BF04 : `NEW → TRIAGED → INVESTIGATING → CONTAINED` (ou `NEW → TRIAGED → INVESTIGATING` pour `block_dns_tunneling`). Le SOC appelle l'API de blocage des capteurs en HTTPS interne (`https://agent-1:9100`, `https://agent-2:9100`, `https://agent-3:9100`) avec l'en-tête `X-API-Key` ; en développement le certificat auto-signé est accepté, en production renseigner `AGENT_BLOCK_CA_CERT`.

Les playbooks déclarés `requires_approval: true` ne bloquent jamais automatiquement : la ligne `blocked_ips` est créée avec `status = pending` et **aucun appel n'est fait au capteur**. L'analyste senior/admin consulte `GET /block/pending`, puis approuve avec `POST /block/{id}/approve` (qui applique effectivement le blocage) ou rejette avec `POST /block/{id}/reject`. Une exécution manuelle via `POST /playbooks/{id}/run` par un rôle écriture vaut approbation explicite.

Les blocages expirés ne sont pas réappliqués automatiquement ; l'analyste peut renouveler un blocage via l'écran « Blocages SOAR ».

### 3.4 Actions SOAR auditées

Chaque action exécutée par un playbook est enregistrée dans la table `actions` (audit append-only) :

| Champ | Description |
|-------|-------------|
| `action` | `block_ip`, `unblock_ip`, `set_status`, `notify`, `misp_push`, `webhook` |
| `human_approved` | `true` si l'action a été validée manuellement par un analyste |
| `justification` | Motif de l'action (lié à la règle et à l'alerte) |
| `metadata` | Contexte JSONB (rule_id, incident_id, TTL, horodatage) |

---

## 4. Règles de corrélation

### 4.1 Schéma d'une règle YAML

Chaque règle dans `soc_platform/config/rules/*.yaml` est validée par le modèle Pydantic `Rule`. Chaque règle doit contenir :

| Champ | Type | Contrainte | Exemple |
|-------|------|------------|---------|
| `id` | str | Identifiant unique | `syn_flood` |
| `name` | str | Nom lisible | `SYN Flood` |
| `description` | str | Document fonctionnel | Détecte une inondation TCP SYN... |
| `enabled` | bool | `true` pour activer | `true` |
| `severity` | Literal | `Info` \| `Low` \| `Medium` \| `High` \| `Critical` | `High` |
| `type` | Literal | `frequency` \| `sequence` | `frequency` |
| `window_seconds` | int > 0 | Fenêtre glissante | `10` |
| `threshold` | int > 0 | Seuil de déclenchement | `100` |
| `group_by` | list[str] | Clés de regroupement | `["src_ip"]` |
| `match` | list[RuleMatch] | Conditions de correspondance | voir §4.2 |
| `mitre` | list[str] | Techniques ATT&CK | `["T1499"]` |
| `playbook` | str \| None | ID du playbook SOAR | `block_syn_flood` |
| `version` | str | Version de la règle (Phase 4) | `1.0` |
| `owner` | str | Responsable de la règle (Phase 4) | `soc-team` |
| `status` | Literal | `experimental` \| `stable` (Phase 4) | `stable` |
| `fp_rate` | float | Taux de faux positifs estimé (Phase 4) | `0.02` |

### 4.2 Opérateurs de correspondance (`match`)

| Opérateur | Signification | Exemple |
|-----------|---------------|---------|
| `eq` | Égal à | `field: event_type, op: eq, value: syn_flood` |
| `neq` | Différent de | |
| `in` | Dans une liste | `field: severity, op: in, value: [High, Critical]` |
| `not_in` | Pas dans une liste | |
| `contains` | Contient une sous-chaîne | |
| `regex` | Correspondance expression régulière | |
| `gt` | Strictement supérieur à | |
| `lt` | Strictement inférieur à | |
| `gte` | Supérieur ou égal à | |
| `lte` | Inférieur ou égal à | |

### 4.3 Alias de champs YAML

| Alias YAML | Champ normalisé |
|------------|-----------------|
| `src_ip` | `source_ip` |
| `dst_ip` | `dest_ip` |
| `ts` | `timestamp` |
| `user` | `user_name` |

### 4.4 Catalogue des règles actives

Le catalogue complet et à jour se trouve dans `docs/RULES_CATALOG.md`. Voici un extrait des règles déployées :

| Règle | ID | Sévérité | Type | MITRE | Seuil / fenêtre | Groupement | Playbook | Status |
|-------|-----|----------|------|-------|-----------------|------------|----------|--------|
| SYN Flood | `syn_flood` | High | frequency | T1499 | 100 évts / 10 s | `src_ip` | `block_syn_flood` | stable |
| UDP Flood | `udp_flood` | High | frequency | T1499 | 500 évts / 5 s | `src_ip` | `block_udp_flood` | stable |
| Port Scan | `port_scan` | Medium | frequency | T1046 | 10 évts / 10 s | `src_ip` | `block_port_scan` | stable |
| ARP Spoofing | `arp_spoofing` | Critical | frequency | T1557 | 2 évts / 10 s | `src_ip` | `block_arp_spoofing` | stable |
| SSH Bruteforce | `ssh_bruteforce` | High | frequency | T1110 | 10 évts / 60 s | `src_ip` | `block_ssh_bruteforce` | stable |
| APT Exfiltration | `apt_data_exfil` | Critical | sequence | T1046, T1499, T1557 | 3 étapes / 30 min | `src_ip` | `block_apt_chain` | experimental |

### 4.5 Mapping ATT&CK

| Technique | ID | Description |
|-----------|----|-------------|
| Déni de service (network) | T1499 | Inondation réseau pour indisponibilité. |
| Scan de ports | T1046 | Reconnaissance des services exposés. |
| Usurpation ARP | T1557 | Attaque Man-in-the-Middle au niveau L2. |
| Bruteforce | T1110 | Tentatives répétées d'authentification. |

### 4.6 Indicateur de menace et vecteurs d'attaque

**Ouverture :** entrée « Indicateur de menace » de la barre latérale, commande du même nom dans la palette (`Ctrl`/`Cmd` + `K`), ou carte compacte de l'analyse du trafic. La vue est indisponible en mode simulation : le score agrège les alertes réellement persistées.

**Lecture en une phrase :** « Le score est de 51,6 / 100, niveau Élevé, en hausse de 3,5 points sur la fenêtre précédente, avec une confiance de 85 %. »

1. Le **score** et le **niveau** sont toujours affichés en texte, à côté de la jauge ; la tendance porte son signe et son unité (« +3,5 pts », « Stable »).
2. La **confiance** indique la part des signaux réellement renseignés. En dessous de 75 %, l'interface précise « à interpréter avec prudence ». Un signal absent n'est jamais compté comme « sûr ».
3. « **Explication du score** » déplie les facteurs triés par contribution, en points. Leur somme est égale au score affiché ; c'est cette propriété qui rend l'indicateur auditable.
4. La liste des **vecteurs d'attaque** est triée par volume. Chaque ligne montre la sévérité maximale, la tactique MITRE, les techniques, la tendance et le taux de faux positifs.
5. **Drill-down :** cliquer une ligne applique le filtre `type` dans le store partagé et ouvre la vue Événements. Le segment sélectionné est conservé ; « Réinitialiser la vue » ou le bouton de réinitialisation des filtres restaure l'état initial.

La tactique affichée vient du catalogue `soc_platform/config/threat_vectors.yaml`, **pas** de la colonne `phase` de la corrélation : la chaîne APT multi-techniques reste en phase `UNKNOWN` par conception. La couverture MITRE partielle (5 techniques détectées sur 20 de référence lors de la recette) est une lacune de couverture, pas un indicateur de sécurité.

---

## 5. Événements et données

### 5.1 Sources d'ingestion

| Source | Format | Adaptateur | Détection associée |
|--------|--------|------------|--------------------|
| Capteur IDPS (agent) | JSON REST | `from_idps_alert` | Règles SYN flood, port scan, UDP flood, ARP spoofing, ML beaconing |
| Syslog (SSH) | RFC3164 / RFC5424 | `from_syslog` | `ssh_bruteforce` (T1110) |
| Suricata | `eve.json` (line-delimited) | `from_suricata` | Alertes IDS Suricata (W5) |
| Zeek | `conn.log`, `dns.log` | `zeek_adapter` | Exfiltration DNS (T1048), connexions suspectes (W4) |

### 5.2 Détection d'exfiltration DNS

Les champs DNS (requêtes, réponses, domaines) sont normalisés depuis `dns.log` (Zeek) et permettent de détecter :
- un volume anormal de requêtes DNS depuis une même source (exfiltration par tunnel DNS, technique ATT&CK **T1048**) ;
- des domaines rares ou générés algorithmiquement (DGA).

### 5.3 Recherche d'événements

L'analyste peut rechercher des événements bruts dans TimescaleDB par :
- `source_ip` / `dest_ip` ;
- `timestamp` (intervalle) ;
- `rule_id` ;
- `severity` ;
- `agent_id`.

La colonne **Score ML** affiche la confiance du modèle (0 à 1). Une valeur absente (`–`) signifie que le trafic n'a pas encore été évalué par le modèle ; le score est conservé 10 secondes par IP pour éviter de relancer une inférence coûteuse à chaque paquet, sans retarder les alertes ML.

### 5.4 Entraînement sur un dataset CSV réel

Dans la vue **Simulation et entraînement IA**, le bloc **Entraînement Modèle IA** contient directement le sélecteur de fichier CSV :

1. Choisir un fichier CSV (format natif 15 features + `label`, ou dataset **UNSW-NB15 brut**).
2. L'upload affiche le format détecté, le nombre de lignes et la répartition normal/attaque.
3. Lancer l'entraînement depuis le même bloc ; suivre la progression via `/ml/status`.
4. À la fin, une carte **Rapport d'entraînement** apparaît dans le bloc : exactitude, précision, rappel, F1, volume de données, durée et appréciation qualitative (excellente, bonne, moyenne ou faible). Les mêmes données sont exposées par `GET /ml/status` dans le champ `report`.

Aucun pré-traitement manuel n'est nécessaire : `agent/dataset_adapter.py` convertit automatiquement les colonnes UNSW-NB15 et encode le label (`0 = normal`, `1 = attaque`). Les fichiers sont stockés dans `/tmp/soc_ml_uploads` ; si ce dossier est vidé au redémarrage du conteneur, ré-uploader le CSV pour obtenir un nouveau `dataset_id`.

---

## 6. Dépannage

| Symptôme | Cause probable | Action corrective |
|----------|---------------|-------------------|
| Frontend React ne charge pas | `soc-api` indisponible ou serveur Vite arrêté | `docker compose logs soc-api`, relancer `npm run dev` dans `frontend/` |
| Dashboard Streamlit ne charge pas | Service Streamlit en panne | `docker compose logs dashboard`, `docker compose restart dashboard` |
| Alerte absente malgré trafic connu | Worker de consommation arrêté, règle désactivée, fenêtre glissante non atteinte | Vérifier `/health/detailed` et `/health/worker`, `docker compose logs soc-api`, liste des règles activées |
| Blocage IP non effectif | IP loopback protégée, TTL expiré, pare-feu agent non joignable | Vérifier `blocked_ips`, contrainte `expires_at > blocked_at`, logs du capteur |
| `/health/detailed` dégradé (`postgres: indisponible`) | Base de données arrêtée, espace disque saturé | `docker compose logs postgres`, vérifier rétention TimescaleDB |
| `/health/worker` dégradé (`dlq_size` > 0) | Événements rejetés par le worker | `docker compose logs soc-api`, inspecter le dead-letter stream Redis |
| Logs JSON introuvables | Logs Console au lieu de JSON | Vérifier la variable `LOG_FORMAT=json` dans `.env` |

### 6.1 Logs structurés JSON

Tous les composants de la plateforme SOC émettent des logs au format JSON (niveau `INFO` minimum) :

```json
{"level": "INFO", "timestamp": "2026-11-05T10:00:00Z", "service": "soc-api", "event": "alert_created", "rule_id": "syn_flood", "source_ip": "198.51.100.66", "severity": "High"}
```

Consultation : `docker compose logs soc-api` (JSON brut, filtrable avec `jq`).

---

## 7. Sécurité

- Aucun secret n'est en dur dans le code ou la documentation. Les clés API proviennent exclusivement de variables d'environnement (`SOC_API_KEY`, `AGENT_*_KEY`).
- L'authentification API utilise `hmac.compare_digest` (comparaison à temps constant).
- L'anti-XSS est assuré par l'échappement automatique de React dans le frontend et par `escapeHtml()` dans l'ancien dashboard statique.
- Les adresses IP sont validées avant toute action de blocage (garde-fou `is_blockable_ip`).
- Aucun `shell=True` n'est utilisé dans les sous-processus (listes d'arguments uniquement).
- Le frontend transmet un rôle pessimiste (`analyst`, lecture seule) tant que le flux de connexion n'est pas rétabli ; les mutations requièrent les rôles `analyst_senior`/`admin`.

---

## 8. Critères d'acceptation (Definition of Done du guide)

| Critère | Statut | Mesure |
|---------|--------|--------|
| Document `docs/USER_GUIDE.md` présent | ✅ | Fichier créé à la racine de `docs/` |
| 8 sections couvertes (prise en main → sécurité) | ✅ | Sections 1 à 8 présentes |
| Aucun secret en dur dans les exemples | ✅ | Aucune occurrence de `dev-soc-master-key` ni `soc_dev_password` |
| Référence depuis `README.md` | ✅ | Lien ajouté dans la section Documentation |
| `RULES_CATALOG.md` à jour (métadonnées Phase 4) | ✅ | Colonnes `version`, `owner`, `status`, `fp_rate` ajoutées |
| Cohérence avec les ports réels (5173 / 8001 / 8501) | ✅ | Frontend React en local, API et Streamlit via Docker Compose |
| Contrat `/health/detailed` exact | ✅ | `status` (`ok`/`degraded`), `postgres`, `redis`, `timestamp` ; la file est dans `/health/worker` |

---

*Fin du guide.*