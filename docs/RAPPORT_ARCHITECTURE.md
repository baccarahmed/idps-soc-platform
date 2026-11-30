# Rapport d'architecture — IDPS + Plateforme SOC

> Document d'architecture logicielle — rôle : ingénieur / architecte systèmes.
> Portée : système complet (`agent/` + `soc_platform/` + `docker/` + `scripts/`).
> Version : 0.1.0. Date : 2026-10-13.

---

## 1. Fiche d'identité et résumé exécutif

| Élément | Valeur |
| :--- | :--- |
| Nom du projet | `idps-soc` — IDPS pédagogique + plateforme SOC corrélée |
| Langage | Python ≥ 3.11 (image Docker : 3.12-slim) |
| Sous-systèmes | **Capteur IDPS** (`agent/`) et **plateforme SOC centrale** (`soc_platform/`) |
| Volumétrie code | 76 fichiers `.py`, ≈ 6 700 lignes |
| Tests | 13 fichiers, 129 fonctions `test_*` |
| Stockage SOC | TimescaleDB (PostgreSQL 16) — 13 tables, hypertable `events` |
| File de messages | Redis Streams (groupe de consommateurs, acquittement) |
| API | FastAPI + Uvicorn (`:8001`), dashboard Streamlit (`:8501`) |
| IA | scikit-learn (RandomForest/SVM) côté capteur ; bonus LLM Gemini (optionnel) |

**Résumé.** Le système est décomposé en deux responsabilités nettement séparées.
Le **capteur IDPS** capture le trafic réseau (Scapy), détecte les intrusions par
règles et par Machine Learning, et applique une prévention locale (pare-feu,
blacklist, TCP RST). La **plateforme SOC centrale** agrège les événements de
plusieurs capteurs, les normalise en un schéma commun, les persiste dans une
base de séries temporelles, les corrèle en alertes puis en incidents, et
déclenche des playbooks SOAR (blocage, changement d'état, notification) avec une
traçabilité complète. Le tout est orchestré par `docker-compose`.

Le projet est piloté par un **cahier des charges** externe (non présent dans le
dépôt) dont les exigences sont tracées par les codes `BF01`–`BF08` (fonctionnel)
et `BNF01`–`BNF09` (non fonctionnel) ; ces codes apparaissent directement dans
les docstrings du code, ce qui constitue la colonne vertébrale de la traçabilité
(section 12).

---

## 2. Contexte et objectifs

### 2.1 Objectif pédagogique
Conçu dans un cadre académique (PFE / évaluation universitaire), le projet vise à
illustrer de bout en bout la chaîne de défense d'un SOC : **capture → détection →
collecte → normalisation → corrélation → incident → réponse automatisée**.
L'ancien prototype mono-processus (`soc/siem/`, `agent/`) a été conservé comme
socle historique et transformé en système distribué.

### 2.2 Objectifs techniques
1. Séparer physiquement la **détection locale** (capteur, près du trafic) de la
   **corrélation globale** (plateforme centrale, multi-capteurs).
2. Garantir la **non-perte** des événements (file durable) et l'**idempotence**
   (rejeu sans doublons).
3. Rendre les **règles et playbooks déclaratifs** (YAML) : ajouter une règle ne
   doit pas nécessiter de modifier le code.
4. Reproduire le comportement **live** et **rejeu pcap** avec le même chemin de
   code (démonstration fiable et mesurable).
5. Assurer une **traçabilité** complète des décisions et actions (audit
   append-only).

### 2.3 Scénario de référence
Le scénario de démonstration (§6.1 du cahier) est un **brute-force SSH** :
10 échecs d'authentification depuis une même source en 60 s → alerte → incident
→ playbook qui bloque la source 1 h, passe l'incident en `CONTAINED` et notifie
l'analyste.

---

## 3. Périmètre : besoins fonctionnels et non fonctionnels

Les codes ci-dessous sont ceux utilisés dans le code source (docstrings) — ils
constituent la matrice de traçabilité.

### 3.1 Fonctionnel (BF)
| Code | Exigence | Où c'est implémenté |
| :--- | :--- | :--- |
| BF01 | Collecte d'événements multi-sources (REST, syslog) | `collector/ingestion.py`, `collector/syslog.py` |
| BF02 | Normalisation vers un schéma commun | `normalizer/`, `db/models.py::Event` |
| BF03 | Corrélation par règles déclaratives | `correlation/engine.py`, `config/rules/*.yaml` |
| BF04 | Gestion du cycle de vie des incidents | `incident/manager.py`, `db/models.py::Incident` |
| BF05 | Enrichissement Threat Intelligence (VT/MISP/ClamAV) | `enrichment/` (**squelette**) |
| BF06 | Réponse automatisée SOAR (playbooks) | `soar/runner.py`, `soar/actions.py`, `config/playbooks/*.yaml` |
| BF07 | Couverture réseau / MITRE ATT&CK | `AttackPhase`, `TECHNIQUE_PHASE` |
| BF08 | API backend | `api/server.py` |

### 3.2 Non fonctionnel (BNF)
| Code | Exigence | Mise en œuvre |
| :--- | :--- | :--- |
| BNF01 | Volumétrie : séries temporelles | hypertable TimescaleDB `events` |
| BNF02 | Aucune perte / au-moins-une-fois | Redis Streams + `XACK` après stockage |
| BNF03 | Authentification (aucun secret en dur) | `X-API-Key` + `hmac.compare_digest` ; `pydantic-settings` |
| BNF04 | Traçabilité des décisions/actions | tables `actions`, `incident_transitions` (append-only) |
| BNF05 | Maintenabilité | Ruff + Black + pre-commit + typage |
| BNF06 | *(selon cahier — non explicité dans le code)* | — |
| BNF07 | Configuration déclarative | `config/models.py` + `config/loader.py` (YAML) |
| BNF08 | Portabilité (poste / VM / conteneur) | configuration 100 % environnement, Docker multi-cible |
| BNF09 | Modèle de menace simplifié / testabilité | jeu d'opérateurs fermé, projection MITRE simplifiée |

---

## 4. Vue d'ensemble

### 4.1 Diagramme de contexte

```mermaid
flowchart LR
    subgraph Reseau["Réseau supervisé"]
        T[Trafic HTTP/SSH/DNS/<br/>attaques]
    end

    subgraph Capteur["Capteur IDPS (agent/)"]
        SN[PacketSniffer<br/>Scapy promisc]
        EX[extraction.py<br/>extract_packet_data]
        DE[DetectionEngine<br/>règles + ML]
        PV[PreventionSystem<br/>pare-feu + blacklist]
        GUI[GUI Tkinter]
    end

    subgraph Plat["Plateforme SOC (soc_platform/)"]
        API[API REST :8001]
        SYS[Collecteur syslog :514]
        Q[(Redis Streams)]
        W[Worker XREADGROUP→XACK]
        NORM[Normalizer]
        DB[(TimescaleDB)]
        CORR[CorrelationEngine]
        INC[IncidentService]
        SOAR[SoarRunner]
    end

    DASH[Dashboard Streamlit :8501]

    T --> SN --> EX --> DE --> PV
    DE --> GUI
    DE -- alertes/events REST --> API
    API --> Q
    SYS --> Q
    Q --> W --> NORM --> DB
    W --> CORR --> INC --> SOAR
    DB --> DASH
    SOAR -- block_ip --> PV
```

### 4.2 Séparation des responsabilités

| Sous-système | Rôle | Technos clés | Dépendances lourdes |
| :--- | :--- | :--- | :--- |
| `agent/` | Détection et prévention **locales**, GUI | Scapy, scikit-learn, Tkinter, SQLite | `requirements-agent.txt` |
| `soc_platform/` | Collecte, corrélation, incidents, SOAR **globaux** | FastAPI, SQLAlchemy/asyncpg, Redis, TimescaleDB | `requirements-soc.txt` |

La séparation est **physique** : l'image Docker cible `soc` ne contient **jamais
Scapy** (voir `docker/Dockerfile` et le commentaire de `requirements-soc.txt`).
Le capteur peut tourner sans la plateforme ; la plateforme peut recevoir des
événements d'autres sources (syslog, générateur, futur Suricata).

---

## 5. Architecture du capteur IDPS (`agent/`)

### 5.1 Composition interne

```mermaid
flowchart TD
    MAIN[IDPS_Core<br/>main.py] --> SN[PacketSniffer Thread<br/>sniffing.py]
    SN -->|PACKET_QUEUE| AL[_analysis_loop Thread]
    AL --> DE[DetectionEngine<br/>detection.py]
    DE --> ML[MLModel<br/>ml_model.py]
    DE --> PV[PreventionSystem<br/>prevention.py]
    DE --> LG[Logger<br/>logger.py]
    PV --> DBS[(SQLite<br/>database.py)]
    LG --> DBS
    LG --> LOGF[ids.log<br/>RotatingFileHandler]
    AL -->|GUI_QUEUE| GUI[IDPS_GUI Tkinter<br/>gui.py]
```

### 5.2 Rôle des modules

| Module | Lignes | Responsabilité |
| :--- | ---: | :--- |
| `main.py` | 229 | Orchestrateur `IDPS_Core` : threads + 2 queues thread-safe (`PACKET_QUEUE`, `GUI_QUEUE`), cycle start/stop, vérification des privilèges admin. |
| `sniffing.py` | 97 | `PacketSniffer(Thread)` : capture Scapy en mode promiscuous (`store=0`), pousse `(packet, data)` dans la queue. |
| `extraction.py` | 137 | `extract_packet_data(packet, ts)` **partagée live + rejeu** ; `is_blockable_ip()` : garde-fou central de blocage. |
| `detection.py` | 373 | `DetectionEngine` : 4 détecteurs par règles (SYN Flood, Port Scan, UDP Flood, ARP Spoofing) + détection comportementale ML ; cooldown 60 s. |
| `ml_model.py` | 192 | `MLModel` : RandomForest ou SVM, dataset **simulé**, persistance `ml_model.pkl` (joblib/pickle). |
| `prevention.py` | 169 | `PreventionSystem` : blacklist (fichier + SQLite), pare-feu OS (`netsh`/`iptables`), envoi TCP RST. |
| `logger.py` | 80 | `Logger` : `RotatingFileHandler` (5 Mo, 1 backup) + persistance SQLite. |
| `database.py` | 113 | `DatabaseManager` : SQLite (`logs`, `blacklist`, `traffic_stats`), connexion unique. |
| `gui.py` | 553 | `IDPS_GUI` (Tkinter) : table des événements, gestion des IP bloquées, export, choix d'interface. |

### 5.3 Le point d'architecture le plus important : le temps

L'horodatage injecté dans `extract_packet_data` est l'horodatage **du paquet**
(`time.time()` en live, `float(pkt.time)` en rejeu), **jamais** l'heure de
traitement. Toutes les fenêtres glissantes du moteur (`_clean_history`,
`_should_alert`, fenêtre ML) se calculent sur cette valeur. C'est ce qui garantit
que **la démonstration rejouée est équivalente à la capture réelle** : sans cela,
les fenêtres se contracteraient sur l'instant de lecture, tous les seuils
sauteraient en même temps, et la détection « semblerait parfaite » sans valeur.
Ce choix est documenté explicitement dans `extraction.py` et couvert par la suite
`tests/unit/test_time_base.py` (17 tests dédiés).

### 5.4 Décision et prévention en cascade
`DetectionEngine.analyze_packet` applique, dans l'ordre :
1. ignorer le loopback (anti auto-blocage) ;
2. pré-vérification de la blacklist → `drop` ;
3. règles SIGNATURE → `block` (High/Critical), `ask` (Medium), `alert` ;
4. détection ML (fenêtre 5 s par IP, vérification 1×/s) ;
5. `Normal Traffic` → `monitor`.

La décision de blocage traverse un **garde-fou** : `is_blockable_ip()` exclut
loopback, link-local, multicast, broadcast, `0.0.0.0`. Les plages privées
**restent bloquables** (c'est la cible d'attaque privilégiée).

### 5.5 Limites connues du capteur
- ML entraîné sur un **dataset synthétique** (dans `ml_model.py`) — la roadmap
  vise UNSW-NB15 (`requirements-agent.txt` le mentionne).
- `PreventionSystem` est **Windows-first** (`netsh`) ; le chemin `iptables`
  existe mais n'est pas testé sur une machine Linux réelle.

---

## 6. Architecture de la plateforme SOC (`soc_platform/`)

### 6.1 Architecture en couches

```mermaid
flowchart LR
    subgraph Entree["1. Collecte"]
        ING[ingestion.py<br/>POST /events, /events/batch]
        SY[syslog.py<br/>UDP/TCP 514]
    end
    subgraph File["2. File durable"]
        Q[queue.py<br/>RedisStreamQueue]
    end
    subgraph Trait["3. Traitement"]
        WK[worker.py<br/>read→persist→ack]
        NM[normalizer/<br/>schema, normalizer, assets]
        ST[db/store.py<br/>insert_many idempotent]
    end
    subgraph Analytics["4. Analyse"]
        CE[correlation/engine.py]
        PL[correlation/pipeline.py]
        IM[incident/manager.py]
        SO[soar/runner.py + actions.py]
    end
    subgraph Sortie["5. Restitution"]
        DB[(TimescaleDB)]
        DS[dashboard Streamlit]
    end
    ING --> Q
    SY --> Q
    Q --> WK --> NM --> ST --> DB
    WK --> PL
    PL --> CE
    PL --> IM
    PL --> SO
    SO --> ST
    DB --> DS
```

### 6.2 Couche 1 — Collecte (`collector/`)

**`ingestion.py`** expose deux endpoints FastAPI :
- `POST /events/batch` et `POST /events` (HTTP **202 Accepted**) ;
- validation Pydantic (`NormalizedEvent`) avant mise en file ;
- authentification `X-API-Key` : la clé SOC **ou** l'une des clés agents, en
  comparaison **à temps constant** (`hmac.compare_digest`) — BNF03.

**`syslog.py`** démarre deux serveurs asyncio (UDP et TCP sur `:514`) via le
`lifespan` de l'API. `SyslogParser.parse` normalise puis enrichit par les
attributs d'actif. Un message illisible **n'arrête jamais** le collecteur
(`try/except` + log).

### 6.3 Couche 2 — File durable (`collector/queue.py`)

`RedisStreamQueue` s'appuie sur **Redis Streams** avec un groupe de consommateurs :
- `XADD` persistant (AOF activé dans le compose) → au-moins-une-fois ;
- `XREADGROUP` → traitement équitable entre workers ;
- `XACK` **uniquement après stockage** → zéro perte ;
- l'idempotence finale est assurée en aval par la contrainte d'unicité de `events`.
`InMemoryQueue` fournit la même interface pour les tests hors Redis (protocole
`EventQueue`).

### 6.4 Couche 3 — Normalisation et persistance

**Schéma commun** (`normalizer/schema.py::NormalizedEvent`) : `agent_id`,
`timestamp` (forcé en UTC si naïf), `event_type`, IP/ports, `user_name`, `host`,
`rule_id`, `severity`, `raw_message`, `mitre_technique`, `ml_score` (borné 0–1).
`as_dict()` produit un JSON « haut » (None exclus) pour Redis/DB.

**Trois adaptateurs** (`normalizer/normalizer.py`) :
| Adapter | Source | Remarques |
| :--- | :--- | :--- |
| `from_idps_alert` | alertes JSON du capteur | entrée REST (V9) |
| `from_syslog` | RFC3164 / RFC5424 | focus SSH (`Failed/Accepted password`) → `T1110` |
| `from_suricata` | `eve.json` line-delimited | prévu (W5) |

Toute source inexploitable retourne `None` : la ligne est jetée, le collecteur
continue (robustesse).

**Persistance** (`db/store.py::AsyncEventStore`) :
- `upsert_agents` déclare les sources avant insertion (satisfait la FK) ;
- `insert_many` fait `INSERT ... ON CONFLICT DO NOTHING` sur
  `(agent_id, fingerprint, timestamp)` → **rejeu idempotent** ;
- `fingerprint` = `sha256` de champs stables, calculé côté capteur **ou** en
  fallback côté SOC (`make_fingerprint`) ;
- `insert_blocked` et `insert_action` supportent le SOAR et l'audit.

### 6.5 Couche 4 — Corrélation, incidents et SOAR

**`correlation/engine.py::CorrelationEngine`** est **pur et déterministe** (aucune
I/O) : fenêtres glissantes par règle **et** par groupe (`group_by`, ex. `src_ip`) ;
tire une alerte quand le seuil est atteint dans la fenêtre. Les alias de champs
YAML (`src_ip→source_ip`, `ts→timestamp`, `user→user_name`) sont résolus. La
projection MITRE (§5.5) est faite par `TECHNIQUE_PHASE` (T1110 → `EXPLOITATION`).

**`correlation/pipeline.py::Pipeline`** orchestre un lot d'événements :
`persist` → `engine.process` pour chacun → pour chaque alerte : `incident_sink`
puis `soar.run`. Toutes les dépendances sont **injectées**, ce qui rend le
pipeline entièrement testable hors Redis/Timescale.

**`incident/manager.py::IncidentService`** : `make_reference`
(`SOC-YYYYMMDD-HHMMSS-XXXX`), création d'incident `NEW`, `transition()` append-only.

**`soar/`** :
- `playbook.py::plan` : planification **pure** des pas (règle la disponibilité :
  IP absente, statut invalide, action inconnue) ;
- `runner.py::SoarRunner` : exécute les pas via des **effecteurs injectés**,
  respecte `requires_approval`, trace chaque action (`actions`) ;
- `actions.py::BlockManager` : blocage avec **TTL obligatoire** (insertion
  `blocked_ips` + appel de l'API de prévention du capteur via `AgentBlockClient`).

### 6.6 Couche 5 — API d'assemblage (`api/server.py` + `scripts/run_api.py`)

`create_app(settings, queue, pipeline, syslog_enabled)` est une **fabrique
injectable** : en test, la file est en mémoire et le pipeline absent (pas de DB,
pas de socket). Le `lifespan` démarre les serveurs syslog et le worker.

`scripts/run_api.py::build_app` **assemble le système réel** : migrations Alembic
(`upgrade head`, idempotent) puis pipeline complet (store async, moteur de
corrélation depuis les YAML, incidents, SOAR avec effecteurs
`block_ip`/`set_status`/`notify`). Uvicorn écoute `:8001`.

---

## 7. Flux bout-en-bout (scénario brute-force SSH)

```mermaid
sequenceDiagram
    participant SSH as Serveur SSH
    participant SY as Collecteur syslog :514
    participant Q as Redis Streams
    participant W as Worker
    participant ST as AsyncEventStore
    participant CE as CorrelationEngine
    participant IM as IncidentService
    participant SO as SoarRunner
    participant AG as Capteur (block_ip)

    SSH->>SY: "Failed password for root from 198.51.100.66 port ..."
    SY->>Q: push(NormalizedEvent, ssh_auth_failure, T1110)
    W->>Q: XREADGROUP
    W->>ST: insert_many (idempotent)
    W->>CE: process(event)
    Note over CE: 10 échecs / 60 s depuis même src_ip
    CE-->>W: FiredAlert(High, ssh_bruteforce)
    W->>IM: open_incident(alert)
    IM-->>W: incident NEW (SOC-20261013-...)
    W->>SO: run(alert, incident_id)
    SO->>ST: insert_blocked(TTL=3600)
    SO->>AG: block_ip(198.51.100.66, 3600)
    SO->>IM: transition(CONTAINED)
    SO->>ST: insert_action (audit append-only)
    W->>Q: XACK
```

Ce chemin est couvert par `tests/unit/test_pipeline_e2e.py`
(`test_vertical_slice_generates_blocks`) avec des dépendances factices.

---

## 8. Modèle de données (TimescaleDB / PostgreSQL 16)

`db/models.py` déclare **13 tables** : 10 structurantes + 3 de support.

| Table | Rôle | Points clés |
| :--- | :--- | :--- |
| `events` | événements normalisés | **hypertable** sur `timestamp` ; PK composite `(event_id, timestamp)` ; unique `(agent_id, fingerprint, timestamp)` |
| `alerts` | verdict d'une règle/ML | `decision` contrainte (`monitor/block/drop/allow`) ; `incident_id` FK |
| `incidents` | unité de travail analyste | `reference` unique, `status`, `severity`, `phase` |
| `incident_transitions` | audit de cycle de vie | `from_status`/`to_status`, `actor_type`, `playbook_run_id` |
| `observables` | indicateurs d'un incident | unique `(incident_id, type, value)` |
| `enrichments` | résultats TI | `source` = virustotal/misp/clamav/**gemini** ; `detail` JSONB |
| `playbooks` / `playbook_runs` | registre & exécutions SOAR | `definition` JSONB, `log` JSONB |
| `assets` | inventaire pour normalisation | `ip` unique, `criticality`, `tags[]` |
| `rules` | registre des règles | `definition` JSONB |
| `agents` (support) | sources/capteurs | `api_key_hash`, `last_seen` |
| `blocked_ips` (support) | journal des blocages | contrainte `expires_at > blocked_at` (TTL) |
| `actions` (support) | audit append-only | `human_approved`, `justification`, `metadata` JSONB |

**3 types énumérés natifs** : `incident_status`, `severity_level`,
`attack_phase` (phases MITRE simplifiées).

**Notes de conception importantes :**
- TimescaleDB impose que la colonne de partitionnement figure dans toute PK/index
  unique → PK composite et unicité étendue sur `events`.
- `alerts.event_id` est un **lien logique sans FK** : TimescaleDB interdit de
  référencer une hypertable (commentaire explicite dans le modèle).
- Migration `0001_initial.py` : le DDL est **compilé depuis la metadata
  SQLAlchemy** (garantit la cohérence), puis `create_hypertable('events', ...)`.

---

## 9. Sécurité

| Domaine | Mesure | Référence |
| :--- | :--- | :--- |
| Authentification agents→SOC | `X-API-Key` (clé SOC ou clé agent), comparaison `hmac.compare_digest` | `collector/ingestion.py:25` — BNF03 |
| Secrets | Aucun secret en dur : `pydantic-settings` lit l'environnement/`.env` | `config/settings.py` — BNF08 |
| Anti auto-blocage | Loopback exclu de toute décision de blocage | `extraction.py::is_blockable_ip` |
| TTL de blocage | Contrainte SQL `expires_at > blocked_at` | `db/models.py::BlockedIP` |
| Audit | Tables `actions` et `incident_transitions` (append-only) | BNF04 |
| Isolation réseau | PostgreSQL **non exposé** sur l'hôte (réseau `soc-net` uniquement) | `docker-compose.yml` |
| Idempotence | `fingerprint` sha256 + `ON CONFLICT DO NOTHING` | `db/store.py` |

### 9.1 Points de vigilance (à traiter avant toute mise en production)

> **1. Secrets versionnés.** Deux fichiers sensibles sont présents dans le
> dépôt : `.insforge/project.json` (clé API en clair) et un `.env` /
> `.env.local`. **Toute clé exposée doit être révoquée et régénérée.** Le
> `.env.example` n'utilise plus que des placeholders `<secret-32-car-min>` ;
> voir `README.md` § 9 pour la procédure de rotation.

> **2. Clés dans le compose — corrigé.** `docker-compose.yml` n'embarque plus de
> clé `dev-*` en dur : toutes les valeurs sont interpolées depuis `.env` et les
> secrets obligatoires font l'objet d'un fail-fast. Les ports `5432`/`6379` ne
> sont plus publiés et Redis exige `requirepass` (conteneurs à recréer).

> **3. Dépôt Git incohérent.** Le `git log`/`origin` du dossier pointe vers un
> autre projet (`https://github.com/baccarahmed/samurai.git`, commits
> « samurai-nutrition »). Le code IDPS/SOC n'est donc **pas** dans un dépôt dédié.

> **4. API syslog non authentifiée.** Le collecteur syslog `:514` accepte
> n'importe quelle source : à restreindre par ACL/hôte de confiance.

> **5. Enrichissement TI absent.** `enrichment/` est un squelette : BF05 n'est
> pas opérationnel (pas d'appel VirusTotal/MISP/ClamAV réels).

---

## 10. Déploiement (Docker)

### 10.1 Image multi-cible
Un seul `docker/Dockerfile` produit **deux images** via `--target` :
- `agent` : Scapy + scikit-learn (+ `libpcap-dev`, `tshark`), `CMD` par défaut
  sur `ingest_replay.py` ;
- `soc` : FastAPI + asyncpg, **sans Scapy**, expose `:8001`.

Base commune : `python:3.12-slim` (choix justifié dans le Dockerfile : numpy ≥ 2
n'a pas de wheels cp313).

### 10.2 Orchestration (`docker-compose.yml`, projet `soc`)

| Service | Image / cible | Port | Rôle |
| :--- | :--- | :--- | :--- |
| `postgres` | `timescale/timescaledb:latest-pg16` | interne | hypertable `events` (BNF01) |
| `redis` | `redis:7-alpine` (AOF) | interne | file durable + cache (BNF02) |
| `soc-api` | build target `soc` | `8001` | API + syslog + worker |
| `dashboard` | build target `soc` | `8501` | Streamlit analyste |
| `pcapgen` | target `agent`, profil `init` | — | génère `demo_attacks.pcap` |
| `agent-1/2/3` | target `agent` | — | rejouent le même pcap |

**Points de conception :**
- Seuls `8001` et `8501` sont exposés sur l'hôte ; PostgreSQL/Redis restent
  **internes** au réseau `soc-net`.
- Les trois agents rejouent le même pcap avec des `agent_id`/segments distincts :
  la corrélation multi-capteurs observée est **réellement multi-processus**, pas
  une simulation interne.
- `healthcheck` sur postgres/redis et `depends_on: condition: service_healthy`.

### 10.3 Commandes de mise en route
```bash
docker compose --profile init run --rm pcapgen   # génère le pcap de démo
docker compose up -d                             # SOC + 3 agents
# API      : http://localhost:8001/docs
# Dashboard: http://localhost:8501
```

---

## 11. Qualité et tests

| Outil | Configuration | Portée |
| :--- | :--- | :--- |
| **Ruff** | `pyproject.toml` (E, F, I, UP, B, W ; ligne 100) | lint |
| **Black** | ligne 100, cible py311 | formatage |
| **pre-commit** | trailing-whitespace, check-yaml, **detect-private-key**, ruff, black | garde-fous |
| **pytest** | `testpaths=["tests"]`, `--strict-markers` | 13 fichiers, 129 tests |

**Couverture notable** (fichiers `tests/unit/`) :
- `test_time_base.py` (17 tests) : cœur du modèle temporel du capteur ;
- `test_correlation_engine.py` / `test_correlator.py` : fenêtres, groupes, cooldown ;
- `test_pipeline_e2e.py` : tranche verticale génération → blocage ;
- `test_replay_e2e.py`, `test_generator.py`, `test_extraction.py` ;
- `test_ingestion.py` : auth API (clé absente/valide/invalide) ;
- `test_normalizer.py`, `test_syslog_parser.py`, `test_schema.py`,
  `test_soar_playbook.py`, `test_config_loader.py`.

**Exécution :**
```bash
pip install -e ".[dev]"
pytest
ruff check . 
black --check .
```

---

## 12. Matrice de traçabilité (extrait)

| Exigence | Composant | Preuve (test/code) |
| :--- | :--- | :--- |
| BF01 collecte | `ingestion.py`, `syslog.py` | `test_ingestion.py`, `test_syslog_parser.py` |
| BF02 normalisation | `normalizer/`, `Event` | `test_normalizer.py`, `test_schema.py` |
| BF03 corrélation | `engine.py`, `*.yaml` | `test_correlation_engine.py` |
| BF04 incidents | `manager.py`, `Incident` | `test_config_loader.py` (enums) |
| BF05 enrichissement | `enrichment/` | *squelette — non couvert* |
| BF06 SOAR | `soar/*` | `test_soar_playbook.py`, `test_pipeline_e2e.py` |
| BNF02 non-perte | Redis Streams + `XACK` | `test_ingestion.py`, `queue.py` |
| BNF03 auth | `hmac.compare_digest` | `test_ingestion.py` |
| BNF05 maintenabilité | Ruff/Black/pre-commit | `pyproject.toml`, `.pre-commit-config.yaml` |
| BNF07 déclaratif | `config/loader.py` | `test_config_loader.py` |

---

## 13. État d'implémentation

| Domaine | État | Détail |
| :--- | :--- | :--- |
| Capteur (détection + prévention + GUI) | ✅ Opérationnel | live + rejeu pcap |
| Collecte REST + syslog | ✅ Opérationnel | auth `X-API-Key` |
| File durable Redis | ✅ Opérationnel | au-moins-une-fois + idempotence |
| Normalisation (IDPS/syslog/Suricata) | ✅ Opérationnel | 3 adaptateurs |
| Persistance TimescaleDB | ✅ Opérationnel | 13 tables, hypertable |
| Corrélation + pipeline | ✅ Opérationnel | déterministe, testé |
| Incidents | ✅ Opérationnel | création + transitions |
| SOAR (blocage/statut/notify) | ✅ Opérationnel | TTL + audit |
| Règles & playbooks YAML | ✅ (1 règle de démo) | `ssh_bruteforce` |
| **Enrichissement TI (BF05)** | ⚠️ Squelette | `enrichment/__init__.py` vide |
| **Bonus LLM Gemini** | ⚠️ Optionnel | activé si `GEMINI_API_KEY` |
| **Dashboard Streamlit** | ❌ Absent | `soc/dashboard/app.py` référencé dans le compose mais manquant |
| **Endpoints incidents/alertes** | ❌ Absents | l'API n'expose que `/events*` et `/health` |
| **Admin assets/rules sync** | ❌ Absent | pas d'API de synchronisation YAML→DB |
| Prototype legacy `soc/siem/` | 🗄️ Conservé | `correlator.py`, `schema.sql`, `validate_schema.py` |

> ⚠️ Le service `dashboard` du compose lance `streamlit run soc/dashboard/app.py`,
> or seul un `__init__.py` existe dans `soc/dashboard/`. **Ce service ne démarrera
> pas en l'état** : c'est une cible à implémenter.

---

## 14. Risques, limites et perspectives

### 14.1 Limites
1. **ML synthétique** : le modèle est entraîné sur des données simulées ; la
   roadmap indique un réapprentissage sur UNSW-NB15.
2. **Enrichissement TI non branché** (BF05) : observables et table `enrichments`
   existent, mais aucun connecteur n'est câblé.
3. **Dashboard manquant** : la restitution analyste n'est pas livrée.
4. **Testabilité partielle du capteur** : la GUI Tkinter (553 lignes) et le
   pare-feu OS ne sont pas couverts par des tests.
5. **`detect-private-key`** : le hook pre-commit existe mais les secrets
   présents dans `.insforge/` montrent qu'il n'est pas appliqué.

### 14.2 Perspectives
- Implémenter `soc/dashboard/app.py` (Streamlit + Plotly déjà dans les deps).
- Exposer les endpoints REST incidents/alertes/playbooks (lecture + actions).
- Brancher les connecteurs BF05 (VirusTotal, MISP via `taxii2-client`/`stix2`,
  ClamAV) et le scheduling (`APScheduler` déjà présent).
- Ajouter Suricata comme source amont (`from_suricata` déjà écrit).
- Retravailler le ML sur des datasets réels et mesurer rappel/précision via le
  **ground truth** (`data/pcap/ground_truth.json`).
- Purger/rotater les secrets exposés et migrer le sous-projet vers un dépôt Git
  dédié.

---

## 15. Annexes

### 15.1 Arborescence synthétique
```
idps_project/
├── agent/                     # capteur IDPS (Scapy, ML, Tkinter)
│   ├── main.py / detection.py / extraction.py / sniffing.py
│   ├── ml_model.py / prevention.py / logger.py
│   ├── database.py / gui.py
├── soc_platform/              # plateforme SOC centrale
│   ├── api/server.py
│   ├── collector/{ingestion,queue,syslog,worker}.py
│   ├── config/{settings,models,loader}.py + rules/ + playbooks/
│   ├── normalizer/{schema,normalizer,assets}.py
│   ├── db/{base,models,store}.py + migrations/
│   ├── correlation/{engine,pipeline}.py
│   ├── incident/manager.py
│   ├── soar/{playbook,runner,actions}.py
│   ├── enrichment/            # squelette (BF05)
│   └── scripts/{run_api,generate_events}.py
├── soc/                       # prototype legacy + dashboard (à implémenter)
│   ├── siem/{correlator.py,schema.sql,validate_schema.py}
│   └── dashboard/             # __init__.py seul
├── scripts/{generate_attacks,ingest_replay}.py
├── tests/{test_config_loader.py, unit/*}
├── docker/Dockerfile
├── docker-compose.yml
├── pyproject.toml
├── requirements-agent.txt / requirements-soc.txt
└── data/pcap/{demo_traffic.pcap,ground_truth.json}
```

### 15.2 Variables d'environnement (extrait de `.env.example`)
| Variable | Usage |
| :--- | :--- |
| `POSTGRES_*` | connexion TimescaleDB |
| `SOC_API_KEY`, `AGENT_{1,2,3}_KEY` | authentification collecteur |
| `GEMINI_API_KEY`, `LLM_PROVIDER` | bonus LLM (mode dégradé si vide) |
| `VIRUSTOTAL_API_KEY`, `MISP_URL/API_KEY`, `CLAMAV_HOST/PORT` | enrichissement BF05 |

### 15.3 Glossaire
- **IDPS** : Intrusion Detection and Prevention System.
- **SOC** : Security Operations Center.
- **SOAR** : Security Orchestration, Automation and Response.
- **MITRE ATT&CK** : référentiel de techniques adverses (ici simplifié en phases).
- **Hypertable** : table TimescaleDB partitionnée automatiquement par le temps.
- **Au-moins-une-fois** : garantie de livraison d'un message ≥ 1 fois (d'où le
  besoin d'idempotence en aval).

---

*Fin du rapport.*

---

## 16. Mise à jour conformité (P0–P2)

La matrice détaillée exigence/preuve/fichier est maintenue dans `docs/MATRICE_CONFORMITE.md`.

### Implémentations réalisées dans ce lot
- **BF03/P0.3**: opérateurs numériques `gt/lt/gte/lte` dans le moteur de corrélation.
- **BF04/P0.2**: graphe de transitions imposé (`InvalidTransitionError`/409), seuil de création incident configurable `INCIDENT_MIN_SEVERITY` (défaut `High`).
- **BF08/P0.1**: CRUD API incidents/alerts et CRUD+run playbooks exposés via FastAPI/OpenAPI.
- **BF05/P0.4**: enrichissement TI best-effort (VT/AbuseIPDB/GreyNoise/OTX/MISP/ClamAV optionnels), cache TTL + rate-limit VT, persistance enrichissements et liaison observable.
- **BF06/P0.5**: effecteurs SOAR `notify/webhook/misp_push` câblés; notification/trigger playbook sur transition d'incident.
- **P1.3**: doublon `/events/idps` supprimé/couvert par test OpenAPI.
- **BNF01/BNF08**: scripts `scripts/demo_scenarios.py` et `scripts/bench_perf.py`; procédure VM/pfSense dans `docs/DEPLOYMENT_VM_PFSENSE.md`.

### Preuves tests (locales)
```bash
python -m pytest tests/unit/test_p0_api.py tests/unit/test_p0_enrichment_soar.py \
  tests/unit/test_p0_compliance.py tests/unit/test_correlation_engine.py \
  tests/unit/test_pipeline_e2e.py tests/unit/test_soar_playbook.py -q
python scripts/demo_scenarios.py
```

### Limites restantes
- Preuves runtime Docker/VM/pfSense/bench charge réelle non exécutées dans ce workspace.
- UI BF07 complète (timeline/enrichissements/gestion avancée) reste à finaliser côté React.
- Connecteurs TI externes et ClamAV nécessitent services configurés pour validation end-to-end.
