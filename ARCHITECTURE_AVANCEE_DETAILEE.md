# Architecture Avancée Globale Détaillée — Projet IDPS SOC v2

**Document technique académique**  
**Version :** 1.0  
**Date :** 01 décembre 2026  
**Langue :** français  
**Domaine :** Cybersécurité — SOC — IDS/IPS — Détection d'intrusion

---

## 1. Résumé exécutif

Le projet **IDPS SOC v2** est une plateforme de Security Operations Center (SOC) complète, orientée analyste, destinée à la détection, au triage, à l'investigation et à la réponse aux incidents de sécurité réseau et hôte. Elle repose sur une architecture **modulaire en 7 couches**, distribuée entre :

- **Frontend** : React 18 + Vite (design system cyberpunk OLED)
- **Backend** : FastAPI (port 8001), >40 endpoints REST agrégés
- **Base de données** : PostgreSQL / TimescaleDB (séries temporelles)
- **Broker / Cache** : Redis Streams (ingestion, file d'attente)
- **Capteurs (agents)** : Python + Scapy (capture réseau, détection par règles + ML, prévention IP)
- **Orchestration** : Docker Compose (SOC + 3 agents + bases de données)

L'architecture respecte un **design system strict** (tokens CSS, sévérités cohérentes, espacement 4/8px, animations ≤300ms, français uniquement, accessibilité AA).

---

## 2. Architecture Globale — Vue d'ensemble

Le diagramme ci-dessous représente l'architecture complète du système, du capteur réseau à la visualisation analyste, en passant par l'ingestion, la détection, le stockage et la prévention.

```mermaid
graph TB
    %% ==================== COUCHE 1 : CAPTURE ====================
    subgraph C1 [Couche 1 — Capture / Sensors]
        direction TB
        TAP[🛰️ TAP / Mirror Port]
        NIC[🌐 NIC eth0 — Mode promiscuité]
        SCAPY[🐍 Scapy Sniffer — Capture paquets]
        LOGS[📋 Logs hôtes — SSH, Apache, FIM]
        TAP --> NIC
        NIC --> SCAPY
        SCAPY --> LOGS
    end

    %% ==================== COUCHE 2 : COLLECTEUR ====================
    subgraph C2 [Couche 2 — Collecteur / Ingestion]
        direction TB
        REST[🔌 REST Collector]
        REDIS[📡 Redis Streams — File d'ingestion]
        NORM[🔄 Normalizer — Schéma commun]
        SYSLOG[📜 Syslog Ingestion]
        REST --> REDIS
        REDIS --> NORM
        SYSLOG --> NORM
    end

    %% ==================== COUCHE 3 : DÉTECTION RÈGLES ====================
    subgraph C3 [Couche 3 — Rules Engine]
        direction TB
        YAML[📄 Règles YAML déclaratives]
        CORR[⚙️ Moteur de corrélation]
        SEUIL[📊 Seuils & fenêtre glissante]
        MITRE[🎯 MITRE ATT&CK Mapping]
        YAML --> CORR
        CORR --> SEUIL
        SEUIL --> MITRE
    end

    %% ==================== COUCHE 4 : DÉTECTION ML ====================
    subgraph C4 [Couche 4 — Détection ML]
        direction TB
        RF[🌲 RandomForest]
        ISO[🌳 Isolation Forest]
        UNSW[📊 Dataset UNSW-NB15]
        SCORE[🎯 Score ML 0-100]
        RF --> SCORE
        ISO --> SCORE
        UNSW --> RF
        UNSW --> ISO
    end

    %% ==================== COUCHE 5 : STOCKAGE ====================
    subgraph C5 [Couche 5 — Events / Stockage]
        direction TB
        PG[(🐘 PostgreSQL / TimescaleDB)]
        IDX[🔍 Indexation séries temporelles]
        TI[🛡️ Enrichissement TI — VirusTotal, MISP, ClamAV]
        PG --> IDX
        PG --> TI
    end

    %% ==================== COUCHE 6 : PRÉVENTION ====================
    subgraph C6 [Couche 6 — Blocage / Prévention]
        direction TB
        BL[🚫 Liste noire IP]
        FW[🔥 IPTables / Netsh — Pare-feu OS]
        SOAR[🔄 SOAR Playbooks — Approbation]
        BL --> SOAR
        SOAR --> FW
    end

    %% ==================== COUCHE 7 : VISUALISATION ====================
    subgraph C7 [Couche 7 — Visualisation SOC]
        direction TB
        DASH[📊 Dashboard Traffic / Overview]
        KPI[📈 KPI temps réel]
        CHART[📉 Graphiques Chart.js]
        ALERT[🚨 Alert feed en direct]
        CMD[⌨️ Command Palette Ctrl+K]
        DASH --> KPI
        DASH --> CHART
        DASH --> ALERT
        DASH --> CMD
    end

    %% ==================== FLUX INTER-COUPES ====================
    C1 -->|Trafic brut + logs| C2
    C2 -->|Événements normalisés| C3
    C3 -->|Alertes brutes| C4
    C4 -->|Score + verdict| C5
    C5 -->|IP à bloquer (si critical)| C6
    C5 -->|Métriques enrichies| C7
    C7 -->|Feedback analyste / réglage règles| C3

    %% ==================== STYLES ====================
    style C1 fill:#0a0e27,stroke:#38bdf8,stroke-width:2px
    style C2 fill:#0a0e27,stroke:#3b82f6,stroke-width:2px
    style C3 fill:#0a0e27,stroke:#f97316,stroke-width:2px
    style C4 fill:#0a0e27,stroke:#f59e0b,stroke-width:2px
    style C5 fill:#0a0e27,stroke:#f59e0b,stroke-width:2px
    style C6 fill:#0a0e27,stroke:#ef4444,stroke-width:2px
    style C7 fill:#0a0e27,stroke:#3b82f6,stroke-width:2px

    style TAP fill:#0c130e,stroke:#38bdf8
    style NIC fill:#0c130e,stroke:#38bdf8
    style SCAPY fill:#0c130e,stroke:#38bdf8
    style LOGS fill:#0c130e,stroke:#38bdf8
```

---

## 3. Architecture Détaillée par Couche (7 couches + sous-composants)

### 3.1 Couche 1 — Capture / Sensors (NIDS + HIDS)

**Rôle :** Collecte du trafic réseau brut et des logs hôtes.

| Sous-composant | Technologie | Rôle détaillé | État de santé |
|----------------|-------------|---------------|---------------|
| TAP / Mirror Port | Matériel réseau | Copie du trafic vers le capteur | Online |
| NIC eth0 | Interface Linux | Mode promiscuité pour capture live | Online |
| Scapy Sniffer | Python + Scapy | Sniffing de paquets, extraction champs (IP, port, proto, flags) | Online |
| Logs hôtes | Fichiers rotatifs + SQLite | Authentification SSH, erreurs Apache, altérations FIM (intégrité fichier) | Dégradé |
| Agents Docker | agent-1, agent-2, agent-3 | Rejeu pcap, 3 agents virtuels avec `agent_id` distincts | Online |

**Modes d'exploitation :**
- **Temps réel** : `agent-live-1` (capture réseau live sur `eth0`)
- **Simulation** : Agents Docker `agent-1/2/3` (données synthétiques, entraînement ML)

---

### 3.2 Couche 2 — Collecteur / Ingestion

**Rôle :** Réception, normalisation et acheminement des données brutes.

| Sous-composant | Technologie | Rôle détaillé |
|----------------|-------------|---------------|
| REST Collector | FastAPI | Endpoints REST `/events/idps` pour remontée des détections agents |
| Redis Streams | Redis | File d'ingestion, tampon entre collecte et normalisation |
| Normalizer | Python | Schéma commun : adaptation IDPS / syslog / Suricata vers format unifié |
| Syslog Ingestion | rsyslog / FastAPI | Réception des logs systèmes et réseau |

**Flux :** Trafic brut → Redis Streams → Normalizer → Événements normalisés (schéma commun)

---

### 3.3 Couche 3 — Rules Engine (Détection par règles)

**Rôle :** Corrélation des événements normalisés et génération d'alertes par règles déclaratives YAML.

| Sous-composant | Technologie | Rôle détaillé |
|----------------|-------------|---------------|
| Règles YAML | YAML parsing manuel | Déclarations : `id`, `name`, `type`, `severity`, `enabled`, `window_seconds`, `threshold`, `group_by`, `mitre`, `playbook` |
| Moteur de corrélation | Python | Fenêtre glissante, seuils configurables, groupement par attribut (IP source, port, etc.) |
| Seuils | Configurable | Détection de scans, SYN flood, brute force SSH |
| MITRE ATT&CK | Taxonomie | Mapping des techniques d'attaque (ex: T1498 — Déni de service) |

**Exemple de règle YAML :**
```yaml
id: rule-01
name: "Détection SYN flood"
type: network
severity: high
enabled: true
window_seconds: 60
threshold: 100
group_by: src_ip
mitre: T1498
playbook: block_ip.yml
```

---

### 3.4 Couche 4 — Détection ML (Intelligence Artificielle)

**Rôle :** Détection d'anomalies par apprentissage machine, score de risque 0-100.

| Sous-composant | Technologie | Rôle détaillé |
|----------------|-------------|---------------|
| RandomForest | scikit-learn | Classification normale / attaque sur features UNSW-NB15 |
| Isolation Forest | scikit-learn | Détection d'anomalies non supervisée |
| UNSW-NB15 | Dataset | Dataset d'entraînement et de test (15 features converties automatiquement) |
| Score ML | 0-100 | Score d'anomalie par événement, exposé dans colonne "Score ML" |
| Beaconing | ONNX (.onnx) | Détection de balisage C2 (Command & Control) |

**Entraînement IA :**
- Upload dataset CSV → `dataset_id`
- Entraînement via `POST /ml/train` (modèle `ensemble` ou `random_forest`)
- Suivi statut via `GET /ml/status`
- Rapport d'efficacité : exactitude, précision, rappel, F1, volume de données

**Sécurité ML :** Artefacts `.onnx`, `.pkl`, `.json` signés HMAC (clé `ML_MODEL_HMAC_KEY`), résumés `.sha256`.

---

### 3.5 Couche 5 — Events / Stockage

**Rôle :** Stockage, indexation et enrichissement des alertes et événements.

| Sous-composant | Technologie | Rôle détaillé |
|----------------|-------------|---------------|
| PostgreSQL | Base relationnelle | Stockage des événements normalisés, règles, incidents |
| TimescaleDB | Extension PostgreSQL | Séries temporelles pour métriques et alertes (filtrage par heure, jour, mois) |
| Indexation | Index SQL | Index sur `timestamp`, `agent_id`, `severity`, `src_ip`, `dst_ip` |
| Enrichissement TI | VirusTotal, MISP, ClamAV | Enrichissement des observables (IP, hash, domaine) avec verdicts de réputation |

**Contrat de données (événement normalisé) :**
```json
{
  "timestamp": "2026-12-01T10:00:00Z",
  "segment": "DMZ",
  "agent_id": "agent-live-1",
  "event_type": "syn_flood",
  "src_ip": "10.0.0.45",
  "src_port": 54321,
  "dst_ip": "192.168.1.10",
  "dst_port": 80,
  "protocol": "TCP",
  "severity": "high",
  "rule_id": "rule-01",
  "ml_score": 92,
  "action": "block"
}
```

---

### 3.6 Couche 6 — Blocage / Prévention (SOAR)

**Rôle :** Blocage préventif des IP sources d'attaques via playbooks SOAR.

| Sous-composant | Technologie | Rôle détaillé |
|----------------|-------------|---------------|
| Liste noire IP | SQLite / PostgreSQL | IP bloquées, métadonnées (raison, date, agent) |
| IPTables / Netsh | Pare-feu OS | Blocage effectif au niveau système (Linux/Windows) |
| SOAR Playbooks | Python | Playbooks d'automatisation : bloquer IP, alerter, ignorer |
| Approbation SOAR | Gate d'approbation | Validation humaine avant blocage effectif (F-03) |
| `is_blockable_ip()` | Validation | Refuse loopback, link-local, multicast, broadcast, IP invalide (F-15) |

**Endpoints blocage :**
- `GET /block/pending` — IP en attente d'approbation
- `POST /block/{id}/approve` — Approuver blocage
- `POST /block/{id}/reject` — Rejeter blocage
- `POST /block` — Blocage manuel d'IP

---

### 3.7 Couche 7 — Visualisation / SOC (Frontend React)

**Rôle :** Interface analyste, tableaux de bord, KPI, graphiques, aide à la décision.

| Vue | Composant React | Rôle |
|-----|----------------|------|
| Analyse du trafic | `Traffic.jsx` | KPI, graphiques (donut sévérité, barres top attaquants/ports, line alertes/heure), alert feed, blocage IP |
| Événements | `Events.jsx` | Tableau normalisé, filtres serveur, pagination (50/page), export CSV |
| Santé des capteurs | `Sensors.jsx` | État et fraîcheur de chaque agent par segment (En ligne / Inactif / Hors ligne) |
| Éditeur de règles | `Rules.jsx` | Règles YAML : activation, désactivation, modification (rôle analyst_senior/admin) |
| Indicateurs SOC | `SOCIndicators.jsx` | MTTD, MTTR, taux faux positifs, couverture MITRE, actifs critiques |
| Topologie réseau | `NetworkTopology.jsx` | Flux source→dest, Est-Ouest/Nord-Sud, mouvement latéral, score de risque |
| Indicateur de menace | `ThreatIntelligence.jsx` | Score explicable 0-100, facteurs pondérés, vecteurs d'attaque, drill-down |
| Détections hôte | `Hids.jsx` | Auth SSH, création comptes, modifications sudoers, webshells, FIM, Apache |
| SOC unifié | `UnifiedSOC.jsx` | Corrélation NIDS + HIDS, chaînes d'attaque multi-capteurs |
| Simulation IA | `SimulationPanel.jsx` | Trafic synthétique agents Docker, entraînement modèles ML |

**Design system (frontend/src/index.css) :**
- Thème cyberpunk OLED : `--bg: #080a0f`, `--bg-surface: #0a0e27`, `--bg-card: #0c130e`
- Sévérités : critical `#ef4444`, high `#f97316`, medium `#f59e0b`, low `#3b82f6`, info `#38bdf8`
- Espacement 4/8px, typographie système + JetBrains Mono, animations ≤300ms ease-out

---

## 4. Flux de Données — Séquence de bout en bout

```mermaid
sequenceDiagram
    participant S as 1. Sensors / TAP
    participant C as 2. Collecteur / Ingestion
    participant R as 3. Rules Engine
    participant M as 4. Détection ML
    participant E as 5. Events / Stockage
    participant B as 6. Blocage / Prévention
    participant V as 7. Visualisation SOC
    participant A as Analyste SOC

    S->>C: Trafic brut + logs (paquets, syslog)
    C->>C: Normalisation (schéma commun)
    C->>R: Événements normalisés
    R->>R: Corrélation par règles YAML + seuils
    R->>M: Alertes brutes à scorer
    M->>M: Score ML 0-100 + verdict
    M->>E: Événement enrichi (score + TI)
    E->>E: Stockage PostgreSQL / TimescaleDB
    E->>E: Enrichissement TI (VirusTotal, MISP)
    
    alt Alerte Critical
        E->>B: IP à bloquer
        B->>B: Approbation SOAR (gate humain)
        B->>B: Blocage IPTables/Netsh
    end
    
    E->>V: Métriques enrichies + KPI
    V->>A: Dashboard, graphiques, alert feed
    A->>V: Feedback / réglage règles
    V->>R: Mise à jour règles YAML (boucle de rétroaction)
```

**Détail des temps de latence indicatifs (slide 9) :**

| Étape | Latence indicative |
|-------|-------------------|
| Sensors → TAP/Collecteur | ~50 ms |
| TAP/Collecteur → Rules Engine | ~120 ms |
| Rules Engine → Détection ML | ~300 ms |
| Détection ML → Events DB | ~80 ms |
| Events DB → Traffic/SOC | ~40 ms |

---

## 5. Architecture Backend (FastAPI)

### 5.1 Serveur API
- **Technologie :** FastAPI + Uvicorn
- **Port :** 8001
- **Lifespan :** Initialisation syslog + worker d'ingestion au démarrage
- **Endpoints :** >40 endpoints REST agrégés par domaine

### 5.2 Domaines d'endpoints

| Domaine | Endpoints représentatifs |
|---------|-------------------------|
| Santé système | `/health/detailed`, `/health/worker` |
| Statistiques globales | `/stats/overview`, `/stats/timeline`, `/stats/sensors` |
| Alertes & sévérité | `/stats/alerts-by-severity`, `/stats/alerts-by-attack-type` |
| Topologie réseau | `/stats/network-flows`, `/stats/traffic-direction`, `/stats/lateral-movement`, `/stats/risk-score` |
| Threat Intelligence | `/stats/enrichments`, `/stats/attacks-over-time`, `/stats/critical-assets-attacks` |
| SOC unifié (TP2) | `/stats/soc/unified`, `/stats/hids/overview` |
| Indicateurs SOC critiques | `/stats/mttd`, `/stats/mttr`, `/stats/false-positive-rate`, `/stats/mitre-coverage` |
| Règles | `/rules`, `/rules/{id}` |
| Blocage IP | `/block`, `/block/pending`, `/block/{id}/approve\|reject` |
| Mode | `/mode`, `/mode/switch` |
| ML | `/ml/train`, `/ml/upload-dataset`, `/ml/status` |
| Simulation | `/simulation/generate` |
| Authentification | `/auth/login` |

### 5.3 Couche d'abstraction API (frontend/src/api.js)
- `apiFetch(path, opts, onUnauthorized)` : fetch générique avec auth, CSRF, cache TTL 10s
- Cache déduplication : `Map` avec TTL 10 secondes, invalide après mutation
- `injectAgentId(path)` : ajoute `agent_id` selon mode (realtime → `agent-live-1`, simulation → null)
- CSRF double-submit : cookie `csrf_token` lu et envoyé dans `X-CSRF-Token` pour mutations
- Auth : cookie HttpOnly `soc_api_key` (credentials: include) ou header `X-API-Key`

---

## 6. Architecture de Sécurité

### 6.1 Authentification
- **Cookie HttpOnly** : `soc_api_key` défini par `POST /auth/login`, inaccessible au JS, envoyé automatiquement (`credentials: 'include'`)
- **Alternative** : header `X-API-Key` (variable `VITE_API_KEY`) pour curl/agents/tests
- **Aucun stockage** : pas de `localStorage` ni `sessionStorage`

### 6.2 Autorisation (RBAC)
- Rôle déduit **côté serveur** depuis la clé authentifiée (`SOC_ROLE_KEYS`, `SOC_DEFAULT_ROLE`)
- Valeur locale côté client uniquement pour affichage, jamais envoyée
- Rôles : `analyst` (lecture), `analyst_senior` et `admin` (écriture)

### 6.3 Protection CSRF
- **Double-submit cookie** : cookie `csrf_token` (non HttpOnly, Secure/SameSite=Lax)
- Pour mutations (POST/PUT/DELETE/PATCH) : token lu depuis cookie, envoyé dans `X-CSRF-Token`
- Clients `X-API-Key` exemptés de CSRF

### 6.4 Mode développement (AUTH_DISABLED)
- Authentification contournée, accès direct au dashboard
- **Ne doit jamais être activé en production**

### 6.5 Sécurité réseau et IP
- `is_blockable_ip()` refuse : loopback, link-local, multicast, broadcast, IP invalide
- Webhooks validés : `WEBHOOK_ALLOWED_HOSTS`, HTTPS obligatoire en prod, adresses privées refusées sauf déclaration
- CA et `verify=True` à généraliser en production pour API de blocage agents

---

## 7. Architecture de Déploiement (Docker)

```mermaid
graph TB
    subgraph Host [Hôte]
        subgraph Docker [Docker Compose]
            subgraph SOC [Plateforme SOC]
                soc-api[FastAPI :8001]
                soc-dashboard[Streamlit :8501]
                postgres[(PostgreSQL:5432)]
                redis[(Redis:6379)]
            end
            subgraph Agents [3 Agents IDPS]
                agent-1[agent-1 — agent_id=agent-1]
                agent-2[agent-2 — agent_id=agent-2]
                agent-3[agent-3 — agent_id=agent-3]
            end
            subgraph Optional [Optionnel]
                suricata[Suricata IDS]
                grafana[Grafana + Nginx TLS]
            end
        end
    end

    agent-1 -->|REST /events/idps| soc-api
    agent-2 -->|REST /events/idps| soc-api
    agent-3 -->|REST /events/idps| soc-api
    soc-api --> postgres
    soc-api --> redis
    soc-dashboard --> soc-api
```

**Réseaux Docker :**
- Réseau interne `ingest` : agents écoutent sur `0.0.0.0:9100` uniquement dans ce réseau
- Sur l'hôte : `AGENT_BLOCK_HOST=127.0.0.1`
- PostgreSQL et Redis non publiés sur l'hôte (accès via `docker compose exec`)

**Profils Docker Compose :**
- `docker-compose.yml` — SOC + 3 agents + TimescaleDB + Redis
- `docker-compose.suricata.yml` — Suricata IDS (capture passive)
- `docker-compose.ti.yml` — Threat Intelligence optionnel
- `docker-compose.override.yml` — Surcharges locales

---

## 8. Modèle de Données et Contrats API

### 8.1 Schéma d'événement normalisé (JSON)

```json
{
  "timestamp": "ISO8601",
  "segment": "string",
  "agent_id": "string",
  "event_type": "string",
  "src_ip": "IPv4/IPv6",
  "src_port": "integer",
  "dst_ip": "IPv4/IPv6",
  "dst_port": "integer",
  "protocol": "TCP\|UDP\|ICMP\|...",
  "severity": "critical\|high\|medium\|low\|info",
  "rule_id": "string",
  "ml_score": "integer 0-100",
  "action": "block\|alert\|ignore"
}
```

### 8.2 Contrats de réponse API (exemples)

**`GET /stats/overview` :**
```json
{
  "total_events": 124582,
  "total_alerts": 43,
  "total_incidents": 8,
  "total_blocked": 8,
  "unique_attackers": 156,
  "unique_dest_ports": 24,
  "malicious_observables": 12
}
```

**`GET /stats/alerts-by-severity` :**
```json
[
  {"severity": "critical", "count": 5},
  {"severity": "high", "count": 12},
  {"severity": "medium", "count": 18},
  {"severity": "low", "count": 6},
  {"severity": "info", "count": 2}
]
```

---

## 9. Interopérabilité et Intégrations

| Intégration | Protocole | Usage |
|-------------|-----------|-------|
| Agents IDPS | REST HTTP | Remontée des détections vers `/events/idps` |
| Syslog | UDP/TCP 514 | Ingestion des logs systèmes |
| Suricata | EVE JSON | Capture passive IDS (optionnel) |
| VirusTotal | REST API | Enrichissement réputation IP/domaines |
| MISP | REST API | Échange d'indicateurs de compromise (IOC) |
| ClamAV | Clamd | Analyse antivirus des fichiers observables |
| Grafana | HTTP | Lecture seule, dashboards additionnels (optionnel) |
| Streamlit | HTTP | Dashboard transitoire (port 8501) |

---

## 10. Points Forts et Limites de l'Architecture

### Points forts
- **Modularité** : 7 couches clairement séparées, couplage faible
- **Design system cohérent** : tokens CSS, sévérités, espacement, accessibilité
- **Cache intelligent** : TTL 10s, déduplication, invalidation après mutation
- **Deux modes** : Temps réel et simulation isolés
- **Sécurité** : Cookie HttpOnly, CSRF double-submit, RBAC côté serveur, aucun secret client
- **ML intégré** : Entraînement RandomForest/Isolation Forest sur UNSW-NB15, artefacts signés HMAC

### Limites et axes d'amélioration
- **Parsing YAML manuel** : pas de bibliothèque sécurisée (risque d'injection)
- **Thème clair** : non implémenté (dark-first uniquement)
- **OpenAPI** : aucune spécification côté frontend
- **Tests** : couverture inconnue sur composants critiques
- **Retry automatique** : absent dans `apiFetch` pour erreurs réseau passagères
- **Internationalisation** : interface en dur en français (pas d'i18n)

---

## 11. Diagrams de Déploiement et Flux Supplémentaires

### Flux d'authentification
```
Utilisateur → POST /auth/login → Cookie HttpOnly soc_api_key
                                        → Cookie csrf_token
Requête mutante → Lecture csrf_token → Header X-CSRF-Token → Backend
```

### Cycle de vie d'une alerte
```
Détection (Scapy/Règle) → Normalization → Rules Engine → Alerte brute
                                                     → ML Score → Enrichissement TI
                                                     → Stockage → Visualisation
                                                     → (Si critical) → Blocage SOAR
```

---

**Fin du document d'architecture.**  
*Généré à partir de l'audit complet du codebase `idps_project` (frontend React, backend FastAPI, agents Python, rapport d'architecture SOC, design system AGENTS.md).*
