# Architecture Complète et Détaillée — Projet IDPS SOC v2

**Document technique exhaustif — Tous les sous-systèmes, tous les composants, tous les flux**  
**Version :** 1.0  
**Date :** 01 décembre 2026  
**Langue :** français  
**Domaine :** Cybersécurité — SOC — IDS/IPS — Détection et Prévention d'Intrusion

---

## Table des matières

1. [Vue d'ensemble et périmètre](#1-vue-densemble-et-perimetre)
2. [Architecture logique globale (7 couches)](#2-architecture-logique-globale-7-couches)
3. [Architecture physique et déploiement Docker](#3-architecture-physique-et-deploiement-docker)
4. [Couche 1 — Capture / Sensors (NIDS + HIDS)](#4-couche-1-capture-sensors-nids--hids)
5. [Couche 2 — Collecteur / Ingestion](#5-couche-2-collecteur--ingestion)
6. [Couche 3 — Rules Engine (Détection par règles)](#6-couche-3-rules-engine-detection-par-regles)
7. [Couche 4 — Détection ML (IA)](#7-couche-4-detection-ml-ia)
8. [Couche 5 — Events / Stockage (Base de données)](#8-couche-5-events--stockage-base-de-donnees)
9. [Couche 6 — Blocage / Prévention (SOAR)](#9-couche-6-blocage--prevention-soar)
10. [Couche 7 — Frontend SOC (React 18 + Vite)](#10-couche-7-frontend-soc-react-18--vite)
11. [Architecture Backend FastAPI (tous les endpoints)](#11-architecture-backend-fastapi-tous-les-endpoints)
12. [Modèle de données et contrats API](#12-modele-de-donnees-et-contrats-api)
13. [Flux de données — Séquences détaillées](#13-flux-de-donnees--sequences-detaillees)
14. [Architecture de sécurité complète](#14-architecture-de-securite-complete)
15. [Design system et charte graphique](#15-design-system-et-charte-graphique)
16. [Interopérabilité et intégrations externes](#16-interoperabilite-et-integrations-externes)
17. [Tests, qualité et maintenance](#17-tests-qualite-et-maintenance)
18. [Récapitulatif des composants et fichiers](#18-recapitulatif-des-composants-et-fichiers)

---

## 1. Vue d'ensemble et périmètre

### 1.1 Produit

La plateforme **IDPS SOC v2** est un Security Operations Center (SOC) complet destiné aux analystes de cybersécurité. Elle assure la détection, le triage, l'investigation et la réponse aux incidents de sécurité sur le réseau et les hôtes.

### 1.2 Priorités produit (AGENTS.md)

| Priorité | Description |
|----------|-------------|
| Vitesse de triage | Accès rapide aux indicateurs critiques et aux alertes |
| Densité d'information | Affichage simultané de nombreux indicateurs sans surcharge visuelle |
| Confiance (trust) | Fraîcheur des données, états explicites, gestion des erreurs |
| Zéro bruit visuel | Interface épurée, animations limitées, pas d'emoji, couleur sobre |

### 1.3 Stack technique complète

| Couche | Technologie | Version | Rôle |
|--------|-------------|---------|------|
| Frontend | React 18 + Vite | 18.x | SPA monolithe, interface analyste |
| Graphiques | Chart.js via react-chartjs-2 | v3+ | Donuts, barres, lignes (animation duration 0) |
| Icônes | lucide-react | — | Icônes vectorielles cohérentes |
| Gestion d'état | React Context (store.jsx, Sidebar.jsx) | — | Filtres partagés, état de navigation |
| Appels API | fetch natif (api.js) | — | Couche d'abstraction avec cache TTL 10s |
| Styling | CSS custom properties (index.css) | — | Design system cyberpunk OLED à base de tokens |
| Monitoring | Sentry-compatible (sentry.js) | — | Gestion globale d'erreurs + Error Boundary |
| Performance | performance.js | — | Mesure FCP/LCP et temps de rendu par composant |
| Backend | FastAPI + Uvicorn | — | Port 8001, >40 endpoints REST agrégés |
| Base de données | PostgreSQL / TimescaleDB | — | Stockage événements, séries temporelles |
| Broker / Cache | Redis Streams | — | File d'ingestion, tampon collecte → normalisation |
| Capture réseau | Scapy (Python) | — | Sniffing live, rejeu pcap, extraction champs |
| Détection ML | scikit-learn | — | RandomForest, Isolation Forest, UNSW-NB15 |
| Agents | Python (Tkinter GUI, API blocage) | — | 3 agents Docker (agent-1/2/3) + agent-live-1 |
| Orchestration | Docker Compose | — | SOC + agents + bases de données |

---

## 2. Architecture logique globale (7 couches)

L'architecture est organisée en **7 couches séquentielles**, de la capture brute à la visualisation analyste, avec une boucle de rétroaction de l'analyste vers le Rules Engine.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         COUCHE 7 — VISUALISATION SOC                        │
│  Dashboard Traffic · KPI · Graphiques Chart.js · Alert feed · Command Palette│
└─────────────────────────────────────────────────────────────────────────────┘
                              ▲
                              │ Métriques enrichies + KPI
                              │
┌─────────────────────────────────────────────────────────────────────────────┐
│                      COUCHE 6 — BLOCAGE / PRÉVENTION                        │
│  Liste noire IP · IPTables/Netsh · SOAR Playbooks · Approbation humaine     │
└─────────────────────────────────────────────────────────────────────────────┘
                              ▲
                              │ IP à bloquer (si critical)
                              │
┌─────────────────────────────────────────────────────────────────────────────┐
│                      COUCHE 5 — EVENTS / STOCKAGE                           │
│  PostgreSQL/TimescaleDB · Indexation · Enrichissement TI (VT, MISP, ClamAV) │
└─────────────────────────────────────────────────────────────────────────────┘
                              ▲
                              │ Score + verdict + événements enrichis
                              │
┌─────────────────────────────────────────────────────────────────────────────┐
│                      COUCHE 4 — DÉTECTION ML (IA)                           │
│  RandomForest · Isolation Forest · UNSW-NB15 · Score ML 0-100 · Beaconing   │
└─────────────────────────────────────────────────────────────────────────────┘
                              ▲
                              │ Alertes brutes à scorer
                              │
┌─────────────────────────────────────────────────────────────────────────────┐
│                      COUCHE 3 — RULES ENGINE                                │
│  Règles YAML · Moteur de corrélation · Seuils · MITRE ATT&CK                │
└─────────────────────────────────────────────────────────────────────────────┘
                              ▲
                              │ Événements normalisés
                              │
┌─────────────────────────────────────────────────────────────────────────────┐
│                      COUCHE 2 — COLLECTEUR / INGESTION                      │
│  REST Collector · Redis Streams · Normalizer · Syslog                       │
└─────────────────────────────────────────────────────────────────────────────┘
                              ▲
                              │ Trafic brut + logs
                              │
┌─────────────────────────────────────────────────────────────────────────────┐
│                      COUCHE 1 — CAPTURE / SENSORS                           │
│  TAP · NIC eth0 · Scapy Sniffer · Logs hôtes (SSH, Apache, FIM)             │
└─────────────────────────────────────────────────────────────────────────────┘
                              ▲
                              │ Feedback analyste / réglage règles
                              │ (boucle de rétroaction)
```

---

## 3. Architecture physique et déploiement Docker

### 3.1 Topologie Docker Compose

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│                              HÔTE (Docker)                                  │
├─────────────────┬─────────────────┬─────────────────┬─────────────────────┐
│  PLATEFORME SOC │    AGENTS       │   BASES         │   OPTIONNEL         │
│  ┌───────────┐  │  ┌───────────┐  │ ┌───────────┐   │ ┌───────────────┐ │
│  │ soc-api   │  │  │ agent-1   │  │ │ PostgreSQL│   │ │ Suricata IDS  │ │
│  │ FastAPI   │  │  │ agent_id= │  │ │ Timescale │   │ │ (capture      │ │
│  │ Port 8001 │  │  │ agent-1   │  │ │ DB        │   │ │ passive)      │ │
│  └───────────┘  │  └───────────┘  │ └───────────┘   │ └───────────────┘ │
│  ┌───────────┐  │  ┌───────────┐  │ ┌───────────┐   │ ┌───────────────┐ │
│  │ soc-dash- │  │  │ agent-2   │  │ │ Redis     │   │ │ Grafana +     │ │
│  │ board     │  │  │ agent_id= │  │ │ Streams   │   │ │ Nginx TLS     │ │
│  │ Streamlit │  │  │ agent-2   │  │ │ Port 6379 │   │ │ (lecture seule)│ │
│  │ Port 8501 │  │  └───────────┘  │ └───────────┘   │ └───────────────┘ │
│  └───────────┘  │  ┌───────────┐  │                 │                     │
│                 │  │ agent-3   │  │                 │                     │
│                 │  │ agent_id= │  │                 │                     │
│                 │  │ agent-3   │  │                 │                     │
│                 │  └───────────┘  │                 │                     │
└─────────────────┴─────────────────┴─────────────────┴─────────────────────┘
```

### 3.2 Réseaux Docker

| Réseau | Usage | Contraintes |
|--------|-------|-------------|
| `ingest` | Communication agents → soc-api | Agents écoutent sur `0.0.0.0:9100` uniquement dans ce réseau interne |
| Réseau hôte | Accès API/Dashboard | PostgreSQL et Redis **non publiés** sur l'hôte (accès via `docker compose exec`) |
| `AGENT_BLOCK_HOST=127.0.0.1` | Blocage IP agents | Limite le blocage à l'interface loopback sur l'hôte |

### 3.3 Profils Docker Compose

| Fichier | Contenu |
|---------|---------|
| `docker-compose.yml` | Orchestration complète : SOC + 3 agents + TimescaleDB + Redis |
| `docker-compose.suricata.yml` | Suricata IDS (capture passive, aucun auto-drop) |
| `docker-compose.ti.yml` | Threat Intelligence optionnel |
| `docker-compose.override.yml` | Surcharges de configuration locale |

### 3.4 Profils de lancement

```
docker compose --profile init run --rm pcapgen     # Génération pcap de démo
docker compose up -d                                # Lancement complet
docker compose up -d --force-recreate postgres redis soc-api agent-1 agent-2 agent-3
```

---

## 4. Couche 1 — Capture / Sensors (NIDS + HIDS)

### 4.1 Composants

| Composant | Technologie | Rôle détaillé |
|-----------|-------------|---------------|
| TAP / Mirror Port | Matériel réseau | Copie du trafic réseau vers le capteur |
| NIC eth0 | Interface Linux | Mode promiscuité pour capture live |
| Scapy Sniffer | Python + Scapy | Sniffing de paquets, extraction champs (IP, port, proto, flags, payload) |
| Logs hôtes | Fichiers rotatifs + SQLite | Authentification SSH, erreurs Apache, altérations FIM (intégrité fichier) |
| agent-live-1 | Python (Tkinter GUI) | Capture réseau live sur `eth0` (mode temps réel) |
| agent-1/2/3 | Docker | Rejeu pcap, 3 agents virtuels avec `agent_id` distincts (mode simulation) |

### 4.2 Modes d'exploitation

| Mode | Agent ID | Source de données | Usage |
|------|----------|-------------------|-------|
| Temps réel | `agent-live-1` | Capture réseau live sur `eth0` | Production, triage réel |
| Simulation | `agent-1/2/3` | Données synthétiques agents Docker | Entraînement ML, tests |

En mode simulation, la vue `Traffic` est remplacée par `SimulationPanel`. L'indicateur de menace est indisponible (nécessite des alertes réellement persistées).

### 4.3 États de santé des capteurs

| État | Critère | Signification |
|------|---------|---------------|
| En ligne | Dernière activité ≤ 5 min | Capteur actif, données fraîches |
| Inactif | Dernière activité ≤ 30 min | Capteur présent, pas de trafic récent |
| Hors ligne | Dernière activité > 30 min | Capteur déconnecté ou panne |
| Aucune activité | Capteur détecté sans flux | Capteur présent mais silencieux |

### 4.4 Fichiers de l'agent

```
agent/
  main.py         Orchestrateur IDPS (sniffer + moteur + GUI)
  sniffing.py     Capture paquets (Scapy, thread)
  extraction.py   Extraction champs paquet (partagé live / rejeu pcap)
  detection.py    Moteur de détection (règles SYN flood, port scan, ... + ML)
  ml_model.py     Modèle RandomForest / SVM (détection d'anomalies)
  prevention.py   Liste noire IP + pare-feu OS (netsh / iptables)
  logger.py       Journalisation (fichier rotatif + SQLite)
  block_server.py API HTTP de blocage locale (BF06/V8) appelée par le SOAR
  soc_reporter.py Remontée des détections vers l'API SOC (/events/idps)
  gui.py          Interface Tkinter
```

---

## 5. Couche 2 — Collecteur / Ingestion

### 5.1 Composants

| Composant | Technologie | Rôle détaillé |
|-----------|-------------|---------------|
| REST Collector | FastAPI | Endpoints REST `/events/idps` pour remontée des détections agents |
| Redis Streams | Redis | File d'ingestion, tampon entre collecte et normalisation |
| Normalizer | Python | Schéma commun : adaptation IDPS / syslog / Suricata vers format unifié |
| Syslog Ingestion | rsyslog / FastAPI | Réception des logs systèmes et réseau |

### 5.2 Flux de données

```
Trafic brut (Scapy) → Redis Streams → Normalizer → Événements normalisés (schéma commun)
Logs systèmes (Syslog) ─────────────┘
```

### 5.3 Schéma commun (événement normalisé)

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

---

## 6. Couche 3 — Rules Engine (Détection par règles)

### 6.1 Composants

| Composant | Technologie | Rôle détaillé |
|-----------|-------------|---------------|
| Règles YAML | YAML parsing manuel | Déclarations : `id`, `name`, `type`, `severity`, `enabled`, `window_seconds`, `threshold`, `group_by`, `mitre`, `playbook` |
| Moteur de corrélation | Python | Fenêtre glissante, seuils configurables, groupement par attribut (IP source, port, etc.) |
| Seuils | Configurable | Détection de scans, SYN flood, brute force SSH |
| MITRE ATT&CK | Taxonomie | Mapping des techniques d'attaque (ex: T1498 — Déni de service) |

### 6.2 Format des règles (exemple)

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

### 6.3 Actions possibles

| Action | Description |
|--------|-------------|
| activer/désactiver une règle | Toggle individuel via l'éditeur Rules.jsx |
| activer/désactiver tout | Action globale sur l'ensemble des règles |
| éditer et enregistrer | Modification YAML avec confirmation demandée |

### 6.4 Limites

- Parsing manuel ligne par ligne (pas de bibliothèque YAML externe)
- Risque d'injection si des entrées non fiables sont injectées (à corriger avec js-yaml + JSON Schema)

---

## 7. Couche 4 — Détection ML (IA)

### 7.1 Composants

| Composant | Technologie | Rôle détaillé |
|-----------|-------------|---------------|
| RandomForest | scikit-learn | Classification normale / attaque sur 15 features UNSW-NB15 |
| Isolation Forest | scikit-learn | Détection d'anomalies non supervisée |
| UNSW-NB15 | Dataset | Dataset d'entraînement et de test (15 features converties automatiquement) |
| Score ML | 0-100 | Score d'anomalie par événement, exposé dans colonne "Score ML" |
| Beaconing | ONNX (.onnx) | Détection de balisage C2 (Command & Control) |
| MLEnsemble | .pkl / .onnx | Modèle ensemble pour entraînement sur dataset réel |

### 7.2 Entraînement IA (vue SimulationPanel)

```
1. Upload dataset CSV → dataset_id (format, n_rows, n_normal, n_attack)
2. POST /ml/train → modèle_type (ensemble/random_forest) + dataset_id
3. GET /ml/status → suivi du statut (pending → completed)
4. Rapport d'efficacité : exactitude, précision, rappel, F1, volume, durée
```

### 7.3 Sécurité ML (F-13)

| Artefact | Format | Protection |
|----------|--------|------------|
| ml_model.onnx | ONNX | Signé HMAC + .sha256 |
| ml_beaconing.onnx | ONNX | Signé HMAC + .sha256 |
| ml_ensemble_*.onnx | ONNX | Signé HMAC + .sha256 |
| ml_ensemble.pkl | Pickle | Signé HMAC + .sha256 |
| ml_ensemble_features.json | JSON | Signé HMAC + .sha256 |

**Rotation :** Après rotation de `ML_MODEL_HMAC_KEY`, resigner tous les artefacts via `python train_ml.py`.

---

## 8. Couche 5 — Events / Stockage (Base de données)

### 8.1 Composants

| Composant | Technologie | Rôle détaillé |
|-----------|-------------|---------------|
| PostgreSQL | Base relationnelle | Stockage événements normalisés, règles, incidents |
| TimescaleDB | Extension PostgreSQL | Séries temporelles pour métriques et alertes (filtrage par heure, jour, mois) |
| Indexation | Index SQL | Index sur `timestamp`, `agent_id`, `severity`, `src_ip`, `dst_ip` |
| Enrichissement TI | VirusTotal, MISP, ClamAV | Enrichissement des observables (IP, hash, domaine) avec verdicts de réputation |

### 8.2 Endpoints de statistiques

| Endpoint | Description |
|----------|-------------|
| `/stats/overview` | KPI globaux (total_events, total_alerts, total_incidents, total_blocked, unique_attackers, unique_dest_ports, malicious_observables) |
| `/stats/timeline?hours=24` | Chronologie des événements |
| `/stats/sensors` | Santé des capteurs par segment |
| `/stats/alerts-by-severity` | Répartition des alertes par sévérité |
| `/stats/alerts-by-attack-type` | Répartition par type d'attaque |
| `/stats/protocols` | Répartition par protocole |
| `/stats/top-dest-ports?limit=20` | Top ports destination |
| `/stats/top-source-ips-events?limit=20` | Top IP sources |
| `/stats/top-attackers?limit=20` | Top attaquants |
| `/stats/enrichments` | Enrichissements TI |
| `/stats/mttd?hours=24` | Temps moyen de détection |
| `/stats/mttr?hours=24` | Temps moyen de réponse |
| `/stats/false-positive-rate?hours=24` | Taux de faux positifs |
| `/stats/mitre-coverage` | Couverture MITRE ATT&CK |
| `/stats/critical-assets-attacks?limit=10` | Attaques sur actifs critiques |
| `/stats/network-flows?hours=24&limit=50` | Flux réseau source→destination |
| `/stats/traffic-direction?hours=24` | Direction Est-Ouest / Nord-Sud |
| `/stats/lateral-movement?hours=24&limit=20` | Mouvement latéral |
| `/stats/risk-score?hours=24&limit=20` | Score de risque par IP |
| `/stats/hids/overview?hours=24` | Aperçu détections hôte |
| `/stats/soc/unified?hours=24` | Corrélation NIDS+HIDS |
| `/stats/attacks-over-time?hours=24` | Attaques dans le temps |
| `/stats/top-dest-ips?limit=20` | Top IP destination |

### 8.3 Contrat de données

Les réponses API sont du **JSON agrégé** côté backend. Le frontend consomme des tableaux et objets prêts (ex: `overview.total_events`, `alertsBySeverity[]`, `topAttackers[]`).

---

## 9. Couche 6 — Blocage / Prévention (SOAR)

### 9.1 Composants

| Composant | Technologie | Rôle détaillé |
|-----------|-------------|---------------|
| Liste noire IP | SQLite / PostgreSQL | IP bloquées, métadonnées (raison, date, agent) |
| IPTables / Netsh | Pare-feu OS | Blocage effectif au niveau système (Linux/Windows) |
| SOAR Playbooks | Python | Playbooks d'automatisation : bloquer IP, alerter, ignorer |
| Approbation SOAR | Gate d'approbation | Validation humaine avant blocage effectif (F-03) |
| `is_blockable_ip()` | Validation | Refuse loopback, link-local, multicast, broadcast, IP invalide (F-15) |

### 9.2 Endpoints de blocage

| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/block/pending` | GET | IP en attente d'approbation |
| `/block/{id}/approve` | POST | Approuver blocage |
| `/block/{id}/reject` | POST | Rejeter blocage |
| `/block` | POST | Blocage manuel d'IP |

### 9.3 Validation `is_blockable_ip()` (F-15)

Refuse avant toute commande pare-feu ou appel SOAR :
- Loopback (127.0.0.0/8, ::1)
- Link-local (169.254.0.0/16, fe80::/10)
- Multicast (224.0.0.0/4, ff00::/8)
- Broadcast (255.255.255.255)
- IP invalide

---

## 10. Couche 7 — Frontend SOC (React 18 + Vite)

### 10.1 Arborescence des composants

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
├── components/
│   ├── Layout.jsx             # Coquille principale, topbar, santé API
│   ├── Sidebar.jsx            # Navigation latérale glassmorphism, menu, cookies
│   ├── Traffic.jsx            # Vue principale : KPI, graphiques, alertes, blocage IP
│   ├── Sensors.jsx            # Santé des capteurs IDPS par segment
│   ├── Events.jsx             # Tableau d'événements normalisés avec filtres et pagination
│   ├── Rules.jsx              # Éditeur de règles IDPS (YAML), activation/désactivation
│   ├── UnifiedSOC.jsx         # Corrélation NIDS + HIDS (TP2)
│   ├── NetworkTopology.jsx    # Topologie réseau, Est-Ouest/Nord-Sud, mouvement latéral, risque
│   ├── ThreatIntelligence.jsx # Indicateur de menace explicable (score, facteurs, vecteurs)
│   ├── Hids.jsx               # Détections hôte (auth, sudoers, webshells, FIM, Apache)
│   ├── Login.jsx              # Écran d'authentification (mode authentifié)
│   ├── ModeToggle.jsx         # Bascule temps réel / simulation
│   ├── CommandPalette.jsx     # Palette de commandes (Ctrl+K)
│   ├── PeriodSelect.jsx       # Sélecteur de période partagé
│   ├── SimulationPanel.jsx    # Génération de trafic synthétique et entraînement ML
│   ├── SOCIndicators.jsx      # Indicateurs SOC critiques (MTTD, MTTR, FP rate, MITRE)
│   └── deck/                  # Présentation académique (12 slides)
│       ├── Deck.jsx           # Conteneur diaporama
│       ├── SlideContainer.jsx # Mise en page slide
│       ├── arch/              # ArchDiagram, ArchNode, ArchFlow (architecture animée)
│       ├── ui/                # AnimatedList
│       └── slides/            # Slide01Title … Slide12Conclusion
```

### 10.2 Vues analyste (8 vues principales)

| Vue | Composant | Contenu |
|-----|-----------|---------|
| Analyse du trafic | `Traffic.jsx` | KPI, alertes, top attaquants/ports/protocoles, enrichissement Threat Intelligence |
| Événements | `Events.jsx` | Recherche et filtres serveur, pagination, export CSV, blocage d'IP |
| Santé des capteurs | `Sensors.jsx` | État et fraîcheur de chaque agent IDPS par segment |
| Éditeur de règles | `Rules.jsx` | Règles YAML : activation, désactivation, modification (rôle analyst_senior/admin) |
| Indicateurs SOC | `SOCIndicators.jsx` | MTTD, MTTR, faux positifs, couverture MITRE, actifs critiques |
| Topologie réseau | `NetworkTopology.jsx` | Flux Est-Ouest/Nord-Sud, mouvement latéral, score de risque |
| Indicateur de menace | `ThreatIntelligence.jsx` | Score explicable 0–100, facteurs pondérés, vecteurs d'attaque classés et drill-down |
| Simulation et entraînement IA | `SimulationPanel.jsx` | Trafic synthétique et entraînement des modèles ML |

### 10.3 Vues supplémentaires

| Vue | Composant | Contenu |
|-----|-----------|---------|
| Détections hôte | `Hids.jsx` | Authentification SSH, création de comptes, modifications sudoers, webshells, altérations FIM, erreurs Apache |
| SOC unifié | `UnifiedSOC.jsx` | Corrélation NIDS + HIDS, chaînes d'attaque multi-capteurs |
| Authentification | `Login.jsx` | Écran de login (mode authentifié) |

### 10.4 États de gestion (quality bar)

Chaque composant gère trois états :
- **Loading** : squelettes CSS (`skeleton-pulse`), texte "Chargement…"
- **Empty** : état vide avec icône et message explicite (ex: "Aucune alerte récente", "Aucun capteur détecté")
- **Error** : bannière d'erreur (`error-banner`) avec icône `AlertCircle` et message lisible

### 10.5 Polling et performance

- Polling toutes les 30 secondes sur les vues temps réel
- Pause quand l'onglet est masqué (`visibilitychange`), reprise à la réactivation
- Cache TTL 10s pour déduplication des requêtes GET
- Animation Chart.js `duration: 0` au chargement
- Respect de `prefers-reduced-motion`

---

## 11. Architecture Backend FastAPI (tous les endpoints)

### 11.1 Serveur

| Élément | Valeur |
|---------|--------|
| Technologie | FastAPI + Uvicorn |
| Port | 8001 |
| Lifespan | Initialisation syslog + worker d'ingestion au démarrage |
| Authentification | Cookie HttpOnly `soc_api_key` + header `X-API-Key` |
| CSRF | Double-submit cookie `csrf_token` |

### 11.2 Répertoire des endpoints (40+)

#### Santé système
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/health/detailed` | GET | Statut PostgreSQL, Redis, ingestion |
| `/health/worker` | GET | Statut du worker d'ingestion |

#### Statistiques globales
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/stats/overview` | GET | KPI globaux |
| `/stats/timeline?hours=24` | GET | Chronologie des événements |
| `/stats/sensors` | GET | Santé des capteurs par segment |
| `/stats/segments` | GET | Statistiques par segment réseau |

#### Alertes et sévérité
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/stats/alerts-by-severity` | GET | Répartition des alertes par sévérité |
| `/stats/alerts-by-attack-type` | GET | Répartition par type d'attaque |

#### Topologie réseau
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/stats/network-flows?hours=24&limit=50` | GET | Flux source→destination |
| `/stats/traffic-direction?hours=24` | GET | Direction Est-Ouest / Nord-Sud |
| `/stats/lateral-movement?hours=24&limit=20` | GET | Mouvement latéral |
| `/stats/risk-score?hours=24&limit=20` | GET | Score de risque par IP |

#### Threat Intelligence
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/stats/enrichments` | GET | Enrichissements TI |
| `/stats/attacks-over-time?hours=24` | GET | Attaques dans le temps |
| `/stats/critical-assets-attacks?limit=10` | GET | Attaques sur actifs critiques |

#### SOC unifié (TP2)
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/stats/soc/unified?hours=24` | GET | Corrélation NIDS+HIDS |
| `/stats/hids/overview?hours=24` | GET | Aperçu détections hôte |

#### Indicateurs SOC critiques
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/stats/mttd?hours=24` | GET | Temps moyen de détection |
| `/stats/mttr?hours=24` | GET | Temps moyen de réponse |
| `/stats/false-positive-rate?hours=24` | GET | Taux de faux positifs |
| `/stats/mitre-coverage` | GET | Couverture MITRE ATT&CK |

#### Nouveaux endpoints d'agrégation trafic (Phase 1)
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/stats/protocols` | GET | Répartition par protocole |
| `/stats/top-dest-ports?limit=20` | GET | Top ports destination |
| `/stats/top-source-ips-events?limit=20` | GET | Top IP sources |
| `/stats/top-attackers?limit=20` | GET | Top attaquants |

#### Gestion des règles
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/rules` | GET | Récupération des règles IDPS |
| `/rules/{id}` | GET/PUT/DELETE | Récupération, toggle, mise à jour d'une règle |

#### Blocage IP
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/block/pending` | GET | IP en attente d'approbation |
| `/block/{id}/approve` | POST | Approuver blocage |
| `/block/{id}/reject` | POST | Rejeter blocage |
| `/block` | POST | Blocage manuel d'IP |

#### Feedback alertes
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/alerts/{id}/feedback` | POST | Feedback analyste sur une alerte |

#### Alertes et événements
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/alerts?limit=10` | GET | Alertes récentes |
| `/events?limit=100` | GET | Événements normalisés (pagination) |
| `/events?limit=100&agent_id=X` | GET | Événements par agent |

#### Mode d'exploitation
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/mode` | GET | Mode courant (realtime/simulation) |
| `/mode/switch` | POST | Basculer le mode |

#### Entraînement IA (ML)
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/ml/train` | POST | Lancement entraînement |
| `/ml/upload-dataset` | POST | Upload dataset CSV |
| `/ml/status` | GET | Statut d'entraînement + rapport d'efficacité |

#### Génération trafic simulé
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/simulation/generate` | POST | Génération de trafic synthétique |

#### Threat Intelligence (v1)
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/threat/indicator?hours=24&agent_id=` | GET | Score, niveau, tendance, confiance, facteurs |
| `/threat/vectors?hours=24&agent_id=&limit=10` | GET | Vecteurs d'attaque, tactique MITRE, techniques |
| `/threat/catalog` | GET | Taxonomie statique (familles, tactiques) |

#### Authentification
| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/auth/login` | POST | Connexion, pose cookie HttpOnly `soc_api_key` |

---

## 12. Modèle de données et contrats API

### 12.1 Schéma d'événement normalisé (JSON)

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

### 12.2 Exemples de réponses API

#### `GET /stats/overview`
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

#### `GET /stats/alerts-by-severity`
```json
[
  {"severity": "critical", "count": 5},
  {"severity": "high", "count": 12},
  {"severity": "medium", "count": 18},
  {"severity": "low", "count": 6},
  {"severity": "info", "count": 2}
]
```

#### `GET /stats/sensors`
```json
[
  {"id": "agent-1", "segment": "DMZ", "events": 12450, "lastSeen": "2026-12-01T09:55:00Z", "status": "online"},
  {"id": "agent-2", "segment": "LAN", "events": 8920, "lastSeen": "2026-12-01T09:40:00Z", "status": "online"},
  {"id": "agent-3", "segment": "WAN", "events": 0, "lastSeen": "2026-11-30T23:00:00Z", "status": "offline"}
]
```

### 12.3 Stratégie de cache (api.js)

| Élément | Valeur |
|---------|--------|
| TTL | 10 secondes pour toutes les requêtes GET |
| Déduplication | `Map` avec promesse partagée pour appels simultanés |
| Invalidation | `invalidateApiCache(prefix)` après mutation (blocage IP, mise à jour règle) |
| Stockage | Résultat parsé (JSON), pas l'objet Response |

---

## 13. Flux de données — Séquences détaillées

### 13.1 Cycle de vie d'une requête (frontend → backend)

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

### 13.2 Cycle de vie d'un événement (capture → visualisation)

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

### 13.3 Latences indicatives (slide 9)

| Étape | Latence indicative |
|-------|-------------------|
| Sensors → TAP/Collecteur | ~50 ms |
| TAP/Collecteur → Rules Engine | ~120 ms |
| Rules Engine → Détection ML | ~300 ms |
| Détection ML → Events DB | ~80 ms |
| Events DB → Traffic/SOC | ~40 ms |

---

## 14. Architecture de sécurité complète

### 14.1 Authentification

| Mécanisme | Détails |
|-----------|---------|
| Cookie HttpOnly | `soc_api_key` défini par `POST /auth/login`. Inaccessible au JavaScript, envoyé automatiquement avec `credentials: 'include'` |
| Alternative | Header `X-API-Key` (variable d'environnement `VITE_API_KEY`) pour curl, agents, tests |
| Aucun stockage local | Pas de `localStorage` ni `sessionStorage` |
| Rôle côté serveur | Dérivé de la clé authentifiée (`SOC_ROLE_KEYS`, `SOC_DEFAULT_ROLE`). Valeur locale uniquement pour affichage |

### 14.2 Protection CSRF (H2)

| Élément | Détails |
|---------|---------|
| Type | Double-submit cookie |
| Cookie | `csrf_token` (non HttpOnly, Secure/SameSite=Lax) |
| En-tête | `X-CSRF-Token` pour mutations (POST/PUT/DELETE/PATCH) |
| Exemption | Clients `X-API-Key` exemptés de CSRF |

### 14.3 Autorisation (RBAC)

| Rôle | Permissions |
|------|-------------|
| `analyst` | Lecture uniquement |
| `analyst_senior` | Lecture + écriture (rules, blocage) |
| `admin` | Lecture + écriture + administration |

Le rôle n'est **jamais** envoyé par le client (suppression de l'en-tête `X-User-Role` et de `VITE_USER_ROLE`).

### 14.4 Sécurité réseau et IP (F-15)

`is_blockable_ip()` refuse avant toute commande pare-feu ou appel SOAR :
- Loopback (127.0.0.0/8, ::1)
- Link-local (169.254.0.0/16, fe80::/10)
- Multicast (224.0.0.0/4, ff00::/8)
- Broadcast (255.255.255.255)
- IP invalide

### 14.5 Sécurité des artefacts ML (F-13)

Tous les artefacts `.onnx`, `.pkl`, `.json` doivent être signés HMAC avec `ML_MODEL_HMAC_KEY`. Résumés `.sha256` associés.

### 14.6 Sécurité des webhooks (F-18)

| Contrôle | Détail |
|----------|--------|
| `WEBHOOK_ALLOWED_HOSTS` | Liste blanche des destinations autorisées |
| HTTPS obligatoire | En production uniquement |
| Adresses privées | Refusées sauf déclaration explicite |
| Détails d'exception | Restent dans les journaux serveur (F-30) |

### 14.7 Mode développement (AUTH_DISABLED)

- Authentification contournée, accès direct au dashboard
- **Ne doit jamais être activé en production**
- Avant passage en production : `AUTH_DISABLED=false`, `APP_ENV=production`, régénérer les clés

---

## 15. Design system et charte graphique

### 15.1 Tokens CSS (frontend/src/index.css)

| Catégorie | Token | Valeur |
|-----------|-------|--------|
| Fond principal | `--bg` | `#080a0f` |
| Surface | `--bg-surface` | `#0a0e27` |
| Carte | `--bg-card` | `#0c130e` |
| Hover | `--bg-hover` | `#141a26` |
| Bordure | `--border` | `#1f1f1f` |
| Bordure focus | `--border-focus` | `#00ff41` |
| Texte principal | `--text` | `#e0e0e0` |
| Texte atténué | `--text-muted` | `#94a3b8` |
| Texte dim | `--text-dim` | `#64748b` |
| Accent néon | `--accent` | `#00ff41` |
| Simulation | `--simulation` | `#8b5cf6` |
| Critical | `--sev-critical` / `--critical` | `#ef4444` |
| High | `--sev-high` | `#f97316` |
| Medium | `--sev-medium` / `--warn` | `#f59e0b` |
| Low | `--sev-low` | `#3b82f6` |
| Info | `--sev-info` / `--info` | `#38bdf8` |

### 15.2 Espacement et typographie

- **Espacement** : base 4px / 8px (`--space-1: 4px` à `--space-8: 32px`). Aucun magic number.
- **Typographie UI** : `system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`
- **Typographie mono** : `JetBrains Mono, ui-monospace` (logs, IPs, hashes, timestamps)
- **Chasses** : headings `-0.02em` (tight), body `0` (normal)
- **Rayons** : `--radius: 10px`, `--radius-sm: 6px`, `--radius-lg: 16px`, `--radius-pill: 999px`

### 15.3 Animations

- Durée max : 300ms
- Easing : `ease-out` (`cubic-bezier(0.4, 0, 0.2, 1)`)
- Respect de `prefers-reduced-motion`
- Chart.js : `animation: { duration: 0 }` au chargement
- Pas d'animation distractive pendant la lecture de données

---

## 16. Interopérabilité et intégrations externes

| Intégration | Protocole | Usage |
|-------------|-----------|-------|
| Agents IDPS | REST HTTP | Remontée des détections vers `/events/idps` |
| Syslog | UDP/TCP 514 | Ingestion des logs systèmes |
| Suricata | EVE JSON | Capture passive IDS (optionnel, aucun auto-drop) |
| VirusTotal | REST API | Enrichissement réputation IP/domaines |
| MISP | REST API | Échange d'indicateurs de compromise (IOC) |
| ClamAV | Clamd | Analyse antivirus des fichiers observables |
| Grafana | HTTP | Lecture seule, dashboards additionnels (optionnel) |
| Streamlit | HTTP | Dashboard transitoire (port 8501) |
| Nginx | Reverse proxy TLS | Accès HTTPS (optionnel) |

---

## 17. Tests, qualité et maintenance

### 17.1 Tests

| Type | Emplacement | Couverture |
|------|-------------|------------|
| Tests unitaires Python | `tests/unit/` | Détection, extraction, corrélation, pipeline, SOAR, ingestion, blocage, reporter, parseur syslog, rejeu pcap |
| Tests frontend | `frontend/src/*.test.js`, `*.test.jsx` | Utilitaires, ML training, ThreatPresentation, TpViews, CommandPalette |

### 17.2 Commandes de validation

```bash
# Backend
pytest -q
python -m py_compile <module>

# Frontend
cd frontend
npm install
npm run dev          # http://localhost:5173
npm run build        # Build statique dans dist/
```

### 17.3 Roadmap d'amélioration (6 mois)

| Mois | Priorité | Action |
|------|----------|--------|
| 1 | P0 | Remplacer parsing YAML manuel par js-yaml + JSON Schema ; auditer AUTH_DISABLED ; tests unitaires P0 |
| 2 | P1 | Centraliser toutes les couleurs (tokens CSS) ; implémenter thème clair ; OpenAPI |
| 3 | P1/P2 | Retry API avec backoff exponentiel ; squelettes enrichis ; accessibilité formelle |
| 4-6 | P2 | i18n ; state manager évolutif (Zustand) ; monitoring avancé |

---

## 18. Récapitulatif des composants et fichiers

### Fichiers clés du projet

```
/home/baccar/Bureau/idps_project/
├── docker-compose.yml                 # Orchestration complète
├── docker-compose.suricata.yml        # Suricata IDS optionnel
├── docker-compose.ti.yml              # Threat Intelligence optionnel
├── docker-compose.override.yml        # Surcharges locales
├── pyproject.toml                     # Métadonnées Python
├── requirements-soc.txt               # Dépendances backend
├── requirements-agent.txt             # Dépendances agents
├── .env.example                       # Exemple de variables d'environnement
├── train_ml.py                        # Entraînement modèles ML
├── check_all.py                       # Vérification globale
├── fix_block.py                       # Correction blocage
│
├── agent/                             # Capteurs IDPS
│   ├── main.py, sniffing.py, extraction.py, detection.py
│   ├── ml_model.py, prevention.py, logger.py
│   ├── block_server.py, soc_reporter.py, gui.py
│
├── soc_platform/                      # Backend FastAPI
│   ├── api/server.py                  # FastAPI + lifespan
│   ├── collector/                     # Ingestion REST, Redis Streams, worker, syslog
│   ├── normalizer/                    # Schéma commun + adaptateurs
│   ├── correlation/                   # Moteur de corrélation par règles
│   ├── incident/                      # Gestion cycle de vie incidents
│   ├── soar/                          # Playbooks, exécuteur, effecteurs blocage
│   ├── db/                            # Modèles SQLAlchemy, store async, migrations Alembic
│   ├── config/                        # Settings pydantic
│   ├── dashboard/                     # Dashboard Streamlit
│   ├── ai/                            # Bonus LLM (Gemini, optionnel)
│   └── enrichment/                    # Enrichissement observables (VT, MISP, ClamAV)
│
├── frontend/                          # Frontend React 18 + Vite
│   ├── src/
│   │   ├── App.jsx, api.js, main.jsx, store.jsx, index.css
│   │   ├── components/Layout.jsx, Sidebar.jsx, Traffic.jsx, Sensors.jsx
│   │   ├── components/Events.jsx, Rules.jsx, UnifiedSOC.jsx, NetworkTopology.jsx
│   │   ├── components/ThreatIntelligence.jsx, Hids.jsx, Login.jsx
│   │   ├── components/ModeToggle.jsx, CommandPalette.jsx, PeriodSelect.jsx
│   │   ├── components/SimulationPanel.jsx, SOCIndicators.jsx
│   │   └── components/deck/           # Présentation académique (12 slides)
│
├── scripts/                           # Scripts utilitaires
│   ├── generate_attacks.py            # Génération pcap de démo
│   └── ingest_replay.py               # Rejeu pcap dans le moteur
│
├── RAPPORT_ARCHITECTURE_SOC.md        # Rapport d'architecture SOC
├── README.md                          # Documentation projet
├── AGENTS.md                          # Règles design system
└── ARCHITECTURE_COMPLETE_DETAILEE.md  # Ce document
```

---

**Fin du document d'architecture complète.**  
*Ce document couvre l'intégralité du projet IDPS SOC v2 : frontend, backend, agents, base de données, sécurité, déploiement, ML, design system et flux de données.*
