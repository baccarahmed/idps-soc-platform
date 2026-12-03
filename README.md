# IDPS Pédagogique — Système de Détection et de Prévention d'Intrusion avec IA

[![CI](https://github.com/baccarahmed/idps-soc-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/baccarahmed/idps-soc-platform/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-blue.svg)](pyproject.toml)
[![React 18 + Vite](https://img.shields.io/badge/Frontend-React%2018%20%2B%20Vite-61DAFB.svg)](frontend/)
[![Docker Compose](https://img.shields.io/badge/Orchestration-Docker%20Compose-0db9ed.svg)](docker-compose.yml)

> Plateforme SOC (Security Operations Center) pédagogique illustrant le fonctionnement interne d'un IDS/IPS,
> avec détection par règles + machine learning, corrélation multi-capteurs, playbooks SOAR et dashboard analyste React.
>
> **Stack :** Python ≥ 3.11, FastAPI, Uvicorn, Streamlit, SQLAlchemy/asyncpg, TimescaleDB, Redis Streams, Scapy, scikit-learn, React 18 + Vite, Chart.js.

---

## 🇬🇧 English Summary (for international recruiters)

This project is a complete **Intrusion Detection & Prevention System (IDPS)** with a centralized **Security Operations Center (SOC)** platform. It demonstrates professional cybersecurity engineering skills:

| Domain | What's built |
|--------|--------------|
| **Network Security** | Packet capture with Scapy, rule-based detection (SYN flood, port scan…), IP blacklisting, OS firewall integration |
| **SOC / SIEM** | REST + syslog ingestion, event normalization, declarative correlation engine, incident lifecycle, SOAR playbooks |
| **Threat Intelligence** | VirusTotal, MISP, AbuseIPDB, GreyNoise, OTX, ClamAV enrichment |
| **Machine Learning** | RandomForest / SVM anomaly detection, ensemble models, UNSW-NB15 dataset training, ONNX export |
| **Backend API** | FastAPI, asyncpg, Redis Streams, SQLAlchemy, Alembic migrations, HMAC-signed ML artifacts |
| **Frontend** | React 18 + Vite dashboard, Chart.js visualizations, Tailwind-inspired design system, RBAC, CSRF double-submit, HttpOnly cookies |
| **DevOps / SecOps** | Docker Compose multi-network segmentation (ingest / data / ui / soc), non-root containers, Nginx reverse proxy TLS, Grafana read-only dashboards |
| **Application Security** | Constant-time credential comparison, server-side role derivation, CSRF protection, SSRF webhook allowlist, private-IP blocklist, secret rotation |

> **Not production-ready:** This is a pedagogical / academic project (PFE / university evaluation). Do not deploy in production without a full security audit.

---

## 📊 Aperçu du dashboard

| Vue | Aperçu |
|-----|--------|
| **Analyse du trafic** | KPI, graphiques d'alertes par sévérité, top attaquants, ports, protocoles |
| **Indicateur de menace** | Score explicable 0–100, facteurs pondérés, vecteurs MITRE, drill-down |
| **Événements** | Filtres serveur, pagination, export CSV, blocage d'IP |

> 📸 Ajoutez vos propres captures dans `docs/screenshots/` (voir `docs/screenshots/README.md`) et référencez-les ici pour donner un impact visuel immédiat à votre dépôt.

---

## 1. Présentation

Le système est décomposé en deux responsabilités :

| Sous-système | Répertoire | Rôle |
|---|---|---|
| **Capteur IDPS** | `agent/` | Capture réseau (Scapy), détection par règles + ML, prévention (liste noire IP), GUI Tkinter, remontée vers le SOC, API de blocage locale. |
| **Plateforme SOC** | `soc_platform/` | Collecte REST/syslog, normalisation (schéma commun), corrélation par règles déclaratives, gestion d'incidents, SOAR (playbooks), dashboard Streamlit, stockage TimescaleDB. |

**Stack :** Python ≥ 3.11, FastAPI + Uvicorn, Streamlit, SQLAlchemy/asyncpg, TimescaleDB, Redis Streams, Scapy, scikit-learn.

## 2. Démarrage rapide (Docker)

La manière recommandée de lancer le système complet est Docker Compose :

```bash
# À la racine du projet (dossier contenant docker-compose.yml)
cp .env.example .env   # adaptez les secrets si nécessaire

# Renseigner les secrets obligatoires (jamais de valeur par défaut faible) :
#   openssl rand -hex 32   pour POSTGRES_PASSWORD, REDIS_PASSWORD, SOC_API_KEY,
#   AGENT_1_KEY, AGENT_2_KEY, AGENT_3_KEY, AGENT_BLOCK_KEY, ML_MODEL_HMAC_KEY.
# Voir § 9 "Rotation des secrets et redémarrage" ci-dessous.

# Générer le pcap de démonstration (optionnel, déjà fourni dans data/pcap/)
docker compose --profile init run --rm pcapgen

# Lancer la plateforme SOC + 3 agents virtuels
docker compose up -d

# Appliquer une modification de REDIS_PASSWORD ou de montage réseau :
docker compose up -d --force-recreate postgres redis soc-api

# Accès
#   API        : http://localhost:8001/docs
#   Dashboard  : http://localhost:8501
#   Frontend   : lancer `cd frontend && npm run dev` puis http://localhost:5173
```

Les 3 agents rejouent le même pcap avec des `agent_id` distincts, ce qui produit une corrélation multi-agents réelle (ce n'est pas une simulation interne à un seul processus).

### Schéma d'architecture

```text
                           ┌─────────────────────────────────────────┐
                           │       RÉSEAU CAPTEURS (ingest)          │
                           │  agent-1 · agent-2 · agent-3 (Scapy)    │
                           └──────────────┬──────────────────────────┘
                                          │ pcap replay / alertes
                                          ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                    PLATEFORME SOC (soc-api — FastAPI, port 8001)            │
│                                                                             │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────────┐   │
│  │  Collecte   │  │ Normalisation│  │ Corrélation │  │   Incidents     │   │
│  │  REST/syslog│  │  (schéma com.)│  │  (règles YAML)│  │   (cycle BF04) │   │
│  └─────────────┘  └─────────────┘  └─────────────┘  └─────────────────┘   │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────────┐   │
│  │   SOAR      │  │ Enrich. TI  │  │  Dashboard  │  │    API / Auth   │   │
│  │  (playbooks)│  │ (VT/MISP/…) │  │   Streamlit │  │  cookie HttpOnly│   │
│  └─────────────┘  └─────────────┘  └─────────────┘  └─────────────────┘   │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                           │
│  │ ML Entraînement│ │ TimescaleDB │  │   Redis   │                           │
│  │  (scikit-learn)│ │  (séries temp.)│ │  (streams)│                           │
│  └─────────────┘  └─────────────┘  └─────────────┘                           │
└──────────────────┬──────────────────────────────────────────────────────────┘
                   │ HTTP / WebSocket
                   ▼
         ┌─────────────────────┐      ┌─────────────────────────────┐
         │  Frontend React+Vite│      │     Dashboard Streamlit     │
         │  (localhost:5173)   │      │     (localhost:8501)        │
         │  8 vues analyste    │      │  (transition, transitoire)  │
         └─────────────────────┘      └─────────────────────────────┘

Réseaux Docker séparés par zone de confiance : ingest · data · ui · soc
Aucun port PostgreSQL / Redis publié sur l'hôte.
```

### 🎯 Pour un recruteur / PFE (en 5 lignes)

**Ce que fait ce projet :** une plateforme SOC (Security Operations Center) complète avec détection d'intrusion (IDS/IPS), corrélation multi-capteurs, playbooks SOAR, enrichissement Threat Intelligence et un dashboard analyste React. C'est un projet pédagogique de cybersécurité (PFE / évaluation universitaire), pas un outil de production.

**Ma contribution :** architecture full-stack (backend FastAPI + TimescaleDB/Redis, frontend React+Vite, capteurs Python/Scapy, ML appliqué), mise en place de la sécurité applicative (RBAC serveur, CSRF double-submit, cookie HttpOnly, HMAC sur les artefacts ML, webhooks avec allowlist), et orchestration Docker multi-réseaux.

**Stack :** Python ≥ 3.11, FastAPI, SQLAlchemy/asyncpg, TimescaleDB, Redis Streams, Scapy, scikit-learn, React 18 + Vite, Chart.js, Docker Compose, Nginx reverse proxy TLS.

**Lancer la démo :** `cp .env.example .env` (générer les secrets), puis `docker compose up -d` et `cd frontend && npm install && npm run dev`. Accès API sur `:8001`, dashboard sur `:5173`.

**Limites connues :** projet pédagogique — pas d'audit de production, secrets à révoquer avant tout déploiement réel, artefacts ML à resigner après rotation de clé (voir `SECURITY.md` et README §9).

### Compétences démontrées (recrutement cybersécurité)

| Domaine | Compétence | Preuve dans le dépôt |
|---------|------------|----------------------|
| **Sécurité réseau** | Détection d'intrusion (IDS/IPS), capture paquets Scapy, liste noire IP, pare-feu OS | `agent/sniffing.py`, `agent/detection.py`, `agent/prevention.py` |
| **SOC / SIEM** | Ingestion, normalisation, corrélation d'alertes, gestion d'incidents | `soc_platform/collector/`, `soc_platform/correlation/`, `soc_platform/incident/` |
| **SOAR** | Playbooks de réponse, effecteurs de blocage, gate d'approbation | `soc_platform/soar/` |
| **Threat Intelligence** | Enrichissement observables (VirusTotal, MISP, ClamAV, AbuseIPDB…) | `soc_platform/enrichment/` |
| **Machine Learning appliqué** | Détection d'anomalies, RandomForest/SVM, ensemble, UNSW-NB15, ONNX | `agent/ml_model.py`, `agent/ml_ensemble.py`, `train_ml.py` |
| **Sécurité applicative** | RBAC côté serveur, CSRF double-submit, cookie HttpOnly, HMAC, SSRF allowlist | `frontend/src/api.js`, `SECURITY.md`, `docs/ANALYSE_SECURITE_IDPS.md` |
| **Backend API** | FastAPI, SQLAlchemy async, asyncpg, Alembic, health checks | `soc_platform/api/`, `soc_platform/db/`, `alembic.ini` |
| **Frontend SOC** | React 18 + Vite, Chart.js, design system, polling, états loading/empty/error | `frontend/src/components/`, `frontend/src/index.css` |
| **DevOps / SecOps** | Docker Compose multi-réseaux, conteneurs non-root, Nginx reverse proxy TLS | `docker-compose.yml`, `docker/Dockerfile`, `docker/nginx/` |
| **CI/CD & Qualité** | GitHub Actions, Ruff, Black, ESLint, Vitest, py_compile | `.github/workflows/ci.yml`, `pyproject.toml` |

### Architecture hybride (optionnelle)

Pour rendre les TP1/TP2 conformes, deux briques optionnelles peuvent être
activées sans modifier le SOC unifié :

- **Suricata IDS** (capture passive, aucun auto-drop) :
  `SURICATA_BPF_FILTER='net 192.168.1.0/24' docker-compose -f docker-compose.yml -f docker-compose.suricata.yml up -d suricata`
- **Grafana** (lecture seule) + reverse proxy TLS :
  `GRAFANA_ADMIN_PASSWORD=... GRAFANA_DB_PASSWORD=... docker-compose up -d grafana nginx`

Voir `docs/ARCHITECTURE_HYBRIDE.md` pour le détail. L'API est alors accessible
via `https://<hôte>/` (nginx) et le tableau de bord Grafana via `/grafana/`.

> PostgreSQL (`5432`) et Redis (`6379`) ne sont **pas publiés sur l'hôte** : les sondes de déploiement
> passent par `docker compose exec` (`deploy-all-in-one.ps1`, `run_all.ps1`). Redis démarre avec
> `--requirepass "$REDIS_PASSWORD"`. Les agents Docker écoutent sur `0.0.0.0:9100` uniquement dans
> le réseau interne `ingest` ; sur l'hôte, `AGENT_BLOCK_HOST=127.0.0.1`.

## 3. Exécution locale (sans Docker)

### Capteur IDPS (agent)

```bash
python -m venv .venv
.venv\Scripts\activate  # Windows
# ou : source .venv/bin/activate  # Linux/macOS

pip install -e ".[agent]"
python -m agent.main          # GUI Tkinter (nécessite des droits admin pour le sniffing)
```

### Plateforme SOC

```bash
pip install -e ".[soc]"

# Variables d'environnement (voir .env.example)
cp .env.example .env

# Lancer l'API (nécessite PostgreSQL + Redis, ou utilisez Docker)
python -m soc_platform.scripts.run_api
```

### Dépendances de développement

```bash
pip install -e ".[dev]"
ruff check .
pytest -q
```

## 4. Architecture logicielle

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

soc_platform/
  api/server.py           FastAPI + lifespan (syslog + worker)
  collector/              Ingestion REST, file Redis Streams, worker, syslog
  normalizer/             Schéma commun + adaptateurs IDPS / syslog / Suricata
  correlation/            Moteur de corrélation par règles déclaratives + pipeline
  incident/               Gestion du cycle de vie des incidents (BF04)
  soar/                   Playbooks, exécuteur, effecteurs de blocage (BF06)
  db/                     Modèles SQLAlchemy, store async, migrations Alembic
  config/                 Settings (pydantic), chargement règles/playbooks YAML
  dashboard/              Tableau de bord analyste Streamlit
  ai/                     Bonus LLM (Gemini, optionnel)
  enrichment/             Enrichissement observables (VirusTotal, MISP, ClamAV)

scripts/
  generate_attacks.py   Génération pcap de démo + ground truth
  ingest_replay.py      Rejeu pcap dans le moteur de détection
```

## 5. Tests

```bash
pytest -q
```

Tous les tests sont dans `tests/unit/`. Ils couvrent la détection, l'extraction, la corrélation, le pipeline, le SOAR, l'ingestion REST, le serveur de blocage, le reporter SOC, le parseur syslog et le rejeu pcap (avec scoring contre le ground truth).

## 6. Sécurité

* Aucun secret n'est versionné : `.env`, `.env.local` et `.insforge/` sont dans `.gitignore`.
  **Attention** : `.insforge/project.json` contient une clé API Insforge en clair dans l'arbre de
  travail ; à révoquer/traiter avec le propriétaire avant tout partage du dépôt.
* Les clés API sont comparées en temps constant (`hmac.compare_digest`).
* Le rôle est dérivé **côté serveur** de la credential (`SOC_ROLE_KEYS` / `SOC_DEFAULT_ROLE`) :
  les en-têtes `X-User-Role` et la variable de build `VITE_USER_ROLE` ont été supprimés (F-05).
* Les mutations par cookie exigent un jeton CSRF double-submit ; les clients `X-API-Key` en sont
  exemptés (F-19). Le gate d'approbation SOAR est appliqué avant tout blocage effectif (F-03).
* `is_blockable_ip()` refuse loopback, link-local, multicast, broadcast et IP invalide avant toute
  commande pare-feu ou appel à un effecteur SOAR (F-15).
* Les artefacts ML (`.onnx`, `.pkl`, features) exigent une signature HMAC valide ; la clé faible
  historique ne sert plus à signer (F-13).
* Les webhooks sont validés : `WEBHOOK_ALLOWED_HOSTS`, HTTPS obligatoire en production, refus des
  adresses privées non déclarées (F-18). Les détails d'exception restent dans les journaux serveur (F-30).
* L'API de blocage des agents est protégée par `X-API-Key` et TLS (BNF03/F-14) ; CA et `verify=True`
  à généraliser en production.

## 7. Documentation

* `docs/USER_GUIDE.md` — guide utilisateur du dashboard analyste (prise en main, santé du SIEM, incidents, règles, événements, dépannage).
* `docs/ANALYSE_SECURITE_IDPS.md` — revue de sécurité complète (30 constats, état des correctifs).
* `docs/SCENARIO_ATTAQUE_VM.md` — scénario VM-à-VM borné, `--dry-run` par défaut (laboratoire uniquement).
* `docs/RAPPORT_ARCHITECTURE.md` — architecture détaillée et décisions de conception.
* `docker-compose.yml` — orchestration complète (SOC + 3 agents + TimescaleDB + Redis).
* `pyproject.toml` — métadonnées, dépendances, configuration Ruff/Black/pytest.

## 8. Frontend React (remplacement du dashboard Streamlit)

Un frontend moderne (React + Vite) est disponible dans `frontend/` pour remplacer le dashboard Streamlit statique. Il consomme l'API FastAPI (`:8001`) et expose huit vues analyste, toutes accessibles depuis la barre latérale ou la palette de commandes (`Ctrl`/`Cmd` + `K`) :

| Vue | Contenu |
|-----|---------|
| Analyse du trafic | KPI, alertes, top attaquants/ports/protocoles, enrichissement Threat Intelligence. |
| Événements | Recherche et filtres serveur, pagination, export CSV, blocage d'IP. |
| Santé des capteurs | État et fraîcheur de chaque agent IDPS par segment. |
| Éditeur de règles | Règles YAML : activation, désactivation, modification (rôle `analyst_senior`/`admin`). |
| Indicateurs SOC | MTTD, MTTR, faux positifs, couverture MITRE, actifs critiques. |
| Topologie réseau | Flux Est-Ouest/Nord-Sud, mouvement latéral, score de risque. |
| Indicateur de menace | Score explicable 0–100, facteurs pondérés, vecteurs d'attaque classés et drill-down vers les événements. |
| Simulation et entraînement IA | Trafic synthétique et entraînement des modèles ML. |

Le titre de la vue active est affiché une seule fois dans la barre supérieure. L'ancienne vue « Vue d'ensemble » a été remplacée par « Analyse du trafic ».

### Indicateur de menace (v1)

Trois endpoints read-only protégés par la clé API, comme les endpoints `/stats/*` :

| Endpoint | Contenu |
|---|---|
| `GET /threat/indicator?hours=24&agent_id=` | score, niveau, tendance, confiance, facteurs et avertissements de qualité |
| `GET /threat/vectors?hours=24&agent_id=&limit=10` | vecteurs normalisés, tactique MITRE, techniques, compteurs et taux de faux positifs |
| `GET /threat/catalog` | taxonomie statique (libellés français, familles, tactiques) |

La formule, ses limites et la recette analyste sont documentées dans `docs/INDICATEUR_MENACES.md`. La migration Alembic `0007` ajoute une colonne JSONB `mitre_techniques` **sans modifier** la colonne historique `mitre_technique` ni la corrélation.

### Entraînement IA sur un dataset réel (UNSW-NB15)

Dans la vue **Simulation et entraînement IA**, le bloc **Entraînement Modèle IA** contient le sélecteur de fichier CSV : choisir un CSV puis lancer l'entraînement depuis ce même bloc. Un dataset UNSW-NB15 brut est accepté tel quel — les colonnes sont converties automatiquement vers les 15 features du modèle par `agent/dataset_adapter.py` (aucun fichier intermédiaire requis). Le bouton « RandomForest » reste désactivé lorsqu'un `dataset_id` est sélectionné : l'entraînement sur dataset réel utilise `MLEnsemble`.

Équivalent API :

```bash
KEY=$(tr -d '\r' < .env | grep '^SOC_API_KEY=' | cut -d= -f2-)

# 1. Upload : renvoie dataset_id, format, n_rows, n_normal, n_attack
curl -X POST http://localhost:8001/ml/upload-dataset \
  -H "X-API-Key: $KEY" -F "file=@data/unsw_train.csv"

# 2. Entraînement (statut à suivre via GET /ml/status)
curl -X POST http://localhost:8001/ml/train \
  -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"model_type":"ensemble","dataset_id":"<dataset_id>"}'
```

Le script `python scripts/prepare_unsw_dataset.py --input <csv> --output <csv>` utilise le même adaptateur pour un usage hors ligne. Le score de confiance est exposé dans la colonne **Score ML** des événements ; il est mis en cache 10 secondes par IP pour ne pas pénaliser le temps réel.

À la fin de l'entraînement, `GET /ml/status` renvoie un **rapport compact d'efficacité** (champ `report`) : exactitude, précision, rappel, F1, volume de données (échantillons, normaux/attaques, format), durée et appréciation qualitative. Ce rapport apparaît automatiquement dans le bloc **Entraînement Modèle IA** dès que le statut passe à `completed` — aucune action supplémentaire n'est nécessaire.

### Démarrage du frontend

```bash
cd frontend
cp .env.example .env   # créer si nécessaire : VITE_API_URL=http://localhost:8001
npm install
npm run dev            # serveur de développement sur :5173
# ou :
npm run build          # build statique dans dist/
```

### Authentification et rôles

En configuration normale, l'authentification repose sur un cookie **HttpOnly** (`soc_api_key`) posé par `POST /auth/login` : le JavaScript du navigateur ne peut pas le lire. Les requêtes mutantes ajoutent le jeton CSRF (`X-CSRF-Token`). La clé n'est **jamais** stockée dans `localStorage` ni injectée au build. Pour les appels `curl`/agents, l'en-tête `X-API-Key` reste accepté (et exempté de CSRF).

Le rôle n'est **plus** transmis par le client : il est dérivé côté serveur de la credential authentifiée.

```bash
# Dans .env (serveur uniquement, jamais au build) :
SOC_DEFAULT_ROLE=analyst
SOC_ROLE_KEYS=admin=<cle-admin>,analyst_senior=<cle-senior>

# Rôles : analyst (lecture), analyst_senior et admin (écriture).
# En production, SOC_DEFAULT_ROLE doit rester 'analyst' : la clé SOC_API_KEY
# seule ne donne pas l'écriture. En développement, le défaut reste 'admin'
# pour compatibilité (à ne pas utiliser en production).
```

`POST /auth/login` renvoie le rôle calculé par le serveur. `X-User-Role` et `VITE_USER_ROLE` ont été
retirés : les modifier n'a aucun effet sur les permissions.

> **Mode développement :** avec `AUTH_DISABLED=true`, le backend n'exige ni clé API ni rôle et le frontend ouvre directement le tableau de bord. Aucune véritable session n'est alors ouverte : l'action de la barre supérieure est « Réinitialiser la vue » (retour au trafic temps réel), pas une déconnexion. Avant passage en production : `AUTH_DISABLED=false`, `APP_ENV=production`, régénérer les clés et redémarrer `soc-api`.

### Dashboard Streamlit (transitoire)

Le dashboard Streamlit existant (`soc_platform/dashboard/app.py`) continue de fonctionner pendant la transition. La clé API durcie dans `dashboard.js` a été supprimée : elle est désormais injectée depuis la variable d'environnement `SOC_API_KEY` via `window.SOC_API_KEY`.

---

## 9. Rotation des secrets et redémarrage

Toute modification de secret dans `.env` doit être suivie d'un redémarrage effectif des services.
Un simple `docker compose restart` ne recrée pas les conteneurs et peut conserver l'ancienne
configuration (notamment l'option `--requirepass` de Redis et les montages réseau).

```bash
# 1. Générer de nouvelles valeurs (une par secret)
openssl rand -hex 32

# 2. Éditer .env : POSTGRES_PASSWORD, REDIS_PASSWORD, SOC_API_KEY,
#    AGENT_1_KEY, AGENT_2_KEY, AGENT_3_KEY, AGENT_BLOCK_KEY,
#    ML_MODEL_HMAC_KEY, SOC_ROLE_KEYS, WEBHOOK_ALLOWED_HOSTS.

# 3. Recréer les conteneurs concernés
docker compose up -d --force-recreate postgres redis soc-api agent-1 agent-2 agent-3

# 4. Après rotation de ML_MODEL_HMAC_KEY, resigner TOUS les artefacts ML
python train_ml.py
#   régénère les .sha256 de ml_model.onnx, ml_beaconing.onnx,
#   ml_ensemble_*.onnx, ml_ensemble.pkl, ml_ensemble_features.json
#   Sans cette étape, le chargement échoue (HMAC obligatoire, F-13).

# 5. Vérifier la santé
docker compose ps
curl -s http://localhost:8001/health
```

Notes :

* `SOC_ROLE_KEYS` / `SOC_DEFAULT_ROLE` : définir avant passage en production ; le défaut devient
  `analyst` quand `APP_ENV=production`, `admin` en développement pour compatibilité.
* `WEBHOOK_ALLOWED_HOSTS` : liste blanche des destinations autorisées pour les webhooks SOAR ;
  HTTPS obligatoire en production, adresses privées refusées sauf déclaration explicite (F-18).
* `REDIS_PASSWORD` : obligatoire (`:${REDIS_PASSWORD:?}` dans le compose). Les scripts de diagnostic
  du projet lisent `.env` via `scripts/dev_secrets.py` avec fail-fast ; aucun secret en dur.
* Les secrets historiques (clés SOC/agents, clé `.insforge/project.json`) doivent être considérés
  comme potentiellement exposés et révoqués séparément de cette rotation.

Validation documentée : `python -m pytest -q` (2 tests ignorés) et `py_compile` sur les modules
modifiés. Le scénario VM-à-VM reste **dry-run par défaut** (`--confirm-lab` + `--apply` requis pour
toute émission) — voir `docs/SCENARIO_ATTAQUE_VM.md`.
