# Architecture hybride ciblée — SOC Platform

## 1. Principe

La plateforme conserve son SOC unifié existant (FastAPI / Redis Streams /
TimescaleDB / React) et y ajoute, de manière ciblée, deux briques pour
rendre les lignes 1.1, 1.2 et 1.7 de la matrice TP **conformes** :

- **Suricata** en mode **IDS uniquement** (capture passive, aucun auto-drop) ;
- **Grafana** en **lecture seule** (rôle Postgres `grafana_ro`, aucun port hôte).

Wazuh et ELK restent des **équivalences documentées** (voir
`docs/TP_DEROGATION.md`).

## 2. Flux Suricata

```
Suricata (eth0, labo)
  └─ eve.json (alert, http, dns, tls, flow)
       └─ EveTailer (checkpoint inode/offset)
            └─ map_eve_alert()  -> event_type=suricata_alert, severity 1..4
                 └─ InMemoryDeduplicator (flow_id:signature_id)
                      └─ SuricataForwarder -> POST /events/batch
                           └─ pipeline SOC existant (corrélation, incidents, SOAR)
```

- Filtre BPF obligatoire (`SURICATA_BPF_FILTER`), limité au sous-réseau labo.
- Déduplication par `flow_id:signature_id`.
- Rotation EVE : 7 j / 1 GB.
- Règle de corrélation : `suricata_alert` (frequency, threshold 1, group_by src_ip).
- Playbook : `triage_suricata_alert` (notify uniquement, `requires_approval: true`).

## 3. Grafana

- Service Grafana OSS dans `docker-compose.yml`, **sans port hôte** (accessible
  via nginx `/grafana/`).
- Rôle Postgres `grafana_ro` : `SELECT` uniquement sur les vues `v_events_5m`,
  `v_alerts_severity`, `v_top_src_ips`, `v_hybrid_chains`, `v_agent_health`.
- Dashboards provisionnés as code (`docker/grafana/`).
- Authentification obligatoire (`GF_AUTH_ANONYMOUS_ENABLED=false`).

## 4. Sécurité P0 (rappel)

- `APP_ENV=production`, `AUTH_DISABLED=false` : refus de démarrage sinon.
- API liée à `127.0.0.1:8001` ; nginx TLS en frontal.
- `/metrics`, `/docs`, `/openapi.json` protégés en production.
- Login rate-limited (`login:{ip}`, 5 req/min).
- Sauvegardes chiffrées (AES-256-CBC, PBKDF2).
- Limites conteneurs (mem, cpu, pids, logs).

## 5. Démarrage

```bash
# Suricata (optionnel, labo)
SURICATA_BPF_FILTER='net 192.168.1.0/24' docker-compose -f docker-compose.yml -f docker-compose.suricata.yml up -d suricata

# Grafana
GRAFANA_ADMIN_PASSWORD=... GRAFANA_DB_PASSWORD=... docker-compose up -d grafana nginx
```

## 6. Validation

```bash
python -m pytest
python scripts/tp_validation.py --strict-data
```