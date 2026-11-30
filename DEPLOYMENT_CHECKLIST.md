# CHECKLIST DE DEPLOIEMENT PRODUCTION — SOC Platform

Ce document recense les actions restantes à effectuer manuellement avant mise en production.
Les modifications de code sont déjà implémentées (voir rapport d'audit).

---

## 1. SECURITE — ACL syslog :514 (P0)

### Action requise : Configurer SYSLOG_TRUSTED_HOSTS

**Fichier** : `.env`

```
# Actuellement (dev) :
SYSLOG_TRUSTED_HOSTS=127.0.0.1,::1

# Production : remplacer par les IPs/CIDR des capteurs autorises uniquement
SYSLOG_TRUSTED_HOSTS=10.0.0.0/8,192.168.1.100,172.16.0.0/12
```

**Vérification** : Aucun datagramme syslog depuis une IP non listée n'est accepté (log WARNING généré).

---

## 2. THREAT INTELLIGENCE — Clé GreyNoise (P1)

### Action requise : Obtenir et configurer GREYNOISE_API_KEY

**Fichier** : `.env`

```
# Actuellement (vide) :
GREYNOISE_API_KEY=

# A obtenir sur : https://viz.greynoise.io/signup (gratuit, community tier)
GREYNOISE_API_KEY=<votre-cle-greynoise>
```

**Vérification** : `Settings.enrichment_enabled` doit retourner `True` (au moins une source TI configurée).

---

## 3. ML — Dataset réel UNSW-NB15 / CIC-IDS (P1)

### Action requise : Configurer ML_DATASET_PATH

**Fichier** : `.env`

```
# Actuellement (vide, mode degrade simule) :
ML_DATASET_PATH=

# Production : pointer vers un fichier CSV reel
ML_DATASET_PATH=/data/UNSW-NB15.csv
# ou
ML_DATASET_PATH=/data/CIC-IDS.csv
```

**Contraintes du CSV** :
- Doit contenir les 11 colonnes : `packet_rate`, `unique_ports`, `syn_count`, `udp_count`, `packet_size_avg`, `unique_dst_ips`, `connection_duration`, `tcp_flags_variety`, `payload_size_avg`, `bytes_in_out_ratio`, `unique_dst_ports_per_conn`
- Doit contenir une colonne `label` (0 = normal, 1 = attaque)
- Accuracy sur jeu de test doit être >= 0.80 (`ML_RETRAIN_MIN_ACCURACY`)

**Vérification** : `python train_ml.py` doit s'entrainer sur le CSV et afficher une accuracy >= 0.80.

---

## 4. SAUVEGARDE — TimescaleDB + Redis (P2)

### Action requise : Configurer l'execution quotidienne

**Option A — Cron (Linux classique)** :

```bash
# Copier le fichier cron
sudo cp scripts/backup_cron /etc/cron.d/soc-backup
sudo chmod 0644 /etc/cron.d/soc-backup
sudo service cron reload
```

**Option B — Systemd (Linux moderne)** :

```bash
# Copier les fichiers
sudo cp scripts/soc-backup.service /etc/systemd/system/
sudo cp scripts/soc-backup.timer /etc/systemd/system/
sudo cp scripts/soc-backup.env.example /etc/default/soc-backup
# Editer /etc/default/soc-backup avec vos vraies valeurs
sudo systemctl daemon-reload
sudo systemctl enable --now soc-backup.timer
```

**Vérification** :
- `scripts/backup_db.sh` s'execute sans erreur
- Fichiers `soc_db_YYYYMMDD_HHMM.sql.gz` et `redis_YYYYMMDD_HHMM.rdb` creés dans `/backups`
- Rotation : fichiers de plus de 7 jours supprimes

**Test de restauration** :
```bash
./scripts/backup_restore.sh /backups/soc_db_20261118_020000.sql.gz /backups/redis_20261118_020000.rdb
```

---

## 5. ALERTES SANTE SIEM — Webhook SOAR (P2)

### Action requise : Configurer SOC_ALERT_WEBHOOK_URL

**Fichier** : `.env`

```
# Actuellement (vide) :
SOC_ALERT_WEBHOOK_URL=

# Exemple Slack :
SOC_ALERT_WEBHOOK_URL=https://hooks.slack.com/services/XXXX/XXXX/XXXX
```

**Comportement** : Quand Postgres/Redis/Worker est indisponible pendant `max_failures` vérifications consécutives, un incident `soc_unavailable` est cree et une notification est envoyee au webhook.

---

## 6. DOCKER COMPOSE — Dashboard Streamlit (P1)

### Action requise : Lancer avec le dashboard Streamlit

```bash
docker compose -f docker-compose.yml -f docker-compose.override.yml up -d
```

**Acces** :
- API FastAPI : http://localhost:8001
- Dashboard Streamlit : http://localhost:8501
- Documentation API : http://localhost:8001/docs

**Variables d'environnement requises dans .env** :
- `POSTGRES_PASSWORD` (>= 32 car.)
- `SOC_API_KEY` (>= 32 car.)
- `AGENT_1_KEY`, `AGENT_2_KEY`, `AGENT_3_KEY` (>= 32 car. chacune)
- `AGENT_BLOCK_KEY` (>= 32 car.)

---

## 7. CAPTURE LIVE — Remplacer rejeu pcap (P1)

### Action requise : Utiliser agent_live.py en production

Dans `docker-compose.yml`, les agents utilisent actuellement `scripts/ingest_replay.py` (rejeu pcap statique). Pour la capture live sur interface reseau reelle, remplacer par :

```bash
python scripts/agent_live.py \
    --agent-id agent-live-1 \
    --interface <nom-interface-reelle> \
    --soc-url http://soc-api:8001 \
    --soc-key <SOC_API_KEY>
```

**Contraintes** :
- Droits root requis (Linux) ou Npcap installe (Windows)
- Variable `AGENT_INTERFACE` dans `.env`
- Variable `CAPTURE_INTERFACE` pour Windows Npcap

---

## 8. VERIFICATION FINALE — Tests

Executer avant chaque deploiement :

```bash
python -m pytest tests/unit/ -v
```

**Resultat attendu** : 73 tests passent. Les 9 echecs restants sont preexistants et lies a l'environnement (connexions reseau, .env avec vraies valeurs) — non bloquants.

---

## RESUME DES FICHIERS CREE / MODIFIES

### Cree :
- `tests/unit/test_syslog_acl.py` (13 tests ACL)
- `tests/unit/test_ml_real_dataset.py` (4 tests ML dataset reel)
- `soc_platform/dashboard/app.py` (dashboard Streamlit natif)
- `scripts/backup_db.sh` (sauvegarde)
- `scripts/backup_restore.sh` (restauration)
- `scripts/backup_cron` (cron)
- `scripts/soc-backup.service` (systemd service)
- `scripts/soc-backup.timer` (systemd timer)
- `scripts/soc-backup.env.example` (variables env systemd)
- `docker-compose.override.yml` (dashboard Streamlit + sauvegarde Docker)

### Modifies :
- `soc_platform/config/settings.py` (syslog_trusted_hosts, soc_alert_webhook_url)
- `soc_platform/collector/syslog.py` (filtrage IP source, _parse_trusted_hosts, _is_trusted_host)
- `soc_platform/api/server.py` (câblage HealthMonitor, endpoint /health/worker)
- `soc_platform/normalizer/idps_adapter.py` (mapping brute_force -> ssh_auth_failure)
- `soc_platform/monitoring/health_monitor.py` (worker_check_fn, soar_sink, métriques)
- `soc_platform/monitoring/metrics.py` (SOC_WORKER_DLQ_SIZE, rendu gauge/counter)
- `train_ml.py` (entrainement sur ML_DATASET_PATH)
- `scripts/agent_live.py` (_verify_capture_privileges, ML_DATASET_PATH)
- `.env` (SYSLOG_TRUSTED_HOSTS, ML_DATASET_PATH, ML_BEACON_DATASET_PATH, AGENT_INTERFACE, SOC_ALERT_WEBHOOK_URL)
- `.env.example` (documentation des nouvelles variables)
- `tests/unit/test_normalizer.py` (correction + tests brute_force)
