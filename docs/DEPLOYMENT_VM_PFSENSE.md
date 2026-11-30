# Déploiement VM / pfSense — Procédure de démonstration (BNF06/BNF08)

> Procédure cible pour soutenance. À exécuter sur l'infra VM (pas validée dans ce workspace).

## Topologie minimale
- **VM SOC**: Docker + Docker Compose, repo `idps_project`, ports API 8001/UI 5173/Redis/Timescale internes.
- **pfSense**: syslog remote vers collecteur SOC (UDP/TCP 514 ou port configuré), règles réseau autorisant flux vers SOC.
- **VM capteur/agent**: exécution `scripts/agent_live.py` ou envoi syslog/REST vers SOC.

## Pré-requis
- Docker Engine + Compose plugin.
- `.env` créé depuis `.env.example` avec secrets forts (>=32 chars), pas de placeholders.
- Clés TI optionnelles: `VIRUSTOTAL_API_KEY`, `MISP_URL/MISP_API_KEY`, `CLAMAV_HOST`.

## Déploiement
```bash
cp .env.example .env
# Éditer .env: POSTGRES_PASSWORD, SOC_API_KEY, AGENT_*_KEY, etc.
docker compose up -d --build
docker compose ps
curl -s http://localhost:8001/health
```

## Configuration pfSense
1. **Status > System Logs > Settings**: activer Remote Logging.
2. Cible: IP VM SOC, port syslog configuré (`SYSLOG_PORT`, défaut 514/1514 selon compose).
3. Format: BSD/syslog compatible; inclure firewall/filter logs.
4. Vérifier réception: `docker compose logs -f soc-api` ou endpoint `/events`.

## Scénarios démo
1. **SSH brute force**: générer échecs auth ou rejouer pcap; vérifier alerte `ssh_bruteforce`, incident High, actions SOAR.
2. **ML score élevé**: injecter événement `ml_score >= 0.8` via `/events/batch`; vérifier règle gte et incident.
3. **Faux positif**: alerte Low/Medium; vérifier absence incident auto au seuil High (`INCIDENT_MIN_SEVERITY`).

Commandes locales de simulation (sans VM):
```bash
python scripts/demo_scenarios.py
python scripts/bench_perf.py --events 2000 --batch 100
```

## Preuves à capturer
- Capture `docker compose ps` + `/health`.
- Capture OpenAPI `/docs` montrant CRUD incidents/alerts/playbooks.
- Capture dashboard incident/timeline/enrichissements.
- Logs SOAR (block/notify/webhook/misp_push).
- Export matrice conformité: `docs/MATRICE_CONFORMITE.md`.
