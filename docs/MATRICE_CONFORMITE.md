# Matrice de conformité — Cahier des charges SOC

> État basé sur l'analyse code/tests du workspace. Les preuves "runtime" (VM/pfSense/bench Docker) doivent être exécutées dans l'environnement cible.

| Exigence | Statut | Preuve | Fichier / Commande |
|---|---|---|---|
| **BF01** Collecte centralisée (REST/syslog/agents) | Partiel | Endpoints ingestion REST `/events`, `/events/batch`, `/events/idps`; collecteurs syslog dans `run_api.py`; queue Redis Streams | `soc_platform/collector/ingestion.py`, `soc_platform/api/server.py`, `soc_platform/scripts/run_api.py` |
| **BF02** Normalisation événements/alertes | Conforme (code) | Schéma `NormalizedEvent`, adaptateur IDPS, persistance événements/alertes | `soc_platform/normalizer/schema.py`, `soc_platform/normalizer/idps_adapter.py`, `soc_platform/db/store.py` |
| **BF03** Corrélation règles déclaratives | Conforme (code) | Moteur frequency/sequence, opérateurs `eq/neq/in/not_in/contains/regex/gt/lt/gte/lte`, fenêtres glissantes, règles YAML | `soc_platform/correlation/engine.py`, `soc_platform/config/rules/*.yaml`, `tests/unit/test_correlation_engine.py` |
| **BF04** Gestion incidents + cycle de vie | Conforme (code) | Graphe transitions imposé, `InvalidTransitionError`/409, transitions append-only, seuil sévérité incident configurable | `soc_platform/incident/manager.py`, `soc_platform/correlation/pipeline.py`, `soc_platform/config/settings.py`, `tests/unit/test_p0_compliance.py` |
| **BF05** Enrichissement TI | Partiel | VT/AbuseIPDB/GreyNoise/OTX/MISP/ClamAV optionnels; cache TTL + rate-limit VT; persistance enrichissements/observables; idempotence best-effort | `soc_platform/enrichment/ti.py`, `soc_platform/enrichment/manager.py`, `soc_platform/db/store.py`, `tests/unit/test_p0_enrichment_soar.py` |
| **BF06** SOAR playbooks | Conforme (code) | Playbooks YAML, effecteurs `block_ip/set_status/notify/webhook/misp_push`, exécution auto/manuelle, audit actions; gate four-eyes appliqué (F-03 corrigé : `requires_approval` → blocage `pending` sans appel agent) | `soc_platform/soar/runner.py`, `soc_platform/soar/playbook.py`, `soc_platform/scripts/run_api.py`, `soc_platform/api/playbooks_api.py`, `tests/unit/test_soar_playbook.py` |
| **BF07** Interface analyste | Partiel | Dashboard React existant (events/alerts/incidents/rules/stats); CRUD BF08 exposé API; UI détail incident/timeline/enrichissements à compléter | `frontend/src/components/*.jsx`, `soc_platform/api/server.py`, `soc_platform/api/playbooks_api.py` |
| **BF08** CRUD API incidents/alertes/playbooks | Conforme (code) | Endpoints GET/POST/PATCH/DELETE incidents, GET/PATCH alerts, CRUD playbooks + run, OpenAPI exposé | `soc_platform/api/server.py`, `soc_platform/api/playbooks_api.py`, `tests/unit/test_p0_api.py` |
| **BNF01** Performance/latence | Non prouvé runtime | Bench script fourni; exécution requise sur environnement cible | `scripts/bench_perf.py`, `docs/MATRICE_CONFORMITE.md` |
| **BNF02** Robustesse/au-moins-une-fois | Partiel | Redis Streams queue, idempotence insert events, rejet partiel lot, DLQ/health worker | `soc_platform/collector/queue.py`, `soc_platform/db/store.py`, `soc_platform/api/server.py` |
| **BNF03** Sécurité/auth/secrets | Partiel | API key cookie/header, RBAC rôles, CSRF double-submit, secrets via env, `.env.example` placeholders; scan secrets à exécuter en CI | `soc_platform/api/server.py`, `soc_platform/api/playbooks_api.py`, `.env.example`, `soc_platform/config/settings.py` |
| **BNF04** Traçabilité/audit | Conforme (code) | Transitions incidents append-only, actions SOAR auditées, playbook runs/actions en DB | `soc_platform/db/models.py`, `soc_platform/incident/manager.py`, `soc_platform/soar/runner.py` |
| **BNF05** Disponibilité/observabilité | Partiel | `/health`, `/health/worker`, `/readyz`, métriques Prometheus, logs structurés | `soc_platform/api/server.py`, `soc_platform/monitoring/metrics.py` |
| **BNF06** Déploiement reproductible | Partiel | Docker compose, env example, scripts; doc VM/pfSense à valider sur infra | `docker-compose.yml`, `.env.example`, `docs/DEPLOYMENT_VM_PFSENSE.md` |
| **BNF07** Maintenabilité/config déclarative | Conforme (code) | Règles/playbooks YAML, settings Pydantic, modèles validés | `soc_platform/config/models.py`, `soc_platform/config/rules/`, `soc_platform/config/playbooks/` |
| **BNF08** Démonstration/scénarios | Partiel | Scripts scénarios/bench fournis; preuves VM/pfSense/captures à produire en soutenance | `scripts/demo_scenarios.py`, `scripts/bench_perf.py`, `docs/DEPLOYMENT_VM_PFSENSE.md` |

## Commandes de preuve (locales)

```bash
# Tests conformité P0 + pipeline
python -m pytest tests/unit/test_p0_api.py tests/unit/test_p0_enrichment_soar.py \
  tests/unit/test_p0_compliance.py tests/unit/test_correlation_engine.py \
  tests/unit/test_pipeline_e2e.py tests/unit/test_soar_playbook.py -q

# Scénarios démo (simulation code-level)
python scripts/demo_scenarios.py

# Bench perf (local, sans Docker)
python scripts/bench_perf.py --events 2000 --batch 100
```

## Limites connues / dérogations

- **UI BF07**: React/Vite conservé (dérogation stack Streamlit). CRUD API exposé; écrans détail/timeline/enrichissements à finaliser.
- **TI/ClamAV/MISP**: connecteurs optionnels best-effort sans dépendances lourdes; validation complète nécessite services externes/VM.
- **BNF01/BNF08**: preuves bench/VM/pfSense non exécutées dans ce workspace; scripts et procédure fournis.
- **P1.4 secrets**: `.env.example` sans secrets réels; `.env` local doit rester hors VCS; exécuter gitleaks avant livraison.
