# Matrice de conformité — TP1 (NIDS/SIEM) et TP2 (HIDS/SOC unifié)

> **Périmètre.** Ce document compare les capacités attendues des TP imposés
> (NIDS/SIEM/Grafana pour le TP1, HIDS/Wazuh/SOC unifié pour le TP2) à ce que
> la plateforme `idps_project` implémente réellement. Il complète
> `docs/MATRICE_CONFORMITE.md`, qui couvre le cahier des charges SOC.
>
> **Méthode.** Chaque ligne est vérifiable par un fichier de code, un test ou
> une commande. Les outils imposés ne sont pas installés : la colonne « statut »
> distingue une capacité **conforme** (couverture fonctionnelle complète),
> **équivalente** (même fonction assurée par la stack du projet), **partielle**
> ou **non couverte**. La justification est dans `docs/TP_DEROGATION.md`.

Date de référence : 1er décembre 2026.

---

## 1. TP1 — NIDS, SIEM et tableaux de bord

| # | Capacité attendue | Mise en œuvre dans le projet | Statut | Preuves |
|---|---|---|---|---|
| 1.1 | Collecte du trafic réseau | Agent Scapy `agent_live.py` + Suricata IDS (EVE JSON) en capture passive sur l'interface labo | **Conforme** | `scripts/agent_live.py`, `agent/extraction.py`, `docker/suricata/suricata.yaml`, `soc_platform/collector/suricata_adapter.py`, `tests/unit/test_suricata_adapter.py` |
| 1.2 | Détection par signatures réseau | Moteur de détection local + règles Suricata (sid 1000000+) + normalisation `suricata_adapter` | **Conforme** | `agent/detection.py`, `docker/suricata/rules/local.rules`, `soc_platform/normalizer/idps_adapter.py`, `tests/unit/test_detection_*.py` |
| 1.3 | Détection des attaques web | User-Agent d'outils (Nikto, sqlmap, …) et motifs SQLi dans l'URI, propagés en événements `http_attack_tool` / `sql_injection` | Conforme | `agent/detection.py`, `soc_platform/config/rules/http_attack_tool.yaml`, `sql_injection.yaml`, `tests/unit/test_http_detection.py` |
| 1.4 | Réponse IPS / blocage | Playbooks SOAR `block_*` : blocage `pending` puis application par l'agent après approbation, TTL borné, audit | Équivalent | `soc_platform/soar/`, `soc_platform/config/playbooks/block_*.yaml`, `tests/unit/test_soar_approval_routing.py` |
| 1.5 | Centralisation SIEM | Ingestion REST/syslog, file Redis Streams, stockage TimescaleDB, API de lecture | Équivalent | `soc_platform/collector/`, `soc_platform/db/store.py`, `soc_platform/api/server.py` |
| 1.6 | Recherche et filtrage des journaux | Vue Événements (filtres texte, type, sévérité, IP, protocole) et API paramétrée (`limit`, `offset`, `event_type`, `source_ip`) | Équivalent | `frontend/src/components/Events.jsx`, `frontend/src/utils.jsx`, `tests/unit/test_p0_api.py` |
| 1.7 | Tableaux de bord | Vues React + Grafana OSS (lecture seule) provisionné as code, dashboards SOC/Trafic/Alertes/Hybride/Agents | **Conforme** | `frontend/src/components/Traffic.jsx`, `docker/grafana/`, `soc_platform/db/migrations/versions/0009_grafana_views.py`, `tests/unit/test_grafana_views.py` |
| 1.8 | Exports et rapports | Export CSV/JSON côté interface, exports JSON/Markdown côté scripts, livrables L1–L4 | Conforme | `frontend/src/utils.jsx`, `scripts/tp_validation.py`, `scripts/export_tp_deliverables.py` |
| 1.9 | Rétention des données | Hypertable TimescaleDB, compression impossible (clé composite), purge automatique à 90 jours | Conforme | `soc_platform/db/migrations/versions/0003_timescaledb_retention.py` |

---

## 2. TP2 — HIDS, SCA et SOC unifié

| # | Capacité attendue | Mise en œuvre dans le projet | Statut | Preuves |
|---|---|---|---|---|
| 2.1 | Agent HIDS déployé sur l'hôte | `scripts/hids_agent.py` : cycle auth.log + Apache + FIM, envoi `POST /events/idps`, état persistant | Conforme | `scripts/hids_agent.py`, `tests/unit/test_hids_agent.py` |
| 2.2 | Surveillance de `auth.log` | Échecs/réussites SSH, `useradd`, `visudo`/sudoers → types normalisés et règles dédiées | Conforme | `scripts/hids_agent.py::parse_auth_line`, `soc_platform/config/rules/user_account_created.yaml`, `sudoers_tampering.yaml`, `tests/unit/test_hids_agent.py` |
| 2.3 | Intégrité des fichiers (FIM) | Empreintes SHA-256 bornées, diff created/modified/deleted, alerte `file_integrity` | Conforme | `scripts/hids_agent.py::scan_tree`, `diff_snapshots`, `fim_events`, `soc_platform/config/rules/file_integrity.yaml` |
| 2.4 | Détection de webshell | Heuristique PHP (`eval`, `system`, `base64_decode`, …) lors du FIM → `webshell_php` (Critical) | Conforme | `scripts/hids_agent.py::is_suspicious_php`, `soc_platform/config/rules/webshell_php.yaml`, `tests/unit/test_hids_agent.py` |
| 2.5 | Contrôle de configuration (SCA) | Six contrôles CIS-lite : SSH root, auth par mot de passe, UID 0, shadow vide, permissions sudoers/passwd | Conforme | `scripts/sca_check.py`, `tests/unit/test_sca_check.py` |
| 2.6 | Réponse active | Playbooks `contain_webshell`, `contain_account_creation`, `contain_sudoers_tampering`, `monitor_file_integrity` ; approbation obligatoire pour les actions de confinement | Conforme | `soc_platform/config/playbooks/`, `tests/unit/test_tp_rules.py`, `test_soar_playbook.py` |
| 2.7 | Décodeurs et règles HIDS | Normalisation des champs hôte (`file_path`, `auth_result`, `process_name`) + règles YAML déclaratives | Équivalent | `soc_platform/normalizer/schema.py`, `soc_platform/db/store.py`, `tests/unit/test_hids_schema.py`, `test_tp_rules.py` |
| 2.8 | Tableau de bord HIDS | Vue `Hids.jsx` : catégories, hôtes, période 24 h → 30 j, états chargement/vide/erreur, export JSON | Conforme | `frontend/src/components/Hids.jsx`, `PeriodSelect.jsx`, `TpViews.test.jsx` |
| 2.9 | SOC unifié et corrélation | Vue `UnifiedSOC.jsx` + règle `hybrid_nids_hids` (`port_scan → ssh_auth_failure → ssh_auth_success`) | Conforme | `frontend/src/components/UnifiedSOC.jsx`, `soc_platform/config/rules/hybrid_nids_hids.yaml`, `tests/unit/test_tp_rules.py` |
| 2.10 | Gestion du parc d'agents | Agent identifié par `agent_id` et clé API ; pas d'enrôlement automatique ni de PKI dédiée | Partiel | `soc_platform/api/security.py`, `scripts/hids_agent.py --api-key` |
| 2.11 | Détection de rootkit | Non implémentée (hors périmètre de la dérogation) | Non couvert | — |

---

## 3. Synthèse

| Statut | TP1 | TP2 | Total |
|---|---:|---:|---:|
| Conforme | 6 | 8 | **14** |
| Équivalent | 3 | 1 | **4** |
| Partiel | 0 | 1 | **1** |
| Non couvert | 0 | 1 | **1** |
| **Total** | **9** | **11** | **20** |

Les capacités non couvertes ou partielles sont assumées et documentées :

- **2.10 Gestion du parc** : l'agent est identifié par une clé API et un
  `agent_id` fournis au démarrage ; il n'existe pas de portail d'enrôlement.
  Cela suffit pour un laboratoire, pas pour un parc de production.
- **2.11 Rootkit** : aucune analyse noyau/mémoire n'est réalisée. Le HIDS du
  projet est volontairement « léger » (auth.log, FIM, SCA).

---

## 4. Commandes de vérification

```bash
# Règles, playbooks et corrélation hybride (tests unitaires)
python -m pytest tests/unit/test_tp_rules.py tests/unit/test_threat_vectors_catalog.py \
  tests/unit/test_soar_playbook.py tests/unit/test_tp_dashboard_api.py

# HIDS et SCA
python -m pytest tests/unit/test_hids_agent.py tests/unit/test_sca_check.py \
  tests/unit/test_hids_schema.py

# Scénario de laboratoire (aucune émission en dry-run)
python scripts/scenario_attaque_vm.py --target 192.168.1.21 --phase all --dry-run --confirm-lab

# Validation de bout en bout et livrables
python scripts/tp_validation.py --soc-url "$SOC_URL" --api-key "$SOC_API_KEY" --strict-data
python scripts/export_tp_deliverables.py --soc-url "$SOC_URL" --api-key "$SOC_API_KEY"
```

Les preuves d'exécution (rapports JSON/Markdown, journaux de scénario) sont
générées dans `/tmp/opencode/` et `deliverables/tp/`.
