# Note de dérogation — TP1 (NIDS/SIEM) et TP2 (HIDS/SOC unifié)

## 1. Objet

Les deux travaux pratiques imposent une chaîne d'outils précise :

- **TP1** : sonde réseau type **Suricata**, centralisation type **ELK/Splunk**,
  tableaux de bord type **Grafana/Kibana** ;
- **TP2** : agent **Wazuh** (HIDS, FIM, SCA, réponse active) et **SOC unifié**
  corrélant réseau et hôte.

La plateforme `idps_project` ne les installe pas. Elle conserve sa stack
existante (**Scapy / FastAPI / TimescaleDB / Redis / React**) et implémente
les **capacités fonctionnelles** attendues. Cette note justifie ce choix,
décrit les équivalences et fixe les limites assumées.

## 2. Décision

**Option B retenue : comblement des écarts sans réinstallation.**

Trois options avaient été évaluées :

| Option | Contenu | Décision |
|---|---|---|
| A | Réinstaller Suricata + ELK + Grafana + Wazuh | Rejetée : rupture avec la stack du projet, délai et surface d'exploitation incompatibles avec le cadre |
| B | Conserver la stack et ajouter les capacités manquantes, documenter la dérogation | **Retenue** |
| C | Ajouter partiellement Wazuh et Grafana à la stack existante | Rejetée : double gouvernance, dépendances non maîtrisées, résultats partiels |

La décision est cohérente avec les règles du projet : **aucune nouvelle
dépendance sans validation**, interface en français, design system et couleurs
de sévérité existants conservés.

## 3. Correspondance fonctionnelle

### 3.1 TP1 — NIDS / SIEM / dashboards

| Brique imposée | Équivalent dans le projet | Écart |
|---|---|---|
| Suricata (signatures) | Détections Scapy (`agent/detection.py`) + règles SOC YAML | Pas de moteur de signatures externe ; les règles sont du code Python et des règles de corrélation |
| Règles `local.rules` | Règles `http_attack_tool`, `sql_injection`, `port_scan`, `syn_flood`, etc. | Signature HTTP par User-Agent/URI, pas par inspection complète de flux |
| ELK / Splunk | Ingestion FastAPI + Redis Streams + TimescaleDB + API de recherche | Pas de langage SPL/KQL ; filtres REST paramétrés |
| Kibana / Grafana | Vues React + Chart.js | Graphiques intégrés à l'application, pas de tableaux de bord externes |
| Alertes et rapports | Playbooks SOAR, exports CSV/JSON, livrables L1–L4 | Rapports générés par script, pas par un moteur de reporting SIEM |

### 3.2 TP2 — HIDS / Wazuh / SOC unifié

| Brique imposée | Équivalent dans le projet | Écart |
|---|---|---|
| Agent Wazuh | `scripts/hids_agent.py` (bibliothèque standard uniquement) | Agent applicatif, pas de module noyau ni de gestion de parc |
| Décodage `auth.log` | `parse_auth_line` (SSH, `useradd`, sudoers) + normalisation | Ensemble de motifs plus restreint que Wazuh |
| FIM (`syscheck`) | `scan_tree` / `diff_snapshots` (SHA-256, polling) | Pas de surveillance temps réel inotify/auditd |
| Détection webshell | `is_suspicious_php` + règle `webshell_php` | Heuristique de marqueurs, pas d'analyse antivirus |
| SCA | `scripts/sca_check.py` (6 contrôles CIS-lite) | Couverture volontairement réduite |
| Réponse active | Playbooks SOAR avec approbation obligatoire | Action via API agent, pas de commande Wazuh `active-response` |
| SOC unifié | Règle `hybrid_nids_hids` + vue `UnifiedSOC` | Corrélation sur séquence d'événements normalisés, pas sur un bus multi-sources complet |

## 4. Preuves de mise en œuvre

| Capacité | Fichier principal | Test de référence |
|---|---|---|
| Champs HIDS normalisés | `soc_platform/normalizer/schema.py`, `soc_platform/db/store.py` | `tests/unit/test_hids_schema.py` |
| Migration additive | `soc_platform/db/migrations/versions/0008_event_hids_fields.py` | suite de migrations |
| Détection HTTP/SQLi | `agent/detection.py`, `tests/unit/test_http_detection.py` | `tests/unit/test_http_detection.py` |
| Agent HIDS et FIM | `scripts/hids_agent.py` | `tests/unit/test_hids_agent.py` |
| SCA | `scripts/sca_check.py` | `tests/unit/test_sca_check.py` |
| Règles et playbooks | `soc_platform/config/rules/*.yaml`, `playbooks/*.yaml` | `tests/unit/test_tp_rules.py`, `test_soar_playbook.py` |
| Agrégats HIDS/SOC | `soc_platform/db/store.py`, `soc_platform/api/server.py` | `tests/unit/test_tp_dashboard_api.py` |
| Vues HIDS / SOC unifié | `frontend/src/components/Hids.jsx`, `UnifiedSOC.jsx` | `frontend/src/components/TpViews.test.jsx` |
| Démonstration bout en bout | `scripts/scenario_attaque_vm.py`, `scripts/tp_validation.py` | `tests/unit/test_scenario_attack_phases.py`, `test_tp_validation.py` |
| Livrables | `scripts/export_tp_deliverables.py` | `tests/unit/test_export_tp_deliverables.py` |

La matrice détaillée, exigence par exigence, est dans
`docs/TP_MATRICE_CONFORMITE.md`. Le catalogue des règles et playbooks est dans
`RULES_CATALOG.md`.

## 5. Limites assumées

1. **HTTPS non inspecté.** La détection web porte sur du HTTP en clair. Un flux
   TLS chiffré n'est pas déchiffré : il n'existe ni terminaison TLS de test ni
   inspection de certificat.
2. **FIM par polling.** Les changements de fichiers sont détectés à chaque
   cycle de l'agent (30 s par défaut), pas en temps réel. Une modification
   suivie d'un retour à l'état initial entre deux cycles peut être manquée.
3. **Pas de langage SIEM.** La recherche se fait par filtres REST (type,
   sévérité, IP, protocole, texte) ; il n'y a pas de SPL, KQL ou EQL.
4. **Agents Docker = rejeu de pcap.** Les agents du compose rejouent un pcap :
   le trafic réel de la VM attaquante n'est capturé que par `agent_live.py` ou
   par l'injection directe d'événements du scénario de laboratoire.
5. **Pas de détection de rootkit.** Aucune analyse noyau, mémoire ou
   intégrité de modules chargeables.
6. **Gestion de parc partielle.** Pas d'enrôlement automatique, pas de PKI
   dédiée : l'agent reçoit un `agent_id` et une clé API au démarrage.
7. **Corrélation hybride limitée à une séquence.** La règle
   `hybrid_nids_hids` couvre `port_scan → SSH échecs → SSH succès`. D'autres
   chaînes multi-capteurs nécessiteraient de nouvelles règles YAML.
8. **Bandeau de sévérité et faux positifs.** Les règles Option B sont
   volontairement ciblées (User-Agent connus, motifs SQLi stricts) ; un outil
   qui falsifie son User-Agent ou encode sa charge utile peut passer.

## 6. Conditions de validation

La dérogation est considérée comme recevable si les trois preuves suivantes
sont produites sur l'environnement cible :

1. **Tests automatisés verts** : `python -m pytest` et tests frontend.
2. **Démonstration de laboratoire** : `scripts/scenario_attaque_vm.py --phase all`
   déclenche les règles attendues (NIDS, web, HIDS, hybride).
3. **Rapports générés** : `scripts/tp_validation.py --strict-data` passe sans
   échec et `scripts/export_tp_deliverables.py` produit les livrables L1–L4.

Les preuves d'exécution doivent être conservées avec la soutenance. Les
scénarios ne doivent être lancés que dans un laboratoire isolé, avec
`--confirm-lab` et, pour les phases web, une cible explicitement autorisée.

## 7. Conclusion

La dérogation ne revendique pas une identité d'outils avec les TP imposés :
elle revendique une **équivalence fonctionnelle vérifiable**. Les capacités
centrales (détection réseau, détection web, HIDS, FIM, SCA, corrélation
hybride, réponse SOAR, tableaux de bord, exports) sont présentes et testées.
Les écarts restants sont explicitement bornés ci-dessus et ne sont pas
présentés comme couverts.
