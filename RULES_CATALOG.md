# SOC — Catalogue des règles de corrélation YAML et playbooks SOAR

Ce document recense **l'ensemble des règles de corrélation** (répertoire `soc_platform/config/rules/`) et des **playbooks SOAR** (`soc_platform/config/playbooks/`) de la plateforme IDPS-SOC. Il sert de référence pour tester et valider chaque scénario de détection.

---

## 1. Schéma des règles (contrat Pydantic)

Chaque fichier `.yaml` dans `soc_platform/config/rules/` est validé par le modèle `Rule` (`soc_platform/config/models.py`) :

| Champ | Type | Contrainte |
|-------|------|------------|
| `id` | str | Identifiant unique de la règle |
| `name` | str | Nom lisible |
| `description` | str | Document fonctionnel |
| `enabled` | bool | `true` pour activer la règle |
| `severity` | Literal | `Info` \| `Low` \| `Medium` \| `High` \| `Critical` |
| `type` | Literal | `frequency` (seuil dans une fenêtre) \| `sequence` (attaque multi-étapes) |
| `window_seconds` | int > 0 | Fenêtre glissante en secondes |
| `threshold` | int > 0 | Nombre d'événements minimum dans la fenêtre pour déclencher |
| `group_by` | list[str] | Clés de regroupement (ex: `src_ip`) |
| `match` | list[RuleMatch] | Conditions (`field`, `op` ∈ {eq,neq,in,not_in,contains,regex,gt,lt,gte,lte}, `value`) |
| `mitre` | list[str] | Techniques ATT&CK (ex: `T1499`) |
| `playbook` | str \| None | ID du playbook SOAR à exécuter |
| `version` | str | Version de la règle (obligatoire Phase 4) | `1.0` |
| `owner` | str | Responsable de la règle (obligatoire Phase 4) | `soc-team` |
| `status` | Literal | `experimental` \| `stable` (obligatoire Phase 4) | `stable` |
| `fp_rate` | float | Taux de faux positifs estimé (obligatoire Phase 4) | `0.02` |

**Alias de champs acceptés par le moteur** (`soc_platform/correlation/engine.py`) :
`src_ip → source_ip`, `dst_ip → dest_ip`, `ts → timestamp`, `user → user_name`.

> **Métadonnées obligatoires Phase 4 :** `version`, `owner`, `status` et `fp_rate` sont requis sur chaque règle. Une règle sans ces champs est rejetée par le chargeur Pydantic au démarrage.

---

## 2. Règles de corrélation (détection)

| Règle | ID | Sévérité | Technique MITRE | Seuil / fenêtre | Groupement | Playbook associé | Version | Owner | Status | fp_rate |
|-------|-----|----------|-----------------|-----------------|------------|------------------|---------|-------|--------|---------|
| SYN Flood | `syn_flood` | High | T1499 | 100 évts / 10 s | `src_ip` | `block_syn_flood` | 1.0 | soc-team | stable | 0.02 |
| UDP Flood | `udp_flood` | High | T1499 | 500 évts / 5 s | `src_ip` | `block_udp_flood` | 1.0 | soc-team | stable | 0.03 |
| Port Scan | `port_scan` | Medium | T1046 | 10 évts / 10 s | `src_ip` | `block_port_scan` | 1.0 | soc-team | stable | 0.05 |
| ARP Spoofing | `arp_spoofing` | Critical | T1557 | 2 évts / 10 s | `src_ip` | `block_arp_spoofing` | 1.0 | soc-team | stable | 0.01 |
| SSH Bruteforce | `ssh_bruteforce` | High | T1110 | 10 évts / 60 s | `src_ip` | `block_ssh_bruteforce` | 1.0 | soc-team | stable | 0.02 |
| APT Exfiltration | `apt_data_exfil` | Critical | T1046, T1499, T1557 | 3 étapes / 30 min | `src_ip` | `block_apt_chain` | 0.9 | soc-team | experimental | 0.10 |
| Outil d'attaque HTTP | `http_attack_tool` | High | T1595.002 | 1 évts / 300 s | `src_ip` | `block_http_attack` | 1.0 | soc-detection | stable | low |
| Injection SQL | `sql_injection` | Critical | T1190 | 1 évts / 300 s | `src_ip` | `block_sql_injection` | 1.0 | soc-detection | stable | low |
| Webshell PHP | `webshell_php` | Critical | T1505.003 | 1 évts / 300 s | `host` | `contain_webshell` | 1.0 | soc-detection | stable | low |
| Création de compte | `user_account_created` | High | T1136.001 | 1 évts / 300 s | `host` | `contain_account_creation` | 1.0 | soc-detection | stable | low |
| Modification de sudoers | `sudoers_tampering` | Critical | T1548.003 | 1 évts / 300 s | `host` | `contain_sudoers_tampering` | 1.0 | soc-detection | stable | low |
| Intégrité fichier | `file_integrity` | High | T1565.001 | 1 évts / 300 s | `host` | `monitor_file_integrity` | 1.0 | soc-detection | stable | low |
| Chaîne hybride NIDS→HIDS | `hybrid_nids_hids` | Critical | T1046, T1110, T1078 | 3 étapes / 30 min | `src_ip` | `block_hybrid_chain` | 1.0 | soc-detection | stable | low |

### 2.1 `syn_flood.yaml`
Détecte une inondation de paquets TCP SYN sans ACK depuis une même source (DDoS L4).
- Seuil calqué sur le ground truth du pcap de démo : 800 SYN à 100 pps.

### 2.2 `udp_flood.yaml`
Détecte un envoi massif de paquets UDP sans connexion depuis une même source (saturation de bande passante).
- Seuil calqué sur le ground truth : 700 paquets UDP.

### 2.3 `port_scan.yaml`
Détecte un scan de ports (reconnaissance) depuis une même source.
- Seuil calqué sur le ground truth : 20 ports consécutifs.

### 2.4 `arp_spoofing.yaml`
Détecte une usurpation d'adresse MAC (Attaque Man-in-the-Middle) pour une même IP.
- Seuil calqué sur le ground truth : 2 changements MAC successifs.

### 2.5 `ssh_bruteforce.yaml` (existante)
Détecte un brute-force SSH (10 échecs d'authentification depuis une même source en 60 s).

### 2.6 `apt_data_exfil.yaml` — règle de type `sequence`
Détecte une chaîne d'attaque multi-étapes (reconnaissance → exploitation → exfiltration) depuis une même source IP. Chaque étape doit survenir dans l'ordre défini par le champ `order` et dans une fenêtre globale de 30 minutes.

| Étape | `event_type` | Technique MITRE | `order` |
|-------|--------------|-----------------|---------|
| 1 | `port_scan` | T1046 | 1 |
| 2 | `syn_flood` | T1499 | 2 |
| 3 | `arp_spoofing` | T1557 | 3 |

Si une étape arrive hors ordre ou si la fenêtre globale est dépassée, la séquence est remise à zéro sans alerte.

### 2.7 Règles Option B — équivalents TP1 (NIDS/SIEM) et TP2 (HIDS/SOC)

Ces règles comblent les écarts fonctionnels identifiés face aux TP imposés, sans
installer les outils demandés (voir `docs/TP_DEROGATION.md`).

| Règle | Source de l'événement | Équivalent imposé |
|-------|-----------------------|-------------------|
| `http_attack_tool` | User-Agent Nikto/sqlmap détecté par l'agent (`agent/detection.py`) | Signature Suricata |
| `sql_injection` | Motif SQLi dans l'URI HTTP | Signature Suricata |
| `webshell_php` | FIM HIDS : fichier PHP contenant `eval`, `system`, ... | Wazuh FIM + règle |
| `user_account_created` | `auth.log` : `useradd` / `new user:` | Wazuh `auth.log` |
| `sudoers_tampering` | `auth.log` / FIM : `visudo`, `/etc/sudoers` | Wazuh FIM |
| `file_integrity` | FIM HIDS : modification d'un fichier surveillé | Wazuh FIM |
| `hybrid_nids_hids` | Séquence NIDS → HIDS (voir 2.8) | Corrélation Wazuh + SIEM |

### 2.8 `hybrid_nids_hids.yaml` — corrélation hybride

Détecte une chaîne d'attaque qui traverse les deux capteurs :

| Étape | `event_type` | Capteur | Technique MITRE | `order` |
|-------|--------------|---------|-----------------|---------|
| 1 | `port_scan` | NIDS (réseau) | T1046 | 1 |
| 2 | `ssh_auth_failure` | HIDS (`auth.log`) | T1110 | 2 |
| 3 | `ssh_auth_success` | HIDS (`auth.log`) | T1078 | 3 |

Les trois étapes doivent partager la même IP source et survenir dans l'ordre en
30 minutes. C'est cette règle qui matérialise la corrélation NIDS+HIDS attendue
dans le TP2.

---

## 3. Playbooks SOAR (réponse automatique)

Chaque playbook `.yaml` dans `soc_platform/config/playbooks/` est validé par le modèle `Playbook` :

| Playbook | ID | Déclencheur | Approbation requise | Étapes |
|----------|-----|-------------|---------------------|--------|
| Blocage SYN Flood | `block_syn_flood` | auto | Non | `block_ip` (3600s) → `set_status` CONTAINED → `notify` |
| Blocage UDP Flood | `block_udp_flood` | auto | Non | `block_ip` (3600s) → `set_status` CONTAINED → `notify` |
| Blocage Port Scan | `block_port_scan` | auto | Non | `block_ip` (3600s) → `set_status` CONTAINED → `notify` |
| Blocage ARP Spoofing | `block_arp_spoofing` | auto | Non | `block_ip` (7200s, crit.) → `set_status` CONTAINED → `notify` |
| Blocage SSH Bruteforce | `block_ssh_bruteforce` | auto | Non | (existante) |
| Blocage chaine APT | `block_apt_chain` | auto | Non | `block_ip` (86400s) → `set_status` CONTAINED → `notify` (canal critique) |
| Blocage outil HTTP | `block_http_attack` | auto | Non | `block_ip` (3600s) → `set_status` CONTAINED → `notify` |
| Blocage injection SQL | `block_sql_injection` | auto | Non | `block_ip` (7200s) → `set_status` CONTAINED → `notify` (critique) |
| Confinement webshell | `contain_webshell` | auto | **Oui** | `set_status` → `notify` (critique) |
| Confinement compte | `contain_account_creation` | auto | **Oui** | `set_status` → `notify` |
| Confinement sudoers | `contain_sudoers_tampering` | auto | **Oui** | `set_status` → `notify` (critique) |
| Investigation FIM | `monitor_file_integrity` | auto | Non | `set_status` → `notify` |
| Blocage chaîne hybride | `block_hybrid_chain` | auto | Non | `block_ip` (10800s) → `set_status` CONTAINED → `notify` (critique) |

Actions SOAR supportées : `block_ip`, `unblock_ip`, `set_status`, `notify`, `misp_push`, `webhook`.

---

## 4. Comment tester chaque scénario

### 4.1 Avec le pcap de démonstration (recommandé)

Le pcap `data/pcap/demo_traffic.pcap` contient les 4 attaques documentées dans `data/pcap/ground_truth.json` :

| Attaque | IP source | Sévérité attendue | Règle déclenchée |
|---------|-----------|-------------------|------------------|
| SYN Flood | `198.51.100.66` | High | `syn_flood` |
| Port Scan | `198.51.100.77` | Medium | `port_scan` |
| UDP Flood | `198.51.100.88` | High | `udp_flood` |
| ARP Spoofing | `192.0.2.10` | Critical | `arp_spoofing` |

**Procédure de test :**
1. Démarrer la stack : `docker compose up -d --build`
2. Rejouer le pcap avec un des agents :  
   `docker compose run --rm agent-1 python scripts/ingest_replay.py --agent-id agent-1 --segment segment-A --soc-url http://soc-api:8001 --pcap /app/data/pcap/demo_traffic.pcap`
3. Vérifier les alertes :  
   `curl -s -H "X-API-Key: <SOC_API_KEY>" http://localhost:8001/alerts`
4. Vérifier les incidents créés :  
   `curl -s -H "X-API-Key: <SOC_API_KEY>" http://localhost:8001/incidents`
5. Vérifier les blocages IP (SOAR) :  
   `curl -s -H "X-API-Key: <SOC_API_KEY>" http://localhost:8001/blocked`
6. Vérifier les stats :  
   `curl -s -H "X-API-Key: <SOC_API_KEY>" http://localhost:8001/stats/alerts-by-severity`

### 4.2 Tests unitaires (hors base / hors réseau)

Les règles sont chargées et validées par `load_rules()` dans les tests existants (`tests/unit/test_pipeline_e2e.py`). Toute règle malformée fait échouer le chargement dès l'import.

Exemple de test d'une règle personnalisée :

```python
from pathlib import Path
from soc_platform.config.loader import load_rules
from soc_platform.correlation.engine import CorrelationEngine

rules = load_rules(Path("soc_platform/config/rules"))
engine = CorrelationEngine(rules)

# Un événement normalisé syn_flood doit déclencher la règle syn_flood
alerts = engine.process({
    "event_type": "syn_flood",
    "source_ip": "198.51.100.66",
    "timestamp": "2032-01-01T00:00:00Z",
    "agent_id": "agent-1",
})
assert any(a.rule_id == "syn_flood" for a in alerts)
```

### 4.3 Tests d'intégration API (avec auth)

Les endpoints GET requièrent le header `X-API-Key` (valeur : `SOC_API_KEY` de l'environnement / `.env`) :

```bash
# 401 sans clé
curl -i http://localhost:8001/alerts

# 200 avec clé
curl -s -H "X-API-Key: ${SOC_API_KEY}" http://localhost:8001/alerts?limit=50

# Stats par sévérité (doit être non vide après rejet du pcap)
curl -s -H "X-API-Key: ${SOC_API_KEY}" http://localhost:8001/stats/alerts-by-severity
```

---

## 5. Seuils et durcissement pour la production

Les seuils ci-dessus sont calibrés pour le pcap de démonstration (petit volume, labo). En production, ajuster :

| Paramètre | Recommandation prod |
|-----------|---------------------|
| `threshold` SYN Flood | 1 000+ évts / 60 s (selon ligne de base) |
| `threshold` UDP Flood | 5 000+ évts / 60 s |
| `threshold` Port Scan | 50+ ports uniques / 300 s |
| `threshold` ARP Spoofing | 2 (garder bas, criticité élevée) |
| `requires_approval` | Passer à `true` pour les règles `Critical` (ARP Spoofing) en prod |
| `ttl_seconds` blocage | 3600–86400 selon la sévérité |

---

## 6. Fichiers modifiés / créés

**Modifié :**
- `soc_platform/correlation/pipeline.py` — normalisation `event_type` via `normalize_event_type()` avant passage au moteur de corrélation (indispensable pour que les règles YAML matchent les libellés bruts du capteur IDPS).

**Créés (règles) :**
- `soc_platform/config/rules/syn_flood.yaml`
- `soc_platform/config/rules/udp_flood.yaml`
- `soc_platform/config/rules/port_scan.yaml`
- `soc_platform/config/rules/arp_spoofing.yaml`
- `soc_platform/config/rules/http_attack_tool.yaml` (Option B)
- `soc_platform/config/rules/sql_injection.yaml` (Option B)
- `soc_platform/config/rules/webshell_php.yaml` (Option B)
- `soc_platform/config/rules/user_account_created.yaml` (Option B)
- `soc_platform/config/rules/sudoers_tampering.yaml` (Option B)
- `soc_platform/config/rules/file_integrity.yaml` (Option B)
- `soc_platform/config/rules/hybrid_nids_hids.yaml` (Option B)

**Créés (playbooks) :**
- `soc_platform/config/playbooks/block_syn_flood.yaml`
- `soc_platform/config/playbooks/block_udp_flood.yaml`
- `soc_platform/config/playbooks/block_port_scan.yaml`
- `soc_platform/config/playbooks/block_arp_spoofing.yaml`
- `soc_platform/config/playbooks/block_http_attack.yaml` (Option B)
- `soc_platform/config/playbooks/block_sql_injection.yaml` (Option B)
- `soc_platform/config/playbooks/contain_webshell.yaml` (Option B)
- `soc_platform/config/playbooks/contain_account_creation.yaml` (Option B)
- `soc_platform/config/playbooks/contain_sudoers_tampering.yaml` (Option B)
- `soc_platform/config/playbooks/monitor_file_integrity.yaml` (Option B)
- `soc_platform/config/playbooks/block_hybrid_chain.yaml` (Option B)

---

## 7. Validation qualité

```bash
# Lint
python -m ruff check .          # doit afficher "All checks passed!"

# Tests
python -m pytest -q -p no:cacheprovider   # 100% des tests passent

# Chargement des règles (détection d'erreur YAML/Pydantic rapide)
python -c "from pathlib import Path; from soc_platform.config.loader import load_rules; print([r.id for r in load_rules(Path('soc_platform/config/rules'))])"

# Docker
docker compose config -q        # valide
docker compose up -d --build    # démarre la stack complète
```
