# Analyse de sécurité — IDPS / Plateforme SOC

> Revue de code complète à des fins de test autorisé (laboratoire / purple team) sur le système
> appartenu à l'utilisateur. Aucune exploitation n'est réalisée contre un tiers.
> Date : 2026-11-27. Périmètre : `agent/`, `soc_platform/`, `scripts/`, `frontend/`, `docker-compose*.yml`, `tests/`.

---

## 0. Règles d'engagement

- Cible : **la propre infrastructure de l'utilisateur** (`192.168.1.21`, réseau `192.168.1.0/24`).
- Attaquant : une VM distincte du même segment, sous le contrôle de l'utilisateur.
- Objectif : vérifier que la chaîne **capture → détection → corrélation → incident → SOAR** fonctionne,
  puis identifier les angles morts et les défauts de conception.
- Aucun code d'exploitation réel, aucune credential stuffing contre un service tiers, aucun déni de service
  prolongé. Le scénario est **borné en durée et en débit**.

---

## 1. Synthèse exécutive

| # | Constat | Criticité | Impact direct depuis une VM attaquante |
|---|---|---|---|
| F-01 | `AUTH_DISABLED=true` et `APP_ENV=development` sur l'instance active | **Critique** | Tous les endpoints API (lecture **et** écriture) sont accessibles sans clé ni rôle |
| F-02 | PostgreSQL `:5432` et Redis `:6379` publiés sur `0.0.0.0` | **Critique** | Redis sans `requirepass` → lecture/écriture de la file d'événements, empoisonnement, `CONFIG` |
| F-03 | `SoarRunner` n'applique pas `requires_approval` | **Critique** | Un playbook « nécessite validation humaine » exécute quand même `block_ip` |
| F-04 | `/events/idps` fait confiance à `agent_id` du payload | **Élevée** | Attribution forgée à n'importe quel capteur, faux incidents, fausse télémétrie |
| F-05 | Rôles lus dans l'en-tête `X-User-Role` (client) | **Élevée** | Élévation de privilèges locale dès qu'une clé API est connue |
| F-06 | `SYSLOG_TRUSTED_HOSTS` vide par défaut | **Élevée** | Tout hôte peut injecter des logs SSH → corrélation ssh_bruteforce |
| F-07 | Règles `frequency` ≥ 2 inatteignables par l'agent (cooldown 60 s) | **Élevée** | Aucun incident pour scans/floods vus par un seul capteur |
| F-08 | Beaconing / anomalies ML normalisés en `unknown` | **Moyenne** | Aucune corrélation, aucun incident pour ces détections pourtant remontées |
| F-09 | Signatures contournables par conception (seuils, flags stricts, jitter) | **Moyenne** | Évasion simple sans outil spécialisé |
| F-10 | `verify=False` sur le client de blocage + certificat auto-signé | **Moyenne** | MITM possible sur le canal SOC → agent |
| F-11 | Secrets versionnés (`.env`, `.insforge/project.json`) et clés `dev-*` dans le compose | **Moyenne** | Révocation/regénération nécessaire avant toute exposition |
| F-12 | Les agents Docker rejouent un pcap, ils ne sniffent pas le réseau live | **Moyenne** | Une attaque réelle depuis la VM n'est pas vue par défaut |
| F-13 | Artifacts ML chargés sans HMAC obligatoire + clé faible en dur | **Critique** | Exécution de code arbitraire sur l'agent si un modèle est déposé |
| F-14 | API de blocage agent sur `0.0.0.0:9100`, clé statique, fail-open, TTL ignoré | **Élevée** | Blocage/déblocage non audité, MITM, blocage permanent |
| F-15 | `is_blockable_ip()` jamais appelé ; blocage `INPUT` seul, pas IPv6/FORWARD | **Élevée** | Blocage inefficace entre VM ; IP non routables acceptées |
| F-16 | Détection DNS TXT inopérante (`qtype="16"`), ARP broadcast filtré, injection `\|` dans les logs | **Élevée** | Faux négatifs, faux positifs Critical, journaux falsifiables |
| F-17 | ML contournable (cache 10 s, données simulées) ; états mémoire non bornés | **Moyenne** | Évasion garantie sur rafale courte, DoS mémoire par IP spoofées |
| F-18 | SSRF via `webhook_url` / effecteurs ; règles et playbooks modifiables via API | **Élevée** | Requêtes sortantes arbitraires, exfiltration, désactivation de détections |
| F-19 | XSS Streamlit + CSRF absent sur de nombreux endpoints mutants | **Élevée** | Compromission du navigateur analyste, actions non sollicitées |
| F-20 | Postgres `ssl=disable`, Redis sans auth/TLS, `/metrics` ouvert, incohérences blocage | **Élevée** | Écoute/modification des données, fuite d'activité, faux succès d'approbation |
| F-21 | Seuils désynchronisés agent ↔ SOC (UDP 500 vs 100, SYN 5 s vs 10 s, tunnel 1 vs 50) | **Élevée** | Même attaque signalée ou ignorée selon le chemin d'ingestion |
| F-22 | Pcap/GT fragiles : défauts DNS à 0, `--out` fichier au lieu de répertoire, APT sur 3 IP | **Moyenne** | Régénération par défaut casse le scoring ; règle APT non exercée |
| F-23 | ML binaire, 11 vs 15 features, beaconing « entraîné » à zéro, `--follow` inerte | **Moyenne** | Régression non représentative, aucun détecteur DGA/beacon dédié |
| F-24 | Scripts auxiliaires : secrets en dur, spoof passerelle, `curl \| sudo sh` | **Élevée** | Compromission locale, trafic vers `8.8.8.8`, exposition de clés |
| F-25 | Scoring de rejeu trop clément (`min_detections` ignoré, IP attaquantes non vérifiées) | **Basse** | Faux succès des tests de détection |
| F-26 | Syslog remote inopérant (`127.0.0.1` + ACL loopback, port 514 non publié) | **Élevée** | Le scénario syslog depuis la VM échoue ; la doc pfSense est fausse |
| F-27 | 72 tests adversariaux « PASS » mais replicas/greps non probants | **Élevée** | Fausse assurance : cookie `Secure`, CSRF et fuite d'exceptions non couverts |
| F-28 | Frontend `authenticated=true` forcé, rôle depuis `VITE_USER_ROLE`, CORS/CSP `localhost` | **Moyenne** | Login non sécurité ; UI distante bloquée → assouplissement dangereux |
| F-29 | Réseaux Docker non `internal`, `soc-api` sur 4 réseaux, agent `root` + `NET_ADMIN` | **Moyenne** | Mouvement latéral depuis l'API compromise, conteneur agent très privilégié |
| F-30 | Fuites `str(exc)` multiples et secrets historiques non vérifiables | **Moyenne** | Chemins/requêtes SQL exposés ; clés potentiellement déjà distribuées |

### 1.1 État d'avancement des correctifs (27/11/2026)

Aucune attaque réelle n'a été lancée : uniquement revue de code, tests unitaires et dry-runs.

| # | État | Détail / reste à faire |
|---|---|---|
| F-01 | **Ouvert (configuration)** | Le code unifie auth/RBAC/CSRF, mais `.env` actif reste `AUTH_DISABLED=true`, `APP_ENV=development`. |
| F-02 | **Corrigé (compose)** | Ports `5432`/`6379` retirés, Redis `--requirepass`. Recréer les conteneurs pour appliquer. |
| F-03 | **Corrigé** | Gate SOAR durci, audit `human_approved`, `agent_id` tracé, approbation vérifie le statut et le TTL restant. |
| F-04 | **Ouvert** | `agent_id` du payload reste accepté ; à lier à la credential de l'agent. |
| F-05 | **Corrigé** | Rôle dérivé côté serveur (`SOC_ROLE_KEYS`, `SOC_DEFAULT_ROLE`) ; `X-User-Role` et `VITE_USER_ROLE` retirés. |
| F-06 | **Partiel** | `SYSLOG_TRUSTED_HOSTS=127.0.0.1,::1` sur l'instance ; défaut et publication à durcir. |
| F-07 | **Ouvert** | Cooldown 60 s toujours incompatible avec les règles `frequency`. |
| F-08 | **Corrigé** | `Balisage C2` → `c2_beaconing`, `Anomalie comportementale` → `ml_anomaly` ; règles/playbooks associés sans `block_ip` et avec `requires_approval: true`. |
| F-09 | **Ouvert** | Seuils, flags TCP stricts et jitter restent contournables. |
| F-10 | **Partiel** | CA/verify pris en charge, hôte en `127.0.0.1` ; agents Docker sur `0.0.0.0` mais dans le réseau `ingest`. |
| F-11 | **Partiel** | `REDIS_PASSWORD` et `ML_MODEL_HMAC_KEY` générés silencieusement ; clés SOC et `.insforge/project.json` à révoquer. |
| F-12 | **Ouvert** | Agents Docker rejouent un pcap ; validation live nécessite `scripts/agent_live.py` et une VM contrôlée. |
| F-13 | **Corrigé (code)** | HMAC obligatoire, clé éphémère en dev, `ML_MODEL_HMAC_KEY` ≥ 32 caractères en prod. Artefacts à resigner via `python train_ml.py`. |
| F-14 | **Partiel** | TLS + clé + TTL + audit existants ; certificat auto-signé et clé statique à remplacer. |
| F-15 | **Partiel** | `is_blockable_ip()` branché dans agent, block server, `/block`, `/approve` et `BlockManager`. Règles `FORWARD`/`ip6tables` non posées. |
| F-16 | **Partiel** | qtype Scapy `16` normalisé en `TXT`, seuil 16 requêtes/60 s, domaine assaini dans les logs. ARP broadcast toujours filtré. |
| F-17 | **Ouvert** | Cache ML, données simulées et états mémoire non bornés. |
| F-18 | **Partiel** | Webhooks validés par `WEBHOOK_ALLOWED_HOSTS`, HTTPS imposé en prod ; CRUD rules/playbooks reste accessible aux rôles écriture. |
| F-19 | **Partiel** | CSRF double-submit obligatoire sur les mutations par cookie ; CSP/XSS Streamlit à revoir. |
| F-20 | **Partiel** | Redis authentifié ; Postgres `ssl=disable`, `/metrics` et cohérence de blocage à durcir. |
| F-21 | **Ouvert** | Seuils agent ↔ SOC toujours désynchronisés. |
| F-22 | **Ouvert** | Défauts pcap/GT fragiles. |
| F-23 | **Ouvert** | Contrat de features et entraînement à revoir. |
| F-24 | **Partiel** | Secrets des scripts de blocage/diagnostic remplacés par lecture `.env` + fail-fast ; `.insforge/project.json` à traiter. |
| F-25 | **Ouvert** | Scoring de rejeu trop clément. |
| F-26 | **Ouvert** | Syslog remote inopérant par défaut. |
| F-27 | **Partiel** | Nouveaux tests réels (`create_app()`) ajoutés ; anciens tests replicas conservés. |
| F-28 | **Partiel** | `VITE_USER_ROLE` retiré ; état `authenticated` et origines CORS/CSP à revoir. |
| F-29 | **Partiel** | DB/Redis non publiés et agents sur réseau interne ; réseaux non `internal`, agent `root` + `NET_ADMIN`. |
| F-30 | **Partiel** | `str(exc)` retiré des API, TI et dashboard (détails journalisés). Rotation des secrets historiques à faire. |

---

## 2. Architecture réelle observée

### 2.1 Composants

| Composant | Rôle | Port | Réseau |
|---|---|---|---|
| `soc-api` (FastAPI) | collecte REST/syslog, worker Redis, corrélation, incidents, SOAR | `8001` | `ingest`, `data`, `ui`, `soc` |
| `dashboard` (Streamlit) | restitution analyste | `8501` | `ui`, `soc` |
| `frontend` (React/Vite) | nouvelle UI analyste (hors compose, lancée à part) | `5173` | hôte |
| `postgres` (TimescaleDB 16) | 13 tables, hypertable `events` | `5432` interne, **non publié** | `data` |
| `redis` (7.4-alpine, AOF, `requirepass`) | file durable `soc:events`, DLQ, cache TI | `6379` interne, **non publié** | `data` |
| `agent-1/2/3` | rejeu `demo_traffic.pcap`, `agent_id` distincts | — | `ingest` |
| `agent/block_server.py` | API HTTPS locale de blocage | `9100` | `ingest` (0.0.0.0 dans le compose) |

**Topologie de démonstration (docs/DEPLOYMENT_VM_PFSENSE.md:5-8) :**
VM SOC (Docker) + pfSense (syslog remote) + VM capteur/agent (`scripts/agent_live.py`).
Adresse observée : `192.168.1.21/24`, passerelle `192.168.1.1`.

### 2.2 Chaîne de détection

```
Paquet (Scapy promiscuous)
  → extraction.py::extract_packet_data
  → detection.py::DetectionEngine.analyze_packet
      1. ignore loopback                       (detection.py:879-881)
      2. blacklist → drop                      (detection.py:883-886)
      3. rate limit 20 000 pps/IP              (detection.py:888-892, 57-59)
      4. score ML anticipé (cache TTL 10 s)    (detection.py:894-904)
      5. 8 détecteurs par règles               (detection.py:916-925)
      6. cooldown 60 s par (IP, type)          (detection.py:961-986)
      7. décision block/ask/alert              (detection.py:988-1003)
  → soc_reporter.py::POST /events/idps (lot de 20, flush 2 s)
  → ingestion.py → Redis Streams → worker → normalizer → TimescaleDB
  → CorrelationEngine (8 règles YAML) → IncidentService → SoarRunner (8 playbooks)
  → BlockManager → HttpAgentBlockClient → agent/block_server.py → iptables/netsh
```

---

## 3. Surface d'attaque depuis la VM attaquante

Vérifications effectuées sur l'instance active :

```
$ ip -4 addr                → 192.168.1.21/24
$ docker ps                 → 8001, 8501, 5432, 6379 sur 0.0.0.0
$ curl /health              → 200
$ curl /events              → 200 + données (sans X-API-Key)
$ curl /threat/indicator    → 200 (sans X-API-Key)
$ redis-cli PING            → PONG ; CONFIG GET requirepass → vide
$ grep AUTH_DISABLED .env   → true
```

| Port | Service | Auth effective | Effet depuis la VM |
|---|---|---|---|
| `8001` | API SOC | **aucune** (`AUTH_DISABLED=true`) | lecture events/incidents/alerts/threat, injection `/events*`, `/block`, CRUD rules/playbooks, upload ML |
| `8501` | Streamlit | aucune | accès dashboard analyste |
| `5432` | PostgreSQL | mot de passe | test de connexion, énumération; `ssl=disable` dans `settings.py:348-356` |
| `6379` | Redis | **aucune** | `PING`, `XADD soc:events`, `XACK`, `CONFIG GET/SET`, lecture du cache |
| `514` | Syslog UDP/TCP | ACL vide (`SYSLOG_TRUSTED_HOSTS=""`) | injection de `ssh_auth_failure` (si port publié sur l'hôte capteur) |
| `9100` | API blocage agent | `X-API-Key` + TLS auto-signé | `POST /block`, `DELETE /block/{ip}` (si exposé) |

> **État après correctifs (27/11/2026) :** le relevé ci-dessus est le snapshot initial de l'audit.
> `5432`/`6379` ne sont plus publiés, Redis exige `requirepass`, les rôles/CSRF sont appliqués côté
> serveur et les exceptions ne fuient plus. Toutefois `.env` active conserve `AUTH_DISABLED=true` :
> les endpoints restent non authentifiés tant que la configuration de production n'est pas appliquée (F-01).

> **Note (F-12) :** dans le docker-compose, `agent-1/2/3` rejouent un pcap (`docker-compose.yml:166-210`).
> Le trafic émis par la VM attaquante n'est donc pas capturé. Pour un test live, il faut lancer
> `scripts/agent_live.py` sur la VM capteur avec `sudo` et `--interface <iface>`.

---

## 4. Ce que le système détecte (référentiel)

### 4.1 Détecteurs locaux (`agent/detection.py`)

| Détecteur | Condition exacte | Seuil agent | Fenêtre | Sévérité |
|---|---|---|---|---|
| SYN Flood | `protocol == TCP` **et** `tcp_flags == 'S'` exactement | 100 | 5 s | High |
| Port Scan | tout TCP/UDP, **ports dst uniques** | 10 | 10 s | Medium |
| UDP Flood | `protocol == UDP` | 500 | 5 s | High |
| ARP Spoofing | `protocol == ARP`, ≥2 MAC différentes pour une même IP | 2 | 60 s | Critical |
| DNS Exfiltration | `protocol == DNS` | 100 requêtes | 60 s | High |
| DNS Tunneling | requête DNS **> 50 chars** ou **≥16 requêtes TXT** | 16 (TXT) | 60 s (TXT) | Critical |
| Beaconing | ≥5 connexions même 5-tuple, intervalle 5–3600 s, **CV ≤ 0.35** | 5 | 24 h | High |
| Anomalie ML | `MLEnsemble` confiance ≥ `ML_CONFIDENCE_THRESHOLD` (0.75) | 1 | fenêtre 5 s | High |

### 4.2 Règles de corrélation (`soc_platform/config/rules/*.yaml`)

| Règle | Type | Seuil | Fenêtre | Groupe | Playbook |
|---|---|---|---|---|---|
| `ssh_bruteforce` | frequency | 10 | 60 s | `src_ip` | `block_ssh_bruteforce` (auto) |
| `port_scan` | frequency | 10 | 10 s | `src_ip` | `block_port_scan` (auto) |
| `syn_flood` | frequency | 100 | 10 s | `src_ip` | `block_syn_flood` (auto) |
| `udp_flood` | frequency | 100 | 5 s | `src_ip` | `block_udp_flood` (auto) |
| `arp_spoofing` | frequency | 2 | 10 s | `src_ip` | `block_arp_spoofing` (auto) |
| `dns_exfiltration` | frequency | 100 | 60 s | `src_ip` | `block_dns_exfiltration` (approval) |
| `dns_tunneling` | frequency | 50 | 60 s | `src_ip` | `block_dns_tunneling` (approval) |
| `apt_data_exfil` | sequence | 1 | 1800 s | `src_ip` | `block_apt_chain` (auto) |

`apt_data_exfil` exige l'ordre : `port_scan` → `syn_flood` → `arp_spoofing`.
Le seuil de création d'incident est `INCIDENT_MIN_SEVERITY=High` (`settings.py:243-247`) :
`port_scan` (Medium) ne crée donc **pas** d'incident par lui-même.

### 4.3 Correspondance des libellés

`normalizer/idps_adapter.py` convertit les libellés français en codes courts. Depuis F-08 (corrigé) :
`Balisage C2` → `c2_beaconing`, `Anomalie comportementale` → `ml_anomaly`. Les règles et playbooks
associés existent, sans `block_ip` et avec `requires_approval: true` : ces signaux produisent des
alertes/incidents mais aucun blocage automatique. Les autres libellés non reconnus restent `unknown`.

---

## 5. Faiblesses détaillées

### F-01 — Authentification désactivée sur l'instance active
- `api/server.py:311-335` : `verify_api_key` retourne `"disabled"` si `settings.auth_disabled`.
- `api/server.py:344-372` : `get_user_role` retourne `"admin"`, `require_role` laisse passer.
- `api/server.py:379-402` : `verify_csrf` retourne `True`.
- `collector/ingestion.py:28-35` : `_authorized()` retourne `True`.
- `.env` : `AUTH_DISABLED=true`, `APP_ENV=development`.
- **Conséquence** : `GET /events`, `POST /events/batch`, `POST /block`, CRUD `/rules`, `/playbooks`,
  `/ml/upload-dataset`, `/ml/train` sont accessibles sans identification.
- **Correction** : `AUTH_DISABLED=false`, `APP_ENV=production`, régénérer les clés, redémarrer.

### F-02 — Redis et PostgreSQL exposés — **corrigé le 27/11/2026**
- Les mappings `5432:5432` et `6379:6379` ont été supprimés de `docker-compose.yml`.
- Redis démarre désormais avec `--requirepass "$REDIS_PASSWORD"` (AOF conservé) et
  `REDIS_PASSWORD` est obligatoire dans `.env` (`:${REDIS_PASSWORD:?...}`).
- **Action obligatoire** : recréer les conteneurs (`docker compose up -d --force-recreate postgres redis soc-api`)
  pour appliquer la configuration ; les conteneurs déjà démarrés conservent l'ancien état.
- Les scripts de diagnostic qui sondaient `localhost:5432`/`6379` utilisent maintenant
  `docker compose exec` sur le réseau interne.

### F-03 — Approbation humaine non appliquée — **corrigé le 27/11/2026**
- `soar/playbook.py::plan()` porte le gate : les actions IP reçoivent
  `human_approved = (not requires_approval) or approved`.
- `soar/runner.py::run()` transmet l'approbation explicite. Le déclenchement automatique
  (`correlation/pipeline.py`) appelle `run()` sans `approved` : les playbooks `requires_approval`
  créent donc un blocage `pending` **sans appel au capteur**.
- `scripts/run_api.py::_block_effector()` respecte ce drapeau :
  `BlockManager.block(human_approved=False)` inscrit la ligne `blocked_ips` en attente et ne contacte
  pas l'agent. Les playbooks auto (`requires_approval: false`) conservent le blocage immédiat.
- `POST /playbooks/{id}/run` et `POST /incidents/{id}/transition` sont déjà protégés par les rôles
  écriture : ils passent `approved=True` (action humaine senior/admin). Un blocage automatique en attente
  est approuvé via `POST /block/{id}/approve`, qui applique alors l'action sur l'agent.
- L'audit `actions.human_approved` est aligné : `True` uniquement sur approbation explicite, `False`
  pour les blocages automatiques et les blocages en attente.
- Tests dédiés : `test_plan_requires_approval_keeps_block_pending`,
  `test_runner_requires_approval_keeps_block_pending`, `test_block_effector_honours_approval_flag`,
  `test_runner_manual_playbook_is_explicit_approval`.

### F-04 — Usurpation de l'identité du capteur
- `collector/ingestion.py:109-111` : `item_agent_id = item.get("agent_id") or fallback_agent_id`.
- Commentaire `:92-94` suppose que l'émetteur est authentifié — faux avec F-01.
- Même avec `AUTH_DISABLED=false`, une clé agent connue permet d'émettre en tant qu'un autre agent.
- **Conséquence** : corrélation multi-agents falsifiée, fausse `apt_data_exfil` (3 événements répartis sur
  3 `agent_id` supposés).

### F-05 — Rôle contrôlé par le client — **corrigé le 27/11/2026**
- Le rôle est dérivé côté serveur de la credential authentifiée :
  `SOC_ROLE_KEYS` (`role=clé,role=clé`) et `SOC_DEFAULT_ROLE`.
- `X-User-Role` n'est plus lu par l'API ; `VITE_USER_ROLE` a été retiré du frontend.
- Le login renvoie le rôle calculé serveur ; les dépendances partagées
  (`api/security.py::require_role`, `verify_csrf`) sont utilisées par `server.py`,
  `rules_api.py` et `playbooks_api.py`.
- **À faire** : définir `SOC_ROLE_KEYS` et `SOC_DEFAULT_ROLE` dans `.env` avant de passer en production.

### F-06 — Syslog non authentifié
- `config/settings.py:164-172` : `syslog_trusted_hosts` défaut `""` = tous les hôtes acceptés.
- `api/server.py:404-415` : serveurs UDP/TCP 514 démarrés dans le `lifespan`.
- `normalizer/normalizer.py` : `Failed password` → `ssh_auth_failure` (T1110).
- **Conséquence** : 12 datagrammes UDP forgés depuis la VM suffisent à déclencher
  `ssh_bruteforce` → incident High → **blocage en attente** de l'IP forgée (F-03 corrigé) ; l'action
  n'atteint l'agent qu'après approbation humaine.

### F-07 — Cooldown incompatible avec les règles frequency
- `detection.py:46` : `ALERT_COOLDOWN = 60` ; `detection.py:961-986` : une seule alerte par
  `(src_ip, type)` toutes les 60 s.
- Or `syn_flood` exige **100 événements / 10 s**, `udp_flood` **100 / 5 s**, `dns_tunneling` **50 / 60 s**.
- Un seul capteur ne peut donc jamais produire assez d'événements du même type dans la fenêtre.
- **Conséquence** : les incidents SYN/UDP/DNS tunnel ne se déclenchent que si ≥100 capteurs ou sources
  distinctes remontent simultanément. Le chemin « capteur → SOC » est fonctionnellement cassé pour ces règles.
- **Correction** : remonter les événements bruts (pas seulement les alertes), ou abaisser les seuils SOC,
  ou supprimer le cooldown pour la remontée (en gardant le cooldown pour l'UI locale).

### F-08 — Détections sans code court — **corrigé le 27/11/2026**
- `Balisage C2` est normalisé en `c2_beaconing` et `Anomalie comportementale` en `ml_anomaly`.
- Les règles et playbooks associés ont été ajoutés, sans action `block_ip` et avec
  `requires_approval: true` (aucun blocage automatique sur ces signaux).
- Tests de corrélation dédiés : `tests/unit/test_beaconing_correlation.py`.

### F-09 — Contournement des signatures
- SYN flood exige `tcp_flags == 'S'` (`detection.py:290`) : `SA`, `S+ECN/CWR`, ou toute option TCP
  changeant la représentation des flags n'est pas compté.
- Port scan compte les **ports dst uniques** sur 10 s (`detection.py:309-329`) : 9 ports / 10 s ou
  un scan étalé sur plusieurs minutes passe inaperçu. Le seuil SOC est également 10 / 10 s.
- UDP flood : 500 / 5 s côté agent (`detection.py:17,346`) ; 9 paquets/s passent.
- DNS tunneling : un query > 50 chars suffit, et la branche TXT exige désormais 16 requêtes / 60 s
  (`detection.py:421-441`, F-16 corrigé) — aucune vérification du domaine, du NXDOMAIN ou de
  l'entropie ; inversement, des labels < 50 caractères avec des requêtes A échappent totalement.
- Beaconing : jitter avec `CV > 0.35` (`detection.py:26,489`) ou intervalle hors [5 s, 3600 s]
  (`detection.py:27-28`) échappe. Le CV n'est calculé que sur les intervalles retenus
  (`detection.py:478`), donc un mélange d'intervalles courts/longs peut diluer le motif.
- Rate limit très permissif : 20 000 pps/IP (`detection.py:57`) — un flood à 15 000 pps est traité
  normalement et consomme massivement le CPU d'analyse.
- ML : fenêtre 5 s (`detection.py:31`), score mis en cache 10 s (`detection.py:39`), seuil 0.75
  (`detection.py:43`) — un trafic lent et régulier reste sous le seuil.

### F-10 — Canal de blocage SOC → agent — **partiellement corrigé**
- `AGENT_BLOCK_URLS` utilise désormais `host.docker.internal:9100` en **HTTPS** avec clé API ;
  `AGENT_BLOCK_CA_CERT` et `verify=True` sont pris en charge par le client.
- `agent/block_server.py` génère encore un certificat auto-signé `CN=localhost` avec clé non chiffrée
  (`-nodes`) : un CA interne et une clé de serveur protégée restent à déployer en production.
- Sur l'hôte, `AGENT_BLOCK_HOST=127.0.0.1`. Les agents Docker conservent `0.0.0.0:9100` mais
  uniquement dans le réseau interne `ingest` (aucun port publié).
- `make_server(..., api_key="")` reste fail-open si `AGENT_BLOCK_KEY` est vide (le `main()` refuse
  de démarrer, mais un appel direct à `make_server()` ne le refuse pas).
- **Reste à faire** : CA interne + `verify=True` généralisé, refus de démarrer si clé vide dans
  `make_server`, rotation de la clé statique.

### F-11 — Gestion des secrets
- `.env`, `.env.local`, `.insforge/project.json` présents dans le dossier (valeurs non reproduites ici).
- `docs/RAPPORT_ARCHITECTURE.md:428-432` le signale déjà : clés à révoquer/régénérer.
- `docker-compose.yml` n'embarque plus de clé `dev-*` en dur : toutes les valeurs sont interpolées
  depuis `.env` ; `.env.example` n'utilise plus que des placeholders `<secret-32-car-min>`.
- `settings.py:261-333` : fail-fast positif (longueur ≥ 32, motifs faibles interdits) **mais court-circuité
  par `auth_disabled` (`settings.py:278-281`)** — exactement l'état actuel.
- `.gitignore:2-4` exclut ces fichiers des **futurs** commits, pas de l'historique ni des copies déjà
  distribuées (F-30). `docker-compose.ti.yml:55,58,97` conserve des valeurs MISP faibles par défaut.
- `frontend/.env:5` (`VITE_API_KEY`) est vide aujourd'hui, mais toute valeur `VITE_*` serait
  embarquée dans le bundle (F-28).

### F-12 — Capture réelle absente des agents Docker
- `docker-compose.yml:166-210` : commande `ingest_replay.py --pcap /app/data/pcap/demo_traffic.pcap`.
- **Conséquence** : les paquets émis par la VM attaquante ne sont pas vus ; seul le plan de contrôle
  (API REST/syslog/Redis) est joignable. La validation des signatures réseau exige le mode live.

### F-13 — Désérialisation ML non authentifiée (agent) — **corrigé le 27/11/2026**
- La vérification HMAC est désormais **obligatoire** pour `.pkl`, `.onnx`, l'ensemble et la liste de features :
  une signature absente ou invalide fait échouer le chargement (plus de `if reference is not None`).
- La clé faible historique n'est plus utilisée pour **signer**. Elle n'est acceptée qu'en vérification,
  uniquement en développement, pour les artefacts existants.
- En développement, la clé de signature est éphémère par processus (`secrets.token_bytes(32)`).
- En production, `ML_MODEL_HMAC_KEY` est obligatoire et doit contenir au moins 32 caractères ;
  la valeur a été générée silencieusement dans `.env` et documentée dans `.env.example`.
- **Action obligatoire après rotation** : régénérer les empreintes avec `python train_ml.py`
  (fichiers `.sha256` des artefacts `ml_model.onnx`, `ml_beaconing.onnx`, `ml_ensemble_*.onnx`,
  `ml_ensemble.pkl`, `ml_ensemble_features.json`).
- Tests : `tests/unit/test_ml_hmac_policy.py`, `tests/adversarial/test_model_integrity.py`,
  `tests/adversarial/test_onnx_model_integrity.py`.

### F-14 — API de blocage de l'agent mal durcie — **partiellement corrigé**
- `.env` : `AGENT_BLOCK_HOST=127.0.0.1` sur l'hôte. Les agents Docker conservent `0.0.0.0`
  mais uniquement dans le réseau interne `ingest` (`docker-compose.yml`).
- `make_server(..., api_key="")` est fail-open (`block_server.py:212-231,134-139`) ; clé statique partagée,
  sans limitation de tentatives ni audit des appels (`block_server.py:208-209`, DEBUG seulement).
- `ttl_seconds` et `reason` sont acceptés puis **ignorés** (`block_server.py:186-187`) : le blocage est
  permanent, contrairement au TTL obligatoire côté SOC.
- `Content-Length` non borné et `ThreadingHTTPServer` sans timeout (`block_server.py:169-170,212-231`) :
  épuisement mémoire/threads. TLS auto-signé `CN=localhost`, clé non chiffrée (`-nodes`, `:63-75`),
  sans version minimale explicite (`:100-102`).
- Les clés en dur ont été retirées de `start_block_now.bat`, `start_block_servers.py`, `check_all.py`,
  `check_block3.py`, `debug_block.py`, `test_block2.py` et des scripts d'injection : lecture `.env`
  via `scripts/dev_secrets.py` avec fail-fast. La clé reste toutefois passée en argument de ligne
  de commande (visible dans `ps`) : à remplacer par `AGENT_BLOCK_KEY_FILE`.
- **Reste à faire** : CA interne + `verify=True` généralisé, rotation de clé, rate limiting, audit,
  TTL effectif côté agent.

### F-15 — Garde-fou de blocage mort et blocage inefficace — **partiellement corrigé**
- `is_blockable_ip()` est désormais le garde-fou central : il est appelé par `PreventionSystem._valid_ip()`,
  `agent/block_server.py::_valid_ip()`, `POST /block`, `POST /block/{id}/approve` et
  `BlockManager.block()` (SOAR). Loopback, link-local, multicast, broadcast et IP invalides sont refusés
  avant toute écriture en blacklist ou appel à un effecteur.
- Linux : `iptables -A INPUT -s <ip> -j DROP` (`prevention.py:186-189`) — **entrée uniquement**, ni
  `OUTPUT`, ni `FORWARD`, ni `ip6tables`. Windows : `netsh ... dir=in` (`:140-144`). Une attaque IPv6
  ou entre deux autres VM n'est donc pas stoppée.
- `send_tcp_reset()` (`prevention.py:237-260`) n'est jamais appelé : aucune rupture des connexions en cours.
- Deux instances indépendantes de `PreventionSystem` (processus agent et `block_server.py:249-251`)
  écrivent `data/blacklist.txt` sans verrou : divergence d'état.
- **Reste à faire** : poser `FORWARD`/`ip6tables` si l'agent protège un segment, unifier la source de
  vérité de la blacklist et appeler `send_tcp_reset()` pour rompre les connexions en cours.
- Tests : `tests/unit/test_extraction.py` (liste blanche), `tests/unit/test_soar_approval_routing.py`
  (refus SOAR), `tests/unit/test_block_server.py`.

### F-16 — Détection DNS/ARP et injection de journal — **partiellement corrigé**
- `extraction.py::dns_qtype_name()` normalise les qtype Scapy numériques (`16` → `TXT`, `28` → `AAAA`,
  etc.) ; la branche TXT est donc de nouveau atteinte.
- Une requête TXT isolée ne déclenche plus d'alerte : le seuil `DNS_TUNNELING_TXT_THRESHOLD = 16`
  requêtes en 60 s depuis la même source est appliqué (réduction des faux positifs TXT légitimes).
- Le domaine interpolé dans les logs est assaini (retrait de `|`, CR/LF, tabulations et caractères de
  contrôle, troncature à 120 caractères).
- `dns_rcode` reste extrait mais non exploité : NXDOMAIN/DGA invisibles.
- `sniffing.py:14` exclut le broadcast (`ether dst ff:ff:ff:ff:ff:ff`) : les requêtes ARP et les ARP
  gratuits ne sont jamais vus. La règle ARP n'exige de plus que 2 MAC distinctes (`detection.py:354-393`).
- L'assainissement du domaine est appliqué en amont (`extraction.py`) avant interpolation dans les
  journaux (`|`, CR/LF, tabulations, caractères de contrôle, troncature à 120 caractères). En revanche,
  `Logger._sanitize` (`logger.py:35-43`) ne traite que CR/LF pour les autres champs et la chaîne
  `ids.log.chain` reste recalculable par un attaquant disposant d'un accès fichier local.
- **Reste à faire** : capturer l'ARP séparément, exploiter `dns_rcode`, signer les journaux hors du
  fichier lui-même.
- Tests : `tests/unit/test_dns_qtype_guard.py`, `tests/unit/test_dns_detection.py`,
  `tests/unit/test_replay_e2e.py`.

### F-17 — ML contournable et états non bornés
- Cache de score 10 s (`detection.py:39,770-776,899-904`) : une rafale de moins de 10 s juste après une
  évaluation bénigne est **garantie sans alerte ML**. Le score est calculé avant les règles puis réutilisé
  pour l'alerte (`:945-956`).
- Entraînement par défaut sur des données **simulées** (`main.py:57-75`, `ml_ensemble.py:544-617`) ;
  `APP_ENV=development` désactive les garde-fous (`main.py:173-175`). Le réentraînement appelle
  `ml_model.retrain_on_new_data()` (11 features, `main.py:184`) et jamais `ml_ensemble` (15 features) :
  le modèle réellement utilisé n'est pas mis à jour. Les échantillons sont auto-étiqués positifs
  (`detection.py:821-825`) : boucle de rétroaction.
- `drift_monitor` est fail-open et purement informatif (`drift_monitor.py:14-16,381-398`).
- `bytes_by_ip`, `flags_by_ip` et `ml_score_cache` ne sont pas purgés (`detection.py:176-243`) ;
  `PACKET_QUEUE`/`GUI_QUEUE` sont non bornées (`main.py:37-39`) : un flot d'IP spoofées fait croître
  la mémoire sans limite.
- Un dépassement volontaire de 20 000 pps accorde 10 s de silence à l'attaquant
  (`detection.py:57-59,262-277`).
- **Correction** : ne jamais court-circuiter une alerte par le cache, entraîner sur des données réelles
  vérifiées, borner et purger les structures, réentraîner `ml_ensemble` (le modèle actif).

### F-18 — SSRF et surfaces d'administration modifiables — **partiellement corrigé**
- `soc_platform/security/webhook.py` valide désormais toutes les URL sortantes :
  liste blanche `WEBHOOK_ALLOWED_HOSTS`, schéma HTTPS obligatoire en production, refus des adresses
  privées non déclarées et des IP littérales non autorisées.
- Le garde-fou est appliqué à `POST /incidents/{id}/transition`, `_soar_sink()`,
  `_notify_effector()` et `_webhook_effector()`.
- `/playbooks` reste modifiable via API par les rôles écriture avec CSRF ; la séparation des privilèges
  « configuration » / « analyste » et l'audit des changements ne sont pas encore livrés.
- `/rules` est également modifiable via API avec rechargement automatique (`rules_api.py:168-266`) :
  un porteur de clé peut désactiver une détection ou modifier un seuil.
- **Reste à faire** : séparer le privilège « configuration » du privilège « analyste », auditer tout
  changement de règle/playbook.
- Tests : `tests/unit/test_webhook_guard.py`.

### F-19 — XSS analyste et CSRF incomplet — **partiellement corrigé**
- `api/security.py::verify_csrf` impose le jeton double-submit sur les mutations authentifiées par
  cookie, y compris au premier appel (plus d'exemption « bootstrap »). Les clients `X-API-Key` restent
  exemptés (les en-têtes ne sont pas envoyés automatiquement par un navigateur tiers).
- Les endpoints mutants principaux (`/block`, `/block/{id}/approve`, `/rules`, `/playbooks`,
  `/incidents`, `/alerts`, `/assets`, `/ml/upload-dataset`) utilisent les dépendances partagées.
- `dashboard/app.py` et `dashboard/static/app.js` utilisent encore `unsafe_allow_html` / `innerHTML`
  sur des données API : XSS stocké non traité. CSP stricte et session opaque à prévoir.
- Tests : `tests/unit/test_api_security.py`, `tests/adversarial/test_rules_cookie_auth.py`.

### F-20 — Transport, observabilité et cohérence des données
- `config/settings.py` force toujours `ssl=disable` sur PostgreSQL ; Redis est désormais protégé par
  `REDIS_PASSWORD` (F-02) mais reste sans TLS.
- `/metrics` est non authentifié et stocke le chemin brut comme label (`api/server.py:638,651-654`) :
  fuite d'activité et cardinalité non bornée. La limite POST est de 5000/min (`:91-94`) alors qu'un
  commentaire annonce 1000 (`:601`). `PATCH` est absent de la liste CORS (`:508,547`). La CSP
  `script-src 'self'` bloque Chart.js chargé depuis un CDN (`dashboard/static/dashboard.html:11`).
- Le rate limiting est **par processus** (`api/server.py:91-94`) : avec `--scale soc-api=2`
  (`docker-compose.yml:8`), la limite effective est doublée. Les fuites d'exceptions ont été retirées
  des réponses (F-30).
- `update_block_status()` vérifie désormais `rowcount` et `/block/{id}/approve` refuse un identifiant
  inexistant ou déjà traité. `BlockManager` trace `alert.agent_id` et l'approbation calcule le TTL
  restant : l'action atteint le capteur d'origine. `get_blocked_ips()` inclut encore les blocages
  expirés et `rejected`.
- Concurrence : `GET`/`SET` Redis non atomique pour les séquences (`correlation/state.py:183-193`),
  membre du ZSET = JSON complet donc doublons sous-comptés (`:160-170`), regex sans timeout
  (`correlation/engine.py:47-53,124-133`). Rétention de 90 jours sur `events` uniquement
  (`db/migrations/versions/0003_timescaledb_retention.py:38-40`).
- Les webhooks de santé et effecteurs passent par le validateur partagé (F-18) ; `/stats/mitre-coverage`
  renvoie désormais `{"error": "couverture indisponible"}` et journalise le détail serveur.

### F-21 — Seuils désynchronisés agent ↔ SOC
- UDP flood : **500 / 5 s** côté agent (`detection.py:17,346`) mais **100 / 5 s** côté SOC
  (`config/rules/udp_flood.yaml:13-14`).
- SYN flood : **100 / 5 s** agent (`detection.py:15,301`) contre **100 / 10 s** SOC
  (`syn_flood.yaml:13-14`).
- Tunnel DNS : une seule requête > 50 caractères suffit côté agent (`detection.py:430-441`) alors que
  la règle SOC exige **50 événements / 60 s** (`dns_tunneling.yaml:14-15`).
- `apt_data_exfil` impose les trois étapes depuis la même `src_ip` (`apt_data_exfil.yaml:15-29`) mais
  le pcap livré utilise trois sources distinctes (`generate_attacks.py:45-60,334-370`) : la règle
  n'est pas exercée par le rejeu de démonstration.
- **Conséquence** : une même attaque est signalée ou ignorée selon le chemin (capteur live ou
  injection directe), et les tests de non-régression ne couvrent pas le chemin réel.
- **Correction** : aligner seuils et fenêtres, ou documenter la relation « N alertes agent =
  1 événement SOC » et la reproduire dans les règles.

### F-22 — Génération et ground truth fragiles
- `scripts/generate_attacks.py:420-423` : `--dns-exfil 0 --dns-tunnel 0` par défaut, alors que le pcap
  livré et `data/pcap/ground_truth.json:68,78` contiennent 150 / 40 requêtes. Une régénération avec
  les seuls défauts CLI rend le ground truth faux.
- `docker-compose.yml:157` passe `--out /app/data/pcap/demo_traffic.pcap` alors que `--out` est un
  **répertoire** (`generate_attacks.py:406,429-440`) : le fichier est écrit dans un sous-répertoire
  imbriqué, alors que les agents lisent le chemin attendu.
- `scripts/ingest_replay.py:282-288` entraîne l'ensemble ML au premier rejeu si aucun artifact
  n'existe : effet de bord sur une simple démonstration.
- `scripts/ingest_replay.py:355` remonte chaque détection individuellement (800 SYN, 700 UDP) :
  bruit important vers le SOC malgré le regroupement local.
- **Correction** : rendre les défauts cohérents avec le GT, valider le type de `--out`, rejeu en
  lecture seule par défaut.

### F-23 — ML binaire et couverture incomplète
- Deux contrats de features coexistent : 11 (`ml_model.py:174-186`) et 15 (`ml_ensemble.py:108-124`).
  `train_ml.py:148-169` ne teste que le modèle 11 features alors que la détection utilise l'ensemble
  15 features (`detection.py:668-684`).
- Encodage strictement binaire (`dataset_adapter.py:51-54,94-103`) : aucune classe dédiée DGA,
  beaconing, brute-force ou ARP spoofing. `hour_of_day` est forcé à `12.0` pour UNSW-NB15
  (`dataset_adapter.py:56-57,213-214`) alors que la production utilise l'heure réelle.
- `train_ml.py:72-78` déclare le modèle beaconing entraîné avec des métriques nulles faute de
  dataset : état trompeur. `train_ml.py:90-110` dégrade silencieusement vers le dataset synthétique
  si le CSV ne contient que 11 colonnes.
- `scripts/zeek_ingest.py:277-305` ignore `--follow` pourtant documenté (`:116,340-344`) ;
  `scripts/pcap_to_dataset.py:109` charge tout le pcap en mémoire (`rdpcap`).
- **Correction** : un seul contrat de features testé, entraînement multi-classes ou détecteurs
  dédiés DGA/beaconing, refus explicite du mode dégradé.

### F-24 — Scripts auxiliaires et garde-fous absents — **partiellement corrigé**
- Les secrets des scripts de blocage/diagnostic ont été remplacés par une lecture `.env`/environnement
  avec fail-fast (`scripts/dev_secrets.py`) : `check_all.py`, `check_block3.py`, `debug_block.py`,
  `start_block_servers.py`, `start_block_now.bat`, `test_block2.py`, `test_inject.py`,
  `test_inject_direct.py`, `test_direct_insert.py`, `test_pg.py`. Les scripts de lancement live
  (`start_agent_live.sh`, `restart_agent_live.sh`) restent à vérifier.
- `test_traffic_generator.py:77-78,86-89` usurpe la passerelle par défaut et replie sur `8.8.8.8`
  (`:186-193`) sans limite de débit : à proscrire hors labo isolé.
- `install_kali.sh:22,28-29,61,89` : `apt upgrade -y`, `curl … | sudo sh`, dépôt factice,
  `sed -i` sur `.env`. `start_block_kali.sh:20-24,67` expose l'API de blocage sur `0.0.0.0`.
- `start_agent_live.sh:42-45` applique `setcap` sur l'interpréteur Python système (effet global) ;
  les `pkill -f` larges (`:49,71`) peuvent terminer des processus non liés.
- **Reste à faire** : traiter `.insforge/project.json` (clé API à révoquer), supprimer le repli
  `8.8.8.8` hors labo, supprimer `curl | sh`, cibler les processus par PID.

### F-25 — Scoring de rejeu trop clément
- `scripts/ingest_replay.py:172-223` : `min_detections` n'est pas utilisé comme minimum numérique ;
  il suffit qu'un libellé apparaisse une seule fois pour marquer l'attaque « OK ».
- Les IP attaquantes déclarées dans le ground truth ne sont pas vérifiées par le scoring global
  (seul `tests/unit/test_replay_e2e.py:199-222` le fait) : une alerte sur une autre source peut
  être comptée comme une détection.
- **Correction** : exiger le nombre minimal de détections et vérifier la correspondance
  `src_ip` / `attack_type`.

### F-26 — Syslog remote inopérant et documentation contradictoire
- `soc_platform/collector/syslog.py:28` écoute sur `127.0.0.1` ; `.env:77` limite
  `SYSLOG_TRUSTED_HOSTS` à `127.0.0.1,::1`. Le flux pfSense décrit dans
  `docs/DEPLOYMENT_VM_PFSENSE.md:6-7,24-28` ne peut donc pas être reçu tel quel.
- Le port `514` n'est **pas publié** dans `docker-compose.yml`, contrairement à l'hypothèse initiale
  du scénario `docs/SCENARIO_ATTAQUE_VM.md` (§ 3.1, désormais annoté « inopérant »).
  `DEPLOYMENT_CHECKLIST.md:8-22` demande explicitement
  d'élargir l'ACL avant production.
- `docker-compose.yml` n'expose plus PostgreSQL/Redis (F-02 corrigé) ; l'affirmation de
  `docker-compose.yml:17` est désormais exacte.
- **Conséquence** : la phase syslog du scénario échoue dans la configuration active ; seule la
  voie API reste reproductible sans modification. Si le port est publié sans ACL, `syslog.py:56-58`
  accepte toutes les sources et l'UDP reste usurpable (F-06).
- **Correction** : publier le port de façon contrôlée ou placer un collecteur sur l'hôte, puis
  remplacer l'ACL par les CIDR pfSense/capteurs ; aligner la documentation sur le compose réel.

### F-27 — Tests adversariaux non probants sur la configuration active — **partiellement corrigé**
- De nouveaux tests exercent le `create_app()` réel : `tests/unit/test_api_security.py`,
  `tests/unit/test_api_error_redaction.py`, `tests/unit/test_soar_approval_routing.py`,
  `tests/unit/test_webhook_guard.py`, `tests/unit/test_ml_hmac_policy.py`,
  `tests/unit/test_dns_qtype_guard.py`.
- Plusieurs tests historiques restent des replicas sources et ne prouvent pas le comportement déployé :
  - `tests/adversarial/test_cookie_secure.py:18-43` utilise une **replica FastAPI** qui pose
    `secure=True` en dur, alors que `api/server.py:1483` pose `secure=False` en `development`.
  - `tests/adversarial/test_csrf_protection.py:22-33` réimplémente `verify_csrf` dans une replica
    et valide explicitement le « bootstrap » sans cookie (`:87-90`) ; le bypass `AUTH_DISABLED`
    (`server.py:389-390`) n'est pas testé.
  - `tests/adversarial/test_error_details.py:16-25` cherche la chaîne exacte `detail=str(exc)`,
    alors que les fuites réelles sont écrites `detail=f"...{exc}"`.
  - `test_root_admin_warning.py`, `test_sqlite_encryption.py:22-23` et deux tests ML ne font que
    des assertions textuelles sur le code source.
  - `test_rules_cookie_auth.py:18` force `auth_disabled=False`, donc le contournement actif
    n'est pas couvert.
- **Conséquence** : un tableau de bord de tests au vert ne doit pas être lu comme une preuve de
  sécurité de l'instance active ; les anciens replicas restent à remplacer.
- Suite complète exécutée le 27/11/2026 : `python -m pytest -q` — tous les tests passent
  (2 ignorés, avertissements pandas/pyparsing uniquement).

### F-28 — Frontend : authentification simulée et origines codées en dur — **partiellement corrigé**
- `X-User-Role` a été retiré de `frontend/src/api.js` et `VITE_USER_ROLE` de `frontend/src/App.jsx` :
  le frontend ne prétend plus transporter une identité (F-05 corrigé côté serveur).
- `authenticated = true` est toujours forcé dans la configuration active : l'écran de connexion
  n'est pas un contrôle de sécurité tant que `AUTH_DISABLED=true` (F-01).
- CORS (`api/server.py:506`) et CSP (`:557`, `frontend/index.html:14`) codent en dur `localhost`
  (`:5173`, `:5174`, `:8501`). Une UI servie depuis `http://192.168.1.21:5173` ou derrière un
  reverse-proxy distant verra ses appels bloqués — pression pour assouplir les politiques.
- `VITE_API_KEY` (`frontend/.env:5`) est vide actuellement et `api.js:26` n'a pas de défaut, mais
  toute valeur `VITE_*` serait **embarquée dans le bundle** par Vite. Les sourcemaps de production
  sont désactivées (`vite.config.js:18-21`), point positif.
- **Reste à faire** : dériver l'état d'authentification d'un appel serveur, supprimer `VITE_API_KEY`,
  remplacer les origines codées en dur par une liste de déploiement servie en HTTPS.

### F-29 — Conteneurs : segmentation incomplète et privilèges élevés
- Aucun réseau Compose n'est déclaré `internal: true` (`docker-compose.yml:224-233`) : les réseaux
  `bridge` `ingest`, `data`, `ui`, `soc` peuvent avoir une connectivité sortante selon iptables.
- `soc-api` est connecté simultanément aux quatre réseaux (`:117-121`) : sa compromission donne
  un accès direct à la base, à la file et aux agents.
- Les agents tournent en `root` avec `NET_RAW` et `NET_ADMIN` (`docker/Dockerfile:47-50`,
  `docker-compose.yml:187-190`), nécessaires à Scapy/iptables mais à isoler strictement.
- Le serveur SOC est non-root (`docker/Dockerfile:80`) mais `read_only` est désactivé
  (`docker-compose.yml:122-124`) et `chown -R socapp:socapp /app` est très large (`:79`).
- `AGENT_BLOCK_URLS` utilise désormais `host.docker.internal:9100` avec TLS + clé API (F-10 partiel).
  `docker-compose.ti.yml` contient encore des valeurs MISP faibles par défaut et l'image
  `misp:latest` n'est pas épinglée.
- **Correction** : réseaux `internal: true` là où possible, limiter `soc-api` aux seuls réseaux
  nécessaires, volume dédié en lecture seule pour règles/modèles, HTTPS vers les agents, images TI
  épinglées et secrets MISP régénérés.

### F-30 — Fuites d'exceptions et secrets historiques — **partiellement corrigé**
- Les `detail=f"...{exc}"` et `detail=str(exc)` exposés aux clients ont été remplacés par des messages
  stables dans `api/server.py`, `api/rules_api.py`, `api/playbooks_api.py`,
  `enrichment/ti.py` et `dashboard/app.py`. Le détail reste journalisé côté serveur.
- Exemples : `Incident invalide`, `Mise a jour invalide`, `Regle invalide`, `Playbook invalide`,
  `Dataset incompatible (format ou colonnes invalides)`, `fournisseur indisponible`,
  `{"error": "couverture indisponible"}`, `Erreur d'entraînement (consulter les journaux serveur)`.
- Tests : `tests/unit/test_api_error_redaction.py` (secret journalisé mais jamais renvoyé).
- `.gitignore:2-4` exclut désormais `.env`, `.env.local` et `.insforge/`, mais cela ne protège ni
  l'historique Git ni les copies déjà distribuées. `README.md` (§ 6) signale désormais explicitement
  la clé `.insforge/project.json` à révoquer, en cohérence avec
  `docs/RAPPORT_ARCHITECTURE.md:428-432`.
- Le répertoire de travail n'étant pas un dépôt Git, l'historique ne peut pas être vérifié ici :
  les clés doivent être considérées comme potentiellement exposées et régénérées.
- `docs/DEPLOYMENT_CHECKLIST.md:174` annonce 73 tests et 9 échecs alors que la suite exécutée passe
  intégralement : documentation de validation obsolète.
- **Reste à faire** : ajouter un identifiant de corrélation `X-Trace-ID`, rotation complète des clés
  (SOC, agents, `.insforge/project.json`), scan CI de l'historique des secrets, mise à jour de la
  checklist de déploiement.

### Points positifs à conserver
- Garde-fou IP central `is_blockable_ip()` avant commandes firewall et avant tout effecteur SOAR ;
  exécution en mode liste sans shell (`prevention.py:140-158,188-189`).
- Requêtes SQL paramétrées côté agent (`agent/database.py`) et côté SOC (`db/store.py`).
- HMAC **obligatoire** pour tous les artifacts ML (ONNX, `.pkl`, features), avec clé de production
  configurée et vérification en temps constant.
- Comparaison de clés en temps constant (`hmac.compare_digest`, multiples endroits).
- TTL obligatoire sur les blocages (`db/models.py`, `soar/actions.py:17-33`).
- Idempotence des événements (`fingerprint` + `ON CONFLICT DO NOTHING`, `db/store.py`).
- Audit append-only (`actions`, `incident_transitions`).
- Anti-spoofing `X-Forwarded-For` (`api/server.py:96-138`) et tests adversarial dédiés.
- En-têtes de sécurité HTTP et CSP (`api/server.py:521-563`).
- Suites de tests exécutées dans une copie isolée : **72 tests adversariaux PASS** et suite unitaire
  PASS (à nuancer par F-27 : plusieurs tests ne couvrent pas la configuration active).
- `POST /auth/login` pose un cookie `HttpOnly` + `SameSite=lax` avec `Max-Age=3600`
  (`api/server.py:1483-1492`) ; le frontend n'utilise ni `localStorage` pour les clés ni
  `dangerouslySetInnerHTML` (`frontend/src/api.js:12`).

---

## 6. Couverture MITRE ATT&CK (attendue vs réelle)

| Tactique | Technique | Détection prévue | Détection effective |
|---|---|---|---|
| Reconnaissance | T1046 Port Scan | agent + règle `port_scan` | ⚠️ incident seulement si Medium autorisé (`INCIDENT_MIN_SEVERITY=High` l'exclut) |
| Initial Access | T1110 Brute Force | syslog → `ssh_bruteforce` | ✅ mais injection syslog non authentifiée (F-06) |
| Impact | T1499 DoS | SYN/UDP flood | ❌ cooldown (F-07) empêche la corrélation |
| C2 | T1071.004 DNS | `dns_tunneling` | ⚠️ cooldown (F-07) ; `requires_approval` appliqué, blocage en attente (F-03 corrigé) |
| C2 | T1071 Beaconing | CV ≤ 0.35 | ⚠️ corrélé en `c2_beaconing` (F-08 corrigé), mais aucun blocage automatique |
| Credential Access / Exfil | T1048.003 DNS | `dns_exfiltration` | ⚠️ dépend du volume et du cooldown |
| MITM | T1557 ARP Spoofing | agent + règle | ⚠️ réponses ARP unicast seulement ; ARP gratuit invisible (F-16) |
| Multi-étapes | T1046→T1499→T1557 | `apt_data_exfil` | ✅ séquence, mais nécessite 3 capteurs ou 3 sources distinctes |
| Defense Evasion | T1562.001 — modification de règles | `/rules` via API | ❌ aucune séparation de privilège (F-18) |
| Supply Chain | T1195.002 — artifact de modèle | HMAC sur `.pkl`/`.onnx` | ✅ HMAC obligatoire (F-13 corrigé) ; artefacts à resigner après rotation |
| Command & Control | T1071.001 — Web | aucun payload HTTP/TLS inspecté | ❌ `extraction.py:43-53` ne conserve aucun payload |
| Evasion | T1562 — désactivation du capteur | API blocage `:9100` | ❌ clé statique, fail-open, TTL ignoré (F-14) |
| Discovery | T1595 / T1568.002 — DGA | aucun détecteur dédié | ❌ heuristique longueur/TXT seule, `dns_rcode` inutilisé (F-16/F-23) |

> La ligne `T1499 DoS` côté **capteur** est également dégradée par F-16/F-17 : ARP broadcast
> exclu, cache ML 10 s et rate-limit de 20 000 pps offrant 10 s de silence à l'attaquant.

---

## 7. Correction prioritaire (avant tout scénario « réaliste »)

Légende : **[Livré]** = correctif en place et testé ; **[Partiel]** = une partie reste ouverte ; **[À faire]** = non traité.

1. **[À faire]** `AUTH_DISABLED=false`, `APP_ENV=production`, régénération des clés, redémarrage de `soc-api`.
2. **[Livré]** Ports `5432`/`6379` retirés et Redis `requirepass` — **recréer les conteneurs** pour appliquer.
3. **[Livré]** `requires_approval` appliqué par le gate SOAR, l'audit et `/block/{id}/approve`.
4. **[Livré]** Rôle dérivé serveur ; renseigner `SOC_ROLE_KEYS` et `SOC_DEFAULT_ROLE` dans `.env`.
5. **[À faire]** Renseigner `SYSLOG_TRUSTED_HOSTS` avec l'IP de la VM capteur et publier le port de façon contrôlée.
6. **[Partiel]** Mapping beaconing/ML corrigé ; cooldown de remontée à revoir.
7. **[Livré]** HMAC obligatoire et clé faible retirée ; **resigner les artefacts** (`python train_ml.py`).
8. **[Partiel]** Hôte en `127.0.0.1`, CA/`verify=True` disponibles ; TTL effectif et audit de l'agent à terminer (F-14/F-10).
9. **[Partiel]** `is_blockable_ip()`, `TXT=16` et assainissement des journaux livrés ; `FORWARD`/`ip6tables` à poser (F-15/F-16).
10. **[Partiel]** Webhooks validés ; geler la modification des règles/playbooks derrière un rôle dédié (F-18).
11. **[Partiel]** CSRF double-submit livré ; échappement dashboard et CSP à traiter (F-19).
12. **[Partiel]** Redis authentifié ; Postgres SSL et `/metrics` à restreindre (F-02/F-20).
13. **[À faire]** Aligner les seuils agent/SOC et rendre la régénération du pcap cohérente avec le ground truth (F-21/F-22).
14. **[Partiel]** Secrets des scripts retirés ; `.insforge/project.json` et usurpation de passerelle à traiter (F-24).
15. **[À faire]** Scoring de rejeu strict et ensemble ML 15 features réellement utilisé (F-23/F-25).
16. **[À faire]** Rétablir le flux syslog de façon contrôlée (port publié + ACL pfSense) et aligner la documentation (F-26).
17. **[Partiel]** Nouveaux tests sur `create_app()` réel ajoutés ; anciens replicas à remplacer (F-27).
18. **[Partiel]** `VITE_USER_ROLE` retiré ; `authenticated`, CORS/CSP, réseaux `internal` et rotation des clés à faire (F-28/F-29/F-30).

> Le scénario fourni dans `docs/SCENARIO_ATTAQUE_VM.md` est volontairement exécutable dans l'état actuel
> **et** après durcissement : il documente les deux comportements attendus pour servir de test de régression.
