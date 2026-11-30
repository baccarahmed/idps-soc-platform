# Plan de génération — Rapport de PFE académique IDPS / SOC

> Rôle : ingénieur senior cybersécurité + auteur de rapports académiques LaTeX.
> Version 2.0 — 27 novembre 2026. Périmètre : système complet (`agent/`, `soc_platform/`, `frontend/`, déploiement).
> Statut : **plan validé et rapport généré** — phases P0 à P5 terminées ; PDF final disponible dans `rapport/rapport.pdf` (99 pages, compilation et contrôles qualité verts).

---

## 1. Décisions validées

| Élément | Décision | Remarque |
|---|---|---|
| Type de document | Rapport de fin d'études (PFE), inspiré du modèle fourni `/home/baccar/Bureau/PFE report FINAL_Yassine.pdf` (131 pages, 5 chapitres) | Structure adaptée : un **chapitre 6** est ajouté pour l'audit de sécurité complet |
| Langue | **Français** (règle du projet `AGENTS.md`) | Résumé anglais court en pages liminaires, comme ouverture internationale |
| Page de garde | Métadonnées du PDF de référence : **Yassine SAHLI**, TEK-UP, diplôme d'ingénieur informatique — sécurité des systèmes et réseaux, encadrante académique **Hayet SLIMANI**, encadrant professionnel **Mohamed Arbi ZOGHLAMI**, Multicom SARL, année **2025–2026** | À confirmer : le projet IDPS/SOC a-t-il réellement été réalisé au sein de Multicom ? |
| citations | Style du PDF de référence : références **[n]** numérotées par ordre de première citation, section intitulée **« Webography »**, avec mentions `Cited: Ch. x` et `Accessed: date` | Implémenté avec `natbib` + `ieeetr` + champ `note` dans le `.bib` |
| Méthodologie | **Scrum reconstitué** : 4 sprints de 3 semaines déduits des dates des livrables (rapport d'architecture 13/10, pcap 17/11, revue de sécurité 27/11) | Présenté explicitement comme reconstitution rétrospective, pas comme artefact historique |
| Audit de sécurité | **Chapitre complet** : 30 constats F-01…F-30, correctifs, risques résiduels | Valeur ajoutée du rapport |
| Figures | TikZ/PGF natif, dont un **diagramme de Gantt** avec `pgfgantt` (package confirmé disponible) | Aucun Mermaid dans le PDF |
| Bibliographie | ~18 références vérifiées, dont la continuité avec le PDF de référence (Larman & Basili, Saltzer & Schroeder, NIST 800-207, Denning, Axelsson, Sommer & Paxson…) | Voir § 5 |

**Règles d'or :** aucun secret ni valeur de `.env` dans le PDF ; aucune attaque réelle contre un tiers ; IP privées de laboratoire anonymisées ou remplacées par les blocs RFC 5737 du pcap ; distinguer « conforme au code », « prouvé par test » et « prouvé en environnement cible ».

---

## 2. État des lieux du système (examen réalisé)

### 2.1 Périmètre technique

| Brique | Contenu observé | Preuve |
|---|---|---|
| Capteur IDPS (`agent/`) | Capture Scapy promiscuous, 8 détecteurs (SYN/UDP flood, port scan, ARP spoof, DNS exfil/tunnel, beaconing, anomalie ML), prévention (blacklist, `iptables`/`netsh`, TCP RST), GUI Tkinter, remontée REST, API de blocage HTTPS `:9100` | `agent/detection.py`, `agent/sniffing.py`, `agent/prevention.py`, `agent/soc_reporter.py`, `agent/block_server.py` |
| Plateforme SOC (`soc_platform/`) | FastAPI `:8001`, collecte REST + syslog `:514`, Redis Streams (XACK après stockage), normalisation (IDPS/syslog/Suricata/Zeek), TimescaleDB 13 tables + hypertable `events`, corrélation déterministe, incidents, SOAR, TI best-effort, indicateur de menace v1 | `soc_platform/api/server.py`, `soc_platform/collector/`, `soc_platform/normalizer/`, `soc_platform/db/models.py`, `soc_platform/correlation/`, `soc_platform/soar/`, `soc_platform/threat/` |
| Règles et playbooks | **10 règles YAML** (`frequency` + `sequence`) et **10 playbooks YAML**, métadonnées `version/owner/status/fp_rate` obligatoires | `soc_platform/config/rules/*.yaml`, `soc_platform/config/playbooks/*.yaml` |
| Frontend analyste | React 18 + Vite, 8 vues (trafic, événements, capteurs, règles, indicateurs SOC, topologie, indicateur de menace, simulation/IA), cookie HttpOnly + CSRF, palette `Ctrl/Cmd+K` | `frontend/src/App.jsx`, `frontend/src/components/`, `frontend/src/api.js` |
| ML | `MLEnsemble` 15 features (RandomForest calibré + Isolation Forest), adaptateur UNSW-NB15, ONNX + HMAC, détection de beaconing, dérive PSI/KS | `agent/ml_ensemble.py`, `agent/dataset_adapter.py`, `agent/drift_monitor.py`, `train_ml.py` |
| Déploiement | Dockerfile multi-cible (`agent`/`soc`), Compose (TimescaleDB, Redis, `soc-api`, 3 agents rejouant le pcap), profil TI, CI GitHub (pip-audit, Bandit, Gitleaks, Trivy, `pytest --cov-fail-under=80`) | `docker/Dockerfile`, `docker-compose*.yml`, `.github/workflows/ci.yml` |
| Observabilité | métriques Prometheus, `/health*`, `/readyz`, logs JSON, `X-Trace-ID`, client Sentry-compatible | `soc_platform/monitoring/`, `frontend/src/sentry.js`, `docs/MONITORING.md` |
| Validation | **413 fonctions `test_*` déclarées**, 36 tests frontend ; 419 tests Python exécutés annoncés selon les docs | `tests/`, `frontend/src/*.test.js`, `docs/INDICATEUR_MENACES.md` § 7 |

Volumétrie : **31 123 lignes Python** sur `agent/`, `soc_platform/`, `scripts/`, `tests/` ; **196 fichiers de code** Python/JS/JSX hors `node_modules`.

### 2.2 Chaîne de traitement (figure TikZ à produire)

```
Paquet (Scapy) → extraction horodatée → détection (8 règles + ML)
  → POST /events/idps → Redis Streams → worker → normalisation → TimescaleDB
  → corrélation (fenêtres + groupes + séquences) → incident → SOAR (TTL + audit)
  → API de blocage agent → iptables/netsh → transition CONTAINED
```

Point d'architecture à valoriser : l'horodatage du **paquet** (jamais celui du traitement) alimente toutes les fenêtres glissantes, ce qui rend le rejeu pcap équivalent à la capture réelle (`agent/extraction.py`, `tests/unit/test_time_base.py`).

### 2.3 Résultats mesurés disponibles

| Mesure | Valeur | Source |
|---|---|---|
| UNSW-NB15 (2 000 échantillons équilibrés) | exactitude 0,8725 · précision 0,8984 · rappel 0,8725 · F1 0,8704 · 122,37 s | `RAPPORT_ML_IDPS.html` § 12.5 |
| Inférence calibrée | ≈ 114 ms ; cache TTL 10 s par IP | `RAPPORT_ML_IDPS.html` § 12.3 |
| Latence médiane du store (5 appels) | 82 ms | `docs/INDICATEUR_MENACES.md` § 6 |
| Indicateur de menace live (24 h) | 51,6/100 « Élevé » · confiance 0,85 · somme des contributions = score | `docs/INDICATEUR_MENACES.md` § 6 |
| Couverture MITRE relevée | 25 % (5 techniques / 20) | `docs/INDICATEUR_MENACES.md` § 6 |
| Jeu de démonstration | 7 scénarios annotés (dont trafic bénin), IP RFC 5737 | `data/pcap/ground_truth.json` |
| Validation | 419 tests Python + 36 tests frontend, lint/build OK | `docs/INDICATEUR_MENACES.md` § 7 |

### 2.4 Forces

- Garde-fou `is_blockable_ip()` avant toute commande pare-feu ou effecteur SOAR ; exécution sans shell.
- HMAC obligatoire sur tous les artefacts ML (`.pkl`, `.onnx`, features) ; comparaisons en temps constant.
- Idempotence (`fingerprint` SHA-256 + `ON CONFLICT DO NOTHING`) et au-moins-une-fois (Redis Streams + XACK).
- Audit append-only (`actions`, `incident_transitions`), TTL obligatoire, gate `requires_approval` (four-eyes).
- RBAC dérivé côté serveur, CSRF double-submit, anti-spoofing `X-Forwarded-For`, chaîne de hachage des logs.

### 2.5 Limites et angles morts (chapitre 6)

| Constat | État | Incidence académique |
|---|---|---|
| F-01 `AUTH_DISABLED=true` sur l'instance active | Ouvert (config) | Toute démonstration « API sécurisée » conditionnée au profil production |
| F-04 `agent_id` accepté du payload | Ouvert | Attribution forgeable |
| F-06 syslog sans ACL fiable | Partiel | Correlation `ssh_bruteforce` falsifiable |
| F-07 cooldown 60 s vs règles `frequency` | Ouvert | Incidents SYN/UDP/tunnel indisponibles via le capteur |
| F-09 / F-17 évasion des signatures et du ML | Ouvert | Limites d'évasion, pas échec de mesure |
| F-12 agents Docker en rejeu pcap | Ouvert | Distinguer démo rejouée / validation live |
| F-21 seuils agent ↔ SOC désynchronisés | Ouvert | Même attaque signalée ou ignorée selon le chemin |
| F-25 scoring de rejeu trop clément | Ouvert | Recalculer avec `min_detections` et `src_ip` |
| F-27 tests adversariaux « replicas » | Partiel | 72 tests PASS ≠ preuve de sécurité de l'instance active |
| F-30 secrets historiques | Partiel | Rotation à faire ; aucune valeur dans le rapport |
| BF05 enrichissement TI | Partiel | Connecteurs présents ≠ verdicts observés |
| BNF01/BNF08 preuves VM/pfSense | Non exécutées | Perspectives, jamais résultats |

### 2.6 Divergences documentaires à arbitrer

| Documentation | Code observé | Décision |
|---|---|---|
| `docs/RAPPORT_ARCHITECTURE.md` § 13 : dashboard et endpoints « absents » | `soc_platform/dashboard/app.py` existe ; CRUD exposé ; service `dashboard` commenté | décrire l'état courant et signaler l'obsolescence du rapport d'architecture |
| `docker/Dockerfile` : « cible `soc` sans Scapy » | la cible `soc` copie `agent/` pour `/ml/train` (l. 58–60) | vérifier la chaîne d'imports avant d'affirmer l'absence de Scapy |
| Effectifs de tests 382 → 402 → 419 selon les docs | 413 fonctions déclarées | distinguer déclarées / exécutées (paramétrage, opt-in) |
| `RULES_CATALOG.md` : 6 règles / 6 playbooks | 10 et 10 dans `config/` | les YAML font foi |
| F-30 recommande `X-Trace-ID` | `soc_platform/monitoring/tracing.py` existe | vérifier l'émission de bout en bout avant de le revendiquer |

---

## 3. Structure éditoriale (calquée sur le plan PFE fourni)

**Volume cible : ~120 pages** (reference : 131 pages). Introduction générale + 6 chapitres + conclusion + Webography + annexes. Chaque chapitre s'ouvre sur une introduction et se ferme sur une conclusion, comme dans le modèle.

| Bloc | Sections | Pages | Preuves |
|---|---|---:|---|
| Pages liminaires | Page de garde TEK-UP ; feuille d'approbation des encadrants ; dédicace ; remerciements ; résumé français + *Abstract* ; sommaire ; listes des figures et tableaux | 8 | métadonnées validées § 1 |
| Introduction générale | Contexte, problématique, contributions, plan du rapport | 3 | `README.md` |
| **Ch. 1 — Cadre général du projet** | 1.1 Organisation d'accueil (Multicom SARL, à confirmer) · 1.2 Étude et critique de l'existant (prototype mono-processus, outils du marché) · 1.3 Analyse de risques initiale (matrice 5×5) · 1.4 Problématique · 1.5 Solution proposée · 1.6 Méthodologie adoptée (itérative + Scrum) · 1.7 Planification et **diagramme de Gantt** | 12 | `README.md`, `docs/RAPPORT_ARCHITECTURE.md` § 1–3, `docs/ANALYSE_SECURITE_IDPS.md` § 0 |
| **Ch. 2 — État de l'art** | 2.1 Concepts fondamentaux (IDS/IPS, signature/anomalie, SIEM/SOC/SOAR, MITRE ATT&CK, kill chain) · 2.2 Étude comparative des outils (Snort/Suricata/Zeek, Wazuh/OSSEC, ELK, TheHive, Shuffle) · 2.3 Choix technologiques et matrices de décision · 2.4 Méthodologies agiles comparées et justification de Scrum | 14 | bibliographie § 5 |
| **Ch. 3 — Analyse et conception** | 3.1 Acteurs · 3.2 Besoins fonctionnels BF01–BF08 · 3.3 Besoins non fonctionnels BNF01–BNF09 · 3.4 Planification Scrum reconstituée (équipe, backlog, 4 sprints) · 3.5 Architecture haut niveau et frontières de confiance · 3.6 Capteur · 3.7 SOC en couches · 3.8 Modèle de données · 3.9 Menaces (STRIDE + MITRE) · 3.10 Environnement de travail | 20 | `docs/MATRICE_CONFORMITE.md`, `docs/RAPPORT_ARCHITECTURE.md` § 4–10, `db/models.py` |
| **Ch. 4 — Implémentation** | 4.1 Capture/extraction/détection · 4.2 Prévention et API de blocage · 4.3 Collecte, normalisation, persistance · 4.4 Corrélation, incidents, SOAR · 4.5 ML et intégrité des modèles · 4.6 Indicateur de menace v1 · 4.7 Interface analyste · 4.8 Déploiement Docker et CI | 22 | code source, `docs/INDICATEUR_MENACES.md`, `RAPPORT_ML_IDPS.html` |
| **Ch. 5 — Validation** | 5.1 Protocole (pcap + ground truth, 3 agents, règles d'engagement) · 5.2 Validation fonctionnelle des scénarios · 5.3 Résultats de détection et métriques ML · 5.4 Latence et robustesse · 5.5 Discussion et limites expérimentales | 16 | `data/pcap/ground_truth.json`, `scripts/ingest_replay.py`, mesures § 2.3 |
| **Ch. 6 — Audit de sécurité et menaces résiduelles** *(ajout justifié)* | 6.1 Périmètre et règles d'engagement · 6.2 Surface d'attaque observée · 6.3 Tableau des 30 constats · 6.4 Correctifs appliqués · 6.5 Risques résiduels priorisés · 6.6 Recommandations | 14 | `docs/ANALYSE_SECURITE_IDPS.md` (intégral) |
| Conclusion générale et perspectives | Bilan, réponse à la problématique, perspectives | 3 | — |
| **Webography** | Références `[n]` + `Cited: Ch. x` + `Accessed: date` | 4 | § 5 |
| Annexes | A. matrice BF/BNF ↔ preuves · B. catalogue des 10 règles/10 playbooks · C. schéma de base · D. commandes de reproductibilité · E. glossaire · F. extraits de code commentés | 12 | `docs/MATRICE_CONFORMITE.md`, `RULES_CATALOG.md`, `db/models.py` |

**Figures TikZ prévues :** chaîne de détection (1.5/4.1), Gantt (1.7), couches de défense (2.1), architecture globale (3.5), capteur (3.6), SOC (3.7), séquence SOAR (3.7), schéma de base (3.8), pipeline ML (4.5), indicateur de menace (4.6), surface d'attaque (6.2). Graphiques pgfplots : métriques ML, latence, couverture MITRE.

---

## 4. Dispositif LaTeX

### 4.1 Chaîne vérifiée

`pdflatex` (TeX Live 2025), `lualatex`, `bibtex`, `pgfgantt`. **Absents** : `latexmk`, `biber`, `xelatex`, `siunitx`, `babel-french.ldf`. Chaîne testée le 27/11/2026 : PDF de 130 Ko généré sans référence ni citation indéfinie.

- Français : `\usepackage[french,provide=*]{babel}` (locale native `babel-french.tex`, le `.ldf` classique manque).
- Bibliographie : `natbib[numbers]` + `ieeetr`, `\renewcommand{\bibname}{Webography}`, champs `note = {Cited: Ch. x. Accessed ...}` dans le `.bib`.
- Compilation : `build.sh` → `pdflatex`, `bibtex`, `pdflatex`, `pdflatex`.
- `hyperref` puis `cleveref` en fin de préambule (ordre impératif).

### 4.2 Préambule validé

```latex
\documentclass[11pt,a4paper]{report}
\usepackage[utf8]{inputenc}
\usepackage[T1]{fontenc}
\usepackage{lmodern}
\usepackage[french,provide=*]{babel}
\usepackage{csquotes}
\usepackage[margin=2.5cm]{geometry}
\usepackage{amsmath,amssymb,graphicx,booktabs,tabularx,longtable,multirow}
\usepackage{enumitem,float,caption,subcaption,rotating}
\usepackage{xcolor,colortbl,pgfplots,pgfplotstable,tikz,pgfgantt}
\usetikzlibrary{arrows.meta,positioning,shapes.geometric,calc,fit,backgrounds}
\pgfplotsset{compat=1.18}
\usepackage{listings,microtype,fancyhdr}
\usepackage[numbers]{natbib}
\usepackage[hidelinks,bookmarks]{hyperref}
\usepackage{cleveref}
\renewcommand{\bibname}{Webography}
```

### 4.3 Arborescence

```
rapport/
├── build.sh
├── main.tex
├── bibliographie.bib
├── chapters/
│   ├── 00-frontmatter.tex    (garde, approbation, dédicace, remerciements, résumés)
│   ├── 01-cadre-general.tex
│   ├── 02-etat-art.tex
│   ├── 03-analyse-conception.tex
│   ├── 04-implementation.tex
│   ├── 05-validation.tex
│   ├── 06-audit-securite.tex
│   ├── 07-conclusion.tex
│   └── annexes-a-f.tex
├── figures/  (tikZ + pgfgantt + pgfplots)
├── tables/   (booktabs)
└── build/    (fichiers auxiliaires, non livrés)
```

### 4.4 Qualité typographique

- Espaces insécables avant `; ! ? :` et dans les nombres (`82~ms`) ; virgule décimale `$0{,}8725$` ; guillemets via `babel`+`csquotes`.
- Légendes `Figure x.y – …` et `Table x.y – …` comme dans le PDF de référence ; `cleveref` pour les renvois.
- `booktabs` (pas de lignes verticales) ; `listings` pour code/YAML ; pas de Mermaid.
- Couleurs cohérentes avec le design system : critique `#EF4444`, haut `#F97316`, moyen `#F59E0B`, bas `#3B82F6`, info `#38BDF8`.
- Anonymisation systématique ; contrôle final : zéro `Undefined references`, zéro `Undefined citations`, aucun secret.

---

## 5. Bibliographie cible (ordre à figer après rédaction)

Continuité avec le PDF de référence + références propres au projet :

1. Larman & Basili — *Iterative and Incremental Development: A Brief History*, IEEE Computer, 2003.
2. Saltzer & Schroeder — *The Protection of Information in Computer Systems*, Proc. IEEE, 1975.
3. Rose et al. — *Zero Trust Architecture*, NIST SP 800-207, 2020.
4. NIST — *Cybersecurity Framework*.
5. CIS — *Critical Security Controls v8*.
6. ISO/IEC 27001.
7. Scarfone & Mell — *Guide to IDPS*, NIST SP 800-94, 2007.
8. NIST — *Computer Security Incident Handling Guide*, SP 800-61r2.
9. Anderson — *Computer Security Threat Monitoring and Surveillance*, 1980.
10. Denning — *An Intrusion-Detection Model*, IEEE TSE, 1987.
11. Axelsson — *The Base-Rate Fallacy and the Difficulty of Intrusion Detection*, ACM TISSEC, 2000.
12. Sommer & Paxson — *Outside the Closed World: On Using Machine Learning for Network Intrusion Detection*, IEEE S&P, 2010.
13. Hutchins et al. — *Intelligence-Driven Computer Network Defense* (Cyber Kill Chain).
14. Moustafa & Slay — *UNSW-NB15*, 2015.
15. Breiman — *Random Forests*, 2001.
16. Liu, Ting & Zhou — *Isolation Forest*, 2008.
17. RFC 5424 — *The Syslog Protocol*.
18. Jensen et al. — *TimescaleDB*, 2017 ; documentations MITRE ATT&CK, Scapy, FastAPI, Redis Streams, Docker, React, Chart.js (`@misc`).

> Chaque entrée doit être vérifiée (titre, auteurs, année, URL/DOI) avant compilation. L'ordre `[n]` sera celui de la première citation dans le rapport ; les mentions `Cited:` et `Accessed:` sont renseignées dans le champ `note`.

---

## 6. Phases de génération

| Phase | Livrable | Contenu | Porte de qualité |
|---|---|---|---|
| **P0 — Cadrage** | présent plan (v2.0) | décisions validées, inventaire, structure | accord sur les décisions (§ 1) |
| **P1 — Squelette** | `rapport/main.tex`, `build.sh`, fichiers chapitres vides | préambule validé, page de garde, Gantt minimal, compilation verte | `./build.sh` sans erreur, sommaire généré |
| **P2 — Cadre et art** | chapitres 1–2 | organisation, critique de l'existant, Gantt, concepts, comparatifs | références `[n]` présentes, tableaux décisionnels |
| **P3 — Analyse et conception** | chapitre 3 | besoins, Scrum reconstitué, architectures, STRIDE/MITRE | figures TikZ et matrice BF/BNF cohérentes |
| **P4 — Implémentation et validation** | chapitres 4–5 | code, ML, indicateur, protocole, résultats | mesures sourcées, aucune preuve runtime inventée |
| **P5 — Audit et finition** | chapitre 6, conclusion, Webography, annexes, PDF | 30 constats, correctifs, recommandations, références vérifiées | contrôle des secrets, `Undefined`, pagination ~120 p. |

Livrable final : `rapport/rapport.pdf` + sources LaTeX. Aucun fichier applicatif n'est modifié (seuls `docs/PLAN_RAPPORT_ACADEMIQUE.md` et le dossier `rapport/` sont ajoutés).

---

## 7. Registre des risques

| Risque | Mitigation |
|---|---|
| Documentation obsolète recopiée | Prioriser code/tests ; expliciter les divergences du § 2.6 |
| Tests non probants présentés comme preuves | Distinguer couverture de code / comportement déployé (F-27) |
| Fuite de secrets | Aucun `.env`/`.insforge` ; contrôle final automatisé |
| Sur-interprétation ML | Toujours préciser l'échantillon de 2 000 lignes et les limites F-17/F-23 |
| Absence de preuves VM/pfSense | Chapitre 5 formulé en protocole reproductible, pas en résultats obtenus |
| Scrums reconstitué mal interprété | Mention explicite « reconstitution rétrospective à partir des livrables datés » |
| Compilation cassée | `build.sh` séquentiel + contrôle des `.log` |

---

## 8. Points encore à confirmer (non bloquants pour P1)

1. Le projet IDPS/SOC est-il réellement mené au sein de **Multicom SARL** ? Sinon, remplacer par « projet académique TEK-UP ».
2. Confirmer l'orthographe exacte du nom de l'auteur et la date de soutenance prévue (le PDF porte « 2025–2026 »).
3. Souhait d'un **résumé anglais** en plus du résumé français (option retenue par défaut).
4. Les dates des 4 sprints reconstitués peuvent être ajustées si vous avez le planning réel.
