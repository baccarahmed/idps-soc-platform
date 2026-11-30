# PROMPT D'AMÉLIORATION IDPS/SOC (Prompt Engineer)

Ce document est un **prompt structuré** destiné à un ingénieur IA ou développeur pour améliorer le système IDPS/SOC existant (`idps_project_v2`). Il peut être copié-collé dans une conversation avec un modèle de langage pour générer du code d'amélioration.

---

## 1. CONTEXTE DU PROJET

**Nom du projet :** IDPS Pédagogique v2 - Système de Détection et Prévention d'Intrusion avec Plateforme SOC

**Stack technique :**
- Python ≥ 3.11
- FastAPI + Uvicorn (API SOC, port 8001)
- Scapy (capture paquets live sur Windows via Npcap)
- TimescaleDB / PostgreSQL + Redis Streams (stockage)
- Streamlit + React/Vite (dashboard analyste)
- ML : RandomForest / SVM (scikit-learn) pour détection d'anomalies et beaconing C2
- Déploiement : Docker Compose (optionnel), exécution locale Windows

**Architecture actuelle :**
- `agent/` : Capteur IDPS (sniffing, détection par règles + ML, prévention IP, reporter SOC, GUI Tkinter)
- `soc_platform/` : Plateforme centrale (collecte REST/syslog, normalisation, corrélation YAML, incidents, SOAR, dashboard)
- `scripts/` : agent_live.py (capture temps réel), ingest_replay.py (rejeu pcap), generate_attacks.py (pcap de démo)
- `frontend/` : Dashboard React + Vite

---

## 2. OBJECTIFS D'AMÉLIORATION

L'ingénieur doit proposer et implémenter des améliorations dans les domaines suivants, par ordre de priorité :

### Priorité 1 : Performance de capture (Critique)

**Problème :** Scapy est monothreadé et peut perdre des paquets au-delà de ~1 000-2 000 paquets/seconde sur Windows.

**Améliorations attendues :**
- Ajouter un filtre BPF restrictif dans `agent/sniffing.py` pour ne capturer que tcp/udp/icmp/arp (exclure le bruit inutile).
- Implémenter un rate limiting par IP source dans `agent/detection.py` : ignorer une source qui dépasse X paquets/seconde (probable flood extrême, ne pas saturer le CPU).
- Ajouter un nettoyage périodique des historiques de détection (`syn_counts`, `udp_counts`, `port_scan_history`, `recent_alerts`) toutes les 60 secondes pour éviter la fuite mémoire.
- Ajouter des métriques simples exposées sur un endpoint `/metrics` ou un fichier texte (packets_captured, packets_analyzed, detections_fired, packets_dropped).

### Priorité 2 : Robustesse du ML (Élevée)

**Problème :** Le modèle ML est réentraîné à chaque démarrage de l'agent (délai de 10-30s).

**Améliorations attendues :**
- Mettre en cache le modèle : ne pas réentraîner si `ml_model.pkl` existe et est compatible avec la version de scikit-learn installée.
- Entraînement différé : lancer l'agent immédiatement, entraîner le ML en arrière-plan après 30s d'inactivité.
- Ajouter une option d'entraînement sur dataset CSV réel (UNSW-NB15 / CIC-IDS) via `ML_DATASET_PATH`.

### Priorité 3 : Communication SOC asynchrone (Élevée)

**Problème :** `SocReporter` utilise `urllib.request` bloquant. Si le SOC est lent ou indisponible, l'analyse des paquets ralentit.

**Améliorations attendues :**
- Remplacer par `httpx` async ou un `threading.Thread` dédié avec file d'attente tampon.
- Ajouter un retry avec backoff exponentiel et un circuit breaker temporaire si le SOC est hors ligne.

### Priorité 4 : Blocage IP optimisé Windows (Moyenne)

**Problème :** `prevention.py` appelle `subprocess.run(['netsh', ...])` pour chaque blocage, ce qui est lent et crée un processus système par opération.

**Améliorations attendues :**
- Mettre en cache les règles netsh déjà appliquées pour éviter les appels redondants.
- Ajouter une fonction de blocage par lots (plusieurs IP en une commande netsh si possible).
- Vérifier l'existence de la règle avant ajout pour éviter les erreurs "déjà existant".

### Priorité 5 : Interface et Dashboard (Moyenne)

**Améliorations attendues :**
- Ajouter une vue "Trafic généré suspect" dédiée dans le dashboard React (ou Streamlit) avec :
  - Graphique des alertes par heure
  - Top 10 des IP sources suspectes
  - Répartition par type d'attaque (flood TCP, UDP, scan SSH, etc.)
  - Tableau détaillé avec horodatage et bouton de blocage manuel
- Intégrer Wazuh SIEM comme console principale (optionnel, au lieu de réinventer un SIEM).

### Priorité 6 : Sécurité et Durcissement (Moyenne)

**Améliorations attendues :**
- Ajouter une protection contre la réinjection de logs (CRLF injection) déjà présente, mais étendre à tous les champs d'entrée API.
- Implémenter un mécanisme de "four-eyes principle" : aucun blocage automatique sans approbation humaine explicite (déjà partiellement présent dans `soar/actions.py`, à renforcer).
- Ajouter un audit trail complet des décisions de blocage/déblocage avec utilisateur, timestamp, justification.

---

## 3. LIVRABLES ATTENDUS

Pour chaque amélioration, l'ingénieur doit fournir :

1. **Code modifié** : les fichiers Python/Shell concernés avec les changements appliqués.
2. **Explication** : pourquoi ce changement améliore la performance ou la sécurité.
3. **Tests** : comment vérifier que l'amélioration fonctionne (ex: générer du trafic et mesurer le taux de détection).
4. **Documentation** : mise à jour du README si nécessaire.

---

## 4. CONTRAINTES

- **Aucun blocage automatique** : l'analyste humain doit valider chaque blocage (règle métier absolue).
- **Compatibilité Windows** : le code doit fonctionner sur Windows avec Npcap et PowerShell.
- **Aucun secret en dur** : toutes les clés API et mots de passe doivent venir de variables d'environnement ou de fichier `.env`.
- **Rétrocompatibilité** : les améliorations ne doivent pas casser l'existant (tests unitaires doivent continuer à passer).

---

## 5. COMMENT UTILISER CE PROMPT

Copiez l'intégralité de ce document dans une conversation avec un ingénieur IA ou un modèle de langage, puis demandez :

> "En vous basant sur ce prompt d'amélioration IDPS/SOC, commencez par la Priorité 1 (Performance de capture). Montrez-moi le code modifié pour `agent/sniffing.py` et `agent/detection.py`."

---

*Généré par Prompt Engineer Senior - Projet IDPS/SOC v2*
