# Outils de développement et de debug

Ce dossier regroupe les scripts de debug, de test manuel et de diagnostic du projet IDPS/SOC. Ils ne font pas partie du cœur de la plateforme et ne sont pas nécessaires pour lancer la démo.

## Contenu

- `check_port.py` — Vérification de port réseau
- `debug_block.py` — Debug du blocage d'IP
- `fix_block.py` / `fix_local.py` — Corrections locales de blocage
- `test_block*.py` — Tests manuels de blocage
- `test_*.py` — Scripts de test/injection manuels (capture, alertes, PG, prédictions, trafic)

## Utilisation

Ces scripts sont destinés à un usage manuel par le développeur. Ils ne sont pas couverts par la suite de tests automatisée (`pytest -q` dans `tests/`).

> ⚠️ Certains de ces scripts modifient l'état du système (blocage IP, injection d'alertes, etc.). Les exécuter uniquement en environnement de laboratoire isolé.
