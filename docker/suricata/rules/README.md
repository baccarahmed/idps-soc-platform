# Regles Suricata du labo

Les regles sont chargees par Suricata depuis `/etc/suricata/rules/` (monte
depuis `docker/suricata/rules/`). Le fichier `local.rules` contient les
regles specifiques au labo (sid 1000000+).

## Convention
- `sid` >= 1 000 000 pour les regles locales (evite les collisions avec
  les jeux de regles Emerging Threats).
- Chaque regle doit avoir un `rev` incremente a chaque modification.

## Ajout de regles
1. Editer `local.rules`.
2. Recharger Suricata (`kill -USR2` ou redemarrage du conteneur).
3. Verifier l'ingestion dans le SOC : `/events?event_type=suricata_alert`.