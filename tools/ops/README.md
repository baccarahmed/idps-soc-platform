# Scripts d'exploitation et de déploiement

Ce dossier regroupe les scripts de déploiement, de lancement et d'administration de la plateforme IDPS/SOC.

## Contenu

### Déploiement
- `deploy-all-in-one.ps1` — Déploiement tout-en-un (PowerShell)
- `deploy-ti.ps1` — Déploiement Threat Intelligence (PowerShell)
- `launch-soc.ps1` — Lancement du SOC (PowerShell)
- `run_all.ps1` — Lancement de tous les services (PowerShell)
- `soc_manage.ps1` — Gestion du SOC (PowerShell)

### Scripts de démarrage des agents et services
- `start_agent_live.sh` / `restart_agent_live.sh` — Agent live (Bash)
- `start_block_kali.sh` / `start_block_servers.py` / `start_block_windows.ps1` / `start_block_now.bat` — Blocage et serveurs (multiplateforme)

### Installation
- `install_kali.sh` / `install_systemd_service.sh` / `install_windows.bat` — Installation par OS

## Utilisation

Ces scripts sont destinés à l'exploitation de la plateforme en laboratoire. Ils nécessitent généralement un fichier `.env` configuré (voir `.env.example`).
