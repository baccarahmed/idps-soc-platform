# Captures d'écran du dashboard SOC

Ce dossier contient les visuels du dashboard analyste (React + Vite) pour le README.

## À ajouter (recommandé pour le recrutement)

| Fichier | Contenu suggéré |
|---------|-----------------|
| `soc-dashboard-overview.png` | Vue "Analyse du trafic" avec KPI, graphiques et feed d'alertes |
| `soc-threat-indicator.png` | Vue "Indicateur de menace" (score explicable, facteurs, vecteurs MITRE) |
| `soc-events.png` | Vue "Événements" (filtres, pagination, export CSV, blocage IP) |

## Comment générer

1. Lancer la plateforme : `docker compose up -d`
2. Lancer le frontend : `cd frontend && npm install && npm run dev`
3. Ouvrir http://localhost:5173 et capturer chaque vue principale (PNG, 1200×675 ou plus grand)
4. Placer les fichiers dans ce dossier et référencer les dans `README.md` :
   ````markdown
   ![Dashboard SOC](docs/screenshots/soc-dashboard-overview.png)
   ````

> Conseil : une capture propre du dashboard vaut mieux qu'un long paragraphe pour un recruteur qui scanne votre profil GitHub.
