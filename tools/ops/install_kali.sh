#!/bin/bash
#install_kali.sh
# Installation automatique IDPS v2 sur Kali Linux
# Auteur : Architecture IDPS v2

set -e

# Couleurs
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo "==========================================="
echo "  IDPS v2 - Installation Système Complet"
echo "  Kali Linux Edition"
echo "==========================================="
echo

# Mise à jour du système
echo -e "${GREEN}[ÉTAPE 1/7] Mise à jour du système${NC}"
sudo apt update && sudo apt upgrade -y 2>/dev/null
echo -e "${GREEN}✅ Système mis à jour${NC}"
echo

# Installation Docker Engine
echo -e "${GREEN}[ÉTAPE 2/7] Installation Docker Engine${NC}"
curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh 2>/dev/null
sudo usermod -aG docker $USER
newgrp docker 2>/dev/null
echo -e "${GREEN}✅ Docker Engine installé${NC}"
echo

# Installation docker-compose
echo -e "${GREEN}[ÉTAPE 3/7] Installation docker-compose${NC}"
sudo apt install -y docker-compose-plugin 2>/dev/null
echo -e "${GREEN}✅ docker-compose-plugin installé${NC}"
echo

# Vérification docker
echo -e "${GREEN}[ÉTAPE 4/7] Vérification de l'environnement Docker${NC}"
if ! docker info > /dev/null 2>&1; then
    echo -e "${RED}❌ Erreur : Docker ne fonctionne pas correctement${NC}"
    exit 1
fi
docker --version
docker compose version
echo -e "${GREEN}✅ Environnement Docker opérationnel${NC}"
echo

# Clonage du projet
echo -e "${GREEN}[ÉTAPE 5/7] Clonage du projet IDPS v2${NC}"
PROJECT_DIR="$HOME/idps_v2"
if [ -d "$PROJECT_DIR" ]; then
    echo "   Dossier $PROJECT_DIR existe déjà. Mise à jour..."
    cd "$PROJECT_DIR"
    git pull origin main 2>/dev/null
else
    echo "   Clonage du dépôt GitHub..."
    git clone https://github.com/yourorg/idps_project_v2.git "$PROJECT_DIR" 2>/dev/null
    cd "$PROJECT_DIR"
fi
echo -e "${GREEN}✅ Projet cloné ou mis à jour${NC}"
echo

# Lancement Docker Compose
echo -e "${GREEN}[ÉTAPE 6/7] Lancement du système Docker${NC}"
echo "   Démarrage de PostgreSQL, Redis, API SOC et Agents..."
docker compose up -d 2>/dev/null

echo
echo ⏳ Attente que les services soient prêts (maximum 60 secondes)...
for i in $(seq 1 60); do
    if docker ps --format "{{.Names}}" | grep -q "soc-soc-api"; then
        echo "   API SOC détectée à l'instant $i secondes..."
        break
    fi
    sleep 1
done

echo
echo "✅ Système Docker opérationnel !"
echo

# Configuration de l'URL de blocage pour Kali Linux
# host.docker.internal n'est pas disponible sur Kali, utiliser 172.17.0.1
BLOCK_URLS="agent-1=http://172.17.0.1:9100,agent-2=http://172.17.0.1:9100,agent-3=http://172.17.0.1:9100"
sed -i "s|^AGENT_BLOCK_URLS=.*|AGENT_BLOCK_URLS=$BLOCK_URLS|" .env
echo -e "${GREEN}✅ URL de blocage Kali configurée : 172.17.0.1${NC}"
echo

# Prochaine étape
echo -e "${YELLOW}[ÉTAPE 7/7] Installation terminée${NC}"
echo
echo "Le système est maintenant installé."
echo "Prochaine étape : Lancer les block servers"
echo "   Exécutez : bash $PROJECT_DIR/start_block_kali.sh"
echo
echo "============================================"
echo "  Installation terminée avec succès !"
echo "============================================"
echo
echo "Accès au Dashboard : http://localhost:5173"
echo "Accès à l'API SOC   : http://localhost:8001"
echo
echo "Prochaine étape : Lancer les block servers"
echo "   Exécutez : bash $PROJECT_DIR/start_block_kali.sh"
echo "============================================"