#!/bin/bash
#start_block_kali.sh
# Script de démarrage des block servers sur Kali Linux
# Auteur : Architecture IDPS v2
# Description : Lance les 3 block servers dans les containers Docker

set -e

# Couleurs
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Lecture de la clé depuis .env
BLOCK_KEY=$(grep '^AGENT_BLOCK_KEY=' .env | cut -d= -f2)

# Adaptation de l'URL pour Kali Linux (host.docker.internal non disponible)
# Utiliser l'adresse IP de la passerelle Docker 172.17.0.1
if [ "$(uname -m)" = "aarch64" ] || grep -q Kali /etc/os-release 2>/dev/null; then
    BLOCK_URLS="agent-1=http://172.17.0.1:9100,agent-2=http://172.17.0.1:9100,agent-3=http://172.17.0.1:9100"
    # Mise à jour temporaire de .env pour le blocage
    sed -i "s|^AGENT_BLOCK_URLS=.*|AGENT_BLOCK_URLS=$BLOCK_URLS|" .env
    echo -e "${YELLOW}⚠️ URL de blocage adaptée pour Kali Linux : 172.17.0.1${NC}"
fi

if [ -z "$BLOCK_KEY" ]; then
    echo -e "${RED}❌ Erreur : AGENT_BLOCK_KEY non trouvée dans .env${NC}"
    echo "Assurez-vous que le fichier .env existe et contient AGENT_BLOCK_KEY"
    exit 1
fi

echo -e "${GREEN}✅ Clé de blocage chargée${NC}"
echo ""

# Tableau des agents
AGENTS=(
    "idps-agent-1-1|Agent-1|segment-A"
    "idps-agent-2-1|Agent-2|segment-B"
    "idps-agent-3-1|Agent-3|segment-C"
)

echo -e "${YELLOW}Démarrage des serveurs de blocage (3/3 agents)${NC}"
echo ""

# Fonction de santé check
check_health() {
    local container=$1
    local agent_num=$2
    
    if docker exec "$container" sh -c "curl -sk https://127.0.0.1:9100/health > /dev/null 2>&1"; then
        echo -e "  ${GREEN}✅ $agent_num : Block server ACTIF${NC}"
        return 0
    else
        echo -e "  ${YELLOW}⚠️ $agent_num : En cours de démarrage${NC}"
        return 1
    fi
}

# Démarrage de chaque block server en arrière-plan
for agent_spec in "${AGENTS[@]}"; do
    IFS='|' read -r container agent_num segment <<< "$agent_spec"
    
    echo -e "▶ Démarrage $agent_num ($segment)..."
    
    # Démarrage du block server en arrière-plan
    docker exec "$container" python agent/block_server.py --host 0.0.0.0 --port 9100 --key "$BLOCK_KEY" > /dev/null 2>&1 &
    
    # Petit délai pour laisser démarrer
    sleep 2
    
    # Vérification santé
    check_health "$container" "$agent_num"
done

echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}✅ Tous les block servers ont été démarrés${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""
echo -e "Accès au dashboard : http://localhost:5173"
echo -e "Tester le blocage IP depuis Traffic/Analyse${NC}"
echo ""

# Attendre en option
if [ "$1" = "--wait" ]; then
    echo -e "Appuyez sur Entrée pour fermer..."
    read -r
fi