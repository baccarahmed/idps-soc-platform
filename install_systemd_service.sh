#!/bin/bash
# =============================================================================
# install_systemd_service.sh — Installation du service systemd IDPS Live Agent
#
# Usage : sudo ./install_systemd_service.sh
#
# Ce script installe et active le service systemd pour que l'agent IDPS Live
# démarre automatiquement à chaque boot de Kali Linux.
#
# NOTE : Le service tourne en tant que root car Scapy nécessite CAP_NET_RAW
# pour capturer des paquets bruts. setcap ne fonctionnant pas sur ce
# système (filesystem sans support xattrs), l'exécution en root est
# l'alternative fiable.
# =============================================================================
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_FILE="idps-agent-live.service"
SYSTEMD_DIR="/etc/systemd/system"
SERVICE_PATH="${SYSTEMD_DIR}/${SERVICE_FILE}"
LOG_FILE="/tmp/agent_live.log"

echo "================================================================"
echo "  Installation du service systemd IDPS Live Agent"
echo "================================================================"
echo ""

# Verifier que nous sommes root
if [ "$EUID" -ne 0 ]; then
  echo "ERREUR : Ce script doit être exécuté avec sudo."
  echo "Usage : sudo $0"
  exit 1
fi

# 1. Copier le fichier de service
echo "[1/4] Copie du fichier de service systemd..."
cp "${PROJECT_DIR}/${SERVICE_FILE}" "${SERVICE_PATH}"
chmod 644 "${SERVICE_PATH}"
echo "  -> ${SERVICE_PATH}"
echo ""

# 2. Recharger systemd
echo "[2/4] Rechargement de la configuration systemd..."
systemctl daemon-reload
echo "  -> systemd rechargé"
echo ""

# 3. Activer le service au démarrage
echo "[3/4] Activation du service pour le démarrage automatique..."
systemctl enable idps-agent-live.service
echo "  -> Service activé (démarrera au boot)"
echo ""

# 4. Démarrer le service immédiatement
echo "[4/4] Démarrage du service..."
systemctl start idps-agent-live.service
sleep 4
echo ""

echo "================================================================"
echo "  ✅ INSTALLATION TERMINÉE"
echo "================================================================"
echo ""
echo "Commandes utiles :"
echo "  • Statut      : systemctl status idps-agent-live"
echo "  • Logs en direct : journalctl -u idps-agent-live -f"
echo "  • Fichier logs : tail -f /tmp/agent_live.log"
echo "  • Redémarrer   : systemctl restart idps-agent-live"
echo "  • Arrêter      : systemctl stop idps-agent-live"
echo "  • Désactiver au boot : systemctl disable idps-agent-live"
echo ""
echo "Dashboard SOC    : http://localhost:5173"
echo "Agent ID         : agent-live-1"
echo "Interface        : eth0"
echo "Utilisateur      : root (requis pour CAP_NET_RAW / capture Scapy)"
echo ""
