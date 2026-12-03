#!/bin/bash
# =============================================================================
# start_agent_live.sh — Lancement automatique de l'agent IDPS Live (capture réelle)
#
# Usage : sudo ./start_agent_live.sh
#
# Ce script :
#   1. Donne à Python la capacité réseau (CAP_NET_RAW) pour éviter sudo à l'avenir
#   2. Exporte les variables d'environnement (AGENT_API_KEY, etc.)
#   3. Lance l'agent live en arrière-plan avec logs
#   4. Crée un script de redémarrage rapide (restart_agent_live.sh) sans sudo
# =============================================================================
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

# --- Clés API (depuis le fichier .env si présent) ---
if [ -f .env ]; then
  set -a
  . ./.env
  set +a
fi

AGENT_API_KEY="${AGENT_API_KEY:-d32584ead794c39ff51c5f73991f5a5276e5ac97b0752669fc314bba438f4d49}"
AGENT_ID="${AGENT_ID:-agent-live-1}"
SOC_URL="${SOC_URL:-http://localhost:8001}"
CAPTURE_INTERFACE="${CAPTURE_INTERFACE:-eth0}"
LOG_FILE="/tmp/agent_live.log"

echo "================================================================"
echo "  IDPS Live Agent — Démarrage automatique"
echo "================================================================"
echo "  Projet     : $PROJECT_DIR"
echo "  Interface  : $CAPTURE_INTERFACE"
echo "  Agent ID   : $AGENT_ID"
echo "  SOC URL    : $SOC_URL"
echo "  Logs       : $LOG_FILE"
echo "================================================================"

# --- 1. Donner à Python la capacité réseau (évite sudo à l'avenir) ---
PYTHON_PATH="$(which python3)"
echo "[1/4] Attribution de CAP_NET_RAW/CAP_NET_ADMIN à $PYTHON_PATH..."
setcap cap_net_raw,cap_net_admin+eip "$PYTHON_PATH"
getcap "$PYTHON_PATH"

# --- 2. Arrêter un éventuel agent existant ---
echo "[2/4] Arrêt d'un éventuel agent précédent..."
pkill -f "agent/launch_live.py" 2>/dev/null || true
sleep 2

# --- 3. Lancer l'agent en arrière-plan ---
echo "[3/4] Lancement de l'agent IDPS Live sur $CAPTURE_INTERFACE..."
nohup env \
  AGENT_API_KEY="$AGENT_API_KEY" \
  AGENT_ID="$AGENT_ID" \
  SOC_URL="$SOC_URL" \
  CAPTURE_INTERFACE="$CAPTURE_INTERFACE" \
  python3 agent/launch_live.py "$CAPTURE_INTERFACE" \
  > "$LOG_FILE" 2>&1 &

AGENT_PID=$!
echo "  Agent PID : $AGENT_PID"

# --- 4. Créer le script de redémarrage rapide (sans sudo) ---
echo "[4/4] Création du script de redémarrage rapide..."
cat > "$PROJECT_DIR/restart_agent_live.sh" << EOF
#!/bin/bash
# Redémarrage rapide de l'agent IDPS Live (sans sudo nécessaire après setcap)
cd "$PROJECT_DIR"
pkill -f "agent/launch_live.py" 2>/dev/null || true
sleep 2
nohup env \
  AGENT_API_KEY="$AGENT_API_KEY" \
  AGENT_ID="$AGENT_ID" \
  SOC_URL="$SOC_URL" \
  CAPTURE_INTERFACE="$CAPTURE_INTERFACE" \
  python3 agent/launch_live.py "$CAPTURE_INTERFACE" \
  > "$LOG_FILE" 2>&1 &
echo "Agent IDPS Live redémarré (PID: \$!). Logs : $LOG_FILE"
EOF
chmod +x "$PROJECT_DIR/restart_agent_live.sh"

echo ""
echo "================================================================"
echo "  ✅ AGENT IDPS LIVE DÉMARRÉ AVEC SUCCÈS"
echo "================================================================"
echo "  • L'agent capture le trafic sur $CAPTURE_INTERFACE"
echo "  • Les alertes remontent vers le SOC ($SOC_URL)"
echo "  • Logs en temps réel : tail -f $LOG_FILE"
echo "  • Redémarrage rapide : ./restart_agent_live.sh (pas de sudo)"
echo "  • Dashboard : http://localhost:5173"
echo "================================================================"

# Attendre que l'agent initialise et afficher les premiers logs
sleep 5
echo ""
echo "--- Premiers logs de l'agent ---"
head -20 "$LOG_FILE"
