#!/bin/bash
# =============================================================================
# restart_agent_live.sh — Redémarrage rapide de l'agent IDPS Live
#
# Utilise systemctl si le service est installé, sinon lance directement
# python3 (nécessite que setcap ait été configuré au préalable).
# =============================================================================
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

# Clés API (depuis .env si présent)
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

echo "------------------------------------------------------------"
echo "  Redémarrage de l'agent IDPS Live"
echo "------------------------------------------------------------"

# Si le service systemd est installé, l'utiliser
if systemctl list-unit-files 2>/dev/null | grep -q "idps-agent-live.service"; then
  echo "-> Service systemd détecté, redémarrage via systemctl..."
  systemctl restart idps-agent-live.service
  sleep 3
  systemctl status idps-agent-live.service --no-pager -l | head -15
else
  echo "-> Service systemd non installé, lancement direct..."
  pkill -f "agent/launch_live.py" 2>/dev/null || true
  sleep 2
  nohup env \
    AGENT_API_KEY="$AGENT_API_KEY" \
    AGENT_ID="$AGENT_ID" \
    SOC_URL="$SOC_URL" \
    CAPTURE_INTERFACE="$CAPTURE_INTERFACE" \
    python3 agent/launch_live.py "$CAPTURE_INTERFACE" \
    > "$LOG_FILE" 2>&1 &
  echo "  Agent démarré (PID: $!)"
  sleep 3
  echo "--- Premiers logs ---"
  head -10 "$LOG_FILE"
fi

echo ""
echo "-> Logs : tail -f $LOG_FILE"
echo "-> Dashboard : http://localhost:5173"
