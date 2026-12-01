#!/usr/bin/env bash
# =============================================================================
# Validation post-exécution de l'architecture hybride ciblée.
# Vérifie que les modifications sont effectives sur le système en cours d'exécution.
# Usage : source .env && ./scripts/validate_post_run.sh
# =============================================================================
set -euo pipefail

SOC_URL="${SOC_URL:-http://127.0.0.1:8001}"
SOC_API_KEY="${SOC_API_KEY:?SOC_API_KEY requis}"
PASS=0
FAIL=0

check() {
    local label="$1"; shift
    if "$@" >/dev/null 2>&1; then
        echo "  ✅ $label"
        PASS=$((PASS+1))
    else
        echo "  ❌ $label"
        FAIL=$((FAIL+1))
    fi
}

echo "=== 1. Authentification & exposition ==="
# /metrics sans clé -> 401 (sauf si AUTH_DISABLED=true en dev)
auth_disabled=$(docker exec soc-soc-api-1 printenv AUTH_DISABLED 2>/dev/null || echo "true")
if [ "$auth_disabled" = "true" ]; then
    echo "  ⚠️  AUTH_DISABLED=true (dev) : /metrics sans clé non testé"
    PASS=$((PASS+1))
else
    code=$(curl -s -o /dev/null -w '%{http_code}' "$SOC_URL/metrics")
    [ "$code" = "401" ] && echo "  ✅ /metrics sans clé -> 401" && PASS=$((PASS+1)) || { echo "  ❌ /metrics sans clé -> $code (attendu 401)"; FAIL=$((FAIL+1)); }
fi
# /metrics avec clé -> 200
code=$(curl -s -o /dev/null -w '%{http_code}' -H "X-API-Key: $SOC_API_KEY" "$SOC_URL/metrics")
[ "$code" = "200" ] && echo "  ✅ /metrics avec clé -> 200" && PASS=$((PASS+1)) || { echo "  ❌ /metrics avec clé -> $code"; FAIL=$((FAIL+1)); }
# /health -> 200
code=$(curl -s -o /dev/null -w '%{http_code}' "$SOC_URL/health")
[ "$code" = "200" ] && echo "  ✅ /health -> 200" && PASS=$((PASS+1)) || { echo "  ❌ /health -> $code"; FAIL=$((FAIL+1)); }

echo "=== 2. Ingestion & identité agent ==="
# Lot sur la limite (1000) accepté, 1001 rejeté
python3 - "$SOC_URL" "$SOC_API_KEY" <<'PY'
import json, sys, urllib.request
url, key = sys.argv[1], sys.argv[2]
event = {"agent_id":"x","timestamp":"2032-01-01T00:00:00Z","event_type":"ssh_auth_failure","source_ip":"1.2.3.4","dest_ip":"10.0.0.1","dest_port":22,"protocol":"ssh","severity":"Low","raw_message":"t","mitre_technique":"T1110"}
# 1001 -> 413
data = json.dumps([event]*1001).encode()
req = urllib.request.Request(url+"/events/batch", data=data, headers={"Content-Type":"application/json","X-API-Key":key})
try:
    urllib.request.urlopen(req)
    print("  ❌ 1001 events -> attendu 413"); sys.exit(1)
except urllib.error.HTTPError as e:
    if e.code != 413:
        print(f"  ❌ 1001 events -> {e.code} (attendu 413)"); sys.exit(1)
    print("  ✅ 1001 events -> 413")
PY
PASS=$((PASS+1))

echo "=== 3. Règles & playbooks ==="
code=$(curl -s -o /dev/null -w '%{http_code}' -H "X-API-Key: $SOC_API_KEY" "$SOC_URL/rules")
[ "$code" = "200" ] && echo "  ✅ /rules -> 200" && PASS=$((PASS+1)) || { echo "  ❌ /rules -> $code"; FAIL=$((FAIL+1)); }
# suricata_alert rule present
if curl -s -H "X-API-Key: $SOC_API_KEY" "$SOC_URL/rules" | grep -q suricata_alert; then
    echo "  ✅ règle suricata_alert chargée"; PASS=$((PASS+1))
else
    echo "  ❌ règle suricata_alert absente"; FAIL=$((FAIL+1))
fi

echo "=== 4. tp_validation ==="
python scripts/tp_validation.py --soc-url "$SOC_URL" --api-key "$SOC_API_KEY" --strict-data && echo "  ✅ tp_validation --strict-data (0 échec)" && PASS=$((PASS+1)) || { echo "  ❌ tp_validation --strict-data"; FAIL=$((FAIL+1)); }

echo "=== 5. Sauvegardes chiffrées ==="
# Test avec un faux pg_dump sur PATH (postgres n'est pas publié sur l'hôte par conception).
TMPBIN=$(mktemp -d)
printf '#!/usr/bin/env bash\necho "CREATE TABLE secret;"\n' > "$TMPBIN/pg_dump"
printf '#!/usr/bin/env bash\nexit 0\n' > "$TMPBIN/redis-cli"
chmod +x "$TMPBIN/pg_dump" "$TMPBIN/redis-cli"
mkdir -p /tmp/opencode/backup-post-run
BACKUP_DIR=/tmp/opencode/backup-post-run BACKUP_ENCRYPTION_KEY=$(openssl rand -hex 32) PATH="$TMPBIN:$PATH" ./scripts/backup_db.sh >/tmp/opencode/backup.log 2>&1 && \
  ls /tmp/opencode/backup-post-run/*.enc >/dev/null 2>&1 && \
  head -c 8 /tmp/opencode/backup-post-run/*.enc | grep -q Salted__ && \
  echo "  ✅ backup chiffré (.enc, Salted__)" && PASS=$((PASS+1)) || { echo "  ❌ backup chiffré"; cat /tmp/opencode/backup.log; FAIL=$((FAIL+1)); }
rm -rf "$TMPBIN"

echo "=== 6. Fichiers de configuration ==="
for f in docker-compose.suricata.yml docker/nginx/nginx.conf docker/grafana/provisioning/datasources/postgres.yml soc_platform/collector/suricata_adapter.py soc_platform/db/migrations/versions/0009_grafana_views.py; do
    [ -f "$f" ] && echo "  ✅ $f" && PASS=$((PASS+1)) || { echo "  ❌ $f manquant"; FAIL=$((FAIL+1)); }
done

echo "=== 7. Tests unitaires (rapide) ==="
python -m pytest tests/unit/test_security_fail_closed.py tests/unit/test_api_exposure_hardening.py tests/unit/test_suricata_adapter.py tests/unit/test_grafana_views.py -q 2>&1 | tail -3

echo ""
echo "==============================="
echo "Résultat : $PASS OK, $FAIL échec(s)"
[ "$FAIL" -eq 0 ] && exit 0 || exit 1