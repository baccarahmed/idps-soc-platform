#!/usr/bin/env bash
# Contrôle qualité final du rapport PFE IDPS/SOC.
set -uo pipefail

cd "$(dirname "$0")"
status=0

echo "== 1. Compilation =="
if ./build.sh; then
  echo "OK : PDF généré."
else
  echo "ÉCHEC : compilation." >&2
  status=1
fi

echo
echo "== 2. Références et citations =="
if grep -E "Undefined (references|citations)|There were undefined" build/main.log; then
  echo "ÉCHEC : références/citations non définies." >&2
  status=1
else
  echo "OK : aucune référence ni citation non définie."
fi

echo
echo "== 3. Placeholders =="
if grep -RInE "À rédiger|To be written|placeholder|TODO|FIXME" chapters figures main.tex; then
  echo "ÉCHEC : placeholder restant." >&2
  status=1
else
  echo "OK : aucun placeholder."
fi

echo
echo "== 4. Secrets et valeurs sensibles =="
if grep -RInE "AUTH_DISABLED[[:space:]]*=[[:space:]]*(true|false)|REDIS_PASSWORD[[:space:]]*=|ML_MODEL_HMAC_KEY[[:space:]]*=|SECRET_KEY[[:space:]]*=|API_KEY[[:space:]]*=|BEGIN (RSA |EC )?PRIVATE KEY|\.insforge/project\.json" chapters figures main.tex; then
  echo "ÉCHEC : valeur ou configuration sensible détectée." >&2
  status=1
else
  echo "OK : aucune valeur sensible détectée."
fi

echo
echo "== 5. Adresses IP non documentées =="
# Seules les plages RFC 5737 sont autorisées : 192.0.2.x, 198.51.100.x, 203.0.113.x.
if grep -RInEo "([0-9]{1,3}\.){3}[0-9]{1,3}" chapters figures main.tex \
   | grep -vE "192\.0\.2\.|198\.51\.100\.|203\.0\.113\." \
   | grep -vE "0\.0\.0\.0|127\.0\.0\.1|::1|255\.255\.255\.0"; then
  echo "ATTENTION : adresses IP hors RFC 5737 détectées (à examiner manuellement)." >&2
else
  echo "OK : seules des adresses de documentation ou loopback apparaissent."
fi

echo
echo "== 6. Taille du PDF =="
if command -v mutool >/dev/null 2>&1; then
  mutool info rapport.pdf | grep '^Pages:'
else
  echo "mutool absent ; taille non vérifiée."
fi

exit "$status"
