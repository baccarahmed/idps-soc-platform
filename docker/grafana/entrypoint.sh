#!/bin/sh
# Substitue les variables d'environnement dans la configuration de provisioning
# Grafana (Grafana ne les interpole pas nativement dans secureJsonData).
set -e
SRC=/etc/grafana/provisioning
DST=/tmp/grafana-provisioning
rm -rf "$DST"
cp -r "$SRC" "$DST"
sed -i 's/\${POSTGRES_DB}/'"${POSTGRES_DB:-soc}"'/g; s/\${GRAFANA_DB_PASSWORD}/'"${GRAFANA_DB_PASSWORD}"'/g' "$DST/datasources/postgres.yml"
export GF_PATHS_PROVISIONING="$DST"
exec /run.sh