#!/usr/bin/env bash
# =============================================================================
# Cree le role Postgres en lecture seule pour Grafana (P0-6 / TP 1.7).
#
# Usage :
#   GRAFANA_DB_PASSWORD=... ./scripts/create_grafana_ro.sh
#
# Le role ``grafana_ro`` n'a que SELECT sur les vues v_* (pas d'ecriture,
# pas d'acces aux tables brutes).
# =============================================================================
set -euo pipefail

GRAFANA_DB_PASSWORD="${GRAFANA_DB_PASSWORD:-}"
if [ -z "${GRAFANA_DB_PASSWORD}" ]; then
    echo "ERREUR : GRAFANA_DB_PASSWORD obligatoire." >&2
    exit 1
fi

PG_HOST="${POSTGRES_HOST:-127.0.0.1}"
PG_PORT="${POSTGRES_PORT:-5432}"
PG_USER="${POSTGRES_USER:-soc}"
PG_DB="${POSTGRES_DB:-soc}"
PG_PASSWORD="${POSTGRES_PASSWORD:-}"

export PGPASSWORD="${PG_PASSWORD}"

psql -h "${PG_HOST}" -p "${PG_PORT}" -U "${PG_USER}" -d "${PG_DB}" <<SQL
DO \$\$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'grafana_ro') THEN
        CREATE ROLE grafana_ro LOGIN PASSWORD '${GRAFANA_DB_PASSWORD}';
    ELSE
        ALTER ROLE grafana_ro WITH PASSWORD '${GRAFANA_DB_PASSWORD}';
    END IF;
END
\$\$;

GRANT CONNECT ON DATABASE ${PG_DB} TO grafana_ro;
GRANT USAGE ON SCHEMA public TO grafana_ro;
GRANT SELECT ON events TO grafana_ro;
GRANT SELECT ON v_events_5m, v_alerts_severity, v_top_src_ips, v_hybrid_chains, v_agent_health TO grafana_ro;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public FROM grafana_ro;
SQL

unset PGPASSWORD
echo "Role grafana_ro configure (lecture seule sur les vues v_*)."