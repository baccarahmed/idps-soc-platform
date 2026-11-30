#!/usr/bin/env bash
# =============================================================================
# Restauration des sauvegardes TimescaleDB et Redis (Phase 3 P2)
#
# Usage :
#   ./scripts/backup_restore.sh <DB_BACKUP_FILE.sql.gz> [REDIS_BACKUP_FILE.rdb]
#
# Ce script restaure :
#   1. La base TimescaleDB/PostgreSQL depuis un dump .sql.gz
#   2. Redis depuis un dump .rdb (copie dans le repertoire de données Redis)
#
# Variables d'environnement :
#   POSTGRES_HOST, POSTGRES_PORT, POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_DB
#   REDIS_HOST, REDIS_PORT
#   REDIS_DATA_DIR (repertoire de données Redis, defaut: /var/lib/redis)
# =============================================================================
set -euo pipefail

if [ $# -lt 1 ]; then
    echo "Usage: $0 <DB_BACKUP_FILE.sql.gz> [REDIS_BACKUP_FILE.rdb]"
    exit 1
fi

DB_BACKUP_FILE="$1"
REDIS_BACKUP_FILE="${2:-}"

if [ ! -f "$DB_BACKUP_FILE" ]; then
    echo "ERREUR : fichier de sauvegarde introuvable : $DB_BACKUP_FILE" >&2
    exit 1
fi

PG_HOST="${POSTGRES_HOST:-127.0.0.1}"
PG_PORT="${POSTGRES_PORT:-5432}"
PG_USER="${POSTGRES_USER:-soc}"
PG_DB="${POSTGRES_DB:-soc}"
PG_PASSWORD="${POSTGRES_PASSWORD:-}"

REDIS_HOST="${REDIS_HOST:-127.0.0.1}"
REDIS_PORT="${REDIS_PORT:-6379}"

echo "=== Démarrage de la restauration $(date -Iseconds) ==="

# ---------------------------------------------------------------------------
# 1. Restauration TimescaleDB / PostgreSQL
# ---------------------------------------------------------------------------
if command -v psql >/dev/null 2>&1; then
    export PGPASSWORD="${PG_PASSWORD}"

    echo "[1/2] Restauration PostgreSQL depuis ${DB_BACKUP_FILE} ..."
    if gunzip -c "$DB_BACKUP_FILE" \
        | psql -h "${PG_HOST}" -p "${PG_PORT}" -U "${PG_USER}" -d "${PG_DB}" \
            --set=ON_ERROR_STOP=1 2>/tmp/pg_restore.err; then
        echo "      OK : base ${PG_DB} restaurée."
    else
        echo "      ERREUR : psql a échoué"
        cat /tmp/pg_restore.err >&2 || true
        exit 1
    fi
    unset PGPASSWORD
else
    echo "[1/2] psql introuvable : saut de la restauration PostgreSQL."
fi

# ---------------------------------------------------------------------------
# 2. Restauration Redis
# ---------------------------------------------------------------------------
if [ -n "$REDIS_BACKUP_FILE" ] && [ -f "$REDIS_BACKUP_FILE" ]; then
    if command -v redis-cli >/dev/null 2>&1; then
        echo "[2/2] Restauration Redis depuis ${REDIS_BACKUP_FILE} ..."

        # Méthode 1 : copier le fichier RDB dans le repertoire de données Redis
        # et redémarrer Redis (nécessite l'accès au filesystem du serveur).
        REDIS_DATA_DIR="${REDIS_DATA_DIR:-/var/lib/redis}"

        if [ -w "$REDIS_DATA_DIR" ] 2>/dev/null; then
            cp "$REDIS_BACKUP_FILE" "${REDIS_DATA_DIR}/dump.rdb"
            echo "      OK : dump.rdb copié dans ${REDIS_DATA_DIR}"
            echo "      NOTE : Redémarrez Redis pour prendre en compte la restauration."
        else
            # Méthode 2 : utiliser redis-cli --pipe pour réinjecter les clés
            # (nécessite un format RESP, pas directement un .rdb)
            echo "      AVERTISSEMENT : repertoire Redis non accessible en écriture."
            echo "      Restaurez manuellement le fichier RDB dans le repertoire de donnees Redis."
        fi
    else
        echo "[2/2] redis-cli introuvable : saut de la restauration Redis."
    fi
else
    echo "[2/2] Aucun fichier Redis specifie : saut."
fi

echo "=== Restauration terminée $(date -Iseconds) ==="
