#!/usr/bin/env bash
# =============================================================================
# Sauvegarde régulière des volumes TimescaleDB et Redis (Phase 3 P2)
#
# Usage :
#   ./scripts/backup_db.sh [BACKUP_DIR]
#
# Par défaut, les sauvegardes sont écrites dans /backups (volume dédié hors
# conteneur) ou ./backups si le repertoire n'existe pas.
#
# Ce script effectue :
#   1. pg_dump de la base TimescaleDB/PostgreSQL (base soc), compression gzip
#      puis chiffrement AES-256-CBC (PBKDF2, sel) avec BACKUP_ENCRYPTION_KEY.
#      Sortie : soc_<timestamp>.sql.gz.enc
#   2. redis-cli SAVE puis copie du dump.rdb
#   3. Rotation : conserve les BACKUP_RETENTION_DAYS derniers jours (defaut 30).
#
# Variables d'environnement :
#   POSTGRES_HOST, POSTGRES_PORT, POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_DB
#   REDIS_HOST, REDIS_PORT
#   BACKUP_DIR (surcharge du repertoire par défaut)
#   BACKUP_ENCRYPTION_KEY (OBLIGATOIRE) : cle de chiffrement des dumps PG
#   BACKUP_RETENTION_DAYS (defaut: 30)
# =============================================================================
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/backups}"
if [ ! -d "$BACKUP_DIR" ]; then
    BACKUP_DIR="./backups"
fi
mkdir -p "$BACKUP_DIR"

RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-30}"

# Cle de chiffrement obligatoire (P0-5) : sans elle, les dumps ne sont pas
# chiffres et le script refuse de demarrer.
if [ -z "${BACKUP_ENCRYPTION_KEY:-}" ]; then
    echo "ERREUR : BACKUP_ENCRYPTION_KEY est obligatoire (chiffrement AES-256)." >&2
    exit 1
fi

PG_HOST="${POSTGRES_HOST:-127.0.0.1}"
PG_PORT="${POSTGRES_PORT:-5432}"
PG_USER="${POSTGRES_USER:-soc}"
PG_DB="${POSTGRES_DB:-soc}"
PG_PASSWORD="${POSTGRES_PASSWORD:-}"

REDIS_HOST="${REDIS_HOST:-127.0.0.1}"
REDIS_PORT="${REDIS_PORT:-6379}"

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"

echo "=== Démarrage de la sauvegarde $(date -Iseconds) ==="

# ---------------------------------------------------------------------------
# 1. Sauvegarde TimescaleDB / PostgreSQL (chiffree)
# ---------------------------------------------------------------------------
if command -v pg_dump >/dev/null 2>&1; then
    PG_BACKUP_FILE="${BACKUP_DIR}/soc_${TIMESTAMP}.sql.gz.enc"
    export PGPASSWORD="${PG_PASSWORD}"

    echo "[1/2] Sauvegarde PostgreSQL (TimescaleDB) chiffree vers ${PG_BACKUP_FILE} ..."
    if pg_dump -h "${PG_HOST}" -p "${PG_PORT}" -U "${PG_USER}" -d "${PG_DB}" \
            --no-owner --no-privileges 2>/tmp/pg_dump.err \
        | gzip \
        | openssl enc -aes-256-cbc -pbkdf2 -salt \
            -pass env:BACKUP_ENCRYPTION_KEY \
            -out "${PG_BACKUP_FILE}"; then
        echo "      OK : $(du -h "${PG_BACKUP_FILE}" | cut -f1)"
    else
        echo "      ERREUR : pg_dump / chiffrement a échoué"
        cat /tmp/pg_dump.err >&2 || true
        rm -f "${PG_BACKUP_FILE}"
        exit 1
    fi
    unset PGPASSWORD
else
    echo "[1/2] pg_dump introuvable : saut de la sauvegarde PostgreSQL."
fi

# ---------------------------------------------------------------------------
# 2. Sauvegarde Redis
# ---------------------------------------------------------------------------
if command -v redis-cli >/dev/null 2>&1; then
    REDIS_BACKUP_FILE="${BACKUP_DIR}/redis_${TIMESTAMP}.rdb"

    echo "[2/2] Sauvegarde Redis vers ${REDIS_BACKUP_FILE} ..."
    # BGSAVE pour ne pas bloquer Redis en production
    redis-cli -h "${REDIS_HOST}" -p "${REDIS_PORT}" BGSAVE >/dev/null 2>&1 || true

    # Attendre que le BGSAVE termine (polling)
    for i in $(seq 1 30); do
        if redis-cli -h "${REDIS_HOST}" -p "${REDIS_PORT}" LASTSAVE >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done

    # Copier le dump.rdb depuis Redis (nécessite l'accès au filesystem du serveur Redis)
    # En conteneur, on utilise redis-cli --rdb pour extraire le RDB via le protocole
    if redis-cli -h "${REDIS_HOST}" -p "${REDIS_PORT}" --rdb > "${REDIS_BACKUP_FILE}" 2>/tmp/redis_err; then
        echo "      OK : $(du -h "${REDIS_BACKUP_FILE}" | cut -f1)"
    else
        echo "      ERREUR : redis-cli --rdb a échoué"
        cat /tmp/redis_err >&2 || true
        exit 1
    fi
else
    echo "[2/2] redis-cli introuvable : saut de la sauvegarde Redis."
fi

# ---------------------------------------------------------------------------
# 3. Rotation : supprimer les sauvegardes de plus de RETENTION_DAYS jours
# ---------------------------------------------------------------------------
echo "[3/3] Rotation (retention=${RETENTION_DAYS} jours) ..."
find "${BACKUP_DIR}" -name "soc_*.sql.gz.enc" -mtime +"${RETENTION_DAYS}" -delete 2>/dev/null || true
find "${BACKUP_DIR}" -name "redis_*.rdb" -mtime +"${RETENTION_DAYS}" -delete 2>/dev/null || true

echo "=== Sauvegarde terminée $(date -Iseconds) ==="
echo "Repertoire : ${BACKUP_DIR}"
ls -lh "${BACKUP_DIR}"/soc_*.sql.gz.enc "${BACKUP_DIR}"/redis_*.rdb 2>/dev/null || true