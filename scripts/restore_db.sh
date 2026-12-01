#!/usr/bin/env bash
# =============================================================================
# Restauration d'une sauvegarde TimescaleDB chiffree (P0-5)
#
# Usage :
#   ./scripts/restore_db.sh <fichier.enc> [--dry-run]
#
# Le fichier .enc est dechiffre avec BACKUP_ENCRYPTION_KEY, puis gunzip, puis
# injecte dans PostgreSQL via psql.
#
# Variables d'environnement :
#   BACKUP_ENCRYPTION_KEY (OBLIGATOIRE)
#   POSTGRES_HOST, POSTGRES_PORT, POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_DB
# =============================================================================
set -euo pipefail

if [ $# -lt 1 ]; then
    echo "Usage : $0 <fichier.enc> [--dry-run]" >&2
    exit 2
fi

ENC_FILE="$1"
DRY_RUN="${2:-}"

if [ ! -f "${ENC_FILE}" ]; then
    echo "ERREUR : fichier introuvable : ${ENC_FILE}" >&2
    exit 1
fi

if [ -z "${BACKUP_ENCRYPTION_KEY:-}" ]; then
    echo "ERREUR : BACKUP_ENCRYPTION_KEY est obligatoire." >&2
    exit 1
fi

PG_HOST="${POSTGRES_HOST:-127.0.0.1}"
PG_PORT="${POSTGRES_PORT:-5432}"
PG_USER="${POSTGRES_USER:-soc}"
PG_DB="${POSTGRES_DB:-soc}"
PG_PASSWORD="${POSTGRES_PASSWORD:-}"

if [ "${DRY_RUN}" = "--dry-run" ]; then
    echo "[dry-run] Dechiffrement + gunzip de ${ENC_FILE} (verification d'integrite) ..."
    openssl enc -d -aes-256-cbc -pbkdf2 \
        -pass env:BACKUP_ENCRYPTION_KEY \
        -in "${ENC_FILE}" \
        | gunzip -t
    echo "[dry-run] OK : archive valide et dechiffrable."
    exit 0
fi

if ! command -v psql >/dev/null 2>&1; then
    echo "ERREUR : psql introuvable." >&2
    exit 1
fi

echo "=== Restauration de ${ENC_FILE} ==="
export PGPASSWORD="${PG_PASSWORD}"
openssl enc -d -aes-256-cbc -pbkdf2 \
    -pass env:BACKUP_ENCRYPTION_KEY \
    -in "${ENC_FILE}" \
    | gunzip \
    | psql -h "${PG_HOST}" -p "${PG_PORT}" -U "${PG_USER}" -d "${PG_DB}" \
        --no-owner --no-privileges
unset PGPASSWORD
echo "=== Restauration terminée ==="