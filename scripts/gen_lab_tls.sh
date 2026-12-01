#!/usr/bin/env bash
# =============================================================================
# Genere un certificat TLS auto-signe pour le reverse-proxy nginx du labo.
#
# Usage :
#   ./scripts/gen_lab_tls.sh [IP_OU_HOSTNAME]
#
# Sortie : docker/nginx/certs/fullchain.pem + privkey.pem
# Certificat auto-signe, valide 825 jours, usage labo uniquement.
# =============================================================================
set -euo pipefail

HOST="${1:-127.0.0.1}"
CERT_DIR="$(cd "$(dirname "$0")/.." && pwd)/docker/nginx/certs"
mkdir -p "${CERT_DIR}"

if ! command -v openssl >/dev/null 2>&1; then
    echo "ERREUR : openssl introuvable." >&2
    exit 1
fi

openssl req -x509 -nodes -newkey rsa:2048 \
    -keyout "${CERT_DIR}/privkey.pem" \
    -out "${CERT_DIR}/fullchain.pem" \
    -days 825 \
    -subj "/CN=${HOST}" \
    -addext "subjectAltName=IP:${HOST},DNS:localhost"

echo "Certificat genere dans ${CERT_DIR} (CN=${HOST})."