# syntax=docker/dockerfile:1
#
# Image unique du projet IDPS/SOC, declenchee par target.
#   --target agent  : capteur IDPS (Scapy + scikit-learn), mode headless
#   --target soc    : plateforme centrale (FastAPI + asyncpg), sans Scapy
#
# Pourquoi python:3.12 et non 3.13 :
#   requirements-agent.txt exige numpy>=2, et numpy 1.x n'a pas de wheels
#   cp313. Le pin historique "numpy<2.0.0" etait donc inatteignable sur 3.13.

FROM python:3.12-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# libpcap-dev : requis par Scapy pour le mode live (sniff/send).
# iptables    : requis par PreventionSystem pour le blocage pare-feu (BF06).
# tshark      : reserve aux forensics ponctuels sur pcap (phase 5), pas au pipeline.
# openssl     : requis par block_server.py pour generer le certificat TLS
#               auto-signe (P0-5) dans le conteneur agent.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libpcap-dev \
        iptables \
        tshark \
        ca-certificates \
        openssl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Utilisateur non-root pour l'exécution des services (defense en profondeur).
# UID 10000 hors plages systeme et hors ID classiques d'applications.
RUN groupadd -r socapp && useradd -r -g socapp -u 10000 -s /sbin/nologin socapp

COPY requirements-agent.lock.txt requirements-soc.lock.txt ./

# --------------------------------------------------------------------------
FROM base AS agent
RUN pip install -r requirements-agent.lock.txt
COPY agent/ ./agent/
COPY scripts/ ./scripts/
COPY data/ ./data/
ENV PYTHONPATH=/app
# L'agent IDPS requiert des privilèges reseau (Scapy sockets raw, iptables/netsh)
# et tourne donc en root ; l'isolation se fait par reseau Docker separe et
# capabilities limitees (cap_add dans docker-compose.yml).
USER root
CMD ["python", "scripts/ingest_replay.py", "--help"]

# --------------------------------------------------------------------------
FROM base AS soc
RUN pip install -r requirements-soc.lock.txt
# Le repertoire soc/ (ancienne ebauche SIEM) a ete supprime ; seule soc_platform/ est utilisee.
COPY soc_platform/ ./soc_platform/
# Le repertoire agent/ (ml_ensemble.py, ml_model.py, database.py...) est requis
# par l'endpoint POST /ml/train qui importe MLEnsemble / MLModel depuis le SOC.
COPY agent/ ./agent/
# Sauvegarde des règles par défaut pour restauration au démarrage (tmpfs read_only).
RUN cp -r /app/soc_platform/config/rules /app/soc_platform/config/rules.dist
# Rendre les règles ecritures par l'utilisateur non-root socapp.
RUN chown -R socapp:socapp /app/soc_platform/config/rules /app/soc_platform/config/rules.dist && \
    find /app/soc_platform/config/rules /app/soc_platform/config/rules.dist -type d -exec chmod 755 {} + && \
    find /app/soc_platform/config/rules /app/soc_platform/config/rules.dist -type f -exec chmod 664 {} +
# Dependances ML requises par agent/ml_ensemble.py et agent/ml_model.py
# (scikit-learn, pandas, joblib via scikit-learn).
RUN pip install --no-cache-dir scikit-learn pandas
# L'entrainement ML ecrit ml_ensemble.pkl / ml_model.pkl dans le repertoire
# de travail : donner les droits ecriture a l'utilisateur socapp.
RUN chown -R socapp:socapp /app/agent /app/ml_ensemble.pkl /app/ml_model.pkl /app/ml_ensemble_features.json 2>/dev/null || true
# alembic.ini est requis par run_api (migration au demarrage).
COPY alembic.ini ./alembic.ini
EXPOSE 8001
ENV PYTHONPATH=/app
# Donner les droits ecriture sur le repertoire de travail pour la persistance
# des modeles ML entraines (.pkl).
RUN chown -R socapp:socapp /app
USER socapp
CMD ["python", "-m", "soc_platform.scripts.run_api"]
