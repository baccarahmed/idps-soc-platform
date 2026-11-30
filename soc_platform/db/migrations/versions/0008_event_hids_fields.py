"""Ajout des champs HTTP (NIDS) et hote (HIDS) sur la table events.

Revision ID: 0008_event_hids_fields
Revises: 0007_alerts_mitre_techniques
Create Date: 2026-12-01

Migration strictement additive : six colonnes nullables, aucune reecriture de
l'hypertable ``events``. Les evenements existants restent valides (NULL).
Ces colonnes portent les detections equivalentes Suricata (User-Agent Nikto /
sqlmap, URI SQLi) et Wazuh (FIM, auth.log, webshell, comptes) afin que la
correlation hybride NIDS+HIDS dispose d'un schema commun.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0008_event_hids_fields"
down_revision = "0007_alerts_mitre_techniques"
branch_labels = None
depends_on = None

_COLUMNS = (
    "http_method",
    "http_uri",
    "http_user_agent",
    "file_path",
    "auth_result",
    "process_name",
)


def upgrade() -> None:
    for column in _COLUMNS:
        op.add_column("events", sa.Column(column, sa.Text(), nullable=True))


def downgrade() -> None:
    for column in reversed(_COLUMNS):
        op.drop_column("events", column)
