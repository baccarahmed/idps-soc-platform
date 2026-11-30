"""Ajout du champ status sur blocked_ips pour le workflow d'approbation (P4-1).

Le statut permet le principe four-eyes : un blocage demande par un analyste
reste en statut 'pending' tant qu'un analyste_senior ou admin ne l'a pas
approuve. Les valeurs possibles sont : pending, approved, rejected.

Revision ID: 0004_blocked_ip_status
Revises: 0003_timescaledb_retention
Create Date: 2026-11-09
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0004_blocked_ip_status"
down_revision = "0003_timescaledb_retention"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Ajoute la colonne status avec valeur par defaut 'pending' et un index."""
    op.add_column(
        "blocked_ips",
        sa.Column(
            "status",
            sa.Text(),
            nullable=False,
            server_default="pending",
        ),
    )
    op.create_index("ix_blocked_ips_status", "blocked_ips", ["status"])


def downgrade() -> None:
    """Supprime l'index et la colonne status (best effort)."""
    try:
        op.drop_index("ix_blocked_ips_status", table_name="blocked_ips")
    except Exception:  # noqa: BLE001 - index peut ne pas exister
        pass
    try:
        op.drop_column("blocked_ips", "status")
    except Exception:  # noqa: BLE001 - colonne peut ne pas exister
        pass
