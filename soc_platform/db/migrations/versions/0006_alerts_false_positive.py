"""Ajout de la colonne false_positive sur la table alerts.

Revision ID: 0006_alerts_false_positive
Revises: 0005_alerts_ml_score
Create Date: 2026-11-18
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0006_alerts_false_positive"
down_revision = "0005_alerts_ml_score"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "alerts", sa.Column("false_positive", sa.Boolean(), nullable=True, server_default="false")
    )


def downgrade() -> None:
    op.drop_column("alerts", "false_positive")
