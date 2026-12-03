"""Ajout de la colonne ml_score sur la table alerts.

Revision ID: 0005_alerts_ml_score
Revises: 0004_blocked_ip_status
Create Date: 2026-11-12
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005_alerts_ml_score"
down_revision = "0004_blocked_ip_status"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("ml_score", sa.Float(), nullable=True))


def downgrade() -> None:
    op.drop_column("alerts", "ml_score")
