"""Index composes pour les requetes de statistiques et de timeline (P1-3).

Ces index accelerent les filtres/tries utilises par le dashboard et les
endpoints de stats sans modifier le schema des tables.

Revision ID: 0002_indexes
Revises: 0001_initial
Create Date: 2026-11-04
"""

from __future__ import annotations

from alembic import op

revision = "0002_indexes"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Cree les index composes sur les colonnes filtrees / triees."""
    op.create_index("ix_events_timestamp_ip", "events", ["timestamp", "source_ip"])
    op.create_index("ix_alerts_ts_rule", "alerts", ["ts", "rule_id"])
    op.create_index("ix_blocked_ips_ip_expires", "blocked_ips", ["ip", "expires_at"])


def downgrade() -> None:
    """Supprime les indexes crees par la revision precedente."""
    op.drop_index("ix_events_timestamp_ip", table_name="events")
    op.drop_index("ix_alerts_ts_rule", table_name="alerts")
    op.drop_index("ix_blocked_ips_ip_expires", table_name="blocked_ips")
