"""Politique de retention et de compression TimescaleDB sur l'hypertable ``events`` (Phase 2 P2).

Cette migration n'a pas pour objet de modifier le schema SQLAlchemy (les tables
sont definies par les modeles), mais de configurer la gestion du cycle de vie
des donnees de series temporelles directement au niveau de TimescaleDB.

Politiques ajoutees :
  * compression des chunks de plus de 1 jour  (add_compression_policy)
  * retention (purge) des donnees de plus de 90 jours (add_retention_policy)

Ces politiques s'appliquent a l'hypertable ``events`` creee par la revision
0001_initial. Elles requièrent l'extension timescaledb (chargee dans
l'image Docker timescale/timescaledb).

Revision ID: 0003_timescaledb_retention
Revises: 0002_indexes
Create Date: 2026-11-04
"""

from __future__ import annotations

from alembic import op

revision = "0003_timescaledb_retention"
down_revision = "0002_indexes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Ajoute la politique de retention sur ``events``."""
    # La compression TimescaleDB necessite que toutes les colonnes de cle
    # etrangere fassent partie de la cle primaire de l'hypertable. Comme
    # agent_id (cle etrangere vers agents) n'est pas dans la cle primaire
    # de events (event_id, timestamp), on ne peut pas activer la compression
    # sans casser la contrainte de cle etrangere. On se limite donc a la
    # politique de retention uniquement.
    op.execute(
        "SELECT add_retention_policy('events', INTERVAL '90 days')"
    )


def downgrade() -> None:
    """Supprime les politiques de compression et de retention (best effort)."""
    try:
        op.execute("SELECT remove_retention_policy('events')")
    except Exception:  # noqa: BLE001 - politique peut ne pas exister
        pass
    try:
        op.execute("SELECT remove_compression_policy('events')")
    except Exception:  # noqa: BLE001 - politique peut ne pas exister
        pass
