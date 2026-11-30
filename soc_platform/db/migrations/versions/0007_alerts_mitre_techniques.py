"""Ajout de la liste complete des techniques MITRE sur les alertes.

Revision ID: 0007_alerts_mitre_techniques
Revises: 0006_alerts_false_positive
Create Date: 2026-11-27

La colonne historique ``mitre_technique TEXT`` est conservée telle quelle :
les agrégats existants (/stats/mitre-coverage, facteur mitre_breadth) et les
clients texte continuent de fonctionner. La nouvelle colonne JSONB conserve
toutes les techniques d'une règle (ex. APT : T1046, T1499, T1557), là où le
pipeline ne persistait auparavant que la première.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0007_alerts_mitre_techniques"
down_revision = "0006_alerts_false_positive"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("mitre_techniques", JSONB(), nullable=True))
    # Backfill depuis l'ancienne colonne (séparateur virgule historique, jamais
    # utilisé en production mais toléré pour les données importées).
    op.execute(
        """
        UPDATE alerts
        SET mitre_techniques = to_jsonb(
            ARRAY(
                SELECT btrim(part)
                FROM unnest(string_to_array(mitre_technique, ',')) AS part
                WHERE btrim(part) <> ''
            )
        )
        WHERE mitre_technique IS NOT NULL
        """
    )


def downgrade() -> None:
    # La colonne TEXT d'origine n'est pas modifiée : aucun retour en arrière
    # destructif pour les lecteurs existants.
    op.drop_column("alerts", "mitre_techniques")
