"""Vues en lecture seule pour Grafana (P0-6 / TP 1.7).

Revision ID: 0009_grafana_views
Revises: 0008_event_hids_fields
Create Date: 2026-12-01

Cree les vues ``v_events_5m``, ``v_alerts_severity``, ``v_top_src_ips``,
``v_hybrid_chains`` et ``v_agent_health`` consommees par Grafana via le role
``grafana_ro`` (SELECT uniquement, cree par scripts/create_grafana_ro.sh).
Aucune table n'est modifiee : migration strictement additive.
"""

from __future__ import annotations

from alembic import op

revision = "0009_grafana_views"
down_revision = "0008_event_hids_fields"
branch_labels = None
depends_on = None

_VIEWS = (
    """CREATE OR REPLACE VIEW v_events_5m AS
       SELECT time_bucket('5 minutes', timestamp) AS bucket,
              event_type, severity, count(*) AS cnt
       FROM events
       GROUP BY bucket, event_type, severity""",
    """CREATE OR REPLACE VIEW v_alerts_severity AS
       SELECT severity, count(*) AS cnt, max(timestamp) AS last_seen
       FROM events
       WHERE severity IS NOT NULL
       GROUP BY severity""",
    """CREATE OR REPLACE VIEW v_top_src_ips AS
       SELECT source_ip, count(*) AS cnt
       FROM events
       WHERE source_ip IS NOT NULL
       GROUP BY source_ip
       ORDER BY cnt DESC
       LIMIT 20""",
    """CREATE OR REPLACE VIEW v_hybrid_chains AS
       SELECT source_ip, event_type, count(*) AS cnt,
              min(timestamp) AS first_seen, max(timestamp) AS last_seen
       FROM events
       GROUP BY source_ip, event_type""",
    """CREATE OR REPLACE VIEW v_agent_health AS
       SELECT agent_id, count(*) AS events, max(timestamp) AS last_seen
       FROM events
       GROUP BY agent_id""",
)


def upgrade() -> None:
    for stmt in _VIEWS:
        op.execute(stmt)


def downgrade() -> None:
    for name in (
        "v_agent_health",
        "v_hybrid_chains",
        "v_top_src_ips",
        "v_alerts_severity",
        "v_events_5m",
    ):
        op.execute(f"DROP VIEW IF EXISTS {name}")
