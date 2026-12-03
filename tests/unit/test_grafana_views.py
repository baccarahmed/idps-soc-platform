"""Tests des vues Grafana en lecture seule (P0-6 / TP 1.7)."""

from __future__ import annotations

from pathlib import Path

MIGRATION = (
    Path(__file__).resolve().parents[2]
    / "soc_platform"
    / "db"
    / "migrations"
    / "versions"
    / "0009_grafana_views.py"
)


def test_migration_exists() -> None:
    assert MIGRATION.is_file()


def test_migration_defines_readonly_views() -> None:
    text = MIGRATION.read_text(encoding="utf-8")
    for view in (
        "v_events_5m",
        "v_alerts_severity",
        "v_top_src_ips",
        "v_hybrid_chains",
        "v_agent_health",
    ):
        assert view in text, f"vue manquante : {view}"
    assert "CREATE OR REPLACE VIEW" in text
    # Aucune ecriture sur les tables : pas d'INSERT/UPDATE/DELETE.
    upper = text.upper()
    assert "INSERT INTO" not in upper
    assert "UPDATE " not in upper
    assert "DELETE FROM" not in upper


def test_create_grafana_ro_script_exists() -> None:
    script = Path(__file__).resolve().parents[2] / "scripts" / "create_grafana_ro.sh"
    assert script.is_file()
    text = script.read_text(encoding="utf-8")
    assert "grafana_ro" in text
    assert "GRANT SELECT" in text
    assert "REVOKE" in text
