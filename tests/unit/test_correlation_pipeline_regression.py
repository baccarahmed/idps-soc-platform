"""Non-régression corrélation : migration MITRE 0007 et phase APT inchangées.

La migration ajoute une colonne JSONB sans modifier ``mitre_technique`` ni la
table ``TECHNIQUE_PHASE``. Ce test fige les deux comportements : la règle APT
reste en phase UNKNOWN et le pipeline persiste désormais toutes les techniques.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

from soc_platform.config.loader import load_rules
from soc_platform.correlation.engine import CorrelationEngine, TECHNIQUE_PHASE
from soc_platform.correlation.pipeline import Pipeline
from soc_platform.db.models import AttackPhase

RULES_DIR = Path(__file__).resolve().parents[2] / "soc_platform" / "config" / "rules"
T0 = datetime(2032, 1, 1, 0, 0, tzinfo=UTC)


def _apt_event(event_type: str, offset_seconds: float) -> dict:
    return {
        "agent_id": "generator-1",
        "timestamp": T0 + timedelta(seconds=offset_seconds),
        "event_type": event_type,
        "source_ip": "198.51.100.66",
        "dest_ip": "10.0.0.10",
        "dest_port": 443,
        "protocol": "tcp",
        "rule_id": "apt_data_exfil",
        "severity": "Critical",
    }


def test_apt_phase_and_technique_projection_are_unchanged():
    engine = CorrelationEngine(load_rules(RULES_DIR))
    fired = []
    for event in (
        _apt_event("port_scan", 0),
        _apt_event("syn_flood", 60),
        _apt_event("arp_spoofing", 120),
    ):
        fired += asyncio.run(engine.process(event))
    assert len(fired) == 1
    assert fired[0].phase == AttackPhase.UNKNOWN
    assert fired[0].mitre == ["T1046", "T1499", "T1557"]
    # Les techniques multi-étapes ne sont pas projetées dans TECHNIQUE_PHASE.
    assert set(TECHNIQUE_PHASE) == {"T1110"}
    assert TECHNIQUE_PHASE["T1110"] == AttackPhase.EXPLOITATION


def test_pipeline_persists_full_mitre_list_without_dropping_the_legacy_column():
    engine = CorrelationEngine(load_rules(RULES_DIR))
    persisted: list[dict] = []

    async def persist(events: list[dict]) -> int:
        return len(events)

    async def incident_sink(alert) -> int:
        return 42

    async def alert_persist(row: dict) -> int:
        persisted.append(row)
        return 1

    pipeline = Pipeline(
        engine=engine,
        persist=persist,
        incident_sink=incident_sink,
        alert_persist=alert_persist,
    )
    asyncio.run(
        pipeline.run(
            [
                _apt_event("port_scan", 0),
                _apt_event("syn_flood", 60),
                _apt_event("arp_spoofing", 120),
            ]
        )
    )
    assert len(persisted) == 1
    row = persisted[0]
    assert row["mitre_technique"] == "T1046"  # colonne historique intacte
    assert row["mitre_techniques"] == ["T1046", "T1499", "T1557"]
    assert row["attack_type"] == "apt_data_exfil"
