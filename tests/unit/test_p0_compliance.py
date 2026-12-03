"""Tests P0 - conformité BF03/BF04 (graphe transitions, seuil incident)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

from soc_platform.config.models import Rule, RuleMatch
from soc_platform.correlation.engine import CorrelationEngine, FiredAlert
from soc_platform.correlation.pipeline import Pipeline, severity_meets_threshold
from soc_platform.db.models import AttackPhase, IncidentStatus
from soc_platform.incident.manager import (
    is_transition_allowed,
)


def _alert(severity: str = "High", rule_id: str = "test_rule") -> FiredAlert:
    now = datetime(2032, 1, 1, tzinfo=UTC)
    return FiredAlert(
        rule_id=rule_id,
        rule_name="Test rule",
        severity=severity,
        attack_type=rule_id,
        source_ip="198.51.100.66",
        dest_ip="10.0.0.10",
        dest_port=22,
        protocol="tcp",
        count=1,
        first_seen=now,
        last_seen=now,
        message="test",
        mitre=["T1110"],
        phase=AttackPhase.EXPLOITATION,
        playbook_id="pb",
        agent_id="agent-1",
    )


class _FakeStore:
    def __init__(self):
        self.events = []
        self.alerts = []

    async def insert_many(self, events):
        self.events.extend(events)
        return len(events)

    async def insert_alert(self, row):
        self.alerts.append(row)
        return 1


class _FakeIncidents:
    def __init__(self):
        self.opened = []

    async def __call__(self, alert):
        self.opened.append(alert)
        return len(self.opened)


class _FakeSoar:
    def __init__(self):
        self.runs = []

    async def run(self, alert, incident_id):
        self.runs.append((alert.rule_id, incident_id))
        return [{"action": "notify", "ok": True}]


def test_severity_meets_threshold():
    assert severity_meets_threshold("High", "High") is True
    assert severity_meets_threshold("Critical", "High") is True
    assert severity_meets_threshold("Medium", "High") is False
    assert severity_meets_threshold("Low", "High") is False
    assert severity_meets_threshold("Info", "High") is False
    assert severity_meets_threshold("Medium", "Medium") is True
    assert severity_meets_threshold("critical", "high") is True


def test_transition_graph_allows_nominal_path_and_false_positive():
    nominal = [
        IncidentStatus.NEW,
        IncidentStatus.TRIAGED,
        IncidentStatus.INVESTIGATING,
        IncidentStatus.CONTAINED,
        IncidentStatus.RESOLVED,
        IncidentStatus.CLOSED,
    ]
    for a, b in zip(nominal, nominal[1:], strict=False):
        assert is_transition_allowed(a, b)
    for status in IncidentStatus:
        if status != IncidentStatus.FALSE_POSITIVE:
            assert is_transition_allowed(status, IncidentStatus.FALSE_POSITIVE)
    assert not is_transition_allowed(IncidentStatus.FALSE_POSITIVE, IncidentStatus.NEW)
    assert not is_transition_allowed(IncidentStatus.NEW, IncidentStatus.CLOSED)
    assert not is_transition_allowed(IncidentStatus.NEW, IncidentStatus.NEW)


def test_pipeline_creates_incident_only_for_high_or_critical():
    store = _FakeStore()
    incidents = _FakeIncidents()
    soar = _FakeSoar()
    # Codes courts connus pour survivre a normalize_event_type dans le pipeline.
    rule_high = Rule(
        id="r_high",
        name="high",
        severity="High",
        type="frequency",
        window_seconds=60,
        threshold=1,
        group_by=["src_ip"],
        match=[RuleMatch(field="event_type", op="eq", value="syn_flood")],
        playbook="pb",
    )
    rule_med = Rule(
        id="r_med",
        name="med",
        severity="Medium",
        type="frequency",
        window_seconds=60,
        threshold=1,
        group_by=["src_ip"],
        match=[RuleMatch(field="event_type", op="eq", value="port_scan")],
        playbook="pb",
    )
    engine = CorrelationEngine([rule_high, rule_med])
    pipeline = Pipeline(
        engine=engine,
        persist=store.insert_many,
        incident_sink=incidents,
        soar=soar,
        alert_persist=store.insert_alert,
        min_incident_severity="High",
    )

    events = [
        {
            "timestamp": "2032-01-01T00:00:00Z",
            "event_type": "syn_flood",
            "source_ip": "1.2.3.4",
            "agent_id": "a1",
        },
        {
            "timestamp": "2032-01-01T00:00:01Z",
            "event_type": "port_scan",
            "source_ip": "1.2.3.5",
            "agent_id": "a1",
        },
    ]
    inserted = asyncio.run(pipeline.run(events))
    assert inserted == 2
    assert len(store.alerts) == 2
    assert len(incidents.opened) == 1
    assert incidents.opened[0].severity == "High"
    assert len(soar.runs) == 1
    assert soar.runs[0][0] == "r_high"


def test_pipeline_threshold_configurable():
    store = _FakeStore()
    incidents = _FakeIncidents()
    rule_med = Rule(
        id="r_med",
        name="med",
        severity="Medium",
        type="frequency",
        window_seconds=60,
        threshold=1,
        group_by=["src_ip"],
        match=[RuleMatch(field="event_type", op="eq", value="port_scan")],
    )
    engine = CorrelationEngine([rule_med])
    pipeline = Pipeline(
        engine=engine,
        persist=store.insert_many,
        incident_sink=incidents,
        alert_persist=store.insert_alert,
        min_incident_severity="Medium",
    )
    asyncio.run(
        pipeline.run(
            [
                {
                    "timestamp": "2032-01-01T00:00:00Z",
                    "event_type": "port_scan",
                    "source_ip": "1.2.3.5",
                    "agent_id": "a1",
                }
            ]
        )
    )
    assert len(incidents.opened) == 1
