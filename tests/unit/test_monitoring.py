"""Tests du monitoring SOC (Phase 3 P3) : métriques métier, tracing distribué,
auto-surveillance de la santé du SIEM.

Verifient :
  * le registre de métriques (compteurs/jauges, rendu Prometheus) ;
  * le tracing distribué (génération, propagation, restauration du trace_id) ;
  * le health monitor : succès => aucun incident, échecs répétés => incident interne ;
  * le pipeline incrémente les compteurs métier (événements, alertes, incidents).
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

import pytest

from soc_platform.correlation.engine import FiredAlert
from soc_platform.correlation.pipeline import Pipeline
from soc_platform.monitoring import metrics as soc_metrics
from soc_platform.monitoring.health_monitor import HealthMonitor
from soc_platform.monitoring.metrics import (
    SOC_ALERTS_FIRED_TOTAL,
    SOC_DLQ_MESSAGES_TOTAL,
    SOC_EVENTS_INGESTED_TOTAL,
    SOC_INCIDENTS_CREATED_TOTAL,
    SOC_PERSISTENCE_FAILURES_TOTAL,
)
from soc_platform.monitoring.tracing import (
    TRACE_ID_HEADER,
    generate_trace_id,
    get_trace_id,
    reset_trace_id,
    set_trace_id,
)

import httpx


# ------------------------------------------------------------------ registre


def test_registry_inc_and_gauge() -> None:
    """Incrémenter un compteur et définir une jauge, puis les lire."""
    registry = soc_metrics.MetricsRegistry()
    registry.inc("test_counter", {"label": "a"}, 3)
    registry.inc("test_counter", {"label": "a"}, 2)
    registry.inc("test_counter", {"label": "b"}, 1)
    registry.gauge("test_gauge", 42.5, {"label": "a"})

    samples = { (s.name, frozenset(s.labels.items())): s.value for s in registry.snapshot() }
    assert samples[("test_counter", frozenset([("label", "a")]))] == 5.0
    assert samples[("test_counter", frozenset([("label", "b")]))] == 1.0
    assert samples[("test_gauge", frozenset([("label", "a")]))] == 42.5


def test_render_prometheus_format() -> None:
    """Le rendu Prometheus inclut HELP/TYPE et les lignes de valeur."""
    soc_metrics.METRICS._counters.clear()
    soc_metrics.METRICS._gauges.clear()
    soc_metrics.METRICS.inc(SOC_EVENTS_INGESTED_TOTAL, {"agent_id": "agent-1"}, 10)
    soc_metrics.METRICS.gauge(SOC_DLQ_MESSAGES_TOTAL, 0)

    output = soc_metrics.render_prometheus()
    assert "# HELP soc_events_ingested_total" in output
    assert "# TYPE soc_events_ingested_total counter" in output
    assert 'soc_events_ingested_total{agent_id="agent-1"} 10.0' in output


# ------------------------------------------------------------------ tracing


def test_trace_id_generation_and_context() -> None:
    """Un trace_id généré est lisible dans le contexte puis restauré."""
    tid = generate_trace_id()
    assert len(tid) == 32
    assert get_trace_id() is None

    token = set_trace_id(tid)
    assert get_trace_id() == tid
    reset_trace_id(token)
    assert get_trace_id() is None


def test_trace_id_header_constant() -> None:
    """L'en-tête de propagation est bien X-Trace-ID."""
    assert TRACE_ID_HEADER == "X-Trace-ID"


# ------------------------------------------------------------------ health monitor


class _FakeIncidentSink:
    """Capture les incidents créés par le health monitor."""

    def __init__(self) -> None:
        self.alerts: list[FiredAlert] = []

    async def __call__(self, alert: FiredAlert) -> int:
        self.alerts.append(alert)
        return 1


async def _check_ok() -> None:
    return None


async def _check_ko() -> None:
    raise RuntimeError("service down")


def test_health_monitor_no_incident_when_healthy() -> None:
    """Si la vérification réussit, aucun incident n'est créé."""

    async def _go() -> None:
        sink = _FakeIncidentSink()
        monitor = HealthMonitor(
            check_fn=_check_ok,
            interval_seconds=0.01,
            max_failures=3,
            incident_sink=sink,
        )
        await monitor.start()
        await asyncio.sleep(0.06)  # plusieurs vérifications
        await monitor.stop()
        assert sink.alerts == []

    asyncio.run(_go())


def test_health_monitor_creates_incident_after_max_failures() -> None:
    """Après max_failures échecs consécutifs, un incident interne est créé."""

    async def _go() -> None:
        sink = _FakeIncidentSink()
        monitor = HealthMonitor(
            check_fn=_check_ko,
            interval_seconds=0.01,
            max_failures=2,
            incident_sink=sink,
        )
        await monitor.start()
        await asyncio.sleep(0.07)  # assez pour 2 échecs + création incident
        await monitor.stop()
        assert len(sink.alerts) >= 1
        alert = sink.alerts[0]
        assert alert.rule_id == "soc_health_monitor"
        assert alert.severity == "Critical"
        assert alert.attack_type == "soc_unavailable"

    asyncio.run(_go())


# ------------------------------------------------------------------ pipeline compteurs métier


class _FakeEngine:
    """Moteur factice qui tire une alerte connue à chaque événement."""

    def __init__(self) -> None:
        self.calls = 0

    async def process(self, event: dict):
        self.calls += 1
        return [
            FiredAlert(
                rule_id="ssh_bruteforce",
                rule_name="Brute-force SSH",
                severity="High",
                attack_type="ssh_bruteforce",
                source_ip=event.get("source_ip"),
                dest_ip=event.get("dest_ip"),
                dest_port=event.get("dest_port"),
                protocol=event.get("protocol"),
                count=1,
                first_seen=datetime.now(UTC),
                last_seen=datetime.now(UTC),
                message="alerte test",
                mitre=["T1110"],
                phase=__import__("soc_platform.db.models", fromlist=["AttackPhase"]).AttackPhase.UNKNOWN,
                playbook_id=None,
                agent_id=event.get("agent_id"),
            )
        ]


class _FakePersist:
    """Persistance factice qui retourne le nombre d'événements."""

    def __init__(self) -> None:
        self.calls = 0

    async def __call__(self, events: list[dict]) -> int:
        self.calls += 1
        return len(events)


class _FakeIncidentSink2:
    """Incident sink factice."""

    def __init__(self) -> None:
        self.calls = 0

    async def __call__(self, alert: FiredAlert) -> int | None:
        self.calls += 1
        return 42


def test_pipeline_increments_business_metrics() -> None:
    """Le pipeline incrémente événements, alertes et incidents."""

    async def _go() -> None:
        soc_metrics.METRICS._counters.clear()
        soc_metrics.METRICS._gauges.clear()

        engine = _FakeEngine()
        persist = _FakePersist()
        incident_sink = _FakeIncidentSink2()
        pipeline = Pipeline(
            engine=engine,
            persist=persist,
            incident_sink=incident_sink,
        )

        event = {
            "agent_id": "agent-1",
            "timestamp": "2032-01-01T00:00:00Z",
            "event_type": "ssh_auth_failure",
            "source_ip": "198.51.100.66",
            "dest_ip": "10.0.0.10",
            "dest_port": 22,
            "protocol": "tcp",
            "severity": "Low",
        }
        await pipeline.run([event])

        samples = {
            (s.name, frozenset(s.labels.items())): s.value for s in soc_metrics.METRICS.snapshot()
        }
        assert samples.get(
            (SOC_EVENTS_INGESTED_TOTAL, frozenset([("count", "1")]))
        ) == 1.0, samples
        assert samples.get(
            (SOC_ALERTS_FIRED_TOTAL, frozenset([("rule_id", "ssh_bruteforce")]))
        ) == 1.0, samples
        assert samples.get(
            (SOC_INCIDENTS_CREATED_TOTAL, frozenset())
        ) == 1.0, samples
        assert persist.calls == 1
        assert incident_sink.calls == 1

    asyncio.run(_go())
