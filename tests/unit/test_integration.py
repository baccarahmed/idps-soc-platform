"""Tests d'integration : assemblage complet hors Redis/Timescale.

Ces tests verificent que `build_app()` (entree Docker) assemble correctement
le pipeline avec des dependances injectees, que le contrat IncidentSink
(int -> int) est respecte, et que les endpoints de lecture sont correctement
proteges par la cle API. Ils ne nécessitent ni base de donnees, ni socket,
ni fichier de configuration disque au-dela des YAML embarques.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi.testclient import TestClient

from soc_platform.api.server import create_app
from soc_platform.collector.queue import InMemoryQueue
from soc_platform.config.loader import load_playbooks
from soc_platform.config.settings import Settings
from soc_platform.correlation.engine import FiredAlert
from soc_platform.correlation.pipeline import Pipeline
from soc_platform.db.models import AttackPhase, IncidentStatus
from soc_platform.db.store import make_fingerprint
from soc_platform.soar.actions import BlockManager, build_block_row
from soc_platform.soar.agent_client import resolve_agent_clients
from soc_platform.soar.runner import SoarRunner

RULES_DIR = Path(__file__).resolve().parent.parent.parent / "soc_platform" / "config" / "rules"
PLAYBOOKS_DIR = (
    Path(__file__).resolve().parent.parent.parent / "soc_platform" / "config" / "playbooks"
)


class _FakeEngine:
    """Moteur de correlation factice qui tire une alerte connue."""

    def __init__(self) -> None:
        self.calls: int = 0

    async def process(self, event: dict):
        self.calls += 1
        # Simule une alerte ssh_bruteforce sur la source de l'evenement.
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
                first_seen=event.get("timestamp"),
                last_seen=event.get("timestamp"),
                message="alerte de test",
                mitre=["T1110"],
                phase=AttackPhase.UNKNOWN,
                playbook_id="block_ssh_bruteforce",
                agent_id=event.get("agent_id"),
            )
        ]


class _FakeStore:
    """Store factice enregistre les appels sans base de donnees."""

    def __init__(self) -> None:
        self.events: list[dict] = []
        self.blocked: list[dict] = []
        self.actions: list[dict] = []

    async def insert_many(self, events: list[dict]) -> int:
        self.events.extend(events)
        return len(events)

    async def insert_blocked(self, row: dict) -> int:
        self.blocked.append(row)
        return 1

    async def insert_action(self, row: dict) -> int:
        self.actions.append(row)
        return 1


class _FakeReadStore:
    """Store factice pour les endpoints de lecture : retourne des jeux connus
    et enregistre les filtres transmis par l'API."""

    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.alerts = [
            {
                "alert_id": 1,
                "source_ip": "1.2.3.4",
                "dest_ip": "10.0.0.10",
                "rule_id": "ssh_bruteforce",
                "severity": "High",
                "attack_type": "ssh_bruteforce",
                "ts": "2032-01-01T00:00:00Z",
                "decision": "monitor",
                "blocked": False,
            },
            {
                "alert_id": 2,
                "source_ip": "5.6.7.8",
                "dest_ip": "10.0.0.10",
                "rule_id": "ssh_bruteforce",
                "severity": "Medium",
                "attack_type": "ssh_bruteforce",
                "ts": "2032-01-01T00:01:00Z",
                "decision": "monitor",
                "blocked": False,
            },
        ]

    async def get_stats_overview(self, agent_id: str | None = None) -> dict:
        return {
            "total_events": 42,
            "total_incidents": 3,
            "total_alerts": 7,
            "total_blocked": 1,
            "critical_incidents": 1,
            "high_incidents": 2,
        }

    async def get_stats_by_segment(self, agent_id: str | None = None) -> list[dict]:
        rows = [
            {
                "agent_id": "agent-live-1",
                "segment": "agent-live-1",
                "event_count": 120,
                "last_seen": "2032-01-01T00:00:00+00:00",
            },
            {
                "agent_id": "agent-1",
                "segment": "agent-1",
                "event_count": 30,
                "last_seen": "2032-01-01T00:01:00+00:00",
            },
        ]
        if agent_id:
            rows = [r for r in rows if r["agent_id"] == agent_id]
        return rows

    async def get_alerts(
        self,
        limit: int = 50,
        offset: int = 0,
        source_ip: str | None = None,
        rule_id: str | None = None,
        agent_id: str | None = None,
    ) -> list[dict]:
        self.calls.append(
            {
                "limit": limit,
                "offset": offset,
                "source_ip": source_ip,
                "rule_id": rule_id,
                "agent_id": agent_id,
            }
        )
        result = self.alerts
        if source_ip:
            result = [a for a in result if a["source_ip"] == source_ip]
        if agent_id:
            result = [a for a in result if a["agent_id"] == agent_id]
        return result[offset : offset + limit]

    async def get_events(self, **kwargs) -> list[dict]:
        return []

    async def get_incidents(self, **kwargs) -> list[dict]:
        return []

    async def get_blocked_ips(self, **kwargs) -> list[dict]:
        return []

    async def get_asset_by_ip(self, ip: str):
        return None

    async def get_threat_vectors(self, hours: int = 24, agent_id: str | None = None) -> list[dict]:
        self.calls.append({"hours": hours, "agent_id": agent_id, "endpoint": "vectors"})
        return [
            {
                "attack_type": "ssh_bruteforce",
                "alert_count": 7,
                "previous_count": 2,
                "false_positives": 0,
                "max_severity_rank": 3,
                "source_count": 2,
                "techniques": ["T1110"],
            }
        ]

    async def get_threat_signals(self, hours: int = 24, agent_id: str | None = None) -> dict:
        self.calls.append({"hours": hours, "agent_id": agent_id})
        return {
            "severity": 0.5,
            "threat_intelligence": 0.5,
            "ml": 0.5,
            "critical_assets": 0.2,
            "lateral_movement": 0.1,
            "mitre_breadth": 0.15,
            "alert_count": 12,
            "event_count": 100,
            "enrichment_count": 20,
            "previous": {
                "severity": 0.4,
                "threat_intelligence": 0.5,
                "ml": 0.5,
                "critical_assets": 0.2,
                "lateral_movement": 0.1,
                "mitre_breadth": 0.15,
                "alert_count": 8,
                "event_count": 90,
                "enrichment_count": 15,
            },
        }


class _FakeIncidents:
    """IncidentService factice retourne un id numerique (contrat IncidentSink)."""

    def __init__(self) -> None:
        self.opened: list = []
        self.transitions: list[tuple[int, IncidentStatus, str, str]] = []
        self._next = 1

    async def open_incident(self, alert) -> int:
        self.opened.append(alert)
        incident_id = self._next
        self._next += 1
        return incident_id

    async def transition(
        self,
        incident_id: int,
        to_status: IncidentStatus,
        actor_type: str = "system",
        actor_id: str = "playbook",
        comment: str | None = None,
    ) -> None:
        self.transitions.append((incident_id, to_status, actor_type, actor_id))


def _build_app_with_store(store):
    settings = Settings(
        _env_file=None,
        db_password="a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
        soc_api_key="b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3",
        agent_1_key="c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4",
        agent_2_key="d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5",
        agent_3_key="e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
        agent_block_key="f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7",
    )
    queue = InMemoryQueue()
    return create_app(
        settings=settings,
        queue=queue,
        pipeline=None,
        syslog_enabled=False,
        store=store,
    )


def test_build_app_creates_fastapi_app():
    """create_app retourne une application FastAPI avec les routes d'ingestion."""
    settings = Settings(
        _env_file=None,
        db_password="a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
        soc_api_key="b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3",
        agent_1_key="c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4",
        agent_2_key="d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5",
        agent_3_key="e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
        agent_block_key="f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7",
    )
    queue = InMemoryQueue()
    app = create_app(settings=settings, queue=queue, pipeline=None, syslog_enabled=False)
    assert app is not None
    assert app.title == "SOC API"
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_read_endpoints_require_api_key():
    """Les GET de lecture renvoient 401 sans cle et 200 avec la cle valide."""
    store = _FakeReadStore()
    app = _build_app_with_store(store)
    with TestClient(app) as client:
        assert client.get("/alerts").status_code == 401
        assert client.get("/stats/overview").status_code == 401
        assert client.get("/threat/indicator").status_code == 401
        assert client.get("/threat/vectors").status_code == 401
        assert client.get("/threat/catalog").status_code == 401
        response = client.get(
            "/alerts",
            headers={
                "X-API-Key": "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"
            },
        )
    assert response.status_code == 200


def test_threat_indicator_requires_api_key_and_forwards_agent_id():
    """GET /threat/indicator est protege et transmet le filtre capteur au store."""
    store = _FakeReadStore()
    app = _build_app_with_store(store)
    key = "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"
    with TestClient(app) as client:
        assert client.get("/threat/indicator").status_code == 401
        assert client.get("/threat/vectors").status_code == 401
        response = client.get(
            "/threat/indicator?hours=72&agent_id=agent-1",
            headers={"X-API-Key": key},
        )
    assert response.status_code == 200
    assert {"hours": 72, "agent_id": "agent-1"} in store.calls
    assert response.json()["formula_version"] == "v1"


def test_stats_overview_returns_counters():
    """GET /stats/overview renvoie les compteurs exposes par le store."""
    store = _FakeReadStore()
    app = _build_app_with_store(store)
    with TestClient(app) as client:
        response = client.get(
            "/stats/overview",
            headers={
                "X-API-Key": "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"
            },
        )
    assert response.status_code == 200
    data = response.json()
    assert data["total_events"] == 42
    assert data["total_incidents"] == 3
    assert data["total_alerts"] == 7
    assert data["total_blocked"] == 1
    assert data["critical_incidents"] == 1
    assert data["high_incidents"] == 2


def test_stats_sensors_returns_aggregated_agents():
    """GET /stats/sensors renvoie le contrat frontend {id, events, lastSeen, segment}
    sans obliger le navigateur a recuperer des evenements bruts."""
    store = _FakeReadStore()
    app = _build_app_with_store(store)
    with TestClient(app) as client:
        assert client.get("/stats/sensors").status_code == 401
        response = client.get(
            "/stats/sensors",
            headers={
                "X-API-Key": "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"
            },
        )
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 2
    assert data[0] == {
        "id": "agent-live-1",
        "events": 120,
        "lastSeen": "2032-01-01T00:00:00+00:00",
        "segment": "Segment-Live",
    }
    assert data[1]["id"] == "agent-1"
    assert data[1]["segment"] == "Segment-A"


def test_stats_sensors_filter_by_agent_id():
    """GET /stats/sensors?agent_id=X filtre l'agregation sur un seul capteur."""
    store = _FakeReadStore()
    app = _build_app_with_store(store)
    with TestClient(app) as client:
        response = client.get(
            "/stats/sensors?agent_id=agent-1",
            headers={
                "X-API-Key": "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"
            },
        )
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    assert data[0]["id"] == "agent-1"


def test_alerts_filter_by_source_ip():
    """GET /alerts?source_ip=X transmet le filtre et renvoie les alertes correspondantes."""
    store = _FakeReadStore()
    app = _build_app_with_store(store)
    with TestClient(app) as client:
        response = client.get(
            "/alerts?source_ip=1.2.3.4",
            headers={
                "X-API-Key": "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"
            },
        )
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    assert data[0]["source_ip"] == "1.2.3.4"
    assert store.calls[-1]["source_ip"] == "1.2.3.4"


def test_pipeline_incident_soar_contract():
    """Le pipeline transmet un incident id (int) au SOAR, qui execute le playbook."""
    store = _FakeStore()
    incidents = _FakeIncidents()
    engine = _FakeEngine()

    class _FakeAgentClient:
        async def block(self, ip: str, ttl_seconds: int, reason: str) -> dict:
            return {"blocked": True, "ip": ip}

    agent_clients = {"agent-1": _FakeAgentClient()}
    soar = SoarRunner(
        playbooks=load_playbooks(PLAYBOOKS_DIR),
        effectors={
            "block_ip": BlockManager(
                block_store=store, agent_clients=agent_clients, agent_id="agent-1"
            ).block,
            "set_status": lambda alert, incident_id, params: {"applied": True},
            "notify": lambda alert, incident_id, params: {"notified": True},
        },
        audit_sink=store,
    )
    pipeline = Pipeline(
        engine=engine,
        persist=store.insert_many,
        incident_sink=incidents.open_incident,
        soar=soar,
    )

    event = {
        "agent_id": "agent-1",
        "timestamp": "2032-01-01T00:00:00Z",
        "event_type": "ssh_auth_failure",
        "source_ip": "198.51.100.66",
        "dest_ip": "10.0.0.10",
        "dest_port": 22,
        "protocol": "tcp",
        "severity": "High",
    }
    inserted = asyncio.run(pipeline.run([event]))

    assert inserted == 1
    assert engine.calls == 1
    assert len(incidents.opened) == 1
    # Verifier que le blocage a ete journalise (SOAR a execute le playbook)
    assert len(store.blocked) == 1
    assert store.blocked[0]["ip"] == "198.51.100.66"
    assert store.blocked[0]["expires_at"] is not None


def test_make_fingerprint_deterministic():
    """L'empreinte d'un evenement est deterministe (idempotence BNF02)."""
    event = {
        "agent_id": "agent-1",
        "timestamp": "2032-01-01T00:00:00Z",
        "source_ip": "198.51.100.66",
        "dest_ip": "10.0.0.10",
        "source_port": 12345,
        "dest_port": 22,
        "user_name": "admin",
        "rule_id": None,
    }
    fp1 = make_fingerprint(event)
    fp2 = make_fingerprint(dict(event))
    assert fp1 == fp2
    assert len(fp1) == 64  # sha256 hex

    # Une difference de champ change l'empreinte.
    event2 = dict(event, source_ip="10.0.0.1")
    assert make_fingerprint(event2) != fp1


def test_resolve_agent_clients_from_settings():
    """La carte agent_id -> URL est construite depuis les settings."""
    settings = Settings(
        _env_file=None,
        agent_block_urls="agent-1=http://agent-1:9100,agent-2=http://agent-2:9100",
        agent_block_key="f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7",
        db_password="a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
        soc_api_key="b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3",
        agent_1_key="c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4",
        agent_2_key="d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5",
        agent_3_key="e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
    )
    clients = resolve_agent_clients(settings)
    assert set(clients) == {"agent-1", "agent-2"}
    assert clients["agent-1"]._base_url == "http://agent-1:9100"
    assert (
        clients["agent-1"]._api_key
        == "f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7"
    )


def test_build_block_row_expiry():
    """La ligne blocked_ips inclut une expiration obligatoire (BF06)."""
    from datetime import UTC, datetime

    alert = FiredAlert(
        rule_id="ssh_bruteforce",
        rule_name="Brute-force SSH",
        severity="High",
        attack_type="ssh_bruteforce",
        source_ip="198.51.100.66",
        dest_ip=None,
        dest_port=None,
        protocol=None,
        count=1,
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        message="test",
        mitre=[],
        phase=None,
        playbook_id=None,
        agent_id="agent-1",
    )
    row = build_block_row(alert, "agent-1", 3600, "ssh_bruteforce")
    assert row["ip"] == "198.51.100.66"
    assert row["agent_id"] == "agent-1"
    assert row["expires_at"] > row["blocked_at"]
