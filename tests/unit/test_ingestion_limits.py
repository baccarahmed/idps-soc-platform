"""Tests des limites d'ingestion et de l'identite agent (P0-6).

- MAX_BATCH_SIZE = 1000 : un lot de 1001 evenements est rejete en 413.
- MAX_BODY_BYTES = 10 Mo : un corps trop grand est rejete en 413.
- Une cle de capteur force agent_id = label du capteur (pas de spoofing).
- La cle SOC globale laisse l'emetteur choisir son agent_id.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from soc_platform.api.server import create_app
from soc_platform.collector.ingestion import MAX_BATCH_SIZE, MAX_BODY_BYTES
from soc_platform.collector.queue import InMemoryQueue
from soc_platform.config.settings import Settings

SOC_KEY = "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"
AGENT_KEY = "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5"
SURICATA_KEY = "s" * 64


def _settings() -> Settings:
    return Settings(
        _env_file=None,
        db_password="a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
        soc_api_key=SOC_KEY,
        agent_1_key="c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4",
        agent_2_key=AGENT_KEY,
        agent_3_key="e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
        agent_block_key="f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7",
        agent_suricata_key=SURICATA_KEY,
    )


@pytest.fixture()
def client():
    settings = _settings()
    queue = InMemoryQueue()
    app = create_app(settings=settings, queue=queue, syslog_enabled=False)
    with TestClient(app) as tc:
        yield tc, queue


def _event(agent_id: str = "generator-1") -> dict:
    return {
        "agent_id": agent_id,
        "timestamp": "2032-01-01T00:00:00Z",
        "event_type": "ssh_auth_failure",
        "source_ip": "198.51.100.66",
        "dest_ip": "10.0.0.10",
        "dest_port": 22,
        "protocol": "ssh",
        "user_name": "root",
        "rule_id": "ssh_failed_password",
        "severity": "Low",
        "raw_message": "Failed password for root",
        "mitre_technique": "T1110",
    }


def test_batch_over_limit_rejected(client):
    tc, _queue = client
    payload = [_event() for _ in range(MAX_BATCH_SIZE + 1)]
    response = tc.post("/events/batch", json=payload, headers={"X-API-Key": AGENT_KEY})
    assert response.status_code == 413


def test_batch_at_limit_accepted(client):
    tc, queue = client
    payload = [_event() for _ in range(MAX_BATCH_SIZE)]
    response = tc.post("/events/batch", json=payload, headers={"X-API-Key": AGENT_KEY})
    assert response.status_code == 202
    assert response.json()["accepted"] == MAX_BATCH_SIZE


def test_sensor_cannot_spoof_agent_id(client):
    tc, queue = client
    response = tc.post(
        "/events/batch",
        json=[_event(agent_id="agent-3")],
        headers={"X-API-Key": AGENT_KEY},
    )
    assert response.status_code == 202
    assert response.json()["accepted"] == 1
    stored = queue.snapshot()[0]
    # AGENT_KEY correspond a agent-2 : l'agent_id est force.
    assert stored["agent_id"] == "agent-2"


def test_global_key_can_set_agent_id(client):
    tc, queue = client
    response = tc.post(
        "/events/batch",
        json=[_event(agent_id="mon-agent")],
        headers={"X-API-Key": SOC_KEY},
    )
    assert response.status_code == 202
    assert response.json()["accepted"] == 1
    stored = queue.snapshot()[0]
    assert stored["agent_id"] == "mon-agent"


def test_suricata_key_labels_suricata(client):
    tc, queue = client
    response = tc.post(
        "/events/batch",
        json=[_event(agent_id="spoofed")],
        headers={"X-API-Key": SURICATA_KEY},
    )
    assert response.status_code == 202
    stored = queue.snapshot()[0]
    assert stored["agent_id"] == "suricata-1"


def test_body_too_large_rejected(client):
    tc, _queue = client
    # Content-Length > MAX_BODY_BYTES -> 413, meme si le lot est petit.
    response = tc.post(
        "/events/batch",
        json=[_event()],
        headers={"X-API-Key": AGENT_KEY, "Content-Length": str(MAX_BODY_BYTES + 1)},
    )
    assert response.status_code == 413


def test_constants_values():
    assert MAX_BATCH_SIZE == 1000
    assert MAX_BODY_BYTES == 10 * 1024 * 1024
