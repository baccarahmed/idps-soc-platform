"""Tests de l'ingestion REST (V2, BF01/BNF02/BNF03) via TestClient.

L'application est montee avec une file en memoire et sans store : aucun Redis,
aucun TimescaleDB, aucun socket syslog n'est necessaire (isolement complet).
"""

import pytest
from fastapi.testclient import TestClient

from soc_platform.api.server import create_app
from soc_platform.collector.queue import InMemoryQueue
from soc_platform.config.settings import Settings


@pytest.fixture()
def client() -> tuple[TestClient, InMemoryQueue]:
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
    app = create_app(settings=settings, queue=queue, syslog_enabled=False)
    with TestClient(app) as test_client:
        yield test_client, queue


def _event() -> dict:
    return {
        "agent_id": "generator-1",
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


def test_batch_requires_api_key(client):
    test_client, _queue = client
    response = test_client.post("/events/batch", json=[_event()])
    assert response.status_code == 401


def test_batch_accepts_master_key(client):
    test_client, queue = client
    response = test_client.post(
        "/events/batch",
        json=[_event(), _event()],
        headers={"X-API-Key": "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"},
    )
    assert response.status_code == 202
    body = response.json()
    assert body["accepted"] == 2
    assert len(queue.snapshot()) == 2


def test_batch_accepts_agent_key(client):
    test_client, queue = client
    response = test_client.post(
        "/events/batch",
        json=[_event()],
        headers={"X-API-Key": "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5"},
    )
    assert response.status_code == 202
    assert len(queue.snapshot()) == 1


def test_single_event_endpoint(client):
    test_client, queue = client
    response = test_client.post(
        "/events",
        json=_event(),
        headers={"X-API-Key": "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"},
    )
    assert response.status_code == 202
    stored = queue.snapshot()[0]
    assert stored["event_type"] == "ssh_auth_failure"
    assert stored["source_ip"] == "198.51.100.66"


def test_invalid_payload_rejected(client):
    test_client, _queue = client
    response = test_client.post(
        "/events",
        json={"agent_id": "x"},  # timestamp manquant -> 422
        headers={"X-API-Key": "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"},
    )
    assert response.status_code == 422


def test_wrong_key_rejected(client):
    test_client, queue = client
    response = test_client.post(
        "/events/batch",
        json=[_event()],
        headers={"X-API-Key": "nimporte-quoi"},
    )
    assert response.status_code == 401
    assert queue.snapshot() == []


def test_health(client):
    test_client, _queue = client
    response = test_client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def _idps_alert() -> dict:
    return {
        "ts": "2032-01-01T00:00:00Z",
        "attack_type": "ssh_bruteforce",
        "severity": "High",
        "src_ip": "198.51.100.66",
        "dst_ip": "10.0.0.10",
        "dst_port": 22,
        "protocol": "ssh",
        "rule_id": "ssh_bruteforce",
        "message": "brute force detecte",
        "mitre_technique": "T1110",
    }


def test_idps_endpoint_normalizes_and_labels_agent(client):
    test_client, queue = client
    response = test_client.post(
        "/events/idps",
        json=[_idps_alert(), _idps_alert()],
        headers={"X-API-Key": "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5"},
    )
    assert response.status_code == 202
    assert response.json()["accepted"] == 2
    stored = queue.snapshot()
    assert stored[0]["agent_id"] == "agent-2"
    assert stored[0]["event_type"] == "ssh_bruteforce"
    assert stored[0]["source_ip"] == "198.51.100.66"


def test_idps_endpoint_accepts_single_object(client):
    test_client, queue = client
    response = test_client.post(
        "/events/idps",
        json=_idps_alert(),
        headers={"X-API-Key": "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"},
    )
    assert response.status_code == 202
    assert len(queue.snapshot()) == 1


def test_idps_endpoint_counts_rejected_items(client):
    test_client, queue = client
    response = test_client.post(
        "/events/idps",
        json=[_idps_alert(), {"sans": "attack_type"}],
        headers={"X-API-Key": "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"},
    )
    assert response.status_code == 202
    body = response.json()
    assert body["accepted"] == 1 and body["rejected"] == 1
    assert len(queue.snapshot()) == 1


def test_idps_endpoint_rejects_bad_key(client):
    test_client, queue = client
    response = test_client.post("/events/idps", json=_idps_alert())
    assert response.status_code == 401
    assert queue.snapshot() == []


def test_idps_endpoint_rejects_non_object(client):
    test_client, _queue = client
    response = test_client.post(
        "/events/idps",
        json="pas un objet",
        headers={"X-API-Key": "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"},
    )
    assert response.status_code == 400
