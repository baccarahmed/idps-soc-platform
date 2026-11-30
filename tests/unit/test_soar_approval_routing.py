"""Tests F-03 : le gate d'approbation et le routage effectif vers l'agent."""

from __future__ import annotations

import asyncio
import os
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from fastapi.testclient import TestClient

from soc_platform.api.server import create_app
from soc_platform.collector.queue import InMemoryQueue
from soc_platform.config.settings import Settings
from soc_platform.correlation.engine import FiredAlert
from soc_platform.db.models import AttackPhase
from soc_platform.soar.actions import BlockManager


def _alert() -> FiredAlert:
    now = datetime.now(UTC)
    return FiredAlert(
        rule_id="c2_beaconing",
        rule_name="Balisage C2",
        severity="High",
        attack_type="c2_beaconing",
        source_ip="198.51.100.66",
        dest_ip="10.0.0.9",
        dest_port=443,
        protocol="tcp",
        count=5,
        first_seen=now,
        last_seen=now,
        message="beacon",
        mitre=["T1071"],
        phase=AttackPhase.COMMAND_CONTROL,
        playbook_id="analyze_c2_beaconing",
        agent_id="agent-1",
    )


class _Store:
    def __init__(self) -> None:
        self.rows: dict[int, dict] = {}
        self._id = 0

    async def insert_blocked(self, row: dict) -> int:
        self._id += 1
        self.rows[self._id] = {"blocked_id": self._id, "status": "pending", **row}
        return self._id

    async def get_blocked_by_ip(self, agent_id: str, ip: str) -> dict | None:
        return next(
            (r for r in self.rows.values() if r["agent_id"] == agent_id and r["ip"] == ip),
            None,
        )

    async def get_blocked_by_id(self, blocked_id: int) -> dict | None:
        return self.rows.get(blocked_id)

    async def update_block_status(self, blocked_id: int, status: str) -> dict | None:
        row = self.rows.get(blocked_id)
        if row is None:
            return None
        row["status"] = status
        return dict(row)


class _AgentClient:
    def __init__(self) -> None:
        self.calls: list[tuple] = []

    async def block(self, ip: str, ttl: int, reason: str) -> dict:
        self.calls.append((ip, ttl, reason))
        return {"status": "ok"}


def test_pending_block_records_the_originating_sensor() -> None:
    store = _Store()
    agent = _AgentClient()
    outcome = asyncio.run(
        BlockManager(block_store=store, agent_client=agent).block(
            _alert(), 3600, "test", human_approved=False
        )
    )
    assert outcome["human_approved"] is False
    assert agent.calls == []
    row = next(iter(store.rows.values()))
    assert row["agent_id"] == "agent-1"
    assert row["status"] == "pending"


def test_approve_calls_the_sensor_and_uses_remaining_ttl() -> None:
    secret = lambda: os.urandom(32).hex()  # noqa: E731
    settings = Settings(
        auth_disabled=False,
        soc_api_key=secret(),
        db_password=secret(),
        agent_1_key=secret(),
        agent_2_key=secret(),
        agent_3_key=secret(),
        agent_block_key=secret(),
        soc_default_role="admin",
    )
    store = _Store()
    agent = _AgentClient()
    app = create_app(
        settings=settings,
        queue=InMemoryQueue(),
        store=store,
        syslog_enabled=False,
    )
    app.state.agent_clients = {"agent-1": agent}
    asyncio.run(
        BlockManager(block_store=store, agent_client=agent).block(
            _alert(), 3600, "test", human_approved=False
        )
    )
    with TestClient(app) as client:
        response = client.post(
            "/block/1/approve", headers={"X-API-Key": settings.soc_api_key}
        )
        assert response.status_code == 200
        assert response.json()["applied_to_agent"] is True
        assert response.json()["agent_id"] == "agent-1"
        assert agent.calls and agent.calls[0][0] == "198.51.100.66"
        assert 0 < agent.calls[0][1] <= 3600
        # Une seconde approbation est refusee (statut plus 'pending').
        assert client.post(
            "/block/1/approve", headers={"X-API-Key": settings.soc_api_key}
        ).status_code == 409


def test_non_blockable_source_ip_is_rejected_by_soar() -> None:
    """F-15 : aucune decision SOAR ne peut pousser une IP non blocable."""
    store = _Store()
    agent = _AgentClient()
    alert = _alert()
    alert.source_ip = "127.0.0.1"
    outcome = asyncio.run(
        BlockManager(block_store=store, agent_client=agent).block(
            alert, 3600, "test", human_approved=True
        )
    )
    assert store.rows == {}
    assert agent.calls == []
    assert outcome["inserted"] == 0
    assert outcome["blocked_id"] is None
    assert outcome["agent"]["status"] == "rejected"
    assert outcome["row"]["ip"] == "127.0.0.1"
