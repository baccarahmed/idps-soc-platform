"""Tests de la fiabilité architecturale multi-instance (Phase 1, P1).

Verifient que plusieurs instances soc-api partageant un meme backend d'etat
de correlation detectent les attaques meme quand le trafic est reparti entre
les instances, et que chaque instance utilise un consumer Redis distinct.

Ces tests n'utilisent pas de vrai Redis : un faux client / un backend memoire
partage simulent le cluster.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from soc_platform.collector.worker import run_worker
from soc_platform.config.settings import Settings
from soc_platform.correlation.engine import CorrelationEngine
from soc_platform.correlation.state import MemoryStateBackend

T0 = datetime(2032, 1, 1, 0, 0, tzinfo=UTC)


def _failure(i: int, source: str = "198.51.100.66", offset_seconds: float = 0.0) -> dict:
    return {
        "agent_id": "generator-1",
        "timestamp": T0 + timedelta(seconds=offset_seconds),
        "event_type": "ssh_auth_failure",
        "source_ip": source,
        "dest_ip": "10.0.0.10",
        "dest_port": 22,
        "protocol": "ssh",
        "user_name": "root",
        "rule_id": "ssh_bruteforce",
        "severity": "Low",
    }


# ------------------------------------------------------------------ settings


def test_settings_consumer_id_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Le consumer par defaut est soc-worker-1."""
    monkeypatch.delenv("SOC_WORKER_CONSUMER_ID", raising=False)
    settings = Settings()
    assert settings.soc_worker_consumer_id == "soc-worker-1"


def test_settings_consumer_id_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """SOC_WORKER_CONSUMER_ID est lu depuis l'environnement."""
    monkeypatch.setenv("SOC_WORKER_CONSUMER_ID", "soc-worker-2")
    settings = Settings()
    assert settings.soc_worker_consumer_id == "soc-worker-2"


# ------------------------------------------------------------------ run_worker consumer


class _StopAfterFirstRead(Exception):
    """Arrete la boucle du worker des le premier read."""


class _FakeQueue:
    """Queue factice capturant l'argument consumer et simulant un flux fini."""

    def __init__(self, entries: list[tuple[str, dict]]) -> None:
        self._entries = list(entries)
        self._acked: set[str] = set()
        self.consumer_seen: str | None = None
        self.read_count = 0

    async def push(self, events: list[dict]) -> list[str]:
        return ["t-0"]

    async def read(
        self, consumer: str, count: int = 100, block_ms: int = 1000
    ) -> list[tuple[str, dict]]:
        del count, block_ms
        self.consumer_seen = consumer
        self.read_count += 1
        if self.read_count > 1:
            raise _StopAfterFirstRead("arret volontaire du worker")
        return [e for e in self._entries if e[0] not in self._acked]

    async def ack(self, consumer: str, message_ids: list[str]) -> None:
        del consumer
        self._acked.update(message_ids)

    async def push_to_dlq(self, fields: dict) -> str:
        return "dlq-1"

    async def close(self) -> None:
        return None


async def _persist_ok(events: list[dict]) -> int:
    return len(events)


def test_run_worker_uses_configured_consumer() -> None:
    """run_worker reçoit le consumer configure (distinct par instance)."""
    queue = _FakeQueue([("m1", _failure(0, offset_seconds=0))])
    try:
        asyncio.run(
            run_worker(
                queue,
                _persist_ok,
                consumer="soc-worker-2",
                max_retries=3,
                poll_ms=10,
            )
        )
    except _StopAfterFirstRead:
        pass
    assert queue.consumer_seen == "consumer:soc-worker-2"


# ------------------------------------------------------------------ etat partage multi-instance


def test_shared_backend_detects_burst_split_across_two_instances() -> None:
    """Deux instances partageant un meme backend declenchent le seuil meme si
    chacune ne reçoit qu'une partie du trafic (simulation --scale soc-api=2)."""
    shared = MemoryStateBackend()
    engine_a = CorrelationEngine([], backend=shared)  # règles chargées ci-dessous
    engine_b = CorrelationEngine([], backend=shared)

    # Charge la regle reelle ssh_bruteforce depuis les YAML.
    from pathlib import Path

    from soc_platform.config.loader import load_rules

    rules_dir = Path(__file__).resolve().parent.parent.parent / "soc_platform" / "config" / "rules"
    rules = load_rules(rules_dir)
    ssh_rule = next(r for r in rules if r.id == "ssh_bruteforce")
    engine_a._rules = [ssh_rule]
    engine_b._rules = [ssh_rule]

    # Instance A recoit 5 echecs, instance B recoit 5 echecs (meme source).
    events_a = [_failure(i, source="198.51.100.66", offset_seconds=i * 1) for i in range(5)]
    events_b = [_failure(i + 10, source="198.51.100.66", offset_seconds=i * 1) for i in range(5)]

    fired_a = asyncio.run(_fired(engine_a, events_a))
    fired_b = asyncio.run(_fired(engine_b, events_b))

    assert fired_a == []  # 5 < seuil 10
    assert len(fired_b) == 1  # total 10 -> seuil atteint sur B
    assert fired_b[0].count == 10


async def _fired(engine: CorrelationEngine, events: list[dict]):
    fired = []
    for event in events:
        fired += await engine.process(event)
    return fired
