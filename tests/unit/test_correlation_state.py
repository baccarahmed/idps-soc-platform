"""Tests des backends d'etat de correlation (Phase 1, P1).

Verifient :
  * MemoryStateBackend : fenêtre glissante par groupe, reset après alerte ;
  * RedisStateBackend  : XADD-like (sorted set) avec trimming par fenêtre,
    lecture du bucket, état de sequence (get/set/reset) via un faux client
    Redis (aucun vrai Redis requis) ;
  * Deux moteurs partageant un même backend déclenchent le seuil (multi-instance simulé).
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from soc_platform.config.models import Rule, RuleMatch, Severity
from soc_platform.correlation.engine import CorrelationEngine, _build_alert
from soc_platform.correlation.state import (
    MemoryStateBackend,
    RedisStateBackend,
    SequenceState,
)


class _FakeRedis:
    """Client Redis minimal simulant ZADD/ZREMRANGEBYSCORE/ZRANGE/GET/SET/DEL."""

    def __init__(self) -> None:
        self._zsets: dict[str, dict[str, float]] = {}  # key -> {member: score}
        self._strings: dict[str, str] = {}

    def pipeline(self):
        return _FakePipeline(self)

    async def zadd(self, key: str, mapping: dict[str, float]) -> int:
        self._zsets.setdefault(key, {}).update(mapping)
        return len(mapping)

    async def zremrangebyscore(self, key: str, min_score: float, max_score: float) -> int:
        zset = self._zsets.get(key, {})
        before = len(zset)
        self._zsets[key] = {
            m: s for m, s in zset.items() if not (min_score <= s <= max_score)
        }
        return before - len(self._zsets[key])

    async def zrange(self, key: str, start: int, stop: int, withscores: bool = False):
        zset = self._zsets.get(key, {})
        items = sorted(zset.items(), key=lambda kv: kv[1])[start : stop + 1 if stop >= 0 else None]
        if withscores:
            return [(m, s) for m, s in items]
        return [m for m, _ in items]

    async def get(self, key: str):
        return self._strings.get(key)

    async def set(self, key: str, value: str) -> bool:
        self._strings[key] = value
        return True

    async def delete(self, *keys: str) -> int:
        count = 0
        for key in keys:
            if key in self._zsets:
                del self._zsets[key]
                count += 1
            if key in self._strings:
                del self._strings[key]
                count += 1
        return count


class _FakePipeline:
    def __init__(self, redis: _FakeRedis) -> None:
        self._redis = redis
        self._ops: list[tuple] = []

    def zadd(self, key: str, mapping: dict[str, float]) -> None:
        self._ops.append(("zadd", key, mapping))

    def zremrangebyscore(self, key: str, min_score: float, max_score: float) -> None:
        self._ops.append(("zremrangebyscore", key, min_score, max_score))

    async def execute(self) -> list:
        for op in self._ops:
            if op[0] == "zadd":
                await self._redis.zadd(op[1], op[2])
            elif op[0] == "zremrangebyscore":
                await self._redis.zremrangebyscore(op[1], op[2], op[3])
        return [None] * len(self._ops)


def _make_rule(rule_id: str, rtype: str = "frequency") -> Rule:
    return Rule(
        id=rule_id,
        name=rule_id,
        type=rtype,  # type: ignore[arg-type]
        window_seconds=60,
        threshold=3,
        group_by=["src_ip"],
        match=[RuleMatch(field="source_ip", op="eq", value="10.0.0.1")],
        mitre=["T1110"],
    )


def _event(ts: datetime, source_ip: str = "10.0.0.1") -> dict:
    return {
        "agent_id": "test",
        "timestamp": ts.isoformat(),
        "event_type": "ssh_auth_failure",
        "source_ip": source_ip,
        "dest_ip": "10.0.0.2",
        "dest_port": 22,
        "protocol": "ssh",
        "rule_id": "r1",
        "severity": "Low",
    }


# --------------------------------------------------------------------------- MemoryStateBackend


def test_memory_backend_frequency_window_and_clear():
    backend = MemoryStateBackend()
    now = datetime(2032, 1, 1, 0, 0, tzinfo=UTC)

    bucket = asyncio.run(
        backend.frequency_add_and_trim("r1", "g1", now, {"ip": "a"}, 60)
    )
    assert len(bucket) == 1
    bucket = asyncio.run(
        backend.frequency_add_and_trim("r1", "g1", now + timedelta(seconds=10), {"ip": "b"}, 60)
    )
    assert len(bucket) == 2

    # Hors fenêtre : l'événement à +0s est évincé (cutoff = +10s, borne incluse).
    bucket = asyncio.run(
        backend.frequency_add_and_trim("r1", "g1", now + timedelta(seconds=70), {"ip": "c"}, 60)
    )
    assert len(bucket) == 2  # +10s et +70s conservés

    asyncio.run(backend.frequency_clear("r1", "g1"))
    bucket = asyncio.run(
        backend.frequency_add_and_trim("r1", "g1", now, {"ip": "d"}, 60)
    )
    assert len(bucket) == 1


# --------------------------------------------------------------------------- RedisStateBackend


def test_redis_backend_frequency_add_trim_and_clear():
    client = _FakeRedis()
    backend = RedisStateBackend(client, key_prefix="test:corr:")
    now = datetime(2032, 1, 1, 0, 0, tzinfo=UTC)

    asyncio.run(
        backend.frequency_add_and_trim("r1", "g1", now, {"ip": "a"}, 60)
    )
    asyncio.run(
        backend.frequency_add_and_trim("r1", "g1", now + timedelta(seconds=10), {"ip": "b"}, 60)
    )
    asyncio.run(
        backend.frequency_add_and_trim("r1", "g1", now + timedelta(seconds=70), {"ip": "c"}, 60)
    )
    bucket = asyncio.run(
        backend.frequency_add_and_trim("r1", "g1", now + timedelta(seconds=75), {"ip": "d"}, 60)
    )
    # Fenêtre de 60s à +75s => cutoff = +15s : conservent +70 et +75 (+10 évincé)
    assert len(bucket) == 2
    assert {ev["ip"] for _ts, ev in bucket} == {"c", "d"}

    asyncio.run(backend.frequency_clear("r1", "g1"))
    bucket = asyncio.run(
        backend.frequency_add_and_trim("r1", "g1", now, {"ip": "e"}, 60)
    )
    assert len(bucket) == 1


def test_redis_backend_sequence_get_set_reset():
    client = _FakeRedis()
    backend = RedisStateBackend(client)
    state = SequenceState(step=2, first_ts=datetime(2032, 1, 1, 0, 0, tzinfo=UTC))

    asyncio.run(backend.sequence_set("r1", "g1", state))
    got = asyncio.run(backend.sequence_get("r1", "g1"))
    assert got is not None
    assert got.step == 2
    assert got.first_ts == state.first_ts

    asyncio.run(backend.sequence_reset("r1", "g1"))
    assert asyncio.run(backend.sequence_get("r1", "g1")) is None


# --------------------------------------------------------------------------- moteur avec backend partagé (multi-instance simulé)


def test_shared_backend_triggers_threshold_across_engines():
    """Deux moteurs sur un même backend partagé atteignent le seuil ensemble."""
    shared = MemoryStateBackend()
    engine_a = CorrelationEngine([_make_rule("r1")], backend=shared)
    engine_b = CorrelationEngine([_make_rule("r1")], backend=shared)

    t0 = datetime(2032, 1, 1, 0, 0, tzinfo=UTC)

    # engine_a : 2 événements, engine_b : 1 événement -> seuil 3 atteint sur b.
    asyncio.run(engine_a.process(_event(t0)))
    asyncio.run(engine_a.process(_event(t0 + timedelta(seconds=5))))
    fired_b = asyncio.run(engine_b.process(_event(t0 + timedelta(seconds=10))))
    assert len(fired_b) == 1
    assert fired_b[0].count == 3


def test_isolated_backend_no_cross_talk():
    """Deux moteurs avec des backends distincts ne partagent pas l'état."""
    engine_a = CorrelationEngine([_make_rule("r1")], backend=MemoryStateBackend())
    engine_b = CorrelationEngine([_make_rule("r1")], backend=MemoryStateBackend())

    t0 = datetime(2032, 1, 1, 0, 0, tzinfo=UTC)
    asyncio.run(engine_a.process(_event(t0)))
    asyncio.run(engine_a.process(_event(t0 + timedelta(seconds=5))))
    # engine_b n'a rien reçu : aucune alerte ne peut se déclencher.
    fired_b = asyncio.run(engine_b.process(_event(t0 + timedelta(seconds=10))))
    assert fired_b == []


def test_build_alert_from_bucket():
    """_build_alert fonctionne avec des événements issus d'un backend (dict plat)."""
    rule = _make_rule("r1")
    now = datetime(2032, 1, 1, 0, 0, tzinfo=UTC)
    bucket = [
        (now, {"source_ip": "10.0.0.1", "agent_id": "ag1"}),
        (now + timedelta(seconds=1), {"source_ip": "10.0.0.1", "agent_id": "ag1"}),
        (now + timedelta(seconds=2), {"source_ip": "10.0.0.1", "agent_id": "ag1"}),
    ]
    alert = _build_alert(rule, bucket, now + timedelta(seconds=2))
    assert alert.rule_id == "r1"
    assert alert.count == 3
    assert alert.source_ip == "10.0.0.1"
    assert alert.agent_id == "ag1"


# --------------------------------------------------------------------------- REDIS_BACKEND env var (documentation)


def test_redis_backend_requires_client():
    """RedisStateBackend accepte un client factice (pas de vraie connexion)."""
    backend = RedisStateBackend(_FakeRedis())
    assert backend._prefix == "soc:corr:"
