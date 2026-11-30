"""Tests du dead-letter stream et du MAXLEN sur Redis Streams (S-0.3).

Verifient :
  * XADD utilise MAXLEN quand ``REDIS_STREAM_MAXLEN > 0``, sinon pas de maxlen ;
  * le worker deplace vers le DLQ les messages qui echouent ``REDIS_MAX_RETRIES`` fois
    puis les acquitte (arret de la boucle "poison message") ;
  * le worker acquitte sans DLQ quand la persistence reussit ;
  * ``InMemoryQueue`` expose un stub de DLQ testable.
"""

from __future__ import annotations

import asyncio

import pytest

from soc_platform.collector.queue import InMemoryQueue, RedisStreamQueue
from soc_platform.collector.worker import run_worker
from soc_platform.config.settings import Settings


class _FakePipeline:
    """Capture les appels xadd d'un pipeline Redis simule."""

    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def xadd(self, stream: str, values: dict, **kwargs: object) -> None:
        self.calls.append({"stream": stream, "kwargs": dict(kwargs)})

    async def execute(self) -> list[str]:
        return ["1-0"]


class _FakeRedis:
    """Client Redis simule : expose le dernier pipeline cree."""

    def __init__(self) -> None:
        self.last_pipe: _FakePipeline | None = None

    def pipeline(self, transaction: bool = True) -> _FakePipeline:
        pipe = _FakePipeline()
        self.last_pipe = pipe
        return pipe

    async def xadd(self, stream: str, values: dict, **kwargs: object) -> str:
        return "dlq-1-0"

    async def aclose(self) -> None:
        return None


class _TestQueue:
    """Queue factice renvoyant les messages non acquittes a chaque read."""

    def __init__(self, entries: list[tuple[str, dict]]) -> None:
        self._entries = list(entries)
        self._acked: set[str] = set()
        self.acked: list[str] = []
        self.dlq: list[dict] = []

    async def push(self, events: list[dict]) -> list[str]:
        return ["t-0"]

    async def read(
        self, consumer: str, count: int = 100, block_ms: int = 1000
    ) -> list[tuple[str, dict]]:
        del consumer, count, block_ms
        return [e for e in self._entries if e[0] not in self._acked]

    async def ack(self, consumer: str, message_ids: list[str]) -> None:
        del consumer
        self.acked.extend(message_ids)
        self._acked.update(message_ids)

    async def push_to_dlq(self, fields: dict) -> str:
        self.dlq.append(dict(fields))
        return "dlq-1"

    async def close(self) -> None:
        return None


async def _run_worker_for(
    queue, persist, max_retries: int, poll_ms: int, duration: float
) -> None:
    """Lance le worker pendant ``duration`` secondes puis l'arrete proprement."""
    task = asyncio.create_task(
        run_worker(queue, persist, max_retries=max_retries, poll_ms=poll_ms)
    )
    await asyncio.sleep(duration)
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


# ------------------------------------------------------------------ MAXLEN


def test_push_uses_maxlen_when_configured() -> None:
    """XADD est appele avec maxlen + approximate quand REDIS_STREAM_MAXLEN > 0."""
    settings = Settings(redis_stream_maxlen=5000)
    queue = RedisStreamQueue(settings)
    fake = _FakeRedis()
    queue._redis = fake  # contourne le client paresseux
    asyncio.run(queue.push([{"ip": "1.2.3.4", "type": "ssh_auth_failure"}]))

    assert fake.last_pipe is not None
    kwargs = fake.last_pipe.calls[0]["kwargs"]
    assert kwargs["maxlen"] == 5000
    assert kwargs["approximate"] is True


def test_push_no_maxlen_when_disabled() -> None:
    """Sans MAXLEN (0), xadd n'est pas appele avec maxlen."""
    settings = Settings(redis_stream_maxlen=0)
    queue = RedisStreamQueue(settings)
    fake = _FakeRedis()
    queue._redis = fake
    asyncio.run(queue.push([{"ip": "1.2.3.4"}]))

    assert fake.last_pipe is not None
    assert "maxlen" not in fake.last_pipe.calls[0]["kwargs"]


# ------------------------------------------------------------------ DLQ worker


def test_worker_sends_to_dlq_after_max_retries() -> None:
    """Apres REDIS_MAX_RETRIES echecs, le message va au DLQ et est acquitte."""

    async def persist_fail(events: list[dict]) -> int:
        del events
        raise RuntimeError("db down")

    queue = _TestQueue([("m1", {"ip": "1.2.3.4", "type": "ssh_auth_failure"})])
    asyncio.run(
        _run_worker_for(queue, persist_fail, max_retries=3, poll_ms=10, duration=0.35)
    )

    assert len(queue.dlq) == 1
    assert queue.dlq[0]["ip"] == "1.2.3.4"
    assert queue.dlq[0]["_dlq_reason"] == "persistence_failure"
    assert "_dlq_retries" in queue.dlq[0]
    assert "m1" in queue.acked  # acquitte pour sortir du pending


def test_worker_acks_on_success_no_dlq() -> None:
    """En cas de succes, le message est acquitte et n'alle pas au DLQ."""

    async def persist_ok(events: list[dict]) -> int:
        return len(events)

    queue = _TestQueue([("m1", {"ip": "1.2.3.4"})])
    asyncio.run(
        _run_worker_for(queue, persist_ok, max_retries=3, poll_ms=10, duration=0.25)
    )

    assert "m1" in queue.acked
    assert queue.dlq == []


# ------------------------------------------------------------------ InMemoryQueue DLQ stub


def test_inmemory_queue_dlq_stub() -> None:
    """InMemoryQueue.push_to_dlq stocke le message et dlq_snapshot le rend."""

    async def _go() -> None:
        q = InMemoryQueue()
        await q.push_to_dlq({"ip": "9.9.9.9", "reason": "poison"})
        assert q.dlq_snapshot() == [{"ip": "9.9.9.9", "reason": "poison"}]

    asyncio.run(_go())


def test_inmemory_queue_has_push_to_dlq() -> None:
    """InMemoryQueue implique le protocol EventQueue (methode push_to_dlq presente)."""
    q = InMemoryQueue()
    assert hasattr(q, "push_to_dlq")
    assert callable(q.push_to_dlq)
