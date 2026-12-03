"""File durable des evenements (BF01/BNF02) basee sur Redis Streams.

Garanties apportees :
  * au-moins-une fois   : ``XADD`` persistant (AOF actif dans le compose, F3) ;
  * traitement equitable : un groupe de consommateurs ``XREADGROUP`` ;
  * zero perte           : acquittement (``XACK``) uniquement apres stockage ;
  * idempotence finale   : deduplique par l'unicite (agent_id, fingerprint,
    timestamp) de la table ``events`` (F5) cote persistance.

``InMemoryQueue`` fournit la meme interface pour les tests hors Redis.
"""

from __future__ import annotations

from typing import Protocol

from soc_platform.config.settings import Settings


class EventQueue(Protocol):
    """Contrat minimal consomme par le collecteur et le worker (BNF02)."""

    async def push(self, events: list[dict]) -> list[str]: ...

    async def read(self, consumer: str, count: int, block_ms: int) -> list[tuple[str, dict]]: ...

    async def ack(self, consumer: str, message_ids: list[str]) -> None: ...

    async def push_to_dlq(self, fields: dict) -> str: ...

    async def close(self) -> None: ...


class RedisStreamQueue:
    """File Redis Streams avec groupe de consommateurs (production)."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._redis = None

    def _lazy_client(self):
        import redis.asyncio as aioredis

        if self._redis is None:
            self._redis = aioredis.from_url(self._settings.redis_url, decode_responses=True)
        return self._redis

    async def push(self, events: list[dict]) -> list[str]:
        if not events:
            return []
        client = self._lazy_client()
        pipe = client.pipeline(transaction=True)
        for event in events:
            values = {str(k): str(v) for k, v in event.items() if v is not None}
            # MAXLEN approxime : taille bornee du stream pour eviter l'explosion memoire Redis (S-0.3).
            kwargs: dict[str, object] = {}
            if self._settings.redis_stream_maxlen > 0:
                kwargs["maxlen"] = self._settings.redis_stream_maxlen
                kwargs["approximate"] = True
            pipe.xadd(self._settings.redis_stream, values, **kwargs)
        results = await pipe.execute()
        return [r if isinstance(r, str) else r.decode() for r in results]

    async def push_to_dlq(self, fields: dict) -> str:
        """Deplace un message inprocessable vers le stream de lettres mortes (S-0.3)."""
        client = self._lazy_client()
        values = {str(k): str(v) for k, v in fields.items() if v is not None}
        message_id = await client.xadd(self._settings.redis_dlq_stream, values)
        return message_id if isinstance(message_id, str) else message_id.decode()

    async def ensure_group(self) -> None:
        client = self._lazy_client()
        try:
            await client.xgroup_create(
                self._settings.redis_stream, self._settings.redis_group, id="0", mkstream=True
            )
        except Exception as exc:  # noqa: BLE001 - BUSYGROUP = deja cree, nominal
            if "BUSYGROUP" not in str(exc):
                raise

    async def read(
        self, consumer: str, count: int = 100, block_ms: int = 1000
    ) -> list[tuple[str, dict]]:
        client = self._lazy_client()
        await self.ensure_group()
        result = await client.xreadgroup(
            self._settings.redis_group,
            consumer,
            {self._settings.redis_stream: ">"},
            count=count,
            block=block_ms,
        )
        entries: list[tuple[str, dict]] = []
        for _stream, messages in result or []:
            entries.extend(messages)
        return entries

    async def ack(self, consumer: str, message_ids: list[str]) -> None:
        if not message_ids:
            return
        await self._lazy_client().xack(
            self._settings.redis_stream, self._settings.redis_group, *message_ids
        )

    async def claim_pending(
        self,
        consumer: str,
        min_idle_ms: int = 60000,
        count: int = 100,
    ) -> list[tuple[str, dict]]:
        """Reprendre les messages pending non acquittes (XAUTOCLAIM).

        Permet de recuperer les messages dont le consommateur original est
        mort avant d'avoir acquitte (zero perte, meme en cas de panne).
        """
        client = self._lazy_client()
        await self.ensure_group()
        result = await client.xautoclaim(
            self._settings.redis_stream,
            self._settings.redis_group,
            consumer,
            min_idle_time=min_idle_ms,
            start_id="0-0",
            count=count,
        )
        entries: list[tuple[str, dict]] = []
        # xautoclaim renvoie [next_start_id, [[message_id, fields], ...]]
        messages = result[1] if isinstance(result, list) and len(result) > 1 else []
        for message_id, fields in messages:
            entries.append((message_id, fields))
        return entries

    async def close(self) -> None:
        if self._redis is not None:
            await self._redis.aclose()


class InMemoryQueue:
    """Bouchon testable sans Redis : garde les evenements en memoire."""

    def __init__(self) -> None:
        self._entries: list[dict] = []
        self._dlq_entries: list[dict] = []
        self._counter = 0

    async def push(self, events: list[dict]) -> list[str]:
        ids = [f"mem-{self._counter + i}" for i in range(len(events))]
        self._counter += len(events)
        self._entries.extend(events)
        return ids

    async def push_to_dlq(self, fields: dict) -> str:
        """Stub testable : stocke le message dans une liste dediee."""
        self._dlq_entries.append(dict(fields))
        return f"dlq-{self._counter}"

    async def read(
        self, consumer: str, count: int = 100, block_ms: int = 1000
    ) -> list[tuple[str, dict]]:
        return []

    async def ack(self, consumer: str, message_ids: list[str]) -> None:
        return None

    async def close(self) -> None:
        return None

    def snapshot(self) -> list[dict]:
        """Contenu de la file, pour les assertions de test."""
        return list(self._entries)

    def dlq_snapshot(self) -> list[dict]:
        """Contenu du dead-letter stream, pour les assertions de test."""
        return list(self._dlq_entries)
