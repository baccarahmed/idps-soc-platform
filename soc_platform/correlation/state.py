"""Backends d'etat de correlation partage (Phase 1, P1).

Le moteur de correlation conserve son etat (fenetres glissantes par groupe,
etats de sequence multi-etapes) dans un backend partage afin de supporter
plusieurs workers instances sans perdre d'alertes ni double-compter.

Deux implémentations :
  * ``MemoryStateBackend`` : etat en memoire, un seul processus (dev, tests,
    retro-compatible avec le comportement historique) ;
  * ``RedisStateBackend``  : etat dans Redis, partage entre tous les workers
    d'un cluster (production multi-instance).

Aucun secret n'est manipule ici : seules les clefs Redis d'etat de
correlation (prefixe ``soc:corr:``).
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, runtime_checkable

from soc_platform.db.models import AttackPhase


def _to_datetime(value) -> datetime:
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return datetime.now(UTC)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


@dataclass
class SequenceState:
    """Etat d'une regle de type sequence pour un groupe donne."""

    step: int = 0
    events: list[tuple[datetime, dict]] = field(default_factory=list)
    first_ts: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "first_ts": self.first_ts.isoformat() if self.first_ts else None,
            "events": [
                [ts.isoformat(), ev] for ts, ev in self.events
            ],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SequenceState":
        events: list[tuple[datetime, dict]] = []
        for ts_iso, ev in data.get("events", []):
            events.append((_to_datetime(ts_iso), ev))
        return cls(
            step=int(data.get("step", 0)),
            events=events,
            first_ts=_to_datetime(data.get("first_ts")) if data.get("first_ts") else None,
        )


@runtime_checkable
class StateBackend(Protocol):
    """Contrat d'acces a l'etat de correlation partage."""

    async def frequency_add_and_trim(
        self,
        rule_id: str,
        group_key: str,
        ts: datetime,
        event: dict,
        window_seconds: int,
    ) -> list[tuple[datetime, dict]]:
        """Ajoute l'evenement, supprime les hors-fenetre, retourne le bucket."""
        ...

    async def frequency_clear(self, rule_id: str, group_key: str) -> None:
        """Vide le bucket d'un groupe (apres une alerte)."""
        ...

    async def sequence_get(self, rule_id: str, group_key: str) -> SequenceState | None:
        """Recupere l'etat de sequence d'un groupe."""
        ...

    async def sequence_set(self, rule_id: str, group_key: str, state: SequenceState) -> None:
        """Ecrit l'etat de sequence d'un groupe."""
        ...

    async def sequence_reset(self, rule_id: str, group_key: str) -> None:
        """Remet a zero l'etat de sequence d'un groupe."""
        ...


class MemoryStateBackend:
    """Etat en memoire : un seul processus (dev, tests, retro-compatible)."""

    def __init__(self) -> None:
        # rule_id -> group_key -> [(ts, event)]
        self._buckets: dict[str, dict[str, list[tuple[datetime, dict]]]] = {}
        # rule_id -> group_key -> SequenceState
        self._sequence_states: dict[str, dict[str, SequenceState]] = {}

    async def frequency_add_and_trim(
        self,
        rule_id: str,
        group_key: str,
        ts: datetime,
        event: dict,
        window_seconds: int,
    ) -> list[tuple[datetime, dict]]:
        bucket = self._buckets.setdefault(rule_id, {}).setdefault(group_key, [])
        bucket.append((ts, event))
        cutoff = ts - timedelta(seconds=window_seconds)
        bucket[:] = [(t, ev) for t, ev in bucket if t >= cutoff]
        return list(bucket)

    async def frequency_clear(self, rule_id: str, group_key: str) -> None:
        self._buckets.get(rule_id, {}).pop(group_key, None)

    async def sequence_get(self, rule_id: str, group_key: str) -> SequenceState | None:
        return self._sequence_states.get(rule_id, {}).get(group_key)

    async def sequence_set(self, rule_id: str, group_key: str, state: SequenceState) -> None:
        self._sequence_states.setdefault(rule_id, {})[group_key] = state

    async def sequence_reset(self, rule_id: str, group_key: str) -> None:
        self._sequence_states.get(rule_id, {}).pop(group_key, None)


class RedisStateBackend:
    """Etat dans Redis : partage entre tous les workers (multi-instance).

    Utilise des ``sorted sets`` pour les fenetres glissantes (score =
    timestamp) et des ``strings`` JSON pour les etats de sequence.
    """

    def __init__(self, client, key_prefix: str = "soc:corr:") -> None:
        self._client = client
        self._prefix = key_prefix

    def _freq_key(self, rule_id: str, group_key: str) -> str:
        return f"{self._prefix}freq:{rule_id}:{group_key}"

    def _seq_key(self, rule_id: str, group_key: str) -> str:
        return f"{self._prefix}seq:{rule_id}:{group_key}"

    async def frequency_add_and_trim(
        self,
        rule_id: str,
        group_key: str,
        ts: datetime,
        event: dict,
        window_seconds: int,
    ) -> list[tuple[datetime, dict]]:
        key = self._freq_key(rule_id, group_key)
        score = ts.timestamp()
        member = json.dumps(event, default=str, sort_keys=True)
        pipe = self._client.pipeline()
        pipe.zadd(key, {member: score})
        cutoff = ts - timedelta(seconds=window_seconds)
        pipe.zremrangebyscore(key, 0, cutoff.timestamp())
        await pipe.execute()
        # Lecture du bucket tronque pour construire l'alerte.
        raw_members = await self._client.zrange(key, 0, -1, withscores=True)
        bucket: list[tuple[datetime, dict]] = []
        for member, score in raw_members:
            try:
                ev = json.loads(member)
            except (TypeError, ValueError):
                continue
            bucket.append((datetime.fromtimestamp(float(score), tz=UTC), ev))
        return bucket

    async def frequency_clear(self, rule_id: str, group_key: str) -> None:
        await self._client.delete(self._freq_key(rule_id, group_key))

    async def sequence_get(self, rule_id: str, group_key: str) -> SequenceState | None:
        raw = await self._client.get(self._seq_key(rule_id, group_key))
        if not raw:
            return None
        return SequenceState.from_dict(json.loads(raw))

    async def sequence_set(self, rule_id: str, group_key: str, state: SequenceState) -> None:
        await self._client.set(
            self._seq_key(rule_id, group_key),
            json.dumps(state.to_dict(), default=str),
        )

    async def sequence_reset(self, rule_id: str, group_key: str) -> None:
        await self._client.delete(self._seq_key(rule_id, group_key))
