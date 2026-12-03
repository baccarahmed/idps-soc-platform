"""Consommateur de la file durable (BNF02 / BF01).

Boucle ``XREADGROUP`` -> persistance -> ``XACK`` : les evenements ne sont
acquittes qu'apres stockage effectif (au-moins-une fois sans perte). La
deduplication est assuree par l'unicite (agent_id, fingerprint, timestamp) de
la table ``events`` (voir ``db.store.AsyncEventStore``).

Le worker est injectable : ``queue`` et ``persist`` sont passes en parametre,
ce qui le rend testable sans Redis ni TimescaleDB.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable

from soc_platform.collector.queue import EventQueue
from soc_platform.monitoring import metrics as soc_metrics
from soc_platform.monitoring.metrics import (
    SOC_DLQ_MESSAGES_TOTAL,
    SOC_PERSISTENCE_FAILURES_TOTAL,
)

logger = logging.getLogger(__name__)

PersistFn = Callable[[list[dict]], Awaitable[int]]


class CircuitBreaker:
    """Circuit breaker pour la persistance.

    Etats : ``closed`` (normal), ``open`` (blocage temporaire), ``half_open``
    (test de recuperation). Quand le circuit est ouvert, les messages sont
    diriges directement vers le DLQ sans tenter la persistance, evitant
    d'enchainer les echecs sur une base de données indisponible.
    """

    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout
        self._failures = 0
        self._state: str = "closed"
        self._last_failure_time: float | None = None

    def can_attempt(self) -> bool:
        """Retourne True si une tentative de persistance est autorisee."""
        if self._state == "closed":
            return True
        if self._state == "open":
            if (
                self._last_failure_time is not None
                and (time.time() - self._last_failure_time) > self._recovery_timeout
            ):
                self._state = "half_open"
                logger.info("Circuit breaker passe en demi-ouvert (test de recuperation)")
                return True
            return False
        # half_open : une seule tentative autorisee
        return True

    def record_success(self) -> None:
        """Marque une persistance reussie : ferme le circuit."""
        self._failures = 0
        self._state = "closed"

    def record_failure(self) -> None:
        """Marque un echec : ouvre le circuit si le seuil est atteint."""
        self._failures += 1
        self._last_failure_time = time.time()
        if self._failures >= self._failure_threshold and self._state != "open":
            self._state = "open"
            logger.warning(
                "Circuit breaker OUVERT apres %d echecs consecutifs de persistence",
                self._failures,
            )


async def run_worker(
    queue: EventQueue,
    persist: PersistFn,
    consumer: str = "soc-worker-1",
    batch_size: int = 100,
    poll_ms: int = 500,
    claim_min_idle_ms: int = 60000,
    max_retries: int = 3,
) -> None:
    """Lit la file, persiste et acquitte jusqu'a arret (loop infinie).

    Les messages ne sont acquittes qu'apres stockage effectif (au-moins-une
    fois sans perte). Si un worker meurt avant d'avoir acquitte, les messages
    restent pending et sont reprises par ``XAUTOCLAIM`` au tour suivant.

    Apres ``max_retries`` echecs de persistence consecutifs sur un meme
    message, celui-ci est deplace vers le dead-letter stream et acquitte
    (S-0.3), afin d'arreter la boucle "poison message".

    Un circuit breaker global protege la base de donnees : quand le seuil
    d'echecs est atteint, les nouveaux messages sont envoyes directement au
    DLQ sans tenter la persistance, jusqu'a la periode de recuperation.
    """
    breaker = CircuitBreaker()
    failures: dict[str, int] = {}  # message_id -> nombre d'echecs consecutifs
    while True:
        entries = await queue.read(
            consumer=f"consumer:{consumer}", count=batch_size, block_ms=poll_ms
        )
        if not entries:
            # Reprendre les messages pending d'un consommateur precedent mort.
            claim = getattr(queue, "claim_pending", None)
            if claim is not None:
                try:
                    reclaimed = await claim(
                        consumer=f"consumer:{consumer}", min_idle_ms=claim_min_idle_ms
                    )
                except (
                    Exception
                ):  # noqa: BLE001 - ne pas faire crash le worker sur une reprise pending
                    logger.exception("worker %s : echec de reclamation des pending", consumer)
                    await asyncio.sleep(poll_ms / 1000)
                    continue
                if reclaimed:
                    entries = reclaimed
                else:
                    await asyncio.sleep(poll_ms / 1000)
                    continue
            else:
                await asyncio.sleep(poll_ms / 1000)
                continue
        events = [fields for _message_id, fields in entries]

        # Circuit breaker : si ouvert, envoyer directement au DLQ.
        if not breaker.can_attempt():
            logger.warning(
                "worker %s : circuit breaker ouvert, envoi direct au DLQ pour %d messages",
                consumer,
                len(entries),
            )
            to_ack: list[str] = []
            for message_id, fields in entries:
                try:
                    await queue.push_to_dlq(
                        {
                            **fields,
                            "_dlq_reason": "circuit_breaker_open",
                            "_dlq_retries": "0",
                        }
                    )
                except Exception:  # noqa: BLE001 - le DLQ ne doit pas bloquer le worker
                    logger.exception("worker %s : echec de mise au DLQ de %s", consumer, message_id)
                soc_metrics.METRICS.inc(SOC_DLQ_MESSAGES_TOTAL)
                to_ack.append(message_id)
            if to_ack:
                await queue.ack(consumer, to_ack)
            await asyncio.sleep(min(poll_ms / 1000, 5.0))
            continue

        try:
            inserted = await persist(events)
        except Exception:  # noqa: BLE001 - ne pas perdre les messages en cas d'erreur transitoire
            breaker.record_failure()
            logger.exception("worker %s : echec de persistence", consumer)
            soc_metrics.METRICS.inc(SOC_PERSISTENCE_FAILURES_TOTAL)
            # Compter les echecs et envoyer au DLQ les messages en trop d'echecs.
            to_ack: list[str] = []
            for message_id, fields in entries:
                failures[message_id] = failures.get(message_id, 0) + 1
                if failures[message_id] >= max_retries:
                    try:
                        await queue.push_to_dlq(
                            {
                                **fields,
                                "_dlq_reason": "persistence_failure",
                                "_dlq_retries": str(failures[message_id]),
                            }
                        )
                    except Exception:  # noqa: BLE001 - le DLQ ne doit pas bloquer le worker
                        logger.exception(
                            "worker %s : echec de mise au DLQ de %s", consumer, message_id
                        )
                    soc_metrics.METRICS.inc(SOC_DLQ_MESSAGES_TOTAL)
                    to_ack.append(message_id)
                    failures.pop(message_id, None)
            if to_ack:
                await queue.ack(consumer, to_ack)
            await asyncio.sleep(min(poll_ms / 1000, 5.0))
            continue

        breaker.record_success()
        message_ids = [message_id for message_id, _fields in entries]
        await queue.ack(consumer, message_ids)
        for message_id in message_ids:
            failures.pop(message_id, None)
        logger.info(
            "worker %s : %d recus, %d inseres, %d acquittes",
            consumer,
            len(events),
            inserted,
            len(message_ids),
        )


async def stop_worker(task: asyncio.Task) -> None:
    """Annule proprement une tache worker (utilise par le lifespan de l'API)."""
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
