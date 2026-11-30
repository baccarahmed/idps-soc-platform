"""Auto-surveillance de la santé du SIEM (Phase 3 P3).

Lance une tâche de fond qui vérifie périodiquement la connectivité à
Postgres et Redis (les deux dépendances critiques de la plateforme SOC),
ainsi que la santé du worker de traitement (DLQ, messages pending).

Après ``max_failures`` échecs consécutifs, un incident interne de type
``soc_unavailable`` est créé via le ``incident_sink`` et une notification
SOAR (webhook) est émise, afin que le SOC soit alerté de sa propre
indisponibilité ("surveiller le SOC lui-même").

Les métriques Prometheus ``soc_worker_health`` (1 = ok, 0 = dégradé) et
``soc_worker_dlq_size`` (nombre de messages DLQ) sont mises à jour à chaque
vérification.

Un seul incident est créé jusqu'au retour à la normale, afin d'éviter la
cascade d'incidents en cas d'indisponibilité prolongée.

Les seuils et l'intervalle sont configurables via les variables d'environnement
``SOC_HEALTH_CHECK_INTERVAL`` et ``SOC_HEALTH_MAX_FAILURES`` (lues depuis
``Settings``).
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from typing import Any, Callable, Optional

from soc_platform.correlation.engine import FiredAlert
from soc_platform.db.models import AttackPhase
from soc_platform.monitoring import metrics as soc_metrics
from soc_platform.monitoring.metrics import (
    SOC_WORKER_DLQ_SIZE,
    SOC_WORKER_HEALTH,
)

logger = logging.getLogger(__name__)


class HealthMonitor:
    """Surveille la santé des dépendances critiques du SIEM SOC.

    Paramètres :
        check_fn : Vérifie Postgres + Redis (doit lever en cas d'échec).
        worker_check_fn : (optionnel) Vérifie le worker (DLQ, pending).
            Doit retourner un dict avec les clés ``status``, ``dlq_size``,
            ``pending_messages``.
        soar_sink : (optionnel) Callable async appelé avec l'alerte FiredAlert
            quand un incident ``soc_unavailable`` est créé (notification SOAR).
    """

    def __init__(
        self,
        check_fn: Callable[[], Any],
        interval_seconds: float = 30.0,
        max_failures: int = 3,
        incident_sink: Optional[Callable[[FiredAlert], Any]] = None,
        worker_check_fn: Optional[Callable[[], Any]] = None,
        soar_sink: Optional[Callable[[FiredAlert], Any]] = None,
    ) -> None:
        self._check_fn = check_fn
        self._worker_check_fn = worker_check_fn
        self._interval = interval_seconds
        self._max_failures = max_failures
        self._incident_sink = incident_sink
        self._soar_sink = soar_sink
        self._failures = 0
        self._incident_raised: bool = False  # Un incident créé jusqu'au retour à la normale
        self._task: Optional[asyncio.Task] = None

    async def start(self) -> None:
        """Démarre la boucle de surveillance (à appeler dans le lifespan)."""
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        """Arrête proprement la tâche de surveillance."""
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _loop(self) -> None:
        while True:
            await asyncio.sleep(self._interval)
            # 1. Vérification Postgres + Redis.
            try:
                await self._check_fn()
                if self._failures > 0:
                    logger.info(
                        "Auto-surveillance SOC : dépendances retrouvées (retour à la normale)"
                    )
                self._failures = 0
                self._incident_raised = False
            except Exception as exc:  # noqa: BLE001
                self._failures += 1
                logger.error(
                    "Auto-surveillance SOC : échec n°%d de vérification de santé (%s)",
                    self._failures,
                    exc,
                )
                if (
                    self._failures >= self._max_failures
                    and self._incident_sink is not None
                    and not self._incident_raised
                ):
                    await self._raise_internal_incident()
                    self._incident_raised = True

            # 2. Vérification du worker (DLQ, pending) + métriques Prometheus.
            try:
                if self._worker_check_fn is not None:
                    worker_health = await self._worker_check_fn()
                    status = str(worker_health.get("status", "inconnu"))
                    dlq_size = int(worker_health.get("dlq_size", 0) or 0)
                    pending = int(worker_health.get("pending_messages", 0) or 0)
                    soc_metrics.METRICS.gauge(
                        SOC_WORKER_HEALTH,
                        1.0 if status == "ok" else 0.0,
                    )
                    soc_metrics.METRICS.gauge(SOC_WORKER_DLQ_SIZE, float(dlq_size))
                    if status != "ok":
                        logger.warning(
                            "Worker dégradé : status=%s dlq=%s pending=%s",
                            status,
                            dlq_size,
                            pending,
                        )
            except Exception as exc:  # noqa: BLE001
                logger.exception("Échec de la vérification de santé du worker : %s", exc)
                soc_metrics.METRICS.gauge(SOC_WORKER_HEALTH, 0.0)

    async def _raise_internal_incident(self) -> None:
        """Crée un incident interne et émet une notification SOAR."""
        alert = FiredAlert(
            rule_id="soc_health_monitor",
            rule_name="Surveillance de la santé du SIEM",
            severity="Critical",
            attack_type="soc_unavailable",
            source_ip=None,
            dest_ip=None,
            dest_port=None,
            protocol=None,
            count=self._failures,
            first_seen=datetime.now(UTC),
            last_seen=datetime.now(UTC),
            message=(
                f"Le SIEM SOC est indisponible depuis {self._failures} vérifications "
                f"consécutives (intervalle {self._interval}s)."
            ),
            mitre=[],
            phase=AttackPhase.UNKNOWN,
            playbook_id=None,
            agent_id="soc-health-monitor",
        )
        # Incident interne via le sink principal.
        try:
            if self._incident_sink is not None:
                await self._incident_sink(alert)
            logger.critical(
                "Incident interne créé : SIEM SOC indisponible (échecs=%d)",
                self._failures,
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception(
                "Impossible de créer l'incident interne de santé : %s", exc
            )

        # Notification SOAR (webhook/email) pour alerter les analystes.
        try:
            if self._soar_sink is not None:
                await self._soar_sink(alert)
                logger.info(
                    "Notification SOAR envoyée pour l'incident de santé (échecs=%d)",
                    self._failures,
                )
        except Exception as exc:  # noqa: BLE001
            logger.exception("Échec de l'envoi de la notification SOAR : %s", exc)
