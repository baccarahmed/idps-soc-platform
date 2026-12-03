"""Pipeline vertical : persistance -> correlation -> incident -> SOAR.

A chaque lot d'evenements consomme de la file durable (BNF02), le worker :
  1. persiste (store, deduplication idempotente, BF02) ;
  2. fait passer chaque evenement dans le moteur de correlation (BF03) ;
  3. pour chaque alerte tiree, cree/met a jour l'incident (BF04) et execute
     le playbook associe (BF06, blocage + audit).

Toutes les dependances (persist, incident_sink, soar, engine) sont injectees :
le pipeline est donc entierement testable hors Redis/Timescale.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable

from soc_platform.correlation.engine import CorrelationEngine, FiredAlert
from soc_platform.monitoring import metrics as soc_metrics
from soc_platform.monitoring.metrics import (
    SOC_ALERTS_FIRED_TOTAL,
    SOC_EVENTS_INGESTED_TOTAL,
    SOC_INCIDENTS_CREATED_TOTAL,
)
from soc_platform.normalizer.idps_adapter import normalize_event_type

logger = logging.getLogger(__name__)

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def severity_meets_threshold(severity: str | None, min_severity: str = "High") -> bool:
    """Retourne True si la severite atteint le seuil minimum de creation d'incident."""
    sev = _SEVERITY_RANK.get(str(severity or "").lower(), -1)
    minimum = _SEVERITY_RANK.get(str(min_severity or "High").lower(), 3)
    return sev >= minimum


PersistFn = Callable[[list[dict]], Awaitable[int]]
AlertPersistFn = Callable[[dict], Awaitable[int]]
IncidentSink = Callable[[FiredAlert], Awaitable[int | None]]
EnrichmentSink = Callable[[int, list[dict]], Awaitable[list[dict]]]


class Pipeline:
    """Etape de traitement d'un lot d'evenements du worker."""

    def __init__(
        self,
        engine: CorrelationEngine,
        persist: PersistFn,
        incident_sink: IncidentSink,
        soar=None,
        enrichment: EnrichmentSink | None = None,
        alert_persist: AlertPersistFn | None = None,
        min_incident_severity: str = "High",
    ) -> None:
        self._engine = engine
        self._persist = persist
        self._incident_sink = incident_sink
        self._soar = soar  # expose async run(alert, incident_id)
        self._enrichment = enrichment  # expose async run(incident_id, observables)
        self._alert_persist = alert_persist  # persiste les alertes en DB
        self._min_incident_severity = min_incident_severity

    async def run(self, events: list[dict]) -> int:
        """Persiste puis traite ; retourne le nombre d'evenements inseres."""
        start = time.monotonic()
        inserted = await self._persist(events)
        soc_metrics.METRICS.inc(
            SOC_EVENTS_INGESTED_TOTAL,
            {"count": str(len(events))},
        )
        for event in events:
            # Normalise le libellé brut du capteur IDPS avant correlation
            # (ex: "SYN Flood détecté (501 paquets syn en 5s)." -> "syn_flood")
            # afin que les règles YAML (qui attendent des codes courts) puissent matcher.
            event["event_type"] = normalize_event_type(event.get("event_type"))
            fired = await self._engine.process(event)
            for alert in fired:
                await self._dispatch(alert)
        latency = time.monotonic() - start
        soc_metrics.METRICS.gauge(
            soc_metrics.SOC_PROCESSING_LATENCY_SECONDS,
            round(latency, 4),
        )
        return inserted

    async def _dispatch(self, alert: FiredAlert) -> None:
        incident_id = None
        create_incident = severity_meets_threshold(alert.severity, self._min_incident_severity)
        if self._incident_sink is not None and create_incident:
            incident_id = await self._incident_sink(alert)
            if incident_id is not None:
                soc_metrics.METRICS.inc(SOC_INCIDENTS_CREATED_TOTAL)

        # Persiste l'alerte en base (table alerts) pour qu'elle soit
        # lisible via GET /alerts et le dashboard.
        if self._alert_persist is not None:
            try:
                await self._alert_persist(
                    {
                        "agent_id": alert.agent_id,
                        "attack_type": alert.attack_type,
                        "severity": alert.severity,
                        "source_ip": alert.source_ip,
                        "dest_ip": alert.dest_ip,
                        "rule_id": alert.rule_id,
                        "message": alert.message,
                        "decision": "monitor",
                        "blocked": False,
                        "ts": alert.first_seen,
                        "incident_id": incident_id,
                        "phase": alert.phase,
                        "mitre_technique": alert.mitre[0] if alert.mitre else None,
                        # Migration 0007 : conserve toutes les techniques sans
                        # modifier la colonne historique ni le moteur de corrélation.
                        "mitre_techniques": list(alert.mitre) if alert.mitre else [],
                    }
                )
            except Exception:  # noqa: BLE001 - l'alerte est deja traitee, on ne bloque pas
                logger.exception("impossible de persister l'alerte %s", alert.rule_id)

        soc_metrics.METRICS.inc(SOC_ALERTS_FIRED_TOTAL, {"rule_id": alert.rule_id})

        # Enrichissement TI des observables de l'alerte (BF05).
        if self._enrichment is not None and incident_id is not None:
            observables: list[dict] = []
            if alert.source_ip:
                observables.append({"type": "ip", "value": alert.source_ip})
            if alert.dest_ip:
                observables.append({"type": "ip", "value": alert.dest_ip})
            if observables:
                try:
                    await self._enrichment(incident_id, observables)
                except Exception:  # noqa: BLE001 - l'enrichissement ne bloque jamais
                    logger.exception("enrichissement TI echoue pour alerte %s", alert.rule_id)

        # SOAR : declenche uniquement pour les alertes qualifiantes (High/Critical
        # par defaut) afin d'eviter des actions sur des incidents non crees.
        if self._soar is not None and create_incident:
            results = await self._soar.run(alert, incident_id)
            logger.info(
                "alerte %s (src=%s) : playbook=%s, %d actions",
                alert.rule_id,
                alert.source_ip,
                alert.playbook_id,
                len(results),
            )
