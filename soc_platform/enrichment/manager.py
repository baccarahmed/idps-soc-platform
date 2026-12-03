"""Gestionnaire d'enrichissement (BF05/P0.4).

Declenche l'enrichissement TI des observables (IP) et persiste les resultats.
Best-effort : l'enrichissement ne bloque jamais le pipeline.
"""

from __future__ import annotations

import logging

from soc_platform.config.settings import Settings
from soc_platform.db.store import AsyncEventStore
from soc_platform.enrichment.ti import TiClient

logger = logging.getLogger(__name__)


class EnrichmentManager:
    """Orchestre l'enrichissement TI des observables d'un incident."""

    def __init__(self, settings: Settings, store: AsyncEventStore) -> None:
        self._settings = settings
        self._store = store
        self._ti = TiClient(settings)

    async def close(self) -> None:
        await self._ti.close()

    async def enrich_incident(self, incident_id: int, observables: list[dict]) -> list[dict]:
        results: list[dict] = []
        for obs in observables:
            obs_type = str(obs.get("type") or "ip")
            if obs_type != "ip":
                continue
            value = obs.get("value")
            if not value:
                continue
            value = str(value)
            observable_id = None
            try:
                observable_id = await self._store.get_or_create_observable(
                    incident_id, obs_type, value
                )
            except Exception:  # noqa: BLE001
                logger.exception("creation observable echouee pour %s", value)

            # Idempotence: si deja enrichi pour cet incident/source/observable, on saute.
            try:
                if await self._store.has_enrichment(incident_id, "threat_intel", value):
                    results.append(
                        {
                            "observable": value,
                            "ti": {"observable": value, "cached": True, "skipped": True},
                        }
                    )
                    continue
            except Exception:  # noqa: BLE001
                logger.debug("verification idempotence enrichissement echouee", exc_info=True)

            try:
                ti = await self._ti.check_ip(value)
            except Exception:  # noqa: BLE001
                logger.exception("enrichissement TI echoue pour %s", value)
                ti = {
                    "observable": value,
                    "type": "ip",
                    "verdict": "error",
                    "score": 0,
                    "malicious": False,
                    "sources": {},
                }

            ti.setdefault("observable", value)
            ti.setdefault("type", obs_type)
            rows = [
                {
                    "observable_id": observable_id,
                    "incident_id": incident_id,
                    "source": "threat_intel",
                    "status": "ok",
                    "score": ti.get("score", 0),
                    "verdict": ti.get("verdict", "unknown"),
                    "detail": ti,
                }
            ]
            for src, detail in (ti.get("sources") or {}).items():
                if not isinstance(detail, dict):
                    continue
                detail = {**detail, "observable": value}
                rows.append(
                    {
                        "observable_id": observable_id,
                        "incident_id": incident_id,
                        "source": str(src),
                        "status": str(detail.get("status", "ok")),
                        "score": int(detail.get("score", 0) or 0),
                        "verdict": (
                            "malicious"
                            if detail.get("malicious")
                            else "suspicious" if detail.get("suspicious") else "clean"
                        ),
                        "detail": detail,
                    }
                )
            for row in rows:
                try:
                    await self._store.insert_enrichment(row)
                except Exception:  # noqa: BLE001
                    logger.exception(
                        "persistance enrichissement echouee pour %s/%s", value, row.get("source")
                    )
            results.append({"observable": value, "ti": ti})
        return results

    async def push_misp_indicator(
        self, value: str, indicator_type: str = "ip-src", comment: str = ""
    ) -> dict:
        return await self._ti.push_misp_indicator(
            value, indicator_type=indicator_type, comment=comment
        )
