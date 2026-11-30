"""API de lecture de l'indicateur de menace (v1).

Les endpoints sont en lecture seule : ils agrègent des signaux déjà persistés
et ne declenchent aucune action SOAR. La clé API est appliquée lors de
l'inclusion du routeur dans ``create_app``, comme pour les endpoints /stats/*.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from soc_platform.config.loader import load_threat_vectors
from soc_platform.threat.indicator import compute_threat_indicator
from soc_platform.threat.vectors import aggregate_vectors, build_catalog

router = APIRouter(prefix="/threat", tags=["menace"])


@router.get("/catalog", response_model=dict)
async def threat_catalog() -> dict[str, Any]:
    """Taxonomie statique des vecteurs : libellés, familles, tactiques, techniques."""
    return build_catalog(load_threat_vectors())


@router.get("/vectors", response_model=dict)
async def threat_vectors(
    request: Request,
    hours: int = Query(24, ge=1, le=720),
    agent_id: str | None = None,
    limit: int = Query(10, ge=1, le=10),
) -> dict[str, Any]:
    """Vecteurs d'attaque agrégés, normalisés et annotés (tactique, FP, tendance)."""
    store = request.app.state.store
    if store is None:
        raise HTTPException(status_code=503, detail="store indisponible")

    rows = await store.get_threat_vectors(hours=hours, agent_id=agent_id)
    vectors = aggregate_vectors(rows, load_threat_vectors())[:limit]
    return {
        "hours": hours,
        "generated_at": datetime.now(UTC).isoformat(),
        "count": len(vectors),
        "vectors": vectors,
    }


@router.get("/indicator", response_model=dict)
async def threat_indicator(
    request: Request,
    hours: int = Query(24, ge=1, le=720),
    agent_id: str | None = None,
) -> dict[str, Any]:
    """Renvoie un score 0-100 explicable, sa tendance et ses facteurs."""
    store = request.app.state.store
    if store is None:
        raise HTTPException(status_code=503, detail="store indisponible")

    signals = dict(await store.get_threat_signals(hours=hours, agent_id=agent_id))
    previous = signals.pop("previous", None) or {}

    # Une fenetre precedente sans alerte ne prouve pas une baisse du risque :
    # la tendance est alors non calculable (None).
    previous_score = None
    if previous.get("alert_count"):
        previous_score = compute_threat_indicator(previous, window_hours=hours)["score"]

    result = compute_threat_indicator(
        signals, previous_score=previous_score, window_hours=hours
    )
    result["generated_at"] = datetime.now(UTC).isoformat()
    result["data_quality"] = {
        "alerts": int(signals.get("alert_count") or 0),
        "events": int(signals.get("event_count") or 0),
        "enrichments": int(signals.get("enrichment_count") or 0),
    }
    return result
