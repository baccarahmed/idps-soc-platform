"""Endpoint REST du collecteur (BF01) : les sources poussent leurs evenements.

  POST /events        - un evenement normalise isole ;
  POST /events/batch  - un lot (generateur V1, rejeu IDPS, integration V9) ;
  POST /events/idps   - alertes JSON brutes du capteur IDPS (V9) : normalisees
                        cote serveur via ``from_idps_alert`` avant mise en file.

Chaque evenement est valide (``NormalizedEvent``) avant d'etre place dans la
file durable Redis Streams (BNF02). Authentification par cle API ``X-API-Key``
(BNF03) : cle SOC globale ou cle d'un capteur declare.
"""

from __future__ import annotations

import hmac
import logging

from fastapi import APIRouter, HTTPException, Request

from soc_platform.normalizer.normalizer import from_idps_alert
from soc_platform.normalizer.schema import NormalizedEvent

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/events", tags=["collecte"])

# Limites d'ingestion (P0-6) : empeche un client de saturer la file Redis
# Streams / la memoire du worker avec un lot geant.
MAX_BATCH_SIZE: int = 1000
MAX_BODY_BYTES: int = 10 * 1024 * 1024  # 10 Mo


def _authorized(request: Request) -> bool:
    settings = request.app.state.settings
    # Si AUTH_DISABLED=true, l'authentification est desactivee.
    if settings.auth_disabled:
        return True
    key = request.headers.get("x-api-key") or ""
    candidates = [settings.soc_api_key, *settings.agent_keys]
    return any(hmac.compare_digest(key, candidate) for candidate in candidates)


def _credential_label(request: Request) -> str | None:
    """Identifie le capteur emetteur d'apres sa cle API (BF02/BNF03).

    Renvoie ``agent-1/2/3`` ou ``suricata-1`` pour une cle de capteur, et
    ``None`` pour la cle SOC globale (l'emetteur choisit alors son agent_id).
    """
    settings = request.app.state.settings
    key = request.headers.get("x-api-key") or ""
    pairs = [
        ("agent-1", getattr(settings, "agent_1_key", "")),
        ("agent-2", getattr(settings, "agent_2_key", "")),
        ("agent-3", getattr(settings, "agent_3_key", "")),
        ("suricata-1", getattr(settings, "agent_suricata_key", "")),
    ]
    for label, candidate in pairs:
        if candidate and hmac.compare_digest(key, candidate):
            return label
    # Cle SOC globale (ou inconnue) : l'emetteur choisit son agent_id.
    if settings.soc_api_key and hmac.compare_digest(key, settings.soc_api_key):
        return None
    return None


def _reject() -> HTTPException:
    logger.warning("ingestion refusee : cle API invalide")
    return HTTPException(status_code=401, detail="cle API invalide")


async def _enqueue(request: Request, payload: list[NormalizedEvent]) -> dict:
    queue = request.app.state.queue
    body = [event.as_dict() for event in payload]
    message_ids = await queue.push(body)
    return {
        "accepted": len(body),
        "stream": request.app.state.settings.redis_stream,
        "ids": message_ids,
    }


@router.post("/batch", status_code=202)
async def ingest_batch(payload: list[NormalizedEvent], request: Request) -> dict:
    """Ingestion d'un lot d'evenements normalises (BF01/BNF02)."""
    if not _authorized(request):
        raise _reject()
    # Limite de taille du lot (P0-6).
    if len(payload) > MAX_BATCH_SIZE:
        raise HTTPException(
            status_code=413,
            detail=f"lot trop grand : {len(payload)} > {MAX_BATCH_SIZE} evenements",
        )
    # Limite de taille du corps (P0-6).
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > MAX_BODY_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=f"corps trop grand : {content_length} > {MAX_BODY_BYTES} octets",
                )
        except ValueError:
            pass
    # Identite du capteur : une cle de capteur force son agent_id, la cle
    # globale SOC laisse l'emetteur choisir.
    label = _credential_label(request)
    if label is not None:
        for event in payload:
            event.agent_id = label
    return await _enqueue(request, payload)


@router.post("", status_code=202)
async def ingest_one(payload: NormalizedEvent, request: Request) -> dict:
    """Ingestion d'un evenement isole (BF01/BNF02)."""
    if not _authorized(request):
        raise _reject()
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > MAX_BODY_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=f"corps trop grand : {content_length} > {MAX_BODY_BYTES} octets",
                )
        except ValueError:
            pass
    label = _credential_label(request)
    if label is not None:
        payload.agent_id = label
    return await _enqueue(request, [payload])


@router.post("/idps", status_code=202)
async def ingest_idps(request: Request) -> dict:
    """Ingestion d'alertes IDPS brutes (V9, BF01/BF02).

    Accepte un objet ou une liste d'objets d'alerte ; chaque alerte est
    normalisee via ``from_idps_alert`` (les inexploitables sont comptees dans
    ``rejected`` sans interrompre le lot, robustesse BNF02).

    ``agent_id`` : pris depuis le payload s'il est fourni (l'emetteur est de
    toute facon authentifie par sa cle API, donc l'identite est deja controlee
    en amont). Repli sur ``_agent_label`` (cle API) quand le champ est absent.
    """
    if not _authorized(request):
        raise _reject()
    try:
        payload = await request.json()
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="corps JSON invalide") from exc
    if not isinstance(payload, (dict, list)):
        raise HTTPException(status_code=400, detail="objet ou liste attendu")
    items = payload if isinstance(payload, list) else [payload]
    label = _credential_label(request)
    # Une cle de capteur force son agent_id (pas de spoofing possible).
    # La cle SOC globale laisse l'emetteur choisir.
    fallback_agent_id = label if label is not None else "idps-agent"
    events: list[NormalizedEvent] = []
    rejected = 0
    for item in items:
        if label is not None:
            item_agent_id = label
        else:
            item_agent_id = (
                (item.get("agent_id") or fallback_agent_id)
                if isinstance(item, dict)
                else fallback_agent_id
            )
        event = from_idps_alert(item, agent_id=item_agent_id)
        if event is None:
            rejected += 1
        else:
            events.append(event)
    result = await _enqueue(request, events)
    result["rejected"] = rejected
    return result
