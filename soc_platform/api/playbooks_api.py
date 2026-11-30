"""API CRUD des playbooks SOAR (BF08).

Fichiers YAML dans ``config/playbooks`` comme source declarative. Les endpoints
sont proteges par cle API/cookie, RBAC en ecriture et CSRF double-submit.
"""
from __future__ import annotations

import hmac
import logging
import re
from datetime import UTC, datetime
from pathlib import Path

import yaml
from fastapi import APIRouter, Depends, HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader
from pydantic import ValidationError

from soc_platform.api.security import (
    WRITE_ROLES,
    api_key_header,
    get_user_role,
    require_role,
    verify_api_key,
    verify_csrf,
)
from soc_platform.config.loader import load_playbooks
from soc_platform.config.models import Playbook
from soc_platform.config.settings import get_settings
from soc_platform.correlation.engine import FiredAlert
from soc_platform.db.models import AttackPhase

router = APIRouter(prefix="/playbooks", tags=["playbooks"])
logger = logging.getLogger(__name__)
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
PLAYBOOKS_DIR = get_settings().playbooks_dir
_ID_RE = re.compile(r"^[a-z0-9_-]+$")
_WRITE_ROLES = WRITE_ROLES


# Dependances partagees : role serveur et CSRF (F-05, H2).
_verify_key = verify_api_key


def _safe_path(playbook_id: str) -> Path:
    if not _ID_RE.match(playbook_id):
        raise HTTPException(status_code=400, detail="Identifiant de playbook invalide")
    candidate = (PLAYBOOKS_DIR / f"{playbook_id}.yaml").resolve()
    root = PLAYBOOKS_DIR.resolve()
    if root not in candidate.parents and candidate != root:
        raise HTTPException(status_code=400, detail="Chemin de playbook invalide")
    return candidate


def _find(playbook_id: str) -> Playbook | None:
    for pb in load_playbooks(PLAYBOOKS_DIR):
        if pb.id == playbook_id:
            return pb
    return None


@router.get("", response_model=list[dict])
async def list_playbooks(_api_key: str = Security(_verify_key)) -> list[dict]:
    return [pb.model_dump() for pb in load_playbooks(PLAYBOOKS_DIR)]


@router.post("", response_model=dict)
async def create_playbook(
    payload: dict,
    _api_key: str = Security(_verify_key),
    _role: str = Depends(require_role(_WRITE_ROLES)),
    _csrf: bool = Depends(verify_csrf),
) -> dict:
    try:
        pb = Playbook.model_validate(payload)
    except ValidationError as exc:
        # F-30 : trace cote serveur uniquement (la structure du modele ne doit
        # pas etre exposee a un client meme authentifie).
        logger.warning("Validation de playbook refusee : %s", exc)
        raise HTTPException(status_code=422, detail="Playbook invalide") from exc
    path = _safe_path(pb.id)
    if path.exists():
        raise HTTPException(status_code=409, detail="Playbook deja existant")
    path.write_text(yaml.dump(pb.model_dump(), sort_keys=False, allow_unicode=True), encoding="utf-8")
    return pb.model_dump()


@router.get("/{playbook_id}", response_model=dict)
async def get_playbook(playbook_id: str, _api_key: str = Security(_verify_key)) -> dict:
    pb = _find(playbook_id)
    if pb is None:
        raise HTTPException(status_code=404, detail="Playbook introuvable")
    return pb.model_dump()


@router.put("/{playbook_id}", response_model=dict)
async def put_playbook(
    playbook_id: str,
    payload: dict,
    _api_key: str = Security(_verify_key),
    _role: str = Depends(require_role(_WRITE_ROLES)),
    _csrf: bool = Depends(verify_csrf),
) -> dict:
    existing = _find(playbook_id)
    if existing is None:
        raise HTTPException(status_code=404, detail="Playbook introuvable")
    merged = {**existing.model_dump(), **payload, "id": playbook_id}
    try:
        pb = Playbook.model_validate(merged)
    except ValidationError as exc:
        # F-30 : trace cote serveur uniquement (la structure du modele ne doit
        # pas etre exposee a un client meme authentifie).
        logger.warning("Validation de playbook refusee : %s", exc)
        raise HTTPException(status_code=422, detail="Playbook invalide") from exc
    path = _safe_path(playbook_id)
    path.write_text(yaml.dump(pb.model_dump(), sort_keys=False, allow_unicode=True), encoding="utf-8")
    return pb.model_dump()


@router.delete("/{playbook_id}", response_model=dict)
async def delete_playbook(
    playbook_id: str,
    _api_key: str = Security(_verify_key),
    _role: str = Depends(require_role(_WRITE_ROLES)),
    _csrf: bool = Depends(verify_csrf),
) -> dict:
    path = _safe_path(playbook_id)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Playbook introuvable")
    path.unlink()
    return {"deleted": playbook_id}


@router.post("/{playbook_id}/run", response_model=dict)
async def run_playbook(
    playbook_id: str,
    request: Request,
    payload: dict | None = None,
    _api_key: str = Security(_verify_key),
    _role: str = Depends(require_role(_WRITE_ROLES)),
    _csrf: bool = Depends(verify_csrf),
) -> dict:
    pb = _find(playbook_id)
    if pb is None:
        raise HTTPException(status_code=404, detail="Playbook introuvable")
    soar = getattr(request.app.state, "soar", None)
    if soar is None:
        raise HTTPException(status_code=503, detail="Moteur SOAR indisponible")
    payload = payload or {}
    now = datetime.now(UTC)
    alert = FiredAlert(
        rule_id=str(payload.get("rule_id", "manual")),
        rule_name=str(payload.get("rule_name", pb.name)),
        severity=str(payload.get("severity", "High")),
        attack_type=str(payload.get("attack_type", playbook_id)),
        source_ip=payload.get("source_ip"),
        dest_ip=payload.get("dest_ip"),
        dest_port=payload.get("dest_port"),
        protocol=payload.get("protocol"),
        count=int(payload.get("count", 1)),
        first_seen=now,
        last_seen=now,
        message=str(payload.get("message", f"Execution manuelle du playbook {playbook_id}")),
        mitre=list(payload.get("mitre", [])),
        phase=AttackPhase.UNKNOWN,
        playbook_id=playbook_id,
        decision=str(payload.get("decision", "monitor")),
        agent_id=payload.get("agent_id"),
    )
    incident_id = payload.get("incident_id")
    # L'endpoint est déjà filtré par _WRITE_ROLES : l'exécution manuelle par un
    # analyste senior/admin vaut approbation explicite pour les playbooks
    # requires_approval (F-03). Le déclenchement automatique reste, lui, pending.
    if hasattr(soar, "run_playbook"):
        results = await soar.run_playbook(playbook_id, alert, incident_id, approved=True)
    else:
        alert.playbook_id = playbook_id
        results = await soar.run(alert, incident_id, approved=True)
    return {"playbook_id": playbook_id, "incident_id": incident_id, "results": results}
