"""API de gestion des règles de corrélation (Phase 4 - D-4.1 / D-4.4).

Permet de lister, lire, modifier et supprimer les règles YAML de corrélation
depuis le dashboard. Toute modification est persistée sur disque et déclenche
un rechargement à chaud du moteur de corrélation (multi-instance compatible).
"""

from __future__ import annotations

import hmac
import json
import logging
import re
from pathlib import Path
from typing import Any

import yaml
from fastapi import APIRouter, HTTPException, Request, Security, status, Depends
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
from soc_platform.config.models import Rule
from soc_platform.config.loader import load_rules

router = APIRouter(prefix="/rules", tags=["regles de correlation"])
logger = logging.getLogger(__name__)

# Repertoire des regles declaratives (meme emplacement que le chargeur).
RULES_DIR = Path(__file__).resolve().parent.parent.parent / "soc_platform" / "config" / "rules"

# SECURITE (P1-4) : un identifiant de regle ne peut contenir que des
# caracteres sûrs (pas de slash, pas de point, pas de traversal).
_RULE_ID_RE = re.compile(r"^[a-z0-9_-]+$")

# ------------------------------------------------------------------ RBAC / CSRF (F-05, H2)
# Dependances partagees avec le serveur principal : role derive de la cle
# authentifiee et double-submit CSRF obligatoire en session cookie.
_WRITE_ROLES = WRITE_ROLES


def _safe_rule_path(rule_id: str) -> Path:
    """Retourne le chemin canonique du fichier de regle, verifie dans RULES_DIR.

    Refuse tout identifiant invalide ou tout chemin resolu en dehors de
    RULES_DIR (protection contre le path traversal).
    """
    if not _RULE_ID_RE.match(rule_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Identifiant de regle invalide : '{rule_id}' (attendu ^[a-z0-9_-]+$)",
        )
    candidate = (RULES_DIR / f"{rule_id}.yaml").resolve()
    rules_dir_resolved = RULES_DIR.resolve()
    if rules_dir_resolved not in candidate.parents and candidate != rules_dir_resolved:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Chemin de regle hors du repertoire autorise : '{rule_id}'",
        )
    return candidate


# Alias conserve pour les tests existants : la verification est desormais
# centralisee dans soc_platform.api.security (cles de role incluses).
_verify_key = verify_api_key


def _find_rule(rule_id: str) -> Rule | None:
    """Recupere une regle par son ID depuis les fichiers YAML."""
    rules = load_rules(RULES_DIR)
    return next((r for r in rules if r.id == rule_id), None)


@router.get("", response_model=list[dict])
async def list_rules(api_key: str = Security(_verify_key)) -> list[dict]:
    """Liste toutes les regles de corrélation declaratives."""
    rules = load_rules(RULES_DIR)
    return [r.model_dump() for r in rules]


@router.get("/{rule_id}", response_model=dict)
async def get_rule(rule_id: str, api_key: str = Security(_verify_key)) -> dict:
    """Recupere une regle par son ID."""
    rule = _find_rule(rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Regle '{rule_id}' introuvable")
    return rule.model_dump()


@router.put("/{rule_id}", response_model=dict)
async def update_rule(
    rule_id: str,
    payload: dict,
    api_key: str = Security(_verify_key),
    _role: str = Depends(require_role(_WRITE_ROLES)),
    _csrf: bool = Depends(verify_csrf),
) -> dict:
    """Met a jour une regle existante et recharge le moteur a chaud.

    SECURITE (P3-1) : réservé aux rôles analyst_senior et admin (RBAC).
    """
    rule = _find_rule(rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Regle '{rule_id}' introuvable")

    # Fusionner les champs fournis avec les valeurs actuelles, puis valider.
    merged = {**rule.model_dump(), **payload}
    merged["id"] = rule_id  # l'ID ne doit pas changer

    # --- Normalisation des types envoyés par le frontend (YAML parsé manuellement) ---
    # Les champs numériques peuvent arriver en chaîne depuis le parseur YAML du frontend.
    for int_field in ("window_seconds", "threshold"):
        if isinstance(merged.get(int_field), str):
            try:
                merged[int_field] = int(merged[int_field])
            except (ValueError, TypeError):
                merged[int_field] = rule.model_dump()[int_field]
    # Les champs liste peuvent arriver en chaîne séparée par des virgules.
    for list_field in ("group_by", "mitre"):
        val = merged.get(list_field)
        if isinstance(val, str):
            merged[list_field] = [v.strip() for v in val.split(",") if v.strip()]
        elif val is None:
            merged[list_field] = rule.model_dump()[list_field]

    try:
        updated = Rule.model_validate(merged)
    except ValidationError as exc:
        # F-30 : le detail Pydantic peut refleter la structure interne du modele.
        # Il reste dans les journaux serveur, le client recoit un message stable.
        logger.warning("Validation de regle refusee (%s) : %s", rule_id, exc)
        raise HTTPException(status_code=422, detail="Regle invalide") from exc

    # Persister sur disque (YAML).
    rule_file = _safe_rule_path(rule_id)
    if not rule_file.exists():
        raise HTTPException(status_code=404, detail=f"Fichier de regle '{rule_file.name}' introuvable")
    rule_file.write_text(
        yaml.dump(updated.model_dump(exclude_none=False), sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )

    # Rechargement a chaud du moteur de correlation (multi-instance compatible).
    try:
        from soc_platform.api.server import reload_correlation_engine
        await reload_correlation_engine()
    except Exception as reload_exc:
        # Le fichier YAML est deja ecrit ; le rechargement a chaud est optionnel
        # en cours d'execution. On logge mais on ne fait pas echouer la requete.
        import logging as _logging
        _logging.getLogger("soc.api.rules").warning(
            f"Rechargement a chaud echoue (ignore): {reload_exc}"
        )

    return updated.model_dump()


@router.delete("/{rule_id}", response_model=dict)
async def delete_rule(
    rule_id: str,
    api_key: str = Security(_verify_key),
    _role: str = Depends(require_role(_WRITE_ROLES)),
    _csrf: bool = Depends(verify_csrf),
) -> dict:
    """Supprime une regle de corrélation et recharge le moteur a chaud.

    SECURITE (P3-1) : réservé aux rôles analyst_senior et admin (RBAC).
    """
    rule = _find_rule(rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Regle '{rule_id}' introuvable")

    rule_file = _safe_rule_path(rule_id)
    if not rule_file.exists():
        raise HTTPException(status_code=404, detail=f"Fichier de regle '{rule_file.name}' introuvable")
    rule_file.unlink()

    from soc_platform.api.server import reload_correlation_engine

    await reload_correlation_engine()

    return {"deleted": rule_id}


@router.post("/reload", response_model=dict)
async def reload_rules(api_key: str = Security(_verify_key)) -> dict:
    """Force le rechargement a chaud du moteur de correlation depuis les YAML."""
    from soc_platform.api.server import reload_correlation_engine

    await reload_correlation_engine()
    return {"reloaded": True}
