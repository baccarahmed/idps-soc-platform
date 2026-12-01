"""Authentification, RBAC et CSRF partages par les API SOC.

SECURITE (F-05/H2) : le role n'est PLUS lu dans un en-tete client
(``X-User-Role``) ni dans une variable de build (``VITE_USER_ROLE``). Il est
derive cote serveur de la credential qui a effectivement authentifie la
requete (en-tete ``X-API-Key`` ou cookie HttpOnly ``soc_api_key``).

Trois niveaux sont reconnus : ``analyst`` (lecture), ``analyst_senior`` et
``admin`` (ecriture). Les cles de role sont declarees cote serveur via
``SOC_ROLE_KEYS=admin=<cle>,analyst_senior=<cle>``. La cle principale
``SOC_API_KEY`` conserve un role par defaut (``SOC_DEFAULT_ROLE``) pour la
retro-compatibilite ; en production, le défaut est ``analyst`` afin d'obliger
a declarer des cles de role distinctes pour les operations sensibles.

La protection CSRF (double-submit) s'applique aux requetes authentifiees par
cookie. Les clients qui presentent une cle dans ``X-API-Key`` sont exemptes :
un en-tete ne peut pas etre ajoute automatiquement par un site tiers sans
preflight CORS, et il n'est pas attache par le navigateur comme un cookie.
"""

from __future__ import annotations

import hmac
from typing import Any

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader

from soc_platform.config import settings as settings_module
from soc_platform.config.settings import Settings

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

ALLOWED_ROLES: tuple[str, ...] = ("analyst", "analyst_senior", "admin")
WRITE_ROLES: tuple[str, ...] = ("analyst_senior", "admin")
_ROLE_RANK: dict[str, int] = {role: rank for rank, role in enumerate(ALLOWED_ROLES)}


def _same(left: str, right: str) -> bool:
    """Comparaison en temps constant, y compris pour les caracteres non ASCII."""
    if not left or not right:
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _settings_for(request: Request | None) -> Settings:
    """Reglages injectes dans l'application, sinon reglages globaux."""
    if request is not None:
        app_settings = getattr(getattr(request.app, "state", None), "settings", None)
        if app_settings is not None:
            return app_settings
    # Acces via le module (et non une reference locale) pour respecter les
    # monkeypatch de get_settings dans les tests.
    return settings_module.get_settings()


def role_keys(settings: Settings) -> dict[str, str]:
    """Parse ``SOC_ROLE_KEYS`` (``role=cle,role=cle``) sans jamais reveler la cle."""
    mapping: dict[str, str] = {}
    raw = getattr(settings, "soc_role_keys", "") or ""
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry or "=" not in entry:
            continue
        role, key = (part.strip().lower() for part in entry.split("=", 1))
        if role in ALLOWED_ROLES and key:
            mapping[role] = key
    return mapping


def accepted_keys(settings: Settings) -> list[str]:
    """Toutes les credentials acceptees (cle SOC, cles de role, cles agents)."""
    keys = [
        settings.soc_api_key,
        *role_keys(settings).values(),
        *(getattr(settings, "agent_keys", None) or []),
    ]
    return [key for key in keys if key]


def default_role(settings: Settings) -> str:
    """Role de la cle SOC principale quand aucune cle de role ne correspond."""
    configured = getattr(settings, "soc_default_role", "") or ""
    if configured in ALLOWED_ROLES:
        return configured
    # En production, la cle partagee ne doit pas donner l'ecriture par defaut.
    return "admin" if getattr(settings, "app_env", "development") != "production" else "analyst"


def role_for_credential(settings: Settings, credential: str) -> str:
    """Derive le role de la credential authentifiee (jamais d'en-tete client)."""
    if getattr(settings, "auth_disabled", False):
        # En production, l'authentification ne doit jamais etre desactivee ;
        # si cela survient malgre tout, on ne confie surtout pas le role
        # admin par defaut (defense en profondeur).
        if getattr(settings, "app_env", "development") == "production":
            return default_role(settings)
        return "admin"
    matched = [
        role for role, key in role_keys(settings).items() if _same(credential, key)
    ]
    if matched:
        # Une cle ne doit pas etre declaree pour plusieurs roles ; en cas de
        # doublon, le role le plus eleve gagne de facon deterministe.
        return max(matched, key=lambda role: _ROLE_RANK[role])
    if _same(credential, settings.soc_api_key):
        return default_role(settings)
    return "analyst"


def resolve_credential(
    settings: Settings,
    request: Request,
    api_key: str | None,
    *,
    required: bool = True,
) -> str | None:
    """Valide la credential (header puis cookie) et la renvoie.

    Toutes les cles sont comparees, sans arret premature, pour ne pas
    introduire de differences de temps de reponse exploitables.
    """
    if getattr(settings, "auth_disabled", False):
        # En production, l'authentification ne doit jamais etre desactivee ;
        # si cela survient malgre tout, on refuse toute requete (503)
        # au lieu de laisser passer une authentification fantome.
        if getattr(settings, "app_env", "development") == "production":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentification mal configuree",
            )
        return "disabled"
    supplied = api_key or request.cookies.get("soc_api_key", "")
    if not supplied:
        if required:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Cle API requise ou invalide",
            )
        return None
    matched = False
    for key in accepted_keys(settings):
        matched = _same(supplied, key) or matched
    if not matched:
        if required:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Cle API requise ou invalide",
            )
        return None
    return supplied


async def verify_api_key(
    request: Request,
    api_key: str | None = Security(api_key_header),
) -> str:
    """Dependance : authentifie la requete via header ou cookie HttpOnly."""
    credential = resolve_credential(_settings_for(request), request, api_key)
    return credential or ""


async def get_user_role(
    request: Request,
    api_key: str | None = Security(api_key_header),
) -> str:
    """Dependance : role derive cote serveur de la credential authentifiee."""
    settings = _settings_for(request)
    credential = resolve_credential(settings, request, api_key)
    return role_for_credential(settings, credential or "")


def require_role(allowed: tuple[str, ...] = WRITE_ROLES):
    """Fabrique une dependance RBAC basee sur le role serveur."""

    async def _checker(role: str = Depends(get_user_role)) -> str:
        if role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role insuffisant : '{role}' (requis : {', '.join(allowed)})",
            )
        return role

    return _checker


async def verify_csrf(
    request: Request,
    api_key: str | None = Security(api_key_header),
) -> bool:
    """Dependance CSRF : double-submit pour les sessions par cookie uniquement.

    L'ancienne exemption « bootstrap » (absence de cookie csrf_token) est
    supprimee : une mutation authentifiee par cookie sans jeton CSRF est
    refusee. Les clients ``X-API-Key`` restent fonctionnels.
    """
    settings = _settings_for(request)
    if getattr(settings, "auth_disabled", False):
        return True
    # Une cle explicite dans l'en-tete n'est pas envoyee automatiquement par
    # un navigateur : pas de risque CSRF pour ce mode d'authentification.
    if api_key and any(_same(api_key, key) for key in accepted_keys(settings)):
        return True
    cookie = request.cookies.get("csrf_token", "")
    header = request.headers.get("x-csrf-token", "")
    if not cookie or not header or not _same(header, cookie):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token invalide ou manquant",
        )
    return True


def credential_from_any(settings: Settings, api_key: str) -> str | None:
    """Valide une cle fournie au login sans acceder a la requete HTTP."""
    if getattr(settings, "auth_disabled", False):
        # En production, l'authentification ne doit jamais etre desactivee ;
        # on refuse toute credential (echec ferme) au lieu d'accepter une
        # cle fantome au login.
        if getattr(settings, "app_env", "development") == "production":
            return None
        return api_key or "disabled"
    for key in accepted_keys(settings):
        if _same(api_key, key):
            return api_key
    return None


__all__: list[Any] = [
    "ALLOWED_ROLES",
    "WRITE_ROLES",
    "api_key_header",
    "accepted_keys",
    "credential_from_any",
    "default_role",
    "get_user_role",
    "require_role",
    "resolve_credential",
    "role_for_credential",
    "role_keys",
    "verify_api_key",
    "verify_csrf",
]
