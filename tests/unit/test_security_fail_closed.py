"""Tests d'echec ferme (fail-closed) pour l'authentification en production.

F-05 : une instance en production ne doit jamais demarrer ni s'executer avec
l'authentification desactivee (``AUTH_DISABLED=true`` / ``APP_ENV=production``).
"""

from __future__ import annotations

import os

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from soc_platform.api.security import resolve_credential, role_for_credential
from soc_platform.api.server import create_app
from soc_platform.collector.queue import InMemoryQueue
from soc_platform.config.settings import Settings


def _secret() -> str:
    return os.urandom(32).hex()  # 64 caracteres, aucun motif faible


def _production_settings(auth_disabled: bool = False) -> Settings:
    return Settings(
        app_env="production",
        auth_disabled=auth_disabled,
        db_password=_secret(),
        soc_api_key=_secret(),
        agent_1_key=_secret(),
        agent_2_key=_secret(),
        agent_3_key=_secret(),
        agent_block_key=_secret(),
        soc_default_role="analyst",
        soc_role_keys=(f"admin={_secret()},analyst_senior={_secret()}"),
        redis_password=_secret(),
    )


def test_production_refuses_auth_disabled() -> None:
    """L'instanciation de Settings en production avec AUTH_DISABLED=True
    doit lever ValueError mentionnant AUTH_DISABLED."""
    with pytest.raises(ValueError, match="AUTH_DISABLED"):
        _production_settings(auth_disabled=True)


def test_resolve_credential_refuses_bypass_in_production() -> None:
    """Quand auth est desactivee en production, resolve_credential leve
    HTTPException 503 au lieu de retourner 'disabled'."""
    settings = Settings.construct(app_env="production", auth_disabled=True)
    class _Request:
        app = type("app", (), {"state": type("state", (), {"settings": None})()})()
    with pytest.raises(HTTPException) as exc:
        resolve_credential(settings, request=_Request(), api_key=None)
    assert exc.value.status_code == 503


def test_production_with_auth_disabled_start_fails_closed() -> None:
    """L'API ne peut pas etre construite en production avec
    AUTH_DISABLED=True (refus prealable au niveau des reglages)."""
    with pytest.raises(ValueError, match="AUTH_DISABLED"):
        _production_settings(auth_disabled=True)


def test_role_for_credential_not_admin_in_production_bypass() -> None:
    """Meme en cas de contournement theorique, le role ne doit pas etre
    admin par defaut quand l'authentification est desactivee en production."""
    settings = Settings.construct(app_env="production", auth_disabled=True)
    assert role_for_credential(settings, "") != "admin"


def test_development_bypass_still_works() -> None:
    """La contournement AUTH_DISABLED en developpement reste fonctionnel
    (pas de regression du mode dev)."""
    settings = Settings.construct(app_env="development", auth_disabled=True)
    assert resolve_credential(settings, request=None, api_key=None) == "disabled"
    assert role_for_credential(settings, "") == "admin"
