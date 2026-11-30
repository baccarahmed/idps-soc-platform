"""Tests reels (pas de replique source) de l'authentification/RBAC/CSRF du SOC.

F-05 : le role est derive cote serveur de la cle authentifiee ; l'en-tete
client ``X-User-Role`` n'est plus une preuve d'identite.
H2 : une mutation authentifiee par cookie exige un jeton CSRF, y compris au
premier appel (plus d'exemption « bootstrap »).
"""

from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient

from soc_platform.api.security import role_for_credential
from soc_platform.api.server import create_app
from soc_platform.collector.queue import InMemoryQueue
from soc_platform.config.settings import Settings


class _Store:
    async def get_pending_blocks(self):
        return []


def _settings() -> Settings:
    secret = lambda: os.urandom(32).hex()  # noqa: E731 - 64 caracteres, aucun motif faible
    return Settings(
        app_env="development",
        auth_disabled=False,
        db_password=secret(),
        soc_api_key=secret(),
        agent_1_key=secret(),
        agent_2_key=secret(),
        agent_3_key=secret(),
        agent_block_key=secret(),
        soc_default_role="analyst",
        soc_role_keys=(f"admin={secret()},analyst_senior={secret()}"),
    )


def _client(settings: Settings) -> TestClient:
    async def _block(ip, ttl, reason):
        return {"ip": ip, "ttl": ttl, "reason": reason}

    app = create_app(
        settings=settings,
        queue=InMemoryQueue(),
        store=_Store(),
        block_fn=_block,
        syslog_enabled=False,
    )
    return TestClient(app)


def test_role_is_derived_from_authenticated_key_not_header() -> None:
    settings = _settings()
    admin_key = settings.soc_role_keys.split("admin=", 1)[1].split(",", 1)[0]
    assert role_for_credential(settings, settings.soc_api_key) == "analyst"
    assert role_for_credential(settings, admin_key) == "admin"

    with _client(settings) as client:
        # Un client tente d'elever son privilege via l'en-tete client.
        response = client.get(
            "/block/pending",
            headers={"X-API-Key": settings.soc_api_key, "X-User-Role": "admin"},
        )
        assert response.status_code == 403
        # La cle de role configuree cote serveur autorise l'ecriture.
        response = client.get("/block/pending", headers={"X-API-Key": admin_key})
        assert response.status_code == 200


def test_cookie_mutations_require_csrf_even_without_bootstrap_cookie() -> None:
    settings = _settings()
    admin_key = settings.soc_role_keys.split("admin=", 1)[1].split(",", 1)[0]
    with _client(settings) as client:
        client.cookies.set("soc_api_key", admin_key)
        # Ancienne exemption « bootstrap » : plus autorisee.
        assert client.post("/block", json={"ip": "10.0.0.1"}).status_code == 403
        client.cookies.set("csrf_token", "token-valide")
        assert (
            client.post(
                "/block",
                json={"ip": "10.0.0.1"},
                headers={"X-CSRF-Token": "token-valide"},
            ).status_code
            == 200
        )


def test_header_api_key_clients_stay_functional_without_csrf() -> None:
    settings = _settings()
    admin_key = settings.soc_role_keys.split("admin=", 1)[1].split(",", 1)[0]
    with _client(settings) as client:
        response = client.post(
            "/block",
            json={"ip": "10.0.0.1"},
            headers={"X-API-Key": admin_key},
        )
        assert response.status_code == 200


@pytest.mark.parametrize("role", ["analyst", "analyst_senior", "admin"])
def test_role_keys_resolution(role: str) -> None:
    settings = _settings()
    key = os.urandom(32).hex()
    settings.soc_role_keys += f",{role}={key}"
    assert role_for_credential(settings, key) == role
