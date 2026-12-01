"""Tests de durcissement de l'exposition API (P0-2 / P0-3 / P0-4).

- /metrics exige une cle API (Security(verify_api_key)).
- En production, /docs, /redoc et /openapi.json sont desactives (404).
- TrustedHostMiddleware rejette les Host non declares (400).
- Limite de taux sur /auth/login : cle login:{ip}, 5 req/min, puis 429
  avec en-tete Retry-After.

Tous les appels vers le client de test passent un en-tete ``Host`` valide
(``localhost`` est dans ``TRUSTED_HOSTS`` par defaut) car
TestClient emet par defaut ``testserver``, rejete par le middleware.
"""

from __future__ import annotations

import os

import pytest
from fastapi import status
from fastapi.testclient import TestClient

from soc_platform.api.server import create_app
from soc_platform.collector.queue import InMemoryQueue
from soc_platform.config.settings import Settings


def _secret() -> str:
    return os.urandom(32).hex()  # 64 caracteres, aucun motif faible


def _dev_settings() -> Settings:
    return Settings(
        app_env="development",
        auth_disabled=False,
        db_password=_secret(),
        soc_api_key=_secret(),
        agent_1_key=_secret(),
        agent_2_key=_secret(),
        agent_3_key=_secret(),
        agent_block_key=_secret(),
        soc_default_role="analyst",
        soc_role_keys=(f"admin={_secret()},analyst_senior={_secret()}"),
    )


def _prod_settings() -> Settings:
    return Settings(
        app_env="production",
        auth_disabled=False,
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


class _Store:
    async def get_pending_blocks(self):
        return []


async def _block(ip, ttl, reason):
    return {"ip": ip, "ttl": ttl, "reason": reason}


def _client(settings: Settings) -> TestClient:
    app = create_app(
        settings=settings,
        queue=InMemoryQueue(),
        store=_Store(),
        block_fn=_block,
        syslog_enabled=False,
    )
    return TestClient(app)


_HOST = {"host": "localhost"}


@pytest.fixture
def client() -> TestClient:
    return _client(_dev_settings())


@pytest.fixture
def prod_client() -> TestClient:
    return _client(_prod_settings())


def test_metrics_requires_api_key(client: TestClient) -> None:
    assert client.get("/metrics", headers=_HOST).status_code == status.HTTP_401_UNAUTHORIZED


def test_metrics_ok_with_api_key(client: TestClient) -> None:
    settings = _dev_settings()
    with _client(settings) as c:
        assert (
            c.get("/metrics", headers={**_HOST, "X-API-Key": settings.soc_api_key}).status_code
            == 200
        )


def test_docs_disabled_in_production(prod_client: TestClient) -> None:
    assert prod_client.get("/docs", headers=_HOST).status_code == status.HTTP_404_NOT_FOUND
    assert prod_client.get("/redoc", headers=_HOST).status_code == status.HTTP_404_NOT_FOUND
    assert prod_client.get("/openapi.json", headers=_HOST).status_code == status.HTTP_404_NOT_FOUND


def test_docs_enabled_in_development(client: TestClient) -> None:
    # Non-regression : le mode developpement conserve l'UI OpenAPI.
    assert client.get("/docs", headers=_HOST).status_code == status.HTTP_200_OK


def test_login_rate_limited(client: TestClient) -> None:
    for _ in range(5):
        assert (
            client.post("/auth/login", json={"api_key": "bad"}, headers=_HOST).status_code
            == status.HTTP_401_UNAUTHORIZED
        )
    response = client.post("/auth/login", json={"api_key": "bad"}, headers=_HOST)
    assert response.status_code == status.HTTP_429_TOO_MANY_REQUESTS
    assert "Retry-After" in response.headers


def test_untrusted_host_rejected(prod_client: TestClient) -> None:
    assert (
        prod_client.get("/health", headers={"host": "evil.example"}).status_code
        == status.HTTP_400_BAD_REQUEST
    )


def test_trusted_host_accepted(prod_client: TestClient) -> None:
    # localhost est dans TRUSTED_HOSTS par defaut.
    assert prod_client.get("/health", headers=_HOST).status_code == 200
