"""Tests adverses P0-3 : authentification de /rules par cookie HttpOnly.

Le frontend envoie `credentials: 'include'` : le cookie `soc_api_key` posé par
POST /auth/login doit être accepté par les endpoints /rules, au même titre que
l'en-tête X-API-Key utilisé par curl et les agents.
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI, Security
from fastapi.testclient import TestClient

from soc_platform.api.rules_api import _verify_key


class _Settings:
    auth_disabled = False
    soc_api_key = "test-api-key"


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setattr(
        "soc_platform.config.settings.get_settings",
        lambda: _Settings(),
    )
    app = FastAPI()

    @app.get("/rules")
    def list_rules(_key: str = Security(_verify_key)) -> dict[str, str]:
        return {"key": _key}

    return TestClient(app)


def test_header_api_key_is_accepted(client: TestClient) -> None:
    response = client.get("/rules", headers={"X-API-Key": "test-api-key"})
    assert response.status_code == 200


def test_http_only_cookie_is_accepted(client: TestClient) -> None:
    client.cookies.set("soc_api_key", "test-api-key")
    response = client.get("/rules")
    assert response.status_code == 200


def test_request_without_credential_is_rejected(client: TestClient) -> None:
    assert client.get("/rules").status_code == 401


def test_invalid_cookie_is_rejected(client: TestClient) -> None:
    client.cookies.set("soc_api_key", "mauvaise-cle")
    assert client.get("/rules").status_code == 401
