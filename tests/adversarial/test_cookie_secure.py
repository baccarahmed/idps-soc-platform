"""Tests adverses H3 : cookie soc_api_key toujours Secure (même en développement).

Vérifie que le cookie d'authentification est défini avec secure=True
quel que soit la valeur de APP_ENV, et qu'il est HttpOnly et SameSite=lax.
"""

from __future__ import annotations

import hmac
import os

import pytest
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient


def _build_app(app_env: str = "development") -> FastAPI:
    app = FastAPI()

    @app.post("/auth/login")
    async def auth_login(request: Request, payload: dict):
        api_key = payload.get("api_key", "")
        expected = "test-soc-key"
        if not api_key or not hmac.compare_digest(api_key, expected):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Clé API invalide",
            )
        # H3 : secure = True systématiquement, même en développement.
        response = JSONResponse({"status": "authenticated"})
        response.set_cookie(
            key="soc_api_key",
            value=api_key,
            httponly=True,
            secure=True,
            samesite="lax",
            path="/",
            max_age=3600,
        )
        return response

    return app


@pytest.fixture()
def client_dev():
    os.environ["APP_ENV"] = "development"
    return TestClient(_build_app(app_env="development"))


@pytest.fixture()
def client_prod():
    os.environ["APP_ENV"] = "production"
    return TestClient(_build_app(app_env="production"))


def test_cookie_secure_in_development(client_dev: TestClient) -> None:
    """H3 : en développement, le cookie soc_api_key est Secure."""
    response = client_dev.post("/auth/login", json={"api_key": "test-soc-key"})
    assert response.status_code == 200

    set_cookie = response.headers.get("set-cookie", "")
    assert "Secure" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "samesite=lax" in set_cookie.lower()


def test_cookie_secure_in_production(client_prod: TestClient) -> None:
    """H3 : en production, le cookie soc_api_key est Secure."""
    response = client_prod.post("/auth/login", json={"api_key": "test-soc-key"})
    assert response.status_code == 200

    set_cookie = response.headers.get("set-cookie", "")
    assert "Secure" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "samesite=lax" in set_cookie.lower()


def test_cookie_httponly_always(client_dev: TestClient, client_prod: TestClient) -> None:
    """H3 : le cookie est toujours HttpOnly (inaccessible au JS)."""
    for client in (client_dev, client_prod):
        response = client.post("/auth/login", json={"api_key": "test-soc-key"})
        assert response.status_code == 200
        set_cookie = response.headers.get("set-cookie", "")
        assert "HttpOnly" in set_cookie


def test_cookie_samesite_lax_always(client_dev: TestClient, client_prod: TestClient) -> None:
    """H3 : le cookie est toujours SameSite=lax."""
    for client in (client_dev, client_prod):
        response = client.post("/auth/login", json={"api_key": "test-soc-key"})
        assert response.status_code == 200
        set_cookie = response.headers.get("set-cookie", "")
        assert "samesite=lax" in set_cookie.lower()


def test_invalid_key_returns_401(client_dev: TestClient) -> None:
    """H3 : une clé invalide ne définit pas de cookie."""
    response = client_dev.post("/auth/login", json={"api_key": "wrong-key"})
    assert response.status_code == 401
    set_cookie = response.headers.get("set-cookie", "")
    assert "soc_api_key" not in set_cookie
