"""Tests adverses L2 : détails d'erreur internes non exposés aux clients.

Vérifie que :
1. Une exception interne retourne HTTP 500 avec un détail générique
   ("Erreur interne du serveur"), sans exposer str(exc).
2. Les détails de l'erreur sont journalisés côté serveur (logs), pas dans la réponse.
3. Aucune traceback n'est imprimée en console (logging structuré utilisé).
"""

from __future__ import annotations

import logging

import pytest
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient


def _build_app() -> FastAPI:
    app = FastAPI()

    @app.get("/error-endpoint")
    async def error_endpoint(request: Request):
        """Endpoint qui lève une exception avec un message sensible."""
        try:
            raise RuntimeError("Mot de passe de la DB: super_secret_123")
        except Exception as exc:
            # L2 : ne PAS exposer str(exc) dans la réponse HTTP
            logger = logging.getLogger("test.error")
            logger.exception("Erreur interne survenue", exc_info=exc)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Erreur interne du serveur",
            ) from exc

    return app


@pytest.fixture()
def client():
    return TestClient(_build_app())


def test_500_response_has_generic_detail(client: TestClient) -> None:
    """L2 : la réponse 500 ne doit pas exposer le message d'exception."""
    response = client.get("/error-endpoint")
    assert response.status_code == 500
    body = response.json()
    assert body["detail"] == "Erreur interne du serveur"
    # Le message sensible ne doit PAS apparaître dans la réponse
    assert "super_secret_123" not in str(body)
    assert "Mot de passe de la DB" not in str(body)
    assert "RuntimeError" not in str(body)


def test_500_response_no_traceback(client: TestClient) -> None:
    """L2 : aucune traceback dans la réponse HTTP."""
    response = client.get("/error-endpoint")
    assert response.status_code == 500
    text = response.text
    assert "Traceback" not in text
    assert "File \"" not in text
    assert "line " not in text


def test_error_logged_server_side(client: TestClient, caplog) -> None:
    """L2 : les détails de l'erreur sont conservés dans les logs serveur."""
    with caplog.at_level(logging.ERROR, logger="test.error"):
        response = client.get("/error-endpoint")
        assert response.status_code == 500
        # Le message sensible doit être dans les logs
        assert "super_secret_123" in caplog.text
        assert "RuntimeError" in caplog.text


def test_no_traceback_print_exc() -> None:
    """L2 : le code ne doit pas utiliser traceback.print_exc()."""
    import inspect
    import agent.main as main_module

    source = inspect.getsource(main_module)
    assert "traceback.print_exc" not in source
    assert "print_exc" not in source
