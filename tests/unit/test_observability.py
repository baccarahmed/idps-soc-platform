"""Tests de l'observabilite SOC (S-0.2) : logging JSON, /readyz, /metrics.

Verifient :
  * le formateur JSON produit une ligne valide avec les champs attendus ;
  * configure_logging est idempotent ;
  * l'application expose les routes /readyz et /metrics ;
  * /readyz renvoie 503 quand les dependances sont indisponibles et 200 sinon ;
  * /metrics renvoie du texte Prometheus valide et compte les requetes HTTP.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest
from fastapi.testclient import TestClient

from soc_platform.api import server as api_server
from soc_platform.api.server import create_app
from soc_platform.config.logging import JsonFormatter, configure_logging
from soc_platform.config.settings import get_settings


class _FakeStore:
    """Store factice dont _scalar reussit (Postgres OK)."""

    async def _scalar(self, query: Any) -> int:  # noqa: ANN401
        del query
        return 1


class _FakeQueue:
    """Queue factice dont le client PING reussit (Redis OK)."""

    class _Client:
        async def ping(self) -> bool:  # noqa: ANN401
            return True

    def _lazy_client(self) -> "_FakeQueue._Client":  # noqa: ANN401
        return self._Client()


class _FakeQueueDown:
    """Queue factice dont le client PING echoue (Redis indisponible)."""

    class _Client:
        async def ping(self) -> bool:  # noqa: ANN401
            raise ConnectionError("redis down")

    def _lazy_client(self) -> "_FakeQueueDown._Client":  # noqa: ANN401
        return self._Client()


def test_json_formatter_emits_valid_json() -> None:
    """Le formateur JSON produit une ligne JSON valide avec les champs attendus."""
    formatter = JsonFormatter()
    record = logging.LogRecord(
        name="soc.api",
        level=logging.INFO,
        pathname="",
        lineno=0,
        msg="requête reçue",
        args=(),
        exc_info=None,
    )
    record.path = "/events"
    record.method = "GET"
    record.status = 200
    record.source_ip = "198.51.100.66"
    record.rule_id = "ssh_bruteforce"

    output = formatter.format(record)
    payload = json.loads(output)
    assert payload["level"] == "INFO"
    assert payload["logger"] == "soc.api"
    assert payload["message"] == "requête reçue"
    assert payload["path"] == "/events"
    assert payload["method"] == "GET"
    assert payload["status"] == 200
    assert payload["source_ip"] == "198.51.100.66"
    assert payload["rule_id"] == "ssh_bruteforce"
    assert "timestamp" in payload


def test_configure_logging_is_idempotent() -> None:
    """configure_logging peut être appelé plusieurs fois sans lever."""
    configure_logging(level=logging.INFO, json_format=True)
    configure_logging(level=logging.WARNING, json_format=False)
    logger = logging.getLogger()
    assert logger.level == logging.WARNING


def test_app_exposes_readyz_and_metrics_routes() -> None:
    """L'application créée expose les routes /readyz et /metrics."""
    app = create_app(settings=get_settings())
    paths = {route.path for route in app.routes}
    assert "/readyz" in paths
    assert "/metrics" in paths


def test_readyz_returns_503_when_deps_unavailable() -> None:
    """Store absent + Redis en erreur => /readyz renvoie 503 (not_ready)."""
    app = create_app(settings=get_settings(), store=None, queue=_FakeQueueDown())
    client = TestClient(app)
    response = client.get("/readyz")
    assert response.status_code == 503
    # FastAPI enveloppe le detail d'une HTTPException sous la cle "detail".
    body = response.json()["detail"]
    assert body["status"] == "not_ready"
    assert body["postgres"] == "indisponible"
    assert body["redis"] == "indisponible"


def test_readyz_returns_200_when_deps_ok() -> None:
    """Avec store et queue operationnels, /readyz renvoie 200."""
    app = create_app(
        settings=get_settings(),
        store=_FakeStore(),
        queue=_FakeQueue(),
    )
    client = TestClient(app)
    response = client.get("/readyz")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready"
    assert body["postgres"] == "ok"
    assert body["redis"] == "ok"


def test_metrics_endpoint_format() -> None:
    """L'endpoint /metrics renvoie du texte Prometheus valide."""
    api_server._HTTP_REQUESTS_TOTAL.clear()
    app = create_app(settings=get_settings(), store=None, queue=None)
    client = TestClient(app)
    # Génère du trafic : /health retourne toujours 200.
    client.get("/health")

    response = client.get("/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    text = response.text
    assert "# HELP http_requests_total" in text
    assert "# TYPE http_requests_total counter" in text
    assert 'http_requests_total{method="GET",path="/health",status="200"}' in text


def test_metrics_counts_http_requests() -> None:
    """Le compteur http_requests_total ajoute une cle par requête."""
    api_server._HTTP_REQUESTS_TOTAL.clear()
    app = create_app(settings=get_settings(), store=None, queue=None)
    client = TestClient(app)

    # Echauffement : deux requetes distinctes pour peupler le compteur.
    client.get("/health")
    client.get("/metrics")

    before = sum(api_server._HTTP_REQUESTS_TOTAL.values())

    client.get("/health")  # (GET, /health, 200) passe de 1 a 2

    after = sum(api_server._HTTP_REQUESTS_TOTAL.values())

    assert after == before + 1
