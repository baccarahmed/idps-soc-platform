"""Tests F-30 : les exceptions ne doivent jamais fuir vers le client.

Les détails (requêtes SQL, chemins internes, messages de pilotes) restent dans
les journaux serveur ; l'API renvoie un message stable.
"""

from __future__ import annotations

import logging
import os

from fastapi.testclient import TestClient

from soc_platform.api.server import create_app
from soc_platform.collector.queue import InMemoryQueue
from soc_platform.config.settings import Settings


class _FailingStore:
    SECRET = "SECRET_SQL_DETAIL_NE_DOIT_PAS_FUIR"

    async def create_incident(self, payload: dict) -> dict:
        raise RuntimeError(f"{self.SECRET} pour {payload}")

    async def get_pending_blocks(self):
        return []


def _settings() -> Settings:
    secret = lambda: os.urandom(32).hex()  # noqa: E731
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
        soc_role_keys=f"admin={secret()}",
    )


def test_exception_detail_is_logged_but_not_returned(caplog) -> None:
    settings = _settings()
    admin_key = settings.soc_role_keys.split("admin=", 1)[1]
    app = create_app(
        settings=settings,
        queue=InMemoryQueue(),
        store=_FailingStore(),
        syslog_enabled=False,
    )
    with TestClient(app) as client, caplog.at_level(
        logging.WARNING, logger="soc.api.server"
    ):
        response = client.post(
            "/incidents",
            json={"title": "incident test"},
            headers={"X-API-Key": admin_key},
        )
    assert response.status_code == 422
    body = response.text
    assert _FailingStore.SECRET not in body
    assert response.json()["detail"] == "Incident invalide"
    assert _FailingStore.SECRET in caplog.text
