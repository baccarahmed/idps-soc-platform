"""Tests du client de blocage SOC -> capteurs (V8, BF06).

``httpx.MockTransport`` intercepte les requetes : aucune socket reelle. On
verifie le contrat (chemin, entete d'authentification, corps) et la resolution
de la carte agent_id -> client depuis les reglages.
"""

from __future__ import annotations

import asyncio

import httpx

from soc_platform.config.settings import Settings
from soc_platform.soar.agent_client import HttpAgentBlockClient, resolve_agent_clients


def _mock_client() -> tuple[httpx.AsyncClient, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "DELETE":
            return httpx.Response(200, json={"unblocked": True, "ip": "198.51.100.66"})
        return httpx.Response(200, json={"blocked": True, "new": True})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler)), seen


def test_block_posts_contract():
    client, seen = _mock_client()
    effector = HttpAgentBlockClient("http://agent-1:9100", api_key="secret", client=client)
    result = asyncio.run(effector.block("198.51.100.66", 60, "brute force"))
    assert result["blocked"] is True
    request = seen[0]
    assert request.method == "POST"
    assert str(request.url) == "http://agent-1:9100/block"
    assert request.headers["x-api-key"] == "secret"
    body = request.content.decode()
    assert "198.51.100.66" in body and "brute force" in body
    asyncio.run(client.aclose())


def test_unblock_targets_ip_path():
    client, seen = _mock_client()
    effector = HttpAgentBlockClient("http://agent-1:9100", client=client)
    asyncio.run(effector.unblock("198.51.100.66"))
    request = seen[0]
    assert request.method == "DELETE"
    assert str(request.url).endswith("/block/198.51.100.66")
    asyncio.run(client.aclose())


def test_resolve_agent_clients_from_settings():
    settings = Settings(
        _env_file=None,
        agent_block_urls="agent-1=http://agent-1:9100, agent-2=http://agent-2:9100",
        agent_block_key="f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7",
        db_password="a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
        soc_api_key="b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3",
        agent_1_key="c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4",
        agent_2_key="d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5",
        agent_3_key="e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
    )
    clients = resolve_agent_clients(settings)
    assert set(clients) == {"agent-1", "agent-2"}


def test_block_map_ignores_malformed_entries():
    settings = Settings(
        _env_file=None,
        agent_block_urls="agent-1=http://a:9100,invalide,=x,y=",
        agent_block_key="f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7",
        db_password="a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
        soc_api_key="b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3",
        agent_1_key="c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4",
        agent_2_key="d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5",
        agent_3_key="e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
    )
    assert settings.agent_block_map == {"agent-1": "http://a:9100"}
