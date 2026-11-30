"""Tests adverses M1 : refusal de verify=False en production sans AGENT_BLOCK_CA_CERT.

Vérifie que :
1. resolve_agent_clients lève ValueError en production si AGENT_BLOCK_CA_CERT n'est pas défini.
2. En développement, verify=False est toléré (certificats auto-signés).
3. En production avec AGENT_BLOCK_CA_CERT défini, la vérification TLS est activée.
"""

from __future__ import annotations

import os

import pytest

from soc_platform.config.settings import Settings
from soc_platform.soar.agent_client import resolve_agent_clients


@pytest.fixture(autouse=True)
def _env_cleanup():
    yield
    for key in ("APP_ENV", "AGENT_BLOCK_CA_CERT", "agent_block_ca_cert"):
        os.environ.pop(key, None)


def _make_settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "db_password": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
        "soc_api_key": "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3",
        "agent_1_key": "c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4",
        "agent_2_key": "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5",
        "agent_3_key": "e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
        "agent_block_key": "f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7",
        # F-02 : avec _env_file=None, le .env n'est pas lu ; la production
        # exige REDIS_PASSWORD, on fournit donc un secret de test explicite.
        "redis_password": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
        "agent_block_urls": "agent-1=https://agent-1:9100,agent-2=https://agent-2:9100",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_production_without_ca_cert_raises_valueerror() -> None:
    """M1 : en production sans AGENT_BLOCK_CA_CERT, resolve_agent_clients lève ValueError."""
    os.environ["APP_ENV"] = "production"
    settings = _make_settings()
    with pytest.raises(ValueError, match="AGENT_BLOCK_CA_CERT"):
        resolve_agent_clients(settings)


def test_production_with_ca_cert_allowed() -> None:
    """M1 : en production avec AGENT_BLOCK_CA_CERT, résolution OK."""
    os.environ["APP_ENV"] = "production"
    os.environ["AGENT_BLOCK_CA_CERT"] = "/etc/ssl/ca/internal-ca.pem"
    settings = _make_settings(agent_block_ca_cert="/etc/ssl/ca/internal-ca.pem")
    clients = resolve_agent_clients(settings)
    assert len(clients) == 2
    # verify doit être le chemin du CA cert, pas False
    assert clients["agent-1"]._verify == "/etc/ssl/ca/internal-ca.pem"


def test_development_without_ca_cert_allowed() -> None:
    """M1 : en développement sans CA cert, verify=False est toléré."""
    os.environ["APP_ENV"] = "development"
    settings = _make_settings()
    clients = resolve_agent_clients(settings)
    assert len(clients) == 2
    assert clients["agent-1"]._verify is False
