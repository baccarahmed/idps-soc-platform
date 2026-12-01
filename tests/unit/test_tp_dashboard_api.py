"""Tests des endpoints HIDS/SOC unifie (Option B, TP2).

Ces endpoints alimentent les vues ``Hids`` et ``UnifiedSOC`` du tableau de
bord. Ils exposent des agregats en lecture seule, proteges par la cle API,
comme tous les autres endpoints ``/stats/*``.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from soc_platform.api.server import create_app
from soc_platform.collector.queue import InMemoryQueue
from soc_platform.config.settings import Settings

KEY = "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3"


class _FakeStore:
    """Store factice qui enregistre les parametres et retourne des agregats."""

    def __init__(self) -> None:
        self.calls: list[dict] = []

    async def get_stats_hids_overview(self, hours: int = 24, agent_id: str | None = None) -> dict:
        self.calls.append({"endpoint": "hids", "hours": hours, "agent_id": agent_id})
        return {
            "window_hours": hours,
            "total": 7,
            "counts": {"ssh_auth_failure": 4, "webshell_php": 1},
            "categories": {
                "auth_failures": 4,
                "auth_successes": 0,
                "accounts_created": 0,
                "sudoers_changes": 0,
                "webshells": 1,
                "file_changes": 2,
                "apache_errors": 0,
            },
            "hosts": [{"host": "web-01", "count": 7}],
        }

    async def get_stats_soc_unified(self, hours: int = 24, agent_id: str | None = None) -> dict:
        self.calls.append({"endpoint": "unified", "hours": hours, "agent_id": agent_id})
        return {
            "window_hours": hours,
            "nids": {"total": 12, "by_type": {"port_scan": 12}},
            "hids": {"total": 7, "by_type": {"ssh_auth_failure": 7}},
            "hybrid": {"alerts": 2, "source_ips": ["198.51.100.66"]},
            "totals": {"events": 19, "alerts": 2},
        }


def _app(store):
    settings = Settings(
        _env_file=None,
        db_password="a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
        soc_api_key=KEY,
        agent_1_key="c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4",
        agent_2_key="d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5",
        agent_3_key="e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
        agent_block_key="f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7",
    )
    return create_app(
        settings=settings,
        queue=InMemoryQueue(),
        pipeline=None,
        syslog_enabled=False,
        store=store,
    )


def test_hids_overview_requires_api_key_and_returns_aggregates():
    store = _FakeStore()
    with TestClient(_app(store)) as client:
        assert client.get("/stats/hids/overview").status_code == 401
        response = client.get(
            "/stats/hids/overview?hours=72", headers={"X-API-Key": KEY}
        )
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 7
    assert body["categories"]["webshells"] == 1
    assert body["hosts"][0]["host"] == "web-01"
    assert {"endpoint": "hids", "hours": 72, "agent_id": None} in store.calls


def test_soc_unified_requires_api_key_and_returns_nids_hids_split():
    store = _FakeStore()
    with TestClient(_app(store)) as client:
        assert client.get("/stats/soc/unified").status_code == 401
        response = client.get(
            "/stats/soc/unified?hours=168&agent_id=hids-1",
            headers={"X-API-Key": KEY},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["nids"]["total"] == 12
    assert body["hids"]["total"] == 7
    assert body["hybrid"]["alerts"] == 2
    assert {"endpoint": "unified", "hours": 168, "agent_id": "hids-1"} in store.calls


def test_stats_endpoints_validate_hours_range():
    store = _FakeStore()
    with TestClient(_app(store)) as client:
        response = client.get(
            "/stats/hids/overview?hours=0", headers={"X-API-Key": KEY}
        )
        unified = client.get(
            "/stats/soc/unified?hours=9999", headers={"X-API-Key": KEY}
        )
    assert response.status_code == 422
    assert unified.status_code == 422
