"""Tests P0.4/P0.5 - enrichissement TI (cache/rate-limit/MISP/ClamAV) et effecteurs SOAR."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

from soc_platform.config.settings import Settings
from soc_platform.correlation.engine import FiredAlert
from soc_platform.db.models import AttackPhase
from soc_platform.enrichment.ti import TiClient


class _Resp:
    def __init__(self, status_code=200, payload=None, text=""):
        self.status_code = status_code
        self._payload = payload or {}
        self.text = text

    def json(self):
        return self._payload


def _settings(**kw):
    base = dict(
        soc_api_key="test-key-12345678901234567890",
        agent_1_key="agent-key-1234567890123456",
        agent_2_key="agent-key-1234567890123457",
        agent_3_key="agent-key-1234567890123458",
        virustotal_api_key="",
        abuseipdb_api_key="",
        greynoise_api_key="",
        otx_api_key="",
        misp_url="",
        misp_api_key="",
        clamav_host="",
    )
    base.update(kw)
    return Settings(**base)


def _alert():
    now = datetime.now(UTC)
    return FiredAlert(
        "r1",
        "R1",
        "High",
        "r1",
        "1.2.3.4",
        "10.0.0.1",
        22,
        "tcp",
        1,
        now,
        now,
        "msg",
        ["T1110"],
        AttackPhase.EXPLOITATION,
        "pb",
        "monitor",
        "agent-1",
    )


def test_vt_cache_hit_avoids_second_call():
    s = _settings(
        virustotal_api_key="vt", ti_cache_ttl_seconds=3600, virustotal_rate_limit_per_min=10
    )
    calls = {"n": 0}

    async def _run():
        c = TiClient(s)

        async def fake_get(url, headers=None, params=None):
            calls["n"] += 1
            return _Resp(
                200,
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {"malicious": 1, "suspicious": 0},
                            "reputation": 0,
                        }
                    }
                },
            )

        c._client.get = fake_get  # type: ignore[assignment]
        r1 = await c.check_ip("1.2.3.4")
        r2 = await c.check_ip("1.2.3.4")
        await c.close()
        return r1, r2

    r1, r2 = asyncio.run(_run())
    assert calls["n"] == 1
    assert r1["sources"]["virustotal"]["status"] == "ok"
    assert r2.get("cached") is True


def test_vt_rate_limit_429_handled():
    s = _settings(virustotal_api_key="vt", ti_cache_ttl_seconds=1, virustotal_rate_limit_per_min=10)

    async def _run():
        c = TiClient(s)

        async def fake_get(url, headers=None, params=None):
            return _Resp(429, {})

        c._client.get = fake_get  # type: ignore[assignment]
        r = await c.check_ip("5.6.7.8")
        await c.close()
        return r

    r = asyncio.run(_run())
    assert r["sources"]["virustotal"]["status"] == "error"
    assert "429" in r["sources"]["virustotal"]["error"]


def test_misp_query_and_push_mocked():
    s = _settings(misp_url="https://misp.local", misp_api_key="m", misp_timeout_seconds=1)

    async def _run():
        c = TiClient(s)

        async def fake_post(url, headers=None, json=None, timeout=None):
            if url.endswith("/attributes/restSearch"):
                return _Resp(200, {"response": {"Attribute": [{"value": "1.2.3.4"}]}})
            return _Resp(200, {"Attribute": {"id": "1"}})

        c._client.post = fake_post  # type: ignore[assignment]
        r = await c.check_ip("1.2.3.4")
        p = await c.push_misp_indicator("1.2.3.4")
        await c.close()
        return r, p

    r, p = asyncio.run(_run())
    assert r["sources"]["misp"]["hit_count"] == 1
    assert p["status"] == "ok"


def test_webhook_effector_mocked(monkeypatch):
    from soc_platform.scripts.run_api import _webhook_effector

    class _Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def request(self, method, url, json=None, headers=None):
            return _Resp(200, {"ok": True})

    import httpx

    monkeypatch.setattr(httpx, "AsyncClient", lambda timeout=10.0: _Client())
    # F-18 : un hote FQDN doit etre explicitement autorise. On declare ici
    # uniquement l'hote fictif du test, sans modifier les regles de production.
    settings = _settings(webhook_allowed_hosts="example.test")
    eff = _webhook_effector(settings)
    out = asyncio.run(eff(_alert(), 1, {"url": "https://example.test/hook"}))
    assert out["ok"] is True
