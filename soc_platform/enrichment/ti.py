"""Threat Intelligence enrichment (BF05/P0.4).

Interroge les sources externes (VirusTotal, AbuseIPDB, GreyNoise, OTX, MISP,
ClamAV) pour qualifier un observable. Best-effort : une source indisponible ne
bloque jamais le pipeline. VT beneficie d'un cache TTL et d'un rate-limit simple.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from soc_platform.config.settings import Settings

logger = logging.getLogger(__name__)


def _provider_error(provider: str, exc: BaseException) -> dict[str, Any]:
    """F-30 : journalise l'erreur fournisseur, n'expose que son type au client."""
    logger.warning("TI %s indisponible : %s", provider, exc)
    return {"status": "error", "error": "fournisseur indisponible"}


class _TTLCache:
    def __init__(self) -> None:
        self._items: dict[str, tuple[float, Any]] = {}

    def get(self, key: str) -> Any | None:
        item = self._items.get(key)
        if item is None:
            return None
        expires_at, value = item
        if expires_at < time.monotonic():
            self._items.pop(key, None)
            return None
        return value

    def set(self, key: str, value: Any, ttl_seconds: int) -> None:
        self._items[key] = (time.monotonic() + max(ttl_seconds, 1), value)


class _RateLimiter:
    def __init__(self, per_minute: int) -> None:
        self.per_minute = max(int(per_minute), 1)
        self._calls: list[float] = []

    async def acquire(self) -> None:
        now = time.monotonic()
        window_start = now - 60.0
        self._calls = [t for t in self._calls if t > window_start]
        if len(self._calls) >= self.per_minute:
            wait = 60.0 - (now - self._calls[0]) + 0.01
            if wait > 0:
                await asyncio.sleep(min(wait, 5.0))
            now = time.monotonic()
            window_start = now - 60.0
            self._calls = [t for t in self._calls if t > window_start]
        self._calls.append(time.monotonic())


class TiClient:
    """Agregateur de sources de Threat Intelligence."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._client = httpx.AsyncClient(timeout=10.0)
        self._cache = _TTLCache()
        self._vt_limiter = _RateLimiter(getattr(settings, "virustotal_rate_limit_per_min", 4))

    async def close(self) -> None:
        await self._client.aclose()

    async def check_ip(self, ip: str) -> dict[str, Any]:
        """Retourne un verdict TI agrege pour une adresse IP."""
        cache_key = f"ip:{ip}"
        cached = self._cache.get(cache_key)
        if cached is not None:
            cached = dict(cached)
            cached["cached"] = True
            return cached

        result: dict[str, Any] = {
            "observable": ip,
            "type": "ip",
            "sources": {},
            "verdict": "unknown",
            "score": 0,
            "malicious": False,
            "suspicious": False,
            "cached": False,
            "fetched_at": datetime.now(UTC).isoformat(),
        }

        providers: list[tuple[str, Any]] = []
        if self._settings.virustotal_api_key:
            providers.append(("virustotal", self._virustotal_ip(ip)))
        if self._settings.abuseipdb_api_key:
            providers.append(("abuseipdb", self._abuseipdb_ip(ip)))
        if self._settings.greynoise_api_key:
            providers.append(("greynoise", self._greynoise_ip(ip)))
        if self._settings.otx_api_key:
            providers.append(("otx", self._otx_ip(ip)))
        if self._settings.misp_url and self._settings.misp_api_key:
            providers.append(("misp", self._misp_ip(ip)))
        if self._settings.clamav_host:
            providers.append(("clamav", self._clamav_ip(ip)))

        if not providers:
            result["verdict"] = "no_keys_configured"
            return result

        responses = await asyncio.gather(*(p[1] for p in providers), return_exceptions=True)
        for (name, _), response in zip(providers, responses, strict=False):
            if isinstance(response, Exception):
                result["sources"][name] = _provider_error(name, response)
                continue
            result["sources"][name] = response

        malicious_count = suspicious_count = max_score = 0
        for data in result["sources"].values():
            if not isinstance(data, dict) or data.get("status") != "ok":
                continue
            if data.get("malicious"):
                malicious_count += 1
            if data.get("suspicious"):
                suspicious_count += 1
            max_score = max(max_score, int(data.get("score", 0)))

        result["malicious"] = malicious_count > 0
        result["suspicious"] = suspicious_count > 0 or malicious_count > 0
        result["score"] = max_score
        if malicious_count >= 2:
            result["verdict"] = "malicious"
        elif malicious_count == 1 or suspicious_count > 0:
            result["verdict"] = "suspicious"
        elif max_score > 0:
            result["verdict"] = "info"
        else:
            result["verdict"] = "clean"

        self._cache.set(
            cache_key, dict(result), int(getattr(self._settings, "ti_cache_ttl_seconds", 3600))
        )
        return result

    async def push_misp_indicator(
        self, value: str, indicator_type: str = "ip-src", comment: str = ""
    ) -> dict[str, Any]:
        """Pousse un indicateur vers MISP (optionnel, BF05)."""
        if not self._settings.misp_url or not self._settings.misp_api_key:
            return {"status": "skipped", "reason": "misp_not_configured"}
        url = self._settings.misp_url.rstrip("/") + "/attributes/add"
        headers = {
            "Authorization": self._settings.misp_api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        payload = {
            "value": value,
            "type": indicator_type,
            "comment": comment or "SOC platform indicator",
        }
        try:
            resp = await self._client.post(
                url,
                headers=headers,
                json=payload,
                timeout=float(getattr(self._settings, "misp_timeout_seconds", 10.0)),
            )
        except (httpx.HTTPError, OSError) as exc:
            return _provider_error("misp-push", exc)
        if resp.status_code >= 400:
            return {"status": "error", "error": f"HTTP {resp.status_code}"}
        try:
            return {"status": "ok", "response": resp.json()}
        except Exception:
            return {"status": "ok"}

    async def _virustotal_ip(self, ip: str) -> dict[str, Any]:
        cache_key = f"vt:ip:{ip}"
        cached = self._cache.get(cache_key)
        if cached is not None:
            data = dict(cached)
            data["cached"] = True
            return data
        await self._vt_limiter.acquire()
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        headers = {"x-apikey": self._settings.virustotal_api_key}
        try:
            resp = await self._client.get(url, headers=headers)
        except (httpx.HTTPError, OSError) as exc:
            return _provider_error("virustotal", exc)
        if resp.status_code == 429:
            return {"status": "error", "error": "HTTP 429", "rate_limited": True}
        if resp.status_code != 200:
            return {"status": "error", "error": f"HTTP {resp.status_code}"}
        data = resp.json()
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        result = {
            "status": "ok",
            "malicious": malicious > 0,
            "suspicious": int(stats.get("suspicious", 0)) > 0,
            "score": malicious * 20,
            "reputation": attrs.get("reputation", 0),
            "country": attrs.get("country"),
            "as_owner": attrs.get("as_owner"),
            "cached": False,
        }
        self._cache.set(
            cache_key, dict(result), int(getattr(self._settings, "ti_cache_ttl_seconds", 3600))
        )
        return result

    async def _abuseipdb_ip(self, ip: str) -> dict[str, Any]:
        url = "https://api.abuseipdb.com/api/v2/check"
        params = {"ipAddress": ip, "maxAgeInDays": 90}
        headers = {"Key": self._settings.abuseipdb_api_key, "Accept": "application/json"}
        try:
            resp = await self._client.get(url, params=params, headers=headers)
        except (httpx.HTTPError, OSError) as exc:
            return _provider_error("abuseipdb", exc)
        if resp.status_code != 200:
            return {"status": "error", "error": f"HTTP {resp.status_code}"}
        data = resp.json().get("data", {})
        score = int(data.get("abuseConfidenceScore", 0))
        return {
            "status": "ok",
            "malicious": score > 50,
            "suspicious": score > 25,
            "score": score,
            "total_reports": int(data.get("totalReports", 0)),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
        }

    async def _greynoise_ip(self, ip: str) -> dict[str, Any]:
        url = f"https://api.greynoise.io/v3/community/{ip}"
        headers = {"key": self._settings.greynoise_api_key}
        try:
            resp = await self._client.get(url, headers=headers)
        except (httpx.HTTPError, OSError) as exc:
            return _provider_error("greynoise", exc)
        if resp.status_code != 200:
            return {"status": "error", "error": f"HTTP {resp.status_code}"}
        data = resp.json()
        classification = data.get("classification", "unknown")
        return {
            "status": "ok",
            "malicious": classification == "malicious",
            "suspicious": classification == "suspicious",
            "score": {"malicious": 80, "suspicious": 50, "benign": 0, "unknown": 0}.get(
                classification, 0
            ),
            "classification": classification,
            "name": data.get("name"),
        }

    async def _otx_ip(self, ip: str) -> dict[str, Any]:
        url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
        headers = {"X-OTX-API-KEY": self._settings.otx_api_key}
        try:
            resp = await self._client.get(url, headers=headers)
        except (httpx.HTTPError, OSError) as exc:
            return _provider_error("otx", exc)
        if resp.status_code != 200:
            return {"status": "error", "error": f"HTTP {resp.status_code}"}
        data = resp.json()
        count = int(data.get("pulse_info", {}).get("count", 0))
        return {
            "status": "ok",
            "malicious": count > 0,
            "suspicious": count > 0,
            "score": min(count * 10, 100),
            "pulse_count": count,
        }

    async def _misp_ip(self, ip: str) -> dict[str, Any]:
        base = self._settings.misp_url.rstrip("/")
        headers = {"Authorization": self._settings.misp_api_key, "Accept": "application/json"}
        search_url = f"{base}/attributes/restSearch"
        try:
            resp = await self._client.post(
                search_url,
                headers=headers,
                json={"value": ip, "type": ["ip-src", "ip-dst"], "limit": 10},
                timeout=float(getattr(self._settings, "misp_timeout_seconds", 10.0)),
            )
        except (httpx.HTTPError, OSError) as exc:
            return _provider_error("misp", exc)
        if resp.status_code >= 400:
            return {"status": "error", "error": f"HTTP {resp.status_code}"}
        try:
            body = resp.json()
        except Exception:
            body = {}
        attrs = body.get("response", {}).get("Attribute", []) if isinstance(body, dict) else []
        count = len(attrs)
        return {
            "status": "ok",
            "malicious": count > 0,
            "suspicious": count > 0,
            "score": min(count * 20, 100),
            "hit_count": count,
        }

    async def _clamav_ip(self, ip: str) -> dict[str, Any]:
        """Connecteur ClamAV optionnel (P0.4).

        ClamAV scanne surtout des fichiers; pour un observable IP on effectue un
        ping/version check best-effort afin de prouver la connectivite/config.
        """
        host = self._settings.clamav_host
        port = int(getattr(self._settings, "clamav_port", 3310))
        timeout = float(getattr(self._settings, "clamav_timeout_seconds", 5.0))
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
            writer.write(b"zPING\0")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(256), timeout=timeout)
            writer.close()
            await writer.wait_closed()
        except Exception as exc:  # noqa: BLE001
            return _provider_error("clamav", exc)
        text = data.decode("utf-8", errors="ignore").strip()
        ok = "PONG" in text.upper()
        return {
            "status": "ok" if ok else "error",
            "malicious": False,
            "suspicious": False,
            "score": 0,
            "response": text,
            "observable": ip,
        }
