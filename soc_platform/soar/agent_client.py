"""Client de l'API de prevention des capteurs IDPS (BF06/V8).

``HttpAgentBlockClient`` parle au serveur de blocage local expose par chaque
capteur (``agent/block_server.py``) : c'est l'effecteur distant du SOAR.
``resolve_agent_clients`` construit la carte ``agent_id -> client`` a partir des
reglages (``agent_block_urls``), utilisee par ``run_api`` pour brancher le
``BlockManager``.
"""

from __future__ import annotations

import os

import httpx

from soc_platform.config.settings import Settings


class HttpAgentBlockClient:
    """Effecteur SOAR : blocage/deblocage via l'API locale d'un capteur."""

    def __init__(
        self,
        base_url: str,
        api_key: str = "",
        client: httpx.AsyncClient | None = None,
        timeout: float = 5.0,
        verify: bool | str = False,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._client = client
        self._timeout = timeout
        # SECURITE (P0-5) : les capteurs utilisent un certificat auto-signe
        # (CN=localhost, genere sous agent/certs/). verify=False accepte ce
        # certificat en developpement. En production, remplacer par le chemin
        # vers le CA racines ou un certificat signe par une CA de confiance.
        self._verify = verify

    def _headers(self) -> dict[str, str]:
        return {"X-API-Key": self._api_key} if self._api_key else {}

    async def _request(self, method: str, path: str, **kwargs) -> dict:
        own = self._client is None
        client = self._client or httpx.AsyncClient(
            timeout=self._timeout, verify=self._verify
        )
        try:
            response = await client.request(
                method, f"{self._base_url}{path}", headers=self._headers(), **kwargs
            )
            response.raise_for_status()
            return response.json()
        finally:
            if own:
                await client.aclose()

    async def block(self, ip: str, ttl_seconds: int, reason: str) -> dict:
        """Demande au capteur de bloquer ``ip`` (TTL informatif cote capteur)."""
        return await self._request(
            "POST",
            "/block",
            json={"ip": ip, "ttl_seconds": ttl_seconds, "reason": reason},
        )

    async def unblock(self, ip: str) -> dict:
        """Demande au capteur de lever le blocage de ``ip``."""
        return await self._request("DELETE", f"/block/{ip}")


def resolve_agent_clients(settings: Settings) -> dict[str, HttpAgentBlockClient]:
    """Construit la carte des effecteurs depuis ``settings.agent_block_urls``.

    ``AGENT_BLOCK_CA_CERT`` (ou ``agent_block_ca_cert``) permet de verifier
    les certificats des capteurs en production. Si non defini, verify=False
    (developpement uniquement, certificats auto-signes acceptes).

    M1 : en production (APP_ENV=production), refuser verify=False quand
    AGENT_BLOCK_CA_CERT n'est pas defini. Lever ValueError au demarrage pour
    obliger le deploiement d'une CA interne et le renseignement obligatoire
    de AGENT_BLOCK_CA_CERT.
    """
    app_env = os.environ.get("APP_ENV", "development").lower()
    ca_cert = settings.agent_block_ca_cert or ""
    verify = ca_cert or False

    if app_env == "production" and verify is False:
        raise ValueError(
            "M1 : en production, AGENT_BLOCK_CA_CERT doit etre defini pour "
            "verifier les certificats des capteurs. verify=False est interdit "
            "sans CA interne (risque d'interception / usurpation du canal "
            "blocage SOC -> agent)."
        )

    return {
        agent_id: HttpAgentBlockClient(
            url, settings.agent_block_key, verify=verify
        )
        for agent_id, url in settings.agent_block_map.items()
    }
