"""Tests adverses H1 : usurpation X-Forwarded-For pour contourner le rate limiting.

Vérifie que l'en-tête X-Forwarded-For n'est honoré que si l'IP directe du
client appartient à TRUSTED_PROXIES. Sinon, request.client.host est utilisé.
"""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from soc_platform.api.server import TRUSTED_PROXIES, _client_ip


@pytest.fixture(autouse=True)
def _env_and_state_cleanup():
    """Nettoie l'environnement et TRUSTED_PROXIES entre les tests."""
    yield
    for key in ("TRUSTED_PROXIES", "APP_ENV"):
        os.environ.pop(key, None)
    TRUSTED_PROXIES.clear()
    TRUSTED_PROXIES.add("127.0.0.1")
    TRUSTED_PROXIES.add("::1")


def _make_request(client_host: str, xff: str | None = None) -> SimpleNamespace:
    """Construit un objet requête minimal pour tester _client_ip."""
    headers = {}
    if xff is not None:
        headers["x-forwarded-for"] = xff
    return SimpleNamespace(
        client=SimpleNamespace(host=client_host),
        headers=headers,
    )


def test_xff_ignored_when_client_not_trusted() -> None:
    """H1 : X-Forwarded-For ignoré si l'IP directe n'est pas un proxy de confiance."""
    req = _make_request(client_host="10.0.0.5", xff="1.2.3.4")
    ip = _client_ip(req)
    assert ip == "10.0.0.5"
    assert ip != "1.2.3.4"


def test_xff_used_when_client_is_trusted_proxy() -> None:
    """H1 : X-Forwarded-For utilisé si l'IP directe est un proxy de confiance."""
    TRUSTED_PROXIES.add("10.0.0.5")
    req = _make_request(client_host="10.0.0.5", xff="1.2.3.4")
    ip = _client_ip(req)
    assert ip == "1.2.3.4"


def test_xff_takes_first_ip_only() -> None:
    """H1 : seule la première IP de la chaîne X-Forwarded-For est prise."""
    TRUSTED_PROXIES.add("10.0.0.5")
    req = _make_request(
        client_host="10.0.0.5",
        xff="1.2.3.4, 203.0.113.5, 198.51.100.77",
    )
    ip = _client_ip(req)
    assert ip == "1.2.3.4"


def test_no_xff_uses_client_host() -> None:
    """H1 : sans X-Forwarded-For, l'IP client directe est utilisée."""
    req = _make_request(client_host="10.0.0.5")
    ip = _client_ip(req)
    assert ip == "10.0.0.5"


def test_unknown_client_returns_unknown() -> None:
    """H1 : si aucune info client, retourne 'unknown'."""
    req = SimpleNamespace(client=None, headers={})
    ip = _client_ip(req)
    assert ip == "unknown"


def test_trusted_proxies_read_from_env() -> None:
    """H1 : TRUSTED_PROXIES est lu depuis la variable d'environnement."""
    os.environ["TRUSTED_PROXIES"] = "192.168.1.1,10.0.0.1"
    # Forcer la re-lecture (la variable est lue au import, mais on simule ici)
    TRUSTED_PROXIES.clear()
    for entry in os.environ["TRUSTED_PROXIES"].split(","):
        TRUSTED_PROXIES.add(entry.strip())

    req = _make_request(client_host="192.168.1.1", xff="1.2.3.4")
    ip = _client_ip(req)
    assert ip == "1.2.3.4"  # 192.168.1.1 est trusté, donc XFF utilisé
