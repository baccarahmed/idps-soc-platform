"""Tests de l'API de blocage locale du capteur (V8, BF06) - hors pare-feu.

Un faux blocker en memoire remplace ``PreventionSystem`` : aucun acces disque,
aucune commande systeme, aucun scapy. Le serveur HTTP stdlib est demarre sur un
port ephemere et interroge via urllib.

SECURITE (P0-5) : le serveur est en HTTPS/TLS. Les tests generent un certificat
auto-signe avec la bibliotheque ``cryptography`` (pas d'appelsysteme openssl)
et s'y connectent avec un contexte SSL qui accepte les certificats auto-signes
(uniquement pour les tests unitaires).
"""

from __future__ import annotations

import datetime
import json
import ssl
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from agent.block_server import make_server


class FakeBlocker:
    def __init__(self) -> None:
        self.ips: set[str] = set()

    def block_ip(self, ip: str) -> bool:
        new = ip not in self.ips
        self.ips.add(ip)
        return new

    def unblock_ip(self, ip: str) -> bool:
        if ip in self.ips:
            self.ips.discard(ip)
            return True
        return False

    def get_blocked_ips(self) -> set[str]:
        return set(self.ips)


def _generate_test_cert(tmp_path: Path) -> tuple[str, str]:
    """Genere un certificat auto-signe temporaire pour les tests (sans openssl)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "test_cert.pem"
    key_path = tmp_path / "test_key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


# Contexte SSL qui accepte les certificats auto-signes (tests uniquement).
_TEST_SSL_CONTEXT = ssl._create_unverified_context()


@pytest.fixture()
def server(tmp_path):
    blocker = FakeBlocker()
    cert_file, key_file = _generate_test_cert(tmp_path)
    srv = make_server(
        "127.0.0.1",
        0,
        blocker,
        api_key="secret",
        cert_file=cert_file,
        key_file=key_file,
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv, blocker
    finally:
        srv.shutdown()
        srv.server_close()


def _call(srv, method, path, body=None, key: str | None = "secret"):
    url = f"https://127.0.0.1:{srv.server_address[1]}{path}"
    data = json.dumps(body).encode() if body is not None else None
    headers = {"X-API-Key": key} if key is not None else {}
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=5, context=_TEST_SSL_CONTEXT) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def test_health_requires_key(server):
    srv, _ = server
    # Sans cle : 401 (M1 : /health desormais authentifie).
    status, _ = _call(srv, "GET", "/health", key=None)
    assert status == 401
    # Avec cle valide : 200.
    status, body = _call(srv, "GET", "/health", key="secret")
    assert status == 200
    assert body["status"] == "ok"


def test_block_requires_key(server):
    srv, blocker = server
    status, _ = _call(srv, "POST", "/block", {"ip": "198.51.100.66"}, key=None)
    assert status == 401
    assert blocker.ips == set()


def test_block_and_list(server):
    srv, blocker = server
    status, body = _call(srv, "POST", "/block", {"ip": "198.51.100.66", "ttl_seconds": 60})
    assert status == 200
    assert body["blocked"] is True and body["new"] is True
    assert blocker.ips == {"198.51.100.66"}

    status, body = _call(srv, "POST", "/block", {"ip": "198.51.100.66"})
    assert body["new"] is False

    status, body = _call(srv, "GET", "/blocked")
    assert status == 200
    assert body["blocked"] == ["198.51.100.66"]


def test_block_rejects_invalid_ip(server):
    srv, blocker = server
    status, body = _call(srv, "POST", "/block", {"ip": "pas-une-ip"})
    assert status == 422
    assert blocker.ips == set()


def test_unblock(server):
    srv, blocker = server
    _call(srv, "POST", "/block", {"ip": "203.0.113.9"})
    status, body = _call(srv, "DELETE", "/block/203.0.113.9")
    assert status == 200
    assert body["unblocked"] is True
    assert blocker.ips == set()


def test_unknown_route(server):
    srv, _ = server
    status, _ = _call(srv, "GET", "/inconnu")
    assert status == 404
