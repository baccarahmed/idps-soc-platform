"""Tests adverses M1 : l'endpoint GET /health du block_server nécessite une authentification.

Auparavant, /health était ouvert sans clé API (évasion/fingerprinting de l'agent).
Désormais, _authorized() est appliqué sur cette route également.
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


def test_health_requires_valid_key(server):
    """M1 : GET /health sans clé API retourne 401."""
    srv, _ = server
    status_code, _ = _call(srv, "GET", "/health", key=None)
    assert status_code == 401


def test_health_ok_with_valid_key(server):
    """M1 : GET /health avec clé valide retourne 200."""
    srv, _ = server
    status_code, body = _call(srv, "GET", "/health", key="secret")
    assert status_code == 200
    assert body["status"] == "ok"
    assert body["service"] == "idps-block"
