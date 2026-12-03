"""API de prevention locale du capteur IDPS (BF06/V8).

Expose un service HTTP minimal (bibliotheque standard uniquement : le conteneur
agent n'embarque ni FastAPI ni httpx) qui permet au SOC de faire appliquer un
blocage par le pare-feu de l'agent :

  POST   /block        {"ip","ttl_seconds","reason"} -> {"blocked":true,...}
  DELETE /block/{ip}                                  -> {"unblocked":bool}
  GET    /blocked                                     -> {"blocked":[ip,...]}
  GET    /health                                      -> {"status":"ok"}

SECURITE (P0-5) : communications en HTTPS/TLS (certificat auto-signe genere
au premier demarrage sous agent/certs/). L'ecoute est restreinte par defaut a
l'interface loopback (127.0.0.1) via AGENT_BLOCK_HOST.

Authentification par en-tete ``X-API-Key`` (BNF03) : des que ``AGENT_BLOCK_KEY``
est defini, toute requete sans la bonne cle est rejetee en 401.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Protocol

from agent.extraction import is_blockable_ip

logger = logging.getLogger(__name__)

# ------------------------------------------------------------------ certificat TLS (P0-5)
_CERT_DIR = Path(__file__).resolve().parent / "certs"
_CERT_FILE = _CERT_DIR / "block_server.pem"
_KEY_FILE = _CERT_DIR / "block_server.key"


def _ensure_self_signed_cert() -> tuple[str, str]:
    """Genere un certificat auto-signe s'il n'existe pas deja.

    Utilise openssl (outil systeme standard sur les images agent Linux et
    Windows). Le certificat est valide 365 jours, CN=localhost, cle non
    chiffree (-nodes) pour un demarrage sans intervention.

    Si les variables d'environnement AGENT_BLOCK_CERT_FILE et
    AGENT_BLOCK_KEY_FILE sont definies, ces fichiers sont utilises tels quels
    (certificat signe par une CA de confiance en production) et aucune
    generation n'est effectuee.
    """
    cert_env = os.environ.get("AGENT_BLOCK_CERT_FILE", "")
    key_env = os.environ.get("AGENT_BLOCK_KEY_FILE", "")
    if cert_env and key_env:
        if not Path(cert_env).exists() or not Path(key_env).exists():
            raise FileNotFoundError(
                f"Certificats TLS declares mais introuvables : {cert_env} / {key_env}"
            )
        return cert_env, key_env

    _CERT_DIR.mkdir(parents=True, exist_ok=True)
    if not _CERT_FILE.exists() or not _KEY_FILE.exists():
        try:
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    str(_KEY_FILE),
                    "-out",
                    str(_CERT_FILE),
                    "-days",
                    "365",
                    "-nodes",
                    "-subj",
                    "/CN=localhost/O=IDPS-SOC/C=FR",
                ],
                check=True,
                capture_output=True,
            )
        except (subprocess.CalledProcessError, FileNotFoundError) as exc:
            logger.critical(
                "Impossible de generer un certificat TLS auto-signe " "(openssl requis) : %s", exc
            )
            raise
    return str(_CERT_FILE), str(_KEY_FILE)


class ThreadingHTTPSServer(ThreadingHTTPServer):
    """Serveur HTTP multithread enveloppe par SSL/TLS.

    Le socket est enveloppe juste après la creation par ThreadingHTTPServer
    pour activer HTTPS sur l'interface configuree (par defaut 127.0.0.1).
    """

    def __init__(
        self,
        server_addr,
        handler,
        cert_file: str,
        key_file: str,
    ):
        super().__init__(server_addr, handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_file, key_file)
        self.socket = ctx.wrap_socket(self.socket, server_side=True)  # type: ignore[assignment]


class Blocker(Protocol):
    """Contrat minimal du pare-feu local (implemente par PreventionSystem)."""

    def block_ip(self, ip: str) -> bool: ...

    def unblock_ip(self, ip: str) -> bool: ...

    def get_blocked_ips(self) -> set[str]: ...


def _valid_ip(ip: str) -> bool:
    """Garde-fou central F-15 : refuse toute IP non blocable."""
    return is_blockable_ip(ip)


class _BlockHandler(BaseHTTPRequestHandler):
    server_version = "IDPSBlock/0.1"

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        expected: str = self.server.api_key  # type: ignore[attr-defined]
        if not expected:
            return True
        key = self.headers.get("X-API-Key") or ""
        return hmac.compare_digest(key, expected)

    def do_GET(self) -> None:  # noqa: N802 - API BaseHTTPRequestHandler
        path = self.path.split("?", 1)[0]
        if path == "/health":
            # M1 : l'endpoint /health etait previously non authentifie.
            # Desormais soumis au meme controle _authorized() que les autres
            # endpoints pour éviter l'énumération / fingerprinting de l'agent.
            if not self._authorized():
                self._send(401, {"error": "cle API invalide"})
                return
            self._send(200, {"status": "ok", "service": "idps-block"})
            return
        if path == "/blocked":
            if not self._authorized():
                self._send(401, {"error": "cle API invalide"})
                return
            blocker: Blocker = self.server.blocker  # type: ignore[attr-defined]
            self._send(200, {"blocked": sorted(blocker.get_blocked_ips())})
            return
        self._send(404, {"error": "route inconnue"})

    def do_POST(self) -> None:  # noqa: N802 - API BaseHTTPRequestHandler
        if self.path.split("?", 1)[0] != "/block":
            self._send(404, {"error": "route inconnue"})
            return
        if not self._authorized():
            self._send(401, {"error": "cle API invalide"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, TypeError):
            self._send(400, {"error": "JSON invalide"})
            return
        ip = str(data.get("ip", ""))
        if not _valid_ip(ip):
            self._send(422, {"error": "adresse IP invalide"})
            return
        blocker: Blocker = self.server.blocker  # type: ignore[attr-defined]
        newly_blocked = blocker.block_ip(ip)
        self._send(
            200,
            {
                "blocked": True,
                "ip": ip,
                "new": bool(newly_blocked),
                "ttl_seconds": data.get("ttl_seconds"),
                "reason": data.get("reason"),
            },
        )

    def do_DELETE(self) -> None:  # noqa: N802 - API BaseHTTPRequestHandler
        if not self._authorized():
            self._send(401, {"error": "cle API invalide"})
            return
        prefix = "/block/"
        path = self.path.split("?", 1)[0]
        if not path.startswith(prefix):
            self._send(404, {"error": "route inconnue"})
            return
        ip = path[len(prefix) :]
        if not _valid_ip(ip):
            self._send(422, {"error": "adresse IP invalide"})
            return
        blocker: Blocker = self.server.blocker  # type: ignore[attr-defined]
        removed = blocker.unblock_ip(ip)
        self._send(200, {"unblocked": bool(removed), "ip": ip})

    def log_message(self, fmt: str, *args) -> None:
        logger.debug("block-server %s", fmt % args)


def make_server(
    host: str,
    port: int,
    blocker: Blocker,
    api_key: str = "",
    cert_file: str | None = None,
    key_file: str | None = None,
) -> ThreadingHTTPSServer:
    """Construit le serveur HTTPS de blocage (injectable pour les tests).

    Active TLS via un certificat auto-signe genere sous agent/certs/.
    Pour les tests, passer ``cert_file`` et ``key_file`` pour utiliser des
    fichiers pre-generes sans invoquer openssl.
    L'hote est restreint par defaut a 127.0.0.1 (AGENT_BLOCK_HOST).
    """
    if cert_file is None or key_file is None:
        gen_cert, gen_key = _ensure_self_signed_cert()
        cert_file = cert_file or gen_cert
        key_file = key_file or gen_key
    server = ThreadingHTTPSServer((host, port), _BlockHandler, cert_file, key_file)
    server.blocker = blocker  # type: ignore[attr-defined]
    server.api_key = api_key  # type: ignore[attr-defined]
    server.allow_reuse_address = True  # evite "Address already in use" au redemarrage
    return server


def serve(host: str, port: int, blocker: Blocker, api_key: str = "") -> None:
    """Sert l'API de blocage HTTPS jusqu'a arret du processus.

    H5 : l'API de blocage doit etre exposee sur un reseau/separation dedie
    (segment de management isolé), jamais sur le segment de capture du trafic.
    """
    server = make_server(host, port, blocker, api_key)
    logger.info("API de blocage IDPS (HTTPS) a l'ecoute sur %s:%s (TLS actif)", host, port)
    server.serve_forever()


def main() -> None:  # pragma: no cover - point d'entree du conteneur agent
    logging.basicConfig(level=logging.INFO)
    from agent.prevention import PreventionSystem

    blocker = PreventionSystem()
    host = os.environ.get("AGENT_BLOCK_HOST", "127.0.0.1")
    port = int(os.environ.get("AGENT_BLOCK_PORT", "9100"))
    api_key = os.environ.get("AGENT_BLOCK_KEY", "")
    if not api_key:
        logger.critical(
            "AGENT_BLOCK_KEY non definie : refus de demarrage de l'API de "
            "blocage (acces non authentifie refuse)."
        )
        raise SystemExit(1)
    serve(host, port, blocker, api_key)


if __name__ == "__main__":  # pragma: no cover
    main()
