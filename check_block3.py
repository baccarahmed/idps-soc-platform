"""Diagnostic ponctuel : santé du serveur de blocage (agent 3)."""

from __future__ import annotations

import http.client
import ssl

from scripts.dev_secrets import secret


def main() -> None:
    key = secret("AGENT_BLOCK_KEY")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection("127.0.0.1", 9100, timeout=5, context=ctx)
    conn.request("GET", "/health", headers={"X-API-Key": key})
    resp = conn.getresponse()
    print(f"Status: {resp.status}, Body: {resp.read().decode()}")
    conn.close()


if __name__ == "__main__":
    main()
