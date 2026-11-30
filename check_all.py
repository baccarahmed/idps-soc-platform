"""Diagnostic : santé des serveurs de blocage des agents (TLS local)."""

from __future__ import annotations

import http.client
import ssl
import time

from scripts.dev_secrets import secret


def main() -> None:
    key = secret("AGENT_BLOCK_KEY")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    for agent in ("1", "2", "3"):
        try:
            conn = http.client.HTTPSConnection(
                "127.0.0.1", 9100, timeout=5, context=ctx
            )
            conn.request("GET", "/health", headers={"X-API-Key": key})
            resp = conn.getresponse()
            print(f"Agent-{agent}: Status {resp.status} Body: {resp.read().decode()}")
            conn.close()
        except Exception as exc:  # noqa: BLE001 - script de diagnostic
            print(f"Agent-{agent}: Error - {exc}")

    time.sleep(2)


if __name__ == "__main__":
    main()
