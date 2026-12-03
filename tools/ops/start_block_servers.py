"""Démarre les serveurs de blocage dans les conteneurs agents (diagnostic).

La clé API est lue depuis l'environnement ou le .env du projet : aucune clé en dur.
"""

from __future__ import annotations

import http.client
import ssl
import subprocess
import time
from pathlib import Path

from scripts.dev_secrets import secret

_PROJECT_ROOT = Path(__file__).resolve().parent
_AGENTS = ("1", "2", "3")


def main() -> None:
    key = secret("AGENT_BLOCK_KEY")
    for agent in _AGENTS:
        container = f"soc-agent-{agent}-1"
        subprocess.run(
            [
                "docker", "exec", container, "bash", "-c",
                "python /app/agent/block_server.py --host 0.0.0.0 --port 9100 "
                f"--key {key} < /dev/null > /tmp/block{agent}.log 2>&1 &",
            ],
            cwd=_PROJECT_ROOT,
            check=False,
        )
        time.sleep(1)

        probe = subprocess.run(
            [
                "docker", "exec", container, "python", "-c",
                'import socket; s=socket.socket(); '
                'r=s.connect_ex(("127.0.0.1",9100)); '
                f'print(f"Agent-{agent}: connect_ex: {{r}}"); s.close()',
            ],
            cwd=_PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        print(probe.stdout.strip())

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    for agent in _AGENTS:
        try:
            conn = http.client.HTTPSConnection("127.0.0.1", 9100, timeout=5, context=ctx)
            conn.request("GET", "/health", headers={"X-API-Key": key})
            response = conn.getresponse()
            print(f"Agent-{agent}: Health check - Status {response.status}")
            conn.close()
        except Exception as exc:  # noqa: BLE001 - script de diagnostic
            print(f"Agent-{agent}: Health check error - {exc}")


if __name__ == "__main__":
    main()
