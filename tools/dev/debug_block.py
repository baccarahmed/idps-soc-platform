"""Diagnostic manuel : blocage de l'IP de test documentation via l'API SOC."""

from __future__ import annotations

import json
import traceback
import urllib.error
import urllib.request

from scripts.dev_secrets import secret


def main() -> None:
    key = secret("SOC_API_KEY")
    data = json.dumps(
        {"ip": "198.51.100.66", "ttl_seconds": 3600, "reason": "test_block"}
    ).encode()
    request = urllib.request.Request(
        "http://127.0.0.1:8001/block",
        data=data,
        headers={"Content-Type": "application/json", "X-API-Key": key},
    )
    try:
        with urllib.request.urlopen(request) as response:
            print(f"Success: {response.status} {response.read().decode()}")
    except urllib.error.HTTPError as exc:
        print(f"HTTP Error: {exc.code}")
        print(f"Response: {exc.read().decode()}")
        print("\n--- Traceback ---")
        traceback.print_exc()


if __name__ == "__main__":
    main()
