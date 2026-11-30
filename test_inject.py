"""Injection manuelle d'événements de test via l'API SOC (secret depuis .env)."""

from __future__ import annotations

import json
import time
import urllib.request

from scripts.dev_secrets import secret

_SOC_URL = "http://localhost:8001"


def main() -> None:
    key = secret("SOC_API_KEY")
    headers = {"X-API-Key": key, "Content-Type": "application/json"}
    now = time.time()
    test_events = [
        {
            "agent_id": "agent-live-1",
            "ts": now,
            "attack_type": "port_scan",
            "severity": "High",
            "src_ip": "192.168.1.50",
            "dst_ip": "192.168.1.10",
            "src_port": 45321,
            "dst_port": 22,
            "protocol": "tcp",
            "rule_id": "rule-001",
            "message": "Test scan SSH",
            "ml_score": 0.85,
        },
        {
            "agent_id": "agent-live-1",
            "ts": now + 1,
            "attack_type": "syn_flood",
            "severity": "Critical",
            "src_ip": "10.0.0.99",
            "dst_ip": "192.168.1.20",
            "src_port": 12345,
            "dst_port": 80,
            "protocol": "tcp",
            "rule_id": "rule-002",
            "message": "Test SYN flood",
            "ml_score": 0.95,
        },
        {
            "agent_id": "agent-live-1",
            "ts": now + 2,
            "attack_type": "arp_spoofing",
            "severity": "Medium",
            "src_ip": "192.168.1.77",
            "dst_ip": "192.168.1.1",
            "src_port": None,
            "dst_port": None,
            "protocol": "arp",
            "rule_id": "rule-003",
            "message": "Test ARP spoofing",
            "ml_score": 0.60,
        },
    ]

    print("Injection de donnees de test...")
    for event in test_events:
        try:
            request = urllib.request.Request(
                f"{_SOC_URL}/events/idps",
                data=json.dumps([event]).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=5) as response:
                result = response.read().decode()
                print(
                    f'  Injecte {event["attack_type"]} '
                    f'{event["src_ip"]}->{event["dst_ip"]}: {result}'
                )
        except Exception as exc:  # noqa: BLE001 - script de diagnostic
            print(f'  ERREUR injection {event["attack_type"]}: {exc}')

    print()
    print("Verification des endpoints apres injection...")
    for path in (
        "/stats/protocols",
        "/stats/top-dest-ports?limit=20",
        "/stats/top-dest-ips?limit=20",
        "/stats/attacks-over-time?hours=24",
    ):
        try:
            request = urllib.request.Request(
                _SOC_URL + path, headers={"X-API-Key": key}
            )
            with urllib.request.urlopen(request, timeout=10) as response:
                print(f"{path}: {response.read().decode()}")
        except Exception as exc:  # noqa: BLE001 - script de diagnostic
            print(f"{path}: ERREUR {exc}")


if __name__ == "__main__":
    main()
