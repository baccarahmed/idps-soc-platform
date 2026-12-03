"""Injection directe en PostgreSQL puis vérification API (secrets depuis .env).

Note : depuis le durcissement Compose, PostgreSQL n'est plus publié sur l'hôte.
Ce script reste utilisable depuis un conteneur du réseau interne ou avec
``DB_HOST``/``DB_PORT`` adaptés.
"""

from __future__ import annotations

import os
import time
import urllib.request

import psycopg2

from scripts.dev_secrets import load_env, secret

_SOC_URL = "http://localhost:8001"


def main() -> None:
    load_env()
    key = secret("SOC_API_KEY")
    db_config = {
        "host": os.environ.get("DB_HOST", "localhost"),
        "port": int(os.environ.get("DB_PORT", "5432")),
        "dbname": secret("POSTGRES_DB"),
        "user": secret("POSTGRES_USER"),
        "password": secret("POSTGRES_PASSWORD"),
    }
    now = time.time()
    test_events = [
        ("agent-live-1", "fp-test-001", now, "192.168.1.50", "192.168.1.10", 45321, 22, "tcp", "port_scan", "High", "rule-001", 0.85),
        ("agent-live-1", "fp-test-002", now + 1, "10.0.0.99", "192.168.1.20", 12345, 80, "tcp", "syn_flood", "Critical", "rule-002", 0.95),
        ("agent-live-1", "fp-test-003", now + 2, "192.168.1.77", "192.168.1.1", None, None, "arp", "arp_spoofing", "Medium", "rule-003", 0.60),
        ("agent-live-1", "fp-test-004", now + 3, "172.16.0.55", "10.0.0.1", 54321, 443, "tcp", "syn_flood", "Critical", "rule-002", 0.92),
        ("agent-live-1", "fp-test-005", now + 4, "192.168.1.33", "192.168.1.254", 49152, 53, "udp", "dns_tunnel", "Low", "rule-004", 0.45),
    ]

    with psycopg2.connect(**db_config) as conn:
        with conn.cursor() as cur:
            for event in test_events:
                cur.execute(
                    """INSERT INTO events (agent_id, fingerprint, timestamp, source_ip, dest_ip, source_port, dest_port, protocol, event_type, severity, rule_id, ml_score)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                    event,
                )
    print(f"Inserted {len(test_events)} events directly into PostgreSQL")

    time.sleep(1)
    print()
    print("Verification des endpoints apres injection directe :")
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
