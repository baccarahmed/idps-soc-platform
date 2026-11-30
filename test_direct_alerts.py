#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_direct_alerts.py
Envoie des alertes directement à l'API SOC (POST /events/idps) sans passer
par la capture réseau. Permet de tester l'API et le dashboard indépendamment
de Suricata / de l'agent Scapy.

Usage :

    python test_direct_alerts.py
    python test_direct_alerts.py --url http://localhost:8001 --key <SOC_API_KEY> --count 5

Variables d'environnement :

    SOC_API_URL  URL de l'API SOC (défaut: http://localhost:8001)
    SOC_API_KEY  Cle d'authentification X-API-Key (requise)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import UTC, datetime
from urllib.error import URLError, HTTPError
from urllib.request import Request, urlopen


DEFAULT_URL = os.environ.get("SOC_API_URL", "http://localhost:8001")
DEFAULT_KEY = os.environ.get("SOC_API_KEY", "")

# Alertes de test couvrant plusieurs types d'attaque
TEST_ALERTS = [
    {
        "agent_id": "test-direct-1",
        "ts": datetime.now(UTC).isoformat(),
        "attack_type": "SYN Flood",
        "severity": "High",
        "src_ip": "203.0.113.10",
        "dst_ip": "192.168.1.58",
        "src_port": 41234,
        "dst_port": 3389,
        "protocol": "tcp",
        "rule_id": "syn_flood",
        "message": "SYN flood détecté (150 paquets SYN en 5s depuis 203.0.113.10).",
        "ml_score": None,
    },
    {
        "agent_id": "test-direct-1",
        "ts": datetime.now(UTC).isoformat(),
        "attack_type": "UDP Flood",
        "severity": "High",
        "src_ip": "203.0.113.11",
        "dst_ip": "192.168.1.58",
        "src_port": 41235,
        "dst_port": 1900,
        "protocol": "udp",
        "rule_id": "udp_flood",
        "message": "UDP flood détecté (600 paquets UDP en 5s depuis 203.0.113.11).",
        "ml_score": None,
    },
    {
        "agent_id": "test-direct-1",
        "ts": datetime.now(UTC).isoformat(),
        "attack_type": "Scan de Ports",
        "severity": "Medium",
        "src_ip": "203.0.113.12",
        "dst_ip": "192.168.1.58",
        "src_port": 44444,
        "dst_port": 22,
        "protocol": "tcp",
        "rule_id": "port_scan",
        "message": "Scan de ports détecté (15 ports différents en 10s depuis 203.0.113.12).",
        "ml_score": None,
    },
    {
        "agent_id": "test-direct-1",
        "ts": datetime.now(UTC).isoformat(),
        "attack_type": "ARP Spoofing",
        "severity": "Critical",
        "src_ip": "192.168.1.58",
        "dst_ip": "192.168.1.1",
        "src_port": None,
        "dst_port": None,
        "protocol": "arp",
        "rule_id": "arp_spoofing",
        "message": "ARP spoofing détecté (changement de MAC pour 192.168.1.58).",
        "ml_score": None,
    },
    {
        "agent_id": "test-direct-1",
        "ts": datetime.now(UTC).isoformat(),
        "attack_type": "Anomalie comportementale (IA)",
        "severity": "High",
        "src_ip": "203.0.113.13",
        "dst_ip": "192.168.1.58",
        "src_port": 41236,
        "dst_port": 443,
        "protocol": "tcp",
        "rule_id": "ml_anomaly",
        "message": "Anomalie comportementale (IA) détectée.",
        "ml_score": 0.92,
    },
]


def send_alerts(url: str, api_key: str, alerts: list[dict]) -> int:
    """Envoie une liste d'alertes à l'API SOC. Retourne le nombre accepté."""
    endpoint = url.rstrip("/") + "/events/idps"
    accepted = 0

    for alert in alerts:
        body = json.dumps(alert).encode("utf-8")
        request = Request(
            endpoint,
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-API-Key": api_key,
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=5) as response:
                payload = json.loads(response.read() or b"{}")
                n = int(payload.get("accepted", 1))
                accepted += n
                print(
                    f"  [OK] {alert['attack_type']} depuis {alert['src_ip']} "
                    f"-> accepté={n} (HTTP {response.status})"
                )
        except HTTPError as e:
            print(
                f"  [ERR] {alert['attack_type']} depuis {alert['src_ip']} "
                f"-> HTTP {e.code}: {e.read().decode()[:200]}"
            )
        except URLError as e:
            print(
                f"  [ERR] {alert['attack_type']} depuis {alert['src_ip']} "
                f"-> connexion échouée: {e}"
            )
        except Exception as e:  # noqa: BLE001
            print(
                f"  [ERR] {alert['attack_type']} depuis {alert['src_ip']} "
                f"-> {type(e).__name__}: {e}"
            )

    return accepted


def fetch_alerts(url: str, api_key: str, limit: int = 50) -> list[dict]:
    """Récupère les alertes via GET /alerts. Retourne la liste (vide en cas d'erreur)."""
    endpoint = url.rstrip("/") + f"/alerts?limit={limit}"
    request = Request(
        endpoint,
        headers={"X-API-Key": api_key},
        method="GET",
    )
    try:
        with urlopen(request, timeout=5) as response:
            return json.loads(response.read() or b"[]")
    except Exception as e:  # noqa: BLE001
        print(f"  [ERR] Impossible de récupérer les alertes : {e}")
        return []


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Envoie des alertes de test directement à l'API SOC."
    )
    parser.add_argument(
        "--url",
        default=DEFAULT_URL,
        help=f"URL de l'API SOC (défaut: {DEFAULT_URL})",
    )
    parser.add_argument(
        "--key",
        default=DEFAULT_KEY,
        help="Cle API SOC X-API-Key (défaut: SOC_API_KEY)",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=len(TEST_ALERTS),
        help=f"Nombre d'alertes de test à envoyer (défaut: {len(TEST_ALERTS)})",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Après envoi, récupérer et afficher les alertes via GET /alerts",
    )
    args = parser.parse_args()

    if not args.key:
        print("ERREUR: SOC_API_KEY manquante. Définissez-la via --key ou SOC_API_KEY.")
        return 2

    print(f"API SOC : {args.url}")
    print(f"Envoi de {min(args.count, len(TEST_ALERTS))} alerte(s) de test...")
    print()

    accepted = send_alerts(args.url, args.key, TEST_ALERTS[: args.count])
    print()
    print(f"Total accepté par l'API : {accepted}")

    if args.check:
        print()
        print("Récupération des alertes via GET /alerts...")
        alerts = fetch_alerts(args.url, args.key)
        if alerts:
            print(f"  {len(alerts)} alerte(s) trouvée(s) :")
            for a in alerts[:10]:
                print(
                    f"    - {a.get('attack_type')} depuis {a.get('source_ip')} "
                    f"[{a.get('severity')}] à {a.get('ts')}"
                )
        else:
            print("  Aucune alerte reçue (ou API indisponible).")

    return 0 if accepted > 0 else 1


if __name__ == "__main__":
    sys.exit(main())