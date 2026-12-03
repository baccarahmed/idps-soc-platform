"""Tests de la remontee des detections IDPS vers l'API SOC (V9, BF01/BF02).

Un serveur HTTP jetable capture le contenu du POST : on verifie le contrat
d'alerte produit par ``alert_payload`` et la tolerance aux pannes reseau.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent.soc_reporter import (
    SocReporter,
    alert_payload,
    parse_log_detection,
    parse_log_ml_score,
)


def _detection() -> dict:
    return {
        "ts": "2032-01-01T00:00:00Z",
        "attack_type": "ssh_bruteforce",
        "severity": "High",
        "src_ip": "198.51.100.66",
        "dst_ip": "10.0.0.10",
        "dst_port": 22,
        "protocol": "ssh",
        "rule_id": "ssh_bruteforce",
        "message": "brute force detecte",
        "mitre_technique": "T1110",
    }


def test_parse_log_detection_extracts_type_and_severity():
    line = (
        "2026-11-24 14:24:02 | 34.107.243.93 | "
        "SYN Flood détecté (501 paquets syn en 5s). | High | block | chain=abc"
    )
    assert parse_log_detection(line) == (
        "SYN Flood détecté (501 paquets syn en 5s).",
        "High",
    )
    assert parse_log_detection("") == ("alert", "Medium")


def test_parse_log_ml_score_extracts_confidence():
    line = (
        "2026-11-24 14:24:02 | 34.107.243.93 | Anomalie comportementale | "
        "High | alert | ml_score=0.8731 | chain=abc"
    )
    assert parse_log_ml_score(line) == 0.8731
    assert parse_log_ml_score("... | High | block | chain=abc") is None
    assert parse_log_ml_score("... | ml_score=invalide") is None


def test_alert_payload_maps_aliases():
    payload = alert_payload(
        {"source_ip": "203.0.113.5", "type": "portscan", "raw_message": "scan"}, "agent-1"
    )
    assert payload["agent_id"] == "agent-1"
    assert payload["src_ip"] == "203.0.113.5"
    assert payload["attack_type"] == "portscan"
    assert payload["message"] == "scan"
    assert payload["severity"] == "Medium"


class _CaptureHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 - API BaseHTTPRequestHandler
        length = int(self.headers.get("Content-Length") or 0)
        self.server.received.append(  # type: ignore[attr-defined]
            {
                "path": self.path,
                "key": self.headers.get("X-API-Key"),
                "body": json.loads(self.rfile.read(length) or b"[]"),
            }
        )
        body = json.dumps({"accepted": 2}).encode()
        self.send_response(202)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


@pytest.fixture()
def receiver():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CaptureHandler)
    server.received = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def test_report_sends_batch(receiver):
    base = f"http://127.0.0.1:{receiver.server_address[1]}"
    reporter = SocReporter(base, "agent-1", "dev-agent-1-key")
    accepted = reporter.report([_detection(), _detection()])
    assert accepted == 2
    received = receiver.received[0]  # type: ignore[attr-defined]
    assert received["path"] == "/events/idps"
    assert received["key"] == "dev-agent-1-key"
    assert len(received["body"]) == 2
    assert received["body"][0]["attack_type"] == "ssh_bruteforce"


def test_report_empty_is_noop():
    reporter = SocReporter("http://127.0.0.1:1", "agent-1", "k")
    assert reporter.report([]) == 0


def test_report_failure_is_non_fatal():
    reporter = SocReporter("http://127.0.0.1:1", "agent-1", "k", timeout=0.2)
    assert reporter.report_one(_detection()) == 0
