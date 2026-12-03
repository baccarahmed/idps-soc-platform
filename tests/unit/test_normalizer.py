"""Tests du normaliseur (V3, BF02/BF01) : syslog, IDPS, Suricata, schema."""

from datetime import UTC, datetime

from soc_platform.db.models import SeverityLevel
from soc_platform.normalizer.idps_adapter import normalize_event_type
from soc_platform.normalizer.normalizer import (
    from_idps_alert,
    from_suricata,
    from_syslog,
)
from soc_platform.normalizer.schema import NormalizedEvent

SSH_FAIL = (
    "<34>Oct 11 22:14:15 ssh-web-01 sshd[12345]: "
    "Failed password for root from 198.51.100.66 port 56789 ssh2"
)
ANSIBLE_OK = (
    "<34>Oct 11 09:00:01 ssh-web-01 sshd[111]: "
    "Accepted publickey for srv-backup from 10.0.0.20 port 52222 ssh2"
)
RFC5424 = (
    "<34>1 2032-01-01T00:03:00Z ssh-web-01 sshd 123 - "
    "Failed password for admin from 198.51.100.67 port 40123 ssh2"
)


def test_syslog_ssh_failure_normalized():
    event = from_syslog(SSH_FAIL, probe="syslog-1")
    assert event is not None
    assert event.event_type == "ssh_auth_failure"
    assert event.source_ip == "198.51.100.66"
    assert event.source_port == 56789
    assert event.dest_port == 22
    assert event.user_name == "root"
    assert event.rule_id == "ssh_failed_password"
    assert event.severity == SeverityLevel.LOW
    assert event.mitre_technique == "T1110"


def test_syslog_ssh_success_normalized():
    event = from_syslog(ANSIBLE_OK, probe="syslog-1")
    assert event is not None
    assert event.event_type == "ssh_auth_success"
    assert event.user_name == "srv-backup"
    assert event.severity == SeverityLevel.INFO


def test_syslog_rfc5424_normalized():
    event = from_syslog(RFC5424, probe="syslog-1")
    assert event is not None
    assert event.event_type == "ssh_auth_failure"
    assert event.user_name == "admin"
    assert event.source_port == 40123
    assert event.timestamp == datetime(2032, 1, 1, 0, 3, tzinfo=UTC)


def test_syslog_garbage_returns_none():
    assert from_syslog("not a syslog line at all", probe="syslog-1") is None
    assert from_syslog("", probe="syslog-1") is None


def test_idps_alert_normalized():
    alert = {
        "agent_id": "edge-01",
        "attack_type": "brute_force",
        "severity": "High",
        "src_ip": "203.0.113.9",
        "dst_ip": "10.0.0.10",
        "dst_port": 22,
        "protocol": "ssh",
        "rule_id": "ssh_failed_password",
        "message": "Failed password burst",
        "ts": "2032-01-01T00:05:00Z",
        "mitre_technique": "T1110",
        "ml_score": 0.87,
    }
    event = from_idps_alert(alert)
    assert event is not None
    assert event.agent_id == "edge-01"
    assert event.event_type == "ssh_auth_failure"
    assert event.severity == SeverityLevel.HIGH
    assert event.ml_score == 0.87


def test_idps_alert_invalid_returns_none():
    assert from_idps_alert({"no": "attack_type"}) is None


def test_suricata_normalized():
    line = {
        "timestamp": "2032-01-01T00:06:00Z",
        "event_type": "ssh_auth_failure_bruteforce",
        "src_ip": "198.51.100.99",
        "dest_ip": "10.0.0.10",
        "dest_port": 22,
        "proto": "TCP",
        "alert": {"signature_id": 2030001, "severity": 1, "signature": "ET Brute SSH"},
    }
    event = from_suricata(line)
    assert event is not None
    assert event.source_ip == "198.51.100.99"
    assert event.rule_id == "2030001"
    assert event.dest_port == 22


def test_schema_forces_naive_timestamp_aware_utc():
    event = NormalizedEvent(
        agent_id="a1",
        timestamp=datetime(2032, 1, 1, 0, 0),
        event_type="ssh_auth_failure",
    )
    assert event.timestamp.tzinfo is UTC


def test_schema_dict_excludes_nones():
    event = NormalizedEvent(
        agent_id="a1",
        timestamp=datetime(2032, 1, 1, 0, 0, tzinfo=UTC),
        event_type="ssh_auth_failure",
        source_ip="198.51.100.66",
        ml_score=0.42,
    )
    payload = event.as_dict()
    assert "raw_message" not in payload
    assert payload["ml_score"] == 0.42


def test_normalize_event_type_known_labels():
    """Les libellés bruts du capteur IDPS sont convertis en codes courts."""
    assert normalize_event_type("SYN Flood détecté (501 paquets syn en 5s).") == "syn_flood"
    assert (
        normalize_event_type("Scan de Ports détecté (20 ports différents en 10s).") == "port_scan"
    )
    assert normalize_event_type("UDP Flood détecté (700 paquets UDP en 5s).") == "udp_flood"
    assert normalize_event_type("ARP Spoofing détecté.") == "arp_spoofing"
    assert normalize_event_type("ssh_auth_failure") == "ssh_auth_failure"
    assert normalize_event_type("brute_force") == "ssh_auth_failure"
    assert normalize_event_type("Brute force détecté") == "ssh_auth_failure"


def test_normalize_event_type_unknown():
    """Un libellé inconnu ou vide renvoie 'unknown'."""
    assert normalize_event_type("inconnu") == "unknown"
    assert normalize_event_type("") == "unknown"
    assert normalize_event_type(None) == "unknown"
