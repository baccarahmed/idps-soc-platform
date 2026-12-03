"""Tests de l'adaptateur Suricata (P0-6 / TP 1.1-1.2)."""

from __future__ import annotations

from soc_platform.collector.suricata_adapter import (
    SEVERITY_MAP,
    InMemoryDeduplicator,
    map_eve_alert,
)


def test_map_alert_severity_and_http_fields() -> None:
    raw = {
        "event_type": "alert",
        "src_ip": "10.0.0.5",
        "dest_ip": "10.0.0.9",
        "proto": "TCP",
        "alert": {
            "signature": "ET SCAN",
            "signature_id": 1,
            "severity": 2,
            "category": "Attempted Information Leak",
        },
        "http": {
            "hostname": "lab.local",
            "url": "/admin",
            "http_user_agent": "Nikto",
        },
        "flow_id": 42,
    }
    out = map_eve_alert(raw)
    assert out is not None
    assert out["event_type"] == "suricata_alert"
    assert out["severity"] == "high"
    assert out["source_ip"] == "10.0.0.5"
    assert out["http_uri"] == "/admin"
    assert out["agent_id"] == "suricata-1"
    assert SEVERITY_MAP[1] == "critical"
    assert SEVERITY_MAP[3] == "medium"
    assert SEVERITY_MAP[4] == "low"


def test_non_alert_event_ignored() -> None:
    assert map_eve_alert({"event_type": "flow"}) is None
    assert map_eve_alert({"event_type": "http"}) is None
    assert map_eve_alert("not a dict") is None


def test_severity_mapping_all_levels() -> None:
    for sev_int, sev_str in ((1, "critical"), (2, "high"), (3, "medium"), (4, "low")):
        raw = {
            "event_type": "alert",
            "src_ip": "10.0.0.1",
            "alert": {"signature": "x", "signature_id": 1, "severity": sev_int},
            "flow_id": 1,
        }
        out = map_eve_alert(raw)
        assert out is not None
        assert out["severity"] == sev_str


def test_dedup_same_flow_and_signature() -> None:
    d = InMemoryDeduplicator()
    assert d.seen("42:1") is False
    assert d.seen("42:1") is True
    # Une cle differente n'est pas dedupliquee.
    assert d.seen("42:2") is False


def test_dedup_ttl_expiry() -> None:
    d = InMemoryDeduplicator(ttl_seconds=0)
    assert d.seen("k") is False
    # TTL 0 : l'entree est consideree expiree immediatement.
    assert d.seen("k") is False
