"""Test end-to-end minimal : alerte Suricata EVE -> map_eve_alert -> ingestion."""

from __future__ import annotations

from soc_platform.collector.suricata_adapter import map_eve_alert
from soc_platform.normalizer.schema import NormalizedEvent


def test_mapped_event_validates_as_normalized_event() -> None:
    raw = {
        "event_type": "alert",
        "src_ip": "10.0.0.5",
        "dest_ip": "10.0.0.9",
        "proto": "TCP",
        "alert": {"signature": "ET SCAN", "signature_id": 1, "severity": 2},
        "http": {"hostname": "lab.local", "url": "/admin", "http_user_agent": "Nikto"},
        "flow_id": 42,
        "timestamp": "2032-01-01T00:00:00Z",
    }
    mapped = map_eve_alert(raw)
    assert mapped is not None
    # Le dict mappe doit etre accepte par le schema NormalizedEvent.
    event = NormalizedEvent(**mapped)
    assert event.event_type == "suricata_alert"
    assert event.severity is not None
    assert str(event.severity).lower() == "high"
    assert event.source_ip == "10.0.0.5"
    assert event.http_uri == "/admin"
