"""Tests F-08 : les detections beaconing/ML remontent jusqu'à la correlation."""

from __future__ import annotations

from pathlib import Path

from soc_platform.config.loader import load_playbooks, load_rules
from soc_platform.normalizer.idps_adapter import normalize_event_type

RULES_DIR = Path(__file__).resolve().parents[2] / "soc_platform" / "config" / "rules"
PLAYBOOKS_DIR = Path(__file__).resolve().parents[2] / "soc_platform" / "config" / "playbooks"


def test_beaconing_and_ml_labels_are_normalized() -> None:
    assert (
        normalize_event_type("Balisage C2 détecté (beaconing) vers 10.0.0.1:443") == "c2_beaconing"
    )
    assert normalize_event_type("Balisage C2 détecté par ML vers 10.0.0.1:443") == "c2_beaconing"
    assert (
        normalize_event_type("Anomalie comportementale (IA) détectée (confiance 0.92)")
        == "ml_anomaly"
    )


def test_rules_and_playbooks_load_without_blocking_actions() -> None:
    rules = {rule.id: rule for rule in load_rules(RULES_DIR)}
    assert rules["c2_beaconing"].match[0].value == "c2_beaconing"
    assert rules["ml_anomaly"].match[0].value == "ml_anomaly"

    playbooks = {pb.id: pb for pb in load_playbooks(PLAYBOOKS_DIR)}
    for name in ("analyze_c2_beaconing", "triage_ml_anomaly"):
        assert playbooks[name].requires_approval is True
        assert all(step.action != "block_ip" for step in playbooks[name].steps)
