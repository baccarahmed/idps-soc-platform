"""Tests du generateur d'evenements (V1, BNF06) - scenario SSH brute force.

Verifie la morphologie du jeu de donnees : salve d'echecs d'authentification en
moins de 60 s (pour declencher la regle ``ssh_bruteforce``), trafic benin
entrecoupe, format canonique JSONL.
"""

import json
import random

from soc_platform.normalizer.schema import NormalizedEvent
from soc_platform.scripts.generate_events import _base_timestamp, make_events

ATTACKERS = 2
BURSTS = 3
PER_BURST = 16


def _events():
    rng = random.Random(42)
    return make_events(
        rng,
        agent_id="generator-1",
        base=_base_timestamp(None),
        attacker_count=ATTACKERS,
        failures_per_burst=PER_BURST,
        bursts=BURSTS,
        burst_interval_s=300,
        benign_interval_s=1800,
    )


def test_event_count_and_structure():
    events = _events()
    benign = sum(1 for e in events if e["event_type"] == "ssh_auth_success")
    failures = sum(1 for e in events if e["event_type"] == "ssh_auth_failure")
    assert failures == ATTACKERS * BURSTS * PER_BURST
    assert benign >= 1
    # Chaque evenement reste valide au schema canonique (BF02).
    for event in events:
        NormalizedEvent.model_validate(event)


def test_first_burst_triggers_rule_within_window():
    def _stamp(value: str) -> float:
        return NormalizedEvent.model_validate(
            {"agent_id": "a", "timestamp": value}
        ).timestamp.timestamp()

    events = sorted(_events(), key=lambda e: _stamp(e["timestamp"]))
    fail = [e for e in events if e["event_type"] == "ssh_auth_failure"]
    # Premiers echecs du premier attaquant : >= 10 en moins de 60 s (seuil regle).
    first_tick = _stamp(fail[0]["timestamp"])
    burst = [e for e in fail if abs(_stamp(e["timestamp"]) - first_tick) < 59.9]
    assert len(burst) >= PER_BURST


def test_seed_deterministic():
    a = _events()
    b = _events()
    assert a == b


def test_cli_writes_jsonl(tmp_path):
    from soc_platform.scripts.generate_events import main

    out = tmp_path / "events.jsonl"
    code = main(
        [
            "--out",
            str(out),
            "--seed",
            "7",
            "--attacker-count",
            "1",
            "--failures-per-burst",
            "12",
            "--bursts",
            "1",
            "--burst-interval-s",
            "300",
        ]
    )
    assert code == 0
    lines = out.read_text(encoding="utf-8").strip().splitlines()
    assert lines, "le fichier JSONL ne doit pas etre vide"
    parsed = [NormalizedEvent.model_validate(json.loads(line)) for line in lines]
    assert any(e.event_type == "ssh_auth_success" for e in parsed)
    failures = [e for e in parsed if e.event_type == "ssh_auth_failure"]
    assert len(failures) == 12
    assert all(e.source_ip == "198.51.100.66" for e in failures)


def test_event_timestamps_within_scenario_window():
    from datetime import timedelta

    from soc_platform.scripts.generate_events import _base_timestamp

    base = _base_timestamp(None)
    duration = timedelta(seconds=1800)
    parsed = [NormalizedEvent.model_validate(e) for e in _events()]
    assert all(base <= e.timestamp <= base + duration for e in parsed)
    assert any(e.timestamp == base for e in parsed)
