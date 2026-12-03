"""Tests du moteur de correlation (V4, BF03) - regle frequency + fenetre.

Le moteur est désormais asynchrone (``process`` retourne une coroutine) car
son état est délégué à un ``StateBackend`` partagé (mémoire par défaut, Redis
en production multi-instance — Phase 1 P1).
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from soc_platform.config.loader import load_rules
from soc_platform.config.models import Rule, RuleMatch
from soc_platform.correlation.engine import CorrelationEngine, _group_key
from soc_platform.correlation.state import MemoryStateBackend
from soc_platform.db.models import AttackPhase

RULES_DIR = (
    __import__("pathlib").Path(__file__).resolve().parent.parent.parent
    / "soc_platform"
    / "config"
    / "rules"
)

T0 = datetime(2032, 1, 1, 0, 0, tzinfo=UTC)


def _failure(i: int, source: str = "198.51.100.66", offset_seconds: float = 0.0) -> dict:
    return {
        "agent_id": "generator-1",
        "timestamp": T0 + timedelta(seconds=offset_seconds),
        "event_type": "ssh_auth_failure",
        "source_ip": source,
        "dest_ip": "10.0.0.10",
        "dest_port": 22,
        "protocol": "ssh",
        "user_name": "root",
        "rule_id": "ssh_bruteforce",
        "severity": "Low",
    }


def _engine(backend: MemoryStateBackend | None = None) -> CorrelationEngine:
    return CorrelationEngine(load_rules(RULES_DIR), backend=backend)


async def _fired(engine: CorrelationEngine, events: list[dict]) -> list:
    fired = []
    for event in events:
        fired += await engine.process(event)
    return fired


# --------------------------------------------------------------------------- tests type frequency


def test_fires_after_threshold_within_window():
    engine = _engine()
    fired = asyncio.run(_fired(engine, [_failure(i, offset_seconds=i * 2) for i in range(10)]))
    assert len(fired) == 1
    alert = fired[0]
    assert alert.rule_id == "ssh_bruteforce"
    assert alert.severity == "High"
    assert alert.source_ip == "198.51.100.66"
    assert alert.count == 10
    assert alert.playbook_id == "block_ssh_bruteforce"
    assert alert.phase == AttackPhase.EXPLOITATION
    assert alert.mitre == ["T1110"]


def test_no_fire_below_threshold():
    engine = _engine()
    fired = asyncio.run(_fired(engine, [_failure(i, offset_seconds=i * 2) for i in range(9)]))
    assert fired == []


def test_events_outside_window_do_not_accumulate():
    engine = _engine()
    # 9 échecs espacés de 61 s : jamais 10 dans la fenêtre de 60 s.
    fired = asyncio.run(_fired(engine, [_failure(i, offset_seconds=i * 61) for i in range(25)]))
    assert fired == []


def test_single_fire_per_burst():
    engine = _engine()
    fired = asyncio.run(_fired(engine, [_failure(i, offset_seconds=i * 1) for i in range(16)]))
    assert len(fired) == 1


def test_groups_are_per_source():
    engine = _engine()
    events: list[dict] = []
    for i in range(10):
        events.append(_failure(i, source="198.51.100.66", offset_seconds=i * 1))
        events.append(_failure(i, source="198.51.100.67", offset_seconds=i * 1))
    fired = asyncio.run(_fired(engine, events))
    # Deux sources indépendantes : une alerte chacune.
    sources = {alert.source_ip for alert in fired}
    assert sources == {"198.51.100.66", "198.51.100.67"}


def test_other_event_types_are_ignored():
    engine = _engine()
    fired = asyncio.run(
        _fired(
            engine,
            [
                {**_failure(i, offset_seconds=i * 1), "event_type": "ssh_auth_success"}
                for i in range(20)
            ],
        )
    )
    assert fired == []


def test_group_key_aliases():
    event = {"source_ip": "1.2.3.4", "dest_ip": "5.6.7.8"}
    assert _group_key(event, ["src_ip"]) == "1.2.3.4"
    assert _group_key(event, ["src_ip", "dst_ip"]) == "1.2.3.4|5.6.7.8"


def test_unknown_timestamp_fallback():
    engine = _engine()
    event = _failure(0, offset_seconds=0)
    event["timestamp"] = "pas-une-date"
    fired = asyncio.run(engine.process(event))
    assert fired == []  # un seul événement, sous le seuil


# --------------------------------------------------------------------------- état partagé (Phase 1 P1)


def test_shared_backend_across_two_workers_triggers_threshold():
    """Deux moteurs partageant un même backend voient un état commun.

    Simule deux workers : chacun reçoit une partie du trafic (5 événements),
    le seuil étant à 10. Avec un état en mémoire non partagé, aucune alerte
    ne sortirait ; avec le backend partagé, l'alerte se déclenche.
    """
    shared = MemoryStateBackend()
    engine_a = CorrelationEngine(load_rules(RULES_DIR), backend=shared)
    engine_b = CorrelationEngine(load_rules(RULES_DIR), backend=shared)

    events_a = [_failure(i, source="198.51.100.66", offset_seconds=i * 1) for i in range(5)]
    events_b = [_failure(i + 10, source="198.51.100.66", offset_seconds=i * 1) for i in range(5)]

    fired_a = asyncio.run(_fired(engine_a, events_a))  # 5 événements, pas assez
    fired_b = asyncio.run(_fired(engine_b, events_b))  # 5 de plus -> seuil atteint
    assert fired_a == []
    assert len(fired_b) == 1
    assert fired_b[0].count == 10


# --------------------------------------------------------------------------- tests type sequence


def _apt_event(event_type: str, source: str = "198.51.100.66", offset_seconds: float = 0.0) -> dict:
    return {
        "agent_id": "apt-actor",
        "timestamp": T0 + timedelta(seconds=offset_seconds),
        "event_type": event_type,
        "source_ip": source,
        "dest_ip": "10.0.0.10",
        "dest_port": 443,
        "protocol": "tcp",
        "rule_id": "apt_data_exfil",
        "severity": "Critical",
    }


def _sequence_engine() -> CorrelationEngine:
    """Moteur avec toutes les rules YAML (inclut apt_data_exfil en sequence)."""
    return CorrelationEngine(load_rules(RULES_DIR))


def test_sequence_fires_on_ordered_steps_within_window():
    engine = _sequence_engine()
    fired = []
    fired += asyncio.run(engine.process(_apt_event("port_scan", offset_seconds=0)))
    assert fired == []  # pas encore complet
    fired += asyncio.run(engine.process(_apt_event("syn_flood", offset_seconds=60)))
    assert fired == []  # pas encore complet
    fired += asyncio.run(engine.process(_apt_event("arp_spoofing", offset_seconds=120)))
    assert len(fired) == 1
    alert = fired[0]
    assert alert.rule_id == "apt_data_exfil"
    assert alert.severity == "Critical"
    assert alert.source_ip == "198.51.100.66"
    assert alert.count == 3
    assert alert.playbook_id == "block_apt_chain"
    assert alert.phase == AttackPhase.UNKNOWN  # pas de projection directe pour ce mélange


def test_sequence_out_of_order_does_not_fire():
    engine = _sequence_engine()
    fired = []
    # Étape 2 avant étape 1 : ignoré
    fired += asyncio.run(engine.process(_apt_event("syn_flood", offset_seconds=0)))
    assert fired == []
    # Étape 1
    fired += asyncio.run(engine.process(_apt_event("port_scan", offset_seconds=60)))
    assert fired == []
    # Étape 3 sans avoir validé l'étape 2 dans l'ordre : pas d'alerte
    fired += asyncio.run(engine.process(_apt_event("arp_spoofing", offset_seconds=120)))
    assert fired == []


def test_sequence_expired_window_resets():
    engine = _sequence_engine()
    fired = []
    # Étape 1 à T0
    fired += asyncio.run(engine.process(_apt_event("port_scan", offset_seconds=0)))
    assert fired == []
    # Étape 2 hors fenêtre (3600 s > fenêtre)
    fired += asyncio.run(engine.process(_apt_event("syn_flood", offset_seconds=3600)))
    assert fired == []
    # Étape 3 : la sequence a été reset, pas d'alerte
    fired += asyncio.run(engine.process(_apt_event("arp_spoofing", offset_seconds=3660)))
    assert fired == []


def test_sequence_steps_outside_window_are_not_accumulated():
    engine = _sequence_engine()
    fired = []
    # Étape 1
    fired += asyncio.run(engine.process(_apt_event("port_scan", offset_seconds=0)))
    # Étape 2 proche
    fired += asyncio.run(engine.process(_apt_event("syn_flood", offset_seconds=30)))
    # Étape 3 hors fenêtre depuis le premier (2000 s)
    fired += asyncio.run(engine.process(_apt_event("arp_spoofing", offset_seconds=2000)))
    assert fired == []


def test_sequence_per_source_grouping():
    engine = _sequence_engine()
    fired = []
    # Source A : sequence complète
    fired += asyncio.run(
        engine.process(_apt_event("port_scan", source="198.51.100.66", offset_seconds=0))
    )
    fired += asyncio.run(
        engine.process(_apt_event("syn_flood", source="198.51.100.66", offset_seconds=60))
    )
    fired += asyncio.run(
        engine.process(_apt_event("arp_spoofing", source="198.51.100.66", offset_seconds=120))
    )
    # Source B : seulement étape 1, pas d'alerte
    fired += asyncio.run(
        engine.process(_apt_event("port_scan", source="198.51.100.77", offset_seconds=0))
    )
    alerts = [a for a in fired if a.rule_id == "apt_data_exfil"]
    assert len(alerts) == 1
    assert alerts[0].source_ip == "198.51.100.66"


def test_load_rules_includes_sequence_rule():
    rules = load_rules(RULES_DIR)
    rule_ids = {r.id for r in rules}
    assert "apt_data_exfil" in rule_ids
    apt_rule = next(r for r in rules if r.id == "apt_data_exfil")
    assert apt_rule.type == "sequence"
    assert apt_rule.severity == "Critical"
    orders = [c.order for c in apt_rule.match if c.order is not None]
    assert orders == [1, 2, 3]


# --------------------------------------------------------------------------- P0.3 : opérateurs numériques


def _numeric_rule(op: str, value: float, field: str = "ml_score") -> Rule:
    return Rule(
        id=f"ml_{op}",
        name=f"ML score {op} {value}",
        severity="High",
        type="frequency",
        window_seconds=60,
        threshold=1,
        group_by=["src_ip"],
        match=[
            RuleMatch(field="event_type", op="eq", value="idps_alert"),
            RuleMatch(field=field, op=op, value=value),
        ],
        mitre=["T1059"],
    )


def _ml_event(score, source: str = "198.51.100.66", offset: float = 0.0) -> dict:
    return {
        "agent_id": "agent-ml",
        "timestamp": T0 + timedelta(seconds=offset),
        "event_type": "idps_alert",
        "source_ip": source,
        "dest_ip": "10.0.0.10",
        "ml_score": score,
        "severity": "High",
    }


def test_numeric_gte_triggers_on_ml_score():
    engine = CorrelationEngine([_numeric_rule("gte", 0.8)])
    fired = asyncio.run(engine.process(_ml_event(0.8)))
    assert len(fired) == 1
    assert fired[0].rule_id == "ml_gte"


def test_numeric_gte_does_not_trigger_below_threshold():
    engine = CorrelationEngine([_numeric_rule("gte", 0.8)])
    fired = asyncio.run(engine.process(_ml_event(0.79)))
    assert fired == []


def test_numeric_gt_lt_lte():
    assert (
        len(asyncio.run(CorrelationEngine([_numeric_rule("gt", 0.8)]).process(_ml_event(0.81))))
        == 1
    )
    assert asyncio.run(CorrelationEngine([_numeric_rule("gt", 0.8)]).process(_ml_event(0.8))) == []
    assert (
        len(asyncio.run(CorrelationEngine([_numeric_rule("lt", 0.5)]).process(_ml_event(0.49))))
        == 1
    )
    assert asyncio.run(CorrelationEngine([_numeric_rule("lt", 0.5)]).process(_ml_event(0.5))) == []
    assert (
        len(asyncio.run(CorrelationEngine([_numeric_rule("lte", 0.5)]).process(_ml_event(0.5))))
        == 1
    )
    assert (
        asyncio.run(CorrelationEngine([_numeric_rule("lte", 0.5)]).process(_ml_event(0.51))) == []
    )


def test_numeric_comparison_handles_string_numbers_and_none():
    engine = CorrelationEngine([_numeric_rule("gte", 0.8)])
    assert len(asyncio.run(engine.process(_ml_event("0.91")))) == 1
    engine2 = CorrelationEngine([_numeric_rule("gte", 0.8)])
    assert asyncio.run(engine2.process(_ml_event(None))) == []
    engine3 = CorrelationEngine([_numeric_rule("gte", 0.8)])
    assert asyncio.run(engine3.process(_ml_event("not-a-number"))) == []


def test_numeric_comparison_excludes_booleans():
    engine = CorrelationEngine([_numeric_rule("gte", 0.8)])
    assert asyncio.run(engine.process(_ml_event(True))) == []
    engine2 = CorrelationEngine([_numeric_rule("lt", 0.5)])
    assert asyncio.run(engine2.process(_ml_event(False))) == []
