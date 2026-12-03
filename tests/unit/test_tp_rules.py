"""Tests des regles et playbooks TP1/TP2 (Option B).

Verifie le chargement declaratif et le declenchement effectif par le moteur :
detections HTTP, webshell, comptes, sudoers et chaine hybride NIDS -> HIDS.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

from soc_platform.config.loader import load_playbooks, load_rules
from soc_platform.correlation.engine import CorrelationEngine
from soc_platform.correlation.state import MemoryStateBackend

CONFIG_DIR = Path(__file__).resolve().parents[2] / "soc_platform" / "config"
T0 = datetime(2032, 1, 1, 0, 0, tzinfo=UTC)

NEW_RULES = {
    "http_attack_tool",
    "sql_injection",
    "webshell_php",
    "user_account_created",
    "sudoers_tampering",
    "file_integrity",
    "hybrid_nids_hids",
}
NEW_PLAYBOOKS = {
    "block_http_attack",
    "block_sql_injection",
    "contain_webshell",
    "contain_account_creation",
    "contain_sudoers_tampering",
    "block_hybrid_chain",
}


def _rules():
    return {rule.id: rule for rule in load_rules(CONFIG_DIR / "rules")}


def _playbooks():
    return {playbook.id: playbook for playbook in load_playbooks(CONFIG_DIR / "playbooks")}


def _engine() -> CorrelationEngine:
    return CorrelationEngine(load_rules(CONFIG_DIR / "rules"), backend=MemoryStateBackend())


def _event(event_type: str, source: str = "198.51.100.66", offset: float = 0.0, **extra):
    return {
        "agent_id": extra.pop("agent_id", "sensor"),
        "timestamp": T0 + timedelta(seconds=offset),
        "event_type": event_type,
        "source_ip": source,
        "severity": "Low",
        **extra,
    }


def _fire(events):
    engine = _engine()

    async def run():
        fired = []
        for event in events:
            fired += await engine.process(event)
        return fired

    return asyncio.run(run())


def test_new_rules_are_loaded_with_mitre_and_playbook():
    rules = _rules()
    assert NEW_RULES <= set(rules)
    assert rules["http_attack_tool"].mitre == ["T1595.002"]
    assert rules["http_attack_tool"].severity == "High"
    assert rules["sql_injection"].mitre == ["T1190"]
    assert rules["sql_injection"].severity == "Critical"
    assert rules["webshell_php"].mitre == ["T1505.003"]
    assert rules["user_account_created"].mitre == ["T1136.001"]
    assert rules["sudoers_tampering"].mitre == ["T1548.003"]
    assert rules["file_integrity"].mitre == ["T1565.001"]
    assert rules["file_integrity"].severity == "High"
    assert rules["hybrid_nids_hids"].type == "sequence"
    assert set(rules["hybrid_nids_hids"].mitre) == {"T1046", "T1110", "T1078"}


def test_every_rule_points_to_an_existing_playbook():
    rules = _rules()
    playbooks = _playbooks()
    for rule in rules.values():
        if rule.playbook:
            assert rule.playbook in playbooks, f"playbook manquant pour {rule.id}"


def test_new_playbooks_are_loaded_and_approval_gated_where_destructive():
    playbooks = _playbooks()
    assert NEW_PLAYBOOKS <= set(playbooks)
    for playbook_id in (
        "contain_webshell",
        "contain_account_creation",
        "contain_sudoers_tampering",
    ):
        assert playbooks[playbook_id].requires_approval is True
    for playbook_id in ("block_http_attack", "block_sql_injection", "block_hybrid_chain"):
        assert playbooks[playbook_id].requires_approval is False
        assert playbooks[playbook_id].steps[0].action == "block_ip"


def test_sql_injection_fires_on_single_event():
    fired = _fire([_event("sql_injection")])
    assert len(fired) == 1
    assert fired[0].rule_id == "sql_injection"
    assert fired[0].severity == "Critical"
    assert fired[0].playbook_id == "block_sql_injection"


def test_webshell_and_account_rules_fire():
    fired = _fire(
        [
            _event("webshell_php", agent_id="hids-1"),
            _event("user_account_created", agent_id="hids-1", offset=1),
            _event("sudoers_tampering", agent_id="hids-1", offset=2),
            _event("file_integrity", agent_id="hids-1", offset=3),
        ]
    )
    assert {alert.rule_id for alert in fired} == {
        "webshell_php",
        "user_account_created",
        "sudoers_tampering",
        "file_integrity",
    }


def test_hybrid_chain_requires_ordered_nids_then_hids():
    fired = _fire(
        [
            _event("port_scan", offset=0),
            _event("ssh_auth_failure", offset=10, agent_id="hids-1"),
            _event("ssh_auth_success", offset=20, agent_id="hids-1"),
        ]
    )
    assert len(fired) == 1
    alert = fired[0]
    assert alert.rule_id == "hybrid_nids_hids"
    assert alert.severity == "Critical"
    assert alert.playbook_id == "block_hybrid_chain"
    assert set(alert.mitre) == {"T1046", "T1110", "T1078"}


def test_hybrid_chain_does_not_fire_without_success():
    fired = _fire(
        [
            _event("port_scan", offset=0),
            _event("ssh_auth_failure", offset=10, agent_id="hids-1"),
        ]
    )
    assert [alert.rule_id for alert in fired] != ["hybrid_nids_hids"]
