"""Tests des phases web et hôte de ``scripts/scenario_attaque_vm.py``.

Les phases ``nikto``/``sqlmap``/``webshell``/``persist``/``hybrid`` complètent
le générateur de laboratoire pour couvrir les détections Option B (TP1 NIDS et
TP2 HIDS). Aucun test n'émet de trafic : les fonctions réseau sont mockées.
"""

from __future__ import annotations

import argparse
import json

import pytest

import scripts.scenario_attaque_vm as scenario


def _args(**overrides) -> argparse.Namespace:
    base = {
        "target": "192.168.1.21",
        "source_ip": "192.168.1.77",
        "soc_url": "http://192.168.1.21:8001",
        "soc_key": "test-key",
        "http_port": 80,
        "host": "web-01",
        "hids_agent_id": "hids-1",
        "count": 3,
        "max_ports": 12,
        "pps": 20,
        "apply": True,
        "dry_run": False,
        "agent_id": "agent-1",
        "confirm_lab": True,
        "confirm_impact": False,
        "lab_public_authorized": False,
        "phase": "all",
        "query": "sample.evil.example",
        "interval": 1.0,
        "jitter": 0.0,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


def _recorder(monkeypatch):
    calls: list[tuple[str, list[dict]]] = []

    def fake_post_batch(args, events, phase, journal):
        calls.append((phase, events))
        journal.append({"phase": phase, "action": "POST /events/batch"})
        return 202, "{}"

    monkeypatch.setattr(scenario, "post_batch", fake_post_batch)
    return calls


def _mock_http(monkeypatch, status=200):
    seen: list[dict] = []

    def fake_http(method, url, headers=None, body=None, timeout=3.0):
        seen.append({"method": method, "url": url, "headers": headers or {}, "body": body})
        return status

    monkeypatch.setattr(scenario, "http_request", fake_http)
    return seen


def test_nikto_phase_probes_then_injects_http_tool_events(monkeypatch):
    calls = _recorder(monkeypatch)
    http = _mock_http(monkeypatch)
    journal: list[dict] = []

    scenario.phase_nikto(_args(count=2), journal)

    assert len(http) == 2
    assert http[0]["headers"]["User-Agent"].startswith("Nikto/")
    phase, events = calls[0]
    assert phase == "nikto-events"
    assert len(events) == 2
    for event in events:
        assert event["event_type"] == "http_attack_tool"
        assert event["http_user_agent"].startswith("Nikto/")
        assert event["mitre_technique"] == "T1595.002"
        assert event["severity"] == "High"


def test_sqlmap_phase_injects_critical_sql_injection(monkeypatch):
    calls = _recorder(monkeypatch)
    _mock_http(monkeypatch)
    journal: list[dict] = []

    scenario.phase_sqlmap(_args(), journal)

    phase, events = calls[0]
    assert phase == "sqlmap-events"
    assert len(events) == len(scenario.SQLMAP_PAYLOADS)
    assert all(event["event_type"] == "sql_injection" for event in events)
    assert all(event["severity"] == "Critical" for event in events)
    assert any("UNION%20SELECT" in event["http_uri"] for event in events)
    assert all(event["mitre_technique"] == "T1190" for event in events)


def test_webshell_phase_injects_webshell_and_fim_events(monkeypatch):
    calls = _recorder(monkeypatch)
    http = _mock_http(monkeypatch, status=201)
    journal: list[dict] = []

    scenario.phase_webshell(_args(), journal)

    assert http[0]["method"] == "POST"
    assert http[0]["url"].endswith("/uploads/shell.php")
    assert b"system(" in http[0]["body"]
    _, events = calls[0]
    types = {event["event_type"] for event in events}
    assert types == {"webshell_php", "file_integrity"}
    webshell = next(e for e in events if e["event_type"] == "webshell_php")
    assert webshell["file_path"] == scenario.WEBSHELL_PATH
    assert webshell["severity"] == "Critical"
    assert webshell["host"] == "web-01"
    assert webshell["agent_id"] == "hids-1"


def test_persist_phase_injects_account_sudoers_and_fim(monkeypatch):
    calls = _recorder(monkeypatch)
    journal: list[dict] = []

    scenario.phase_persist(_args(), journal)

    _, events = calls[0]
    by_type = {event["event_type"]: event for event in events}
    assert set(by_type) == {"user_account_created", "sudoers_tampering", "file_integrity"}
    assert by_type["user_account_created"]["user_name"] == "svc-backdoor"
    assert by_type["user_account_created"]["process_name"] == "useradd"
    assert by_type["sudoers_tampering"]["file_path"] == "/etc/sudoers"
    assert by_type["sudoers_tampering"]["severity"] == "Critical"
    assert by_type["file_integrity"]["file_path"] == "/etc/ssh/sshd_config"


def test_hybrid_phase_emits_ordered_nids_then_hids_chain(monkeypatch):
    calls = _recorder(monkeypatch)
    journal: list[dict] = []

    scenario.phase_hybrid(_args(), journal)

    phase, events = calls[0]
    assert phase == "hybrid-events"
    types = [event["event_type"] for event in events]
    assert types[0] == "port_scan"
    assert set(types[1:-1]) == {"ssh_auth_failure"}
    assert types[-1] == "ssh_auth_success"
    # La règle hybride groupe par IP source : toutes les étapes doivent la partager.
    assert {event["source_ip"] for event in events} == {"192.168.1.77"}
    assert events[0]["timestamp"] < events[-1]["timestamp"]


def test_post_batch_forwards_api_key(monkeypatch):
    captured: dict = {}

    def fake_post_json(url, payload, timeout=10.0, api_key=None):
        captured.update({"url": url, "payload": payload, "api_key": api_key})
        return 202, "{}"

    monkeypatch.setattr(scenario, "post_json", fake_post_json)
    journal: list[dict] = []

    scenario.post_batch(_args(), [{"agent_id": "a"}], "test", journal)

    assert captured["url"].endswith("/events/batch")
    assert captured["api_key"] == "test-key"
    assert journal[-1]["status"] == 202


def test_all_dry_run_emits_nothing_and_journals_new_phases(monkeypatch, tmp_path):
    monkeypatch.setattr(scenario, "JOURNAL_DIR", tmp_path)

    def forbidden(*args, **kwargs):
        raise AssertionError("dry-run ne doit rien émettre")

    monkeypatch.setattr(scenario, "post_batch", forbidden)
    monkeypatch.setattr(scenario, "http_request", forbidden)
    monkeypatch.setattr(
        "sys.argv",
        ["scenario", "--target", "192.168.1.21", "--phase", "all", "--dry-run", "--confirm-lab"],
    )

    assert scenario.main() == 0

    files = list(tmp_path.glob("scenario_attaque_*.json"))
    assert len(files) == 1
    journal = json.loads(files[0].read_text(encoding="utf-8"))
    phases = {entry["phase"] for entry in journal if entry.get("action") == "dry-run"}
    assert {"nikto", "sqlmap", "webshell", "persist", "hybrid"} <= phases
    assert all(entry.get("mode") in (None, "dry-run") for entry in journal)


def test_guardrails_reject_public_target(monkeypatch):
    with pytest.raises(SystemExit, match="RFC1918"):
        scenario.check_target("8.8.8.8", allow_public=False)


def test_guardrails_require_confirm_lab(monkeypatch, tmp_path):
    monkeypatch.setattr(scenario, "JOURNAL_DIR", tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        ["scenario", "--target", "192.168.1.21", "--phase", "nikto", "--apply"],
    )
    with pytest.raises(SystemExit, match="confirm-lab"):
        scenario.main()


def test_guardrails_false_flag_requires_confirm_impact(monkeypatch, tmp_path):
    monkeypatch.setattr(scenario, "JOURNAL_DIR", tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        [
            "scenario",
            "--target",
            "192.168.1.21",
            "--phase",
            "false-flag",
            "--apply",
            "--confirm-lab",
        ],
    )
    with pytest.raises(SystemExit, match="confirm-impact"):
        scenario.main()
