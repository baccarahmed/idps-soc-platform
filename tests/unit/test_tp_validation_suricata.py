"""Tests du contrôle optionnel Suricata dans tp_validation (P0-6)."""

from __future__ import annotations

import json
from pathlib import Path

import scripts.tp_validation as validation


def _prepare_repo(tmp_path: Path) -> Path:
    for relative in validation.REQUIRED_DELIVERABLES:
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("placeholder", encoding="utf-8")
    (tmp_path / "RULES_CATALOG.md").write_text(
        "\n".join(validation.REQUIRED_RULES), encoding="utf-8"
    )
    # Fichiers Suricata attendus par check_suricata.
    for rel in (
        "soc_platform/collector/suricata_adapter.py",
        "soc_platform/config/rules/suricata_alert.yaml",
        "soc_platform/config/playbooks/triage_suricata_alert.yaml",
        "docker-compose.suricata.yml",
    ):
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("placeholder", encoding="utf-8")
    return tmp_path


def _payloads() -> dict:
    return {
        "/health": (200, {"status": "ok", "service": "soc-api"}),
        "/rules": (200, [{"id": rule} for rule in validation.REQUIRED_RULES]),
        "/playbooks": (200, [{"id": item} for item in validation.REQUIRED_PLAYBOOKS]),
        "/stats/hids/overview": (
            200,
            {"total": 9, "categories": {"auth_failures": 5}, "hosts": []},
        ),
        "/stats/soc/unified": (
            200,
            {"hybrid": {"alerts": 2, "source_ips": ["192.168.1.77"]}, "totals": {}},
        ),
        "/events?event_type=suricata_alert": (
            200,
            [{"event_type": "suricata_alert"}],
        ),
    }


def _fake_api_get(payloads):
    def fake(base_url, path, api_key=None, timeout=5.0):
        for prefix, response in payloads.items():
            if path.startswith(prefix):
                return response
        return 404, "not found"

    return fake


def test_suricata_check_passes_with_data(monkeypatch, tmp_path):
    monkeypatch.setattr(validation, "api_get", _fake_api_get(_payloads()))
    monkeypatch.setattr(validation, "REPO_ROOT", _prepare_repo(tmp_path))

    report = validation.run_checks("http://soc", None, 24, strict_data=True)

    suricata = next(c for c in report["checks"] if c["id"] == "suricata")
    assert suricata["status"] == "pass"


def test_suricata_check_warns_without_data(monkeypatch, tmp_path):
    payloads = _payloads()
    payloads["/events?event_type=suricata_alert"] = (200, [])
    monkeypatch.setattr(validation, "api_get", _fake_api_get(payloads))
    monkeypatch.setattr(validation, "REPO_ROOT", _prepare_repo(tmp_path))

    report = validation.run_checks("http://soc", None, 24, strict_data=False)
    suricata = next(c for c in report["checks"] if c["id"] == "suricata")
    assert suricata["status"] == "warn"


def test_suricata_check_fails_on_missing_files(monkeypatch, tmp_path):
    monkeypatch.setattr(validation, "api_get", _fake_api_get(_payloads()))
    # Repo sans les fichiers Suricata.
    repo = tmp_path
    for relative in validation.REQUIRED_DELIVERABLES:
        target = repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("placeholder", encoding="utf-8")
    (repo / "RULES_CATALOG.md").write_text(
        "\n".join(validation.REQUIRED_RULES), encoding="utf-8"
    )
    monkeypatch.setattr(validation, "REPO_ROOT", repo)

    report = validation.run_checks("http://soc", None, 24)
    suricata = next(c for c in report["checks"] if c["id"] == "suricata")
    assert suricata["status"] == "fail"