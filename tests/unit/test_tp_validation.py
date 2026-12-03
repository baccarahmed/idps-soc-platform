"""Tests du validateur TP1/TP2 (``scripts/tp_validation.py``)."""

from __future__ import annotations

import json

import scripts.tp_validation as validation


def _payloads() -> dict[str, tuple[int, object]]:
    return {
        "/health": (200, {"status": "ok", "service": "soc-api"}),
        "/rules": (200, [{"id": rule} for rule in validation.REQUIRED_RULES]),
        "/playbooks": (200, [{"id": item} for item in validation.REQUIRED_PLAYBOOKS]),
        "/stats/hids/overview": (
            200,
            {"total": 9, "categories": {"auth_failures": 5, "webshells": 1}, "hosts": []},
        ),
        "/stats/soc/unified": (
            200,
            {
                "hybrid": {"alerts": 2, "source_ips": ["192.168.1.77"]},
                "totals": {"events": 21, "alerts": 2},
            },
        ),
        "/events?event_type=suricata_alert": (200, [{"event_type": "suricata_alert"}]),
    }


def _fake_api_get(payloads):
    def fake(base_url, path, api_key=None, timeout=5.0):
        for prefix, response in payloads.items():
            if path.startswith(prefix):
                return response
        return 404, "not found"

    return fake


def _prepare_repo(tmp_path):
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


def test_all_checks_pass_with_live_like_payloads(monkeypatch, tmp_path):
    monkeypatch.setattr(validation, "api_get", _fake_api_get(_payloads()))
    monkeypatch.setattr(validation, "REPO_ROOT", _prepare_repo(tmp_path))

    report = validation.run_checks("http://soc", None, 24)

    assert report["summary"] == {"passed": 8, "warnings": 0, "failed": 0}
    assert {check["id"] for check in report["checks"]} == {
        "health",
        "rules",
        "playbooks",
        "hids",
        "unified",
        "suricata",
        "deliverables",
        "catalog",
    }


def test_missing_rule_is_reported(monkeypatch, tmp_path):
    payloads = _payloads()
    payloads["/rules"] = (200, [{"id": "ssh_bruteforce"}])
    monkeypatch.setattr(validation, "api_get", _fake_api_get(payloads))
    monkeypatch.setattr(validation, "REPO_ROOT", _prepare_repo(tmp_path))

    report = validation.run_checks("http://soc", None, 24)

    rules = next(check for check in report["checks"] if check["id"] == "rules")
    assert rules["status"] == "fail"
    assert "http_attack_tool" in rules["detail"]


def test_empty_hybrid_is_warning_or_failure(monkeypatch, tmp_path):
    payloads = _payloads()
    payloads["/stats/soc/unified"] = (200, {"hybrid": {"alerts": 0, "source_ips": []}})
    monkeypatch.setattr(validation, "api_get", _fake_api_get(payloads))
    monkeypatch.setattr(validation, "REPO_ROOT", _prepare_repo(tmp_path))

    soft = validation.run_checks("http://soc", None, 24, strict_data=False)
    hard = validation.run_checks("http://soc", None, 24, strict_data=True)

    assert next(c for c in soft["checks"] if c["id"] == "unified")["status"] == "warn"
    assert next(c for c in hard["checks"] if c["id"] == "unified")["status"] == "fail"


def test_missing_deliverable_is_reported(monkeypatch, tmp_path):
    monkeypatch.setattr(validation, "api_get", _fake_api_get(_payloads()))
    repo = _prepare_repo(tmp_path)
    (repo / "docs" / "TP_DEROGATION.md").unlink()
    monkeypatch.setattr(validation, "REPO_ROOT", repo)

    report = validation.run_checks("http://soc", None, 24)

    deliverables = next(c for c in report["checks"] if c["id"] == "deliverables")
    assert deliverables["status"] == "fail"
    assert "TP_DEROGATION.md" in deliverables["detail"]


def test_markdown_report_lists_every_check(monkeypatch, tmp_path):
    monkeypatch.setattr(validation, "api_get", _fake_api_get(_payloads()))
    monkeypatch.setattr(validation, "REPO_ROOT", _prepare_repo(tmp_path))
    report = validation.run_checks("http://soc", None, 24)

    markdown = validation.render_markdown(report)

    assert "# Validation TP1 / TP2" in markdown
    for check in report["checks"]:
        assert check["label"] in markdown


def test_main_writes_json_and_markdown(monkeypatch, tmp_path):
    monkeypatch.setattr(validation, "api_get", _fake_api_get(_payloads()))
    monkeypatch.setattr(validation, "REPO_ROOT", _prepare_repo(tmp_path))
    output = tmp_path / "reports" / "validation.json"
    monkeypatch.setattr(
        "sys.argv",
        ["tp_validation", "--soc-url", "http://soc", "--output", str(output)],
    )

    assert validation.main() == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["summary"]["failed"] == 0
    assert output.with_suffix(".md").is_file()


def test_main_exit_code_respects_strict(monkeypatch, tmp_path):
    payloads = _payloads()
    payloads["/health"] = (503, "indisponible")
    monkeypatch.setattr(validation, "api_get", _fake_api_get(payloads))
    monkeypatch.setattr(validation, "REPO_ROOT", _prepare_repo(tmp_path))
    output = tmp_path / "validation.json"

    monkeypatch.setattr(
        "sys.argv",
        ["tp_validation", "--soc-url", "http://soc", "--output", str(output)],
    )
    assert validation.main() == 1

    monkeypatch.setattr(
        "sys.argv",
        ["tp_validation", "--soc-url", "http://soc", "--output", str(output), "--no-strict"],
    )
    assert validation.main() == 0
