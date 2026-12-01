"""Tests de l'export des livrables TP (``scripts/export_tp_deliverables.py``)."""

from __future__ import annotations

import json

import scripts.export_tp_deliverables as export
import scripts.tp_validation as validation


def _payloads() -> dict[str, tuple[int, object]]:
    return {
        "/health": (200, {"status": "ok", "service": "soc-api"}),
        "/rules": (200, [{"id": rule} for rule in validation.REQUIRED_RULES]),
        "/playbooks": (200, [{"id": item} for item in validation.REQUIRED_PLAYBOOKS]),
        "/stats/overview": (200, {"total_events": 120, "total_alerts": 4}),
        "/stats/attacks-over-time": (200, [{"hour": "2026-12-01T00", "count": 2}]),
        "/stats/top-source-ips": (200, [{"source_ip": "192.168.1.77", "count": 12}]),
        "/stats/hids/overview": (
            200,
            {"total": 9, "categories": {"auth_failures": 5}, "hosts": []},
        ),
        "/stats/soc/unified": (
            200,
            {"hybrid": {"alerts": 2, "source_ips": ["192.168.1.77"]}},
        ),
        "/alerts?rule_id=hybrid_nids_hids": (
            200,
            [{"alert_id": 1, "rule_id": "hybrid_nids_hids", "source_ip": "192.168.1.77"}],
        ),
        "/alerts?limit=200": (200, [{"alert_id": 1, "rule_id": "ssh_bruteforce"}]),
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


def _wire(monkeypatch, tmp_path):
    fake = _fake_api_get(_payloads())
    monkeypatch.setattr(export, "api_get", fake)
    monkeypatch.setattr(validation, "api_get", fake)
    monkeypatch.setattr(validation, "REPO_ROOT", _prepare_repo(tmp_path))


def test_build_deliverables_selects_option_b_assets(monkeypatch, tmp_path):
    _wire(monkeypatch, tmp_path)

    manifest, payloads, checks = export.build_deliverables("http://soc", None, 24)

    assert manifest["summary"]["rules_loaded"] == len(validation.REQUIRED_RULES)
    assert manifest["summary"]["playbooks_loaded"] == len(validation.REQUIRED_PLAYBOOKS)
    assert manifest["summary"]["hybrid_alerts"] == 2
    assert manifest["summary"]["endpoints_failed"] == 0
    assert payloads["L4_correlation"]["hybrid_alerts"]["data"][0]["rule_id"] == "hybrid_nids_hids"
    assert payloads["L2_nids"]["overview"]["status"] == 200
    assert checks["summary"]["failed"] == 0


def test_write_deliverables_creates_all_files(monkeypatch, tmp_path):
    _wire(monkeypatch, tmp_path)
    manifest, payloads, checks = export.build_deliverables("http://soc", None, 24)
    output = tmp_path / "livrables"

    export.write_deliverables(manifest, payloads, checks, output)

    for name in manifest["files"]:
        assert (output / name).is_file(), name
    l4 = json.loads((output / "L4_correlation.json").read_text(encoding="utf-8"))
    assert l4["deliverable"].startswith("L4")
    assert len(l4["rules"]) == len(validation.REQUIRED_RULES)
    index = (output / "LIVRABLES.md").read_text(encoding="utf-8")
    assert "L1_synthese.md" in index
    assert "Alertes hybrides : 2" in index


def test_main_writes_deliverables_and_reports_failures(monkeypatch, tmp_path):
    payloads = _payloads()
    payloads["/stats/overview"] = (503, "indisponible")
    fake = _fake_api_get(payloads)
    monkeypatch.setattr(export, "api_get", fake)
    monkeypatch.setattr(validation, "api_get", fake)
    monkeypatch.setattr(validation, "REPO_ROOT", _prepare_repo(tmp_path))
    output = tmp_path / "out"

    monkeypatch.setattr(
        "sys.argv",
        ["export", "--soc-url", "http://soc", "--output-dir", str(output)],
    )
    assert export.main() == 1
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["summary"]["endpoints_failed"] == 1

    monkeypatch.setattr(
        "sys.argv",
        ["export", "--soc-url", "http://soc", "--output-dir", str(output), "--no-strict"],
    )
    assert export.main() == 0
