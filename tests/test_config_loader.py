"""Tests de la couche configuration et du modele de donnees (F4/F5, BNF06)."""

from pathlib import Path

import soc_platform.db.models  # noqa: F401  (enregistre les tables)
import soc_platform.db.models as models
from soc_platform.config.loader import ConfigError, load_playbooks, load_rules
from soc_platform.config.models import Playbook, Rule
from soc_platform.config.settings import Settings
from soc_platform.db.base import Base

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = PROJECT_ROOT / "soc_platform" / "config"


def _rules() -> list[Rule]:
    return load_rules(CONFIG_DIR / "rules")


def _playbooks() -> list[Playbook]:
    return load_playbooks(CONFIG_DIR / "playbooks")


def test_rules_load_valid():
    rules = _rules()
    assert rules, "au moins une regle declarative est attendue"
    ssh = next(r for r in rules if r.id == "ssh_bruteforce")
    assert ssh.severity == "High"
    assert ssh.threshold == 10
    assert ssh.window_seconds == 60
    assert ssh.group_by == ["src_ip"]
    assert ssh.playbook == "block_ssh_bruteforce"
    assert ssh.mitre == ["T1110"]


def test_playbooks_load_valid():
    playbooks = _playbooks()
    assert playbooks
    block = next(p for p in playbooks if p.id == "block_ssh_bruteforce")
    assert block.trigger == "auto"
    assert block.requires_approval is False
    assert [step.action for step in block.steps] == [
        "block_ip",
        "set_status",
        "set_status",
        "set_status",
        "notify",
    ]


def test_loader_rejects_invalid_yaml(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("id: [invalide\n", encoding="utf-8")
    try:
        load_rules(tmp_path)
    except ConfigError:
        return
    raise AssertionError("un YAML invalide doit lever ConfigError")


def test_settings_defaults():
    settings = Settings()
    assert settings.db_host
    assert settings.database_url.startswith("postgresql+asyncpg://")
    assert settings.redis_url.startswith("redis://")


def test_metadata_contains_cahier_tables():
    tables = set(Base.metadata.tables)
    required = {
        "events",
        "alerts",
        "incidents",
        "incident_transitions",
        "observables",
        "enrichments",
        "playbooks",
        "playbook_runs",
        "assets",
        "rules",
    }
    assert required <= tables


def test_events_is_timescale_ready():
    events = Base.metadata.tables["events"]
    pk_columns = set(events.primary_key.columns.keys())
    # TimescaleDB exige la colonne de partition dans la cle primaire.
    assert "timestamp" in pk_columns


def test_incident_status_enum_sets():
    statuses = {s.value for s in models.IncidentStatus}
    assert statuses == {
        "NEW",
        "TRIAGED",
        "INVESTIGATING",
        "CONTAINED",
        "RESOLVED",
        "CLOSED",
        "FALSE_POSITIVE",
    }
