"""Tests des helpers purs de vecteurs d'attaque (phase 2)."""

from __future__ import annotations

from soc_platform.config.loader import load_threat_vectors
from soc_platform.threat.vectors import (
    UNKNOWN_TACTIC,
    aggregate_vectors,
    build_catalog,
    catalog_index,
    normalize_attack_type,
    normalize_key,
    resolve_tactic,
)

CATALOG = load_threat_vectors()


def test_normalize_key_collapses_case_and_separators():
    assert normalize_key("DNS Tunneling") == "dns_tunneling"
    assert normalize_key("  DNS--Tunneling ") == "dns_tunneling"
    assert normalize_key("") is None
    assert normalize_key(None) is None


def test_dns_tunneling_cases_aggregate_to_same_vector():
    aliases = CATALOG.attack_type_aliases
    canonical = normalize_attack_type("dns_tunneling", aliases)
    uppercase = normalize_attack_type("DNS Tunneling", aliases)
    assert canonical == uppercase == "dns_tunneling"


def test_unknown_attack_type_stays_unknown_without_invention():
    assert (
        normalize_attack_type("Menace inconnue", CATALOG.attack_type_aliases) == "menace_inconnue"
    )
    assert normalize_attack_type(None, CATALOG.attack_type_aliases) is None


def test_alias_targets_are_canonical_vector_ids():
    index = catalog_index(CATALOG)
    for alias, canonical in CATALOG.attack_type_aliases.items():
        assert normalize_attack_type(alias, CATALOG.attack_type_aliases) in index
        assert canonical in index


def test_resolve_tactic_uses_mitre_mapping():
    assert resolve_tactic(["T1071.004"], CATALOG.mitre_tactics) == "Command and Control"
    assert resolve_tactic(["T1499"], CATALOG.mitre_tactics) == "Impact"
    assert resolve_tactic(["T0000"], CATALOG.mitre_tactics) == UNKNOWN_TACTIC


def _row(attack_type, count, **overrides):
    row = {
        "attack_type": attack_type,
        "alert_count": count,
        "previous_count": 0,
        "false_positives": 0,
        "max_severity_rank": 2,
        "source_count": 1,
        "techniques": [],
    }
    row.update(overrides)
    return row


def test_aggregate_merges_dns_cases_into_one_vector():
    result = aggregate_vectors(
        [
            _row("dns_tunneling", 6, previous_count=2, techniques=["T1071.004"]),
            _row("DNS Tunneling", 4, previous_count=3, false_positives=1),
        ],
        CATALOG,
    )
    dns = next(vector for vector in result if vector["id"] == "dns_tunneling")
    assert dns["alert_count"] == 10
    assert dns["previous_count"] == 5
    assert dns["trend"] == 5
    assert dns["false_positives"] == 1
    assert dns["false_positive_rate_percent"] == 10.0
    assert dns["techniques"] == ["T1071.004"]
    assert set(dns["raw_types"]) == {"dns_tunneling", "DNS Tunneling"}
    assert not any(vector["id"] == "DNS Tunneling" for vector in result)


def test_aggregate_keeps_apt_three_techniques_and_maps_tactics():
    result = aggregate_vectors(
        [
            _row(
                "apt_data_exfil",
                2,
                techniques=["T1046", "T1499", "T1557"],
                max_severity_rank=4,
            )
        ],
        CATALOG,
    )
    apt = result[0]
    assert apt["techniques"] == ["T1046", "T1499", "T1557"]
    assert apt["tactic"] == "Multi-étapes"
    assert set(apt["tactics"]) == {"Reconnaissance", "Impact", "Command and Control"}
    assert apt["severity"] == "Critical"


def test_aggregate_groups_unknown_types_without_inventing_a_family():
    result = aggregate_vectors([_row("type_inconnu", 3), _row("Autre Menace", 2)], CATALOG)
    unknown = next(vector for vector in result if vector["id"] == "unknown")
    assert unknown["label"] == "Non catalogué"
    assert unknown["tactic"] == UNKNOWN_TACTIC
    assert unknown["alert_count"] == 5
    assert unknown["false_positive_rate_percent"] == 0.0
    zero = aggregate_vectors([_row("port_scan", 0)], CATALOG)[0]
    assert zero["false_positive_rate_percent"] is None


def test_aggregate_sorts_by_count_desc_then_id():
    result = aggregate_vectors(
        [
            _row("port_scan", 2),
            _row("syn_flood", 5),
            _row("udp_flood", 5),
        ],
        CATALOG,
    )
    assert [vector["id"] for vector in result] == ["syn_flood", "udp_flood", "port_scan"]


def test_build_catalog_preserves_apt_multi_techniques_and_sorts_ids():
    data = build_catalog(CATALOG)
    assert data["formula_version"] == "v1"
    ids = [vector["id"] for vector in data["vectors"]]
    assert ids == sorted(ids)
    apt = next(vector for vector in data["vectors"] if vector["id"] == "apt_data_exfil")
    assert len(apt["techniques"]) == 3
    assert apt["tactic"] == "Multi-étapes"
    assert data["tactics"]["T1046"] == "Reconnaissance"
