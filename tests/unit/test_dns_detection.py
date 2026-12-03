"""Tests de detection DNS (Phase 4 D-4.1) : schema, adaptateur, regles YAML.

Verifient :
  * NormalizedEvent accepte les champs DNS (dns_query, dns_type, dns_rcode, …) ;
  * extract_dns_fields recupere les champs DNS d'une alerte IDPS brute ;
  * les regles dns_exfiltration et dns_tunneling se chargent et valident ;
  * le moteur de correlation declenche une alerte quand le seuil de requetes
    DNS est franchie (exfiltration) ;
  * les playbooks associes se chargent.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from soc_platform.config.loader import load_playbooks, load_rules
from soc_platform.correlation.engine import CorrelationEngine
from soc_platform.normalizer.idps_adapter import (
    EVENT_TYPE_MAP,
    extract_dns_fields,
    normalize_event_type,
)
from soc_platform.normalizer.schema import NormalizedEvent

RULES_DIR = (
    __import__("pathlib").Path(__file__).resolve().parent.parent.parent
    / "soc_platform"
    / "config"
    / "rules"
)

T0 = datetime(2032, 1, 1, 0, 0, tzinfo=UTC)


def _dns_event(i: int, source: str = "198.51.100.66", offset_seconds: float = 0.0) -> dict:
    return {
        "agent_id": "dns-probe",
        "timestamp": T0 + timedelta(seconds=offset_seconds),
        "event_type": "dns_exfiltration",
        "source_ip": source,
        "dest_ip": "8.8.8.8",
        "dest_port": 53,
        "protocol": "udp",
        "rule_id": "dns_query",
        "severity": "Low",
        "dns_query": f"a{i}b{i}i.d.exfil.example.com",
        "dns_type": "A",
        "dns_rcode": "NOERROR",
        "dns_response_ips": ["10.0.0.1"],
        "dns_ttl": 300,
    }


# ------------------------------------------------------------------ schema


def test_normalized_event_accepts_dns_fields() -> None:
    """NormalizedEvent accepte les champs DNS sans erreur."""
    event = NormalizedEvent(
        agent_id="probe-1",
        timestamp=T0,
        event_type="dns_exfiltration",
        source_ip="198.51.100.66",
        dns_query="x1a2b3.evil.com",
        dns_type="A",
        dns_rcode="NOERROR",
        dns_response_ips=["10.0.0.1"],
        dns_ttl=300,
    )
    d = event.as_dict()
    assert d["dns_query"] == "x1a2b3.evil.com"
    assert d["dns_type"] == "A"
    assert d["dns_rcode"] == "NOERROR"
    assert d["dns_response_ips"] == ["10.0.0.1"]
    assert d["dns_ttl"] == 300


# ------------------------------------------------------------------ adaptateur


def test_extract_dns_fields() -> None:
    """extract_dns_fields recupere uniquement les champs DNS presents."""
    raw = {
        "attack_type": "dns exfiltration",
        "src_ip": "198.51.100.66",
        "dns_query": "long.subdomain.evil.com",
        "dns_type": "TXT",
        "dns_rcode": "NOERROR",
        "unrelated": "ignore",
    }
    fields = extract_dns_fields(raw)
    assert fields["dns_query"] == "long.subdomain.evil.com"
    assert fields["dns_type"] == "TXT"
    assert fields["dns_rcode"] == "NOERROR"
    assert "unrelated" not in fields


def test_extract_dns_fields_partial() -> None:
    """Sans champs DNS, le dictionnaire est vide."""
    assert extract_dns_fields({"attack_type": "syn_flood"}) == {}


def test_normalize_event_type_dns() -> None:
    """Les libellés DNS sont maps vers les codes courts."""
    assert EVENT_TYPE_MAP["dns exfiltration"] == "dns_exfiltration"
    assert EVENT_TYPE_MAP["dns tunneling"] == "dns_tunneling"
    assert normalize_event_type("DNS Exfiltration détectée") == "dns_exfiltration"
    assert normalize_event_type("DNS tunneling détecté") == "dns_tunneling"


# ------------------------------------------------------------------ regles YAML


def test_dns_rules_load_valid() -> None:
    """Les deux nouvelles regles DNS se chargent et sont valides."""
    rules = load_rules(RULES_DIR)
    by_id = {r.id: r for r in rules}
    assert "dns_exfiltration" in by_id
    assert "dns_tunneling" in by_id

    exfil = by_id["dns_exfiltration"]
    assert exfil.type == "frequency"
    assert exfil.window_seconds == 60
    assert exfil.threshold == 100
    assert exfil.group_by == ["src_ip"]
    assert exfil.mitre == ["T1048.003"]
    assert exfil.severity == "High"
    assert exfil.playbook == "block_dns_exfiltration"
    assert exfil.status == "stable"
    assert exfil.fp_rate == "low"

    tunnel = by_id["dns_tunneling"]
    assert tunnel.type == "frequency"
    assert tunnel.threshold == 50
    assert tunnel.mitre == ["T1071.004"]
    assert tunnel.severity == "Critical"
    assert tunnel.status == "experimental"
    assert tunnel.fp_rate == "medium"


def test_dns_playbooks_load_valid() -> None:
    """Les playbooks DNS se chargent avec les bonnes etapes."""
    playbooks = load_playbooks(
        __import__("pathlib").Path(__file__).resolve().parent.parent.parent
        / "soc_platform"
        / "config"
        / "playbooks"
    )
    by_id = {p.id: p for p in playbooks}
    assert "block_dns_exfiltration" in by_id
    assert "block_dns_tunneling" in by_id

    exfil_pb = by_id["block_dns_exfiltration"]
    assert exfil_pb.trigger == "auto"
    assert exfil_pb.requires_approval is True
    assert [s.action for s in exfil_pb.steps] == [
        "block_ip",
        "set_status",
        "set_status",
        "set_status",
        "notify",
    ]

    tunnel_pb = by_id["block_dns_tunneling"]
    assert tunnel_pb.trigger == "auto"
    assert tunnel_pb.requires_approval is True
    assert [s.action for s in tunnel_pb.steps] == ["set_status", "set_status", "notify"]


# ------------------------------------------------------------------ correlation


async def _fired_dns(engine: CorrelationEngine, events: list[dict]):
    fired = []
    for ev in events:
        fired += await engine.process(ev)
    return fired


def test_dns_exfiltration_fires_after_threshold() -> None:
    """100 requetes DNS depuis une meme source en 60s declenchent l'alerte."""
    engine = CorrelationEngine(load_rules(RULES_DIR))
    events = [_dns_event(i, offset_seconds=i * 0.5) for i in range(100)]
    fired = asyncio.run(_fired_dns(engine, events))
    assert len(fired) >= 1
    alert = fired[0]
    assert alert.rule_id == "dns_exfiltration"
    assert alert.severity == "High"
    assert alert.source_ip == "198.51.100.66"
    assert alert.playbook_id == "block_dns_exfiltration"
    assert "T1048.003" in alert.mitre


def test_dns_exfiltration_below_threshold_no_fire() -> None:
    """En dessous du seuil, aucune alerte."""
    engine = CorrelationEngine(load_rules(RULES_DIR))
    events = [_dns_event(i, offset_seconds=i * 0.5) for i in range(50)]
    fired = asyncio.run(_fired_dns(engine, events))
    assert fired == []


def test_dns_exfiltration_per_source() -> None:
    """Deux sources independantes : seuils separes."""
    engine = CorrelationEngine(load_rules(RULES_DIR))
    events: list[dict] = []
    for i in range(100):
        events.append(_dns_event(i, source="198.51.100.66", offset_seconds=i * 0.5))
        events.append(_dns_event(i, source="10.0.0.5", offset_seconds=i * 0.5))
    fired = asyncio.run(_fired_dns(engine, events))
    sources = {a.source_ip for a in fired if a.rule_id == "dns_exfiltration"}
    assert sources == {"198.51.100.66", "10.0.0.5"}
