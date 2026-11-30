"""Tests F-16 : qtype DNS normalisé et seuil TXT.$$

Scapy expose TXT sous le code numérique 16 : une comparaison à la chaîne « TXT »
échoue silencieusement. Ces tests verrouillent le mapping et le seuil anti-faux
positifs (16 requêtes TXT en 60 s).
"""

from __future__ import annotations

from scapy.all import DNS, DNSQR, IP, UDP

from agent.detection import DNS_TUNNELING_TXT_THRESHOLD, DetectionEngine
from agent.extraction import dns_qtype_name, extract_packet_data


class _ML:
    is_trained = False

    def predict(self, *a, **k):
        return "normal", 0.0


class _Prevention:
    def is_blocked(self, ip):
        return False

    def block_ip(self, ip, reason=""):
        pass

    def unblock_ip(self, ip):
        pass

    def get_blocked_ips(self):
        return set()


class _Logger:
    def __getattr__(self, name):
        return lambda *a, **k: None


def _txt_event(index: int) -> dict:
    return {
        "protocol": "DNS",
        "dns_query": f"chunk{index}.data.example.invalid",
        "dns_type": "16",
        "src_ip": "198.51.100.66",
        "timestamp": 1000.0 + index,
    }


def test_qtype_mapping_from_numeric_scapy_packet() -> None:
    packet = (
        IP(src="198.51.100.66", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(qd=DNSQR(qname="data.example.invalid", qtype=16))
    )
    data = extract_packet_data(packet, 1000.0)
    assert data["dns_type"] == "TXT"
    assert dns_qtype_name("txt") == "TXT"
    assert dns_qtype_name("28") == "AAAA"


def test_single_txt_query_does_not_alert() -> None:
    engine = DetectionEngine(_ML(), _Prevention(), _Logger())
    attacked, _message, _severity = engine._check_dns_tunneling(_txt_event(0))
    assert attacked is False


def test_txt_flood_alerts_after_threshold() -> None:
    engine = DetectionEngine(_ML(), _Prevention(), _Logger())
    for i in range(DNS_TUNNELING_TXT_THRESHOLD):
        attacked, message, severity = engine._check_dns_tunneling(_txt_event(i))
    assert attacked is True
    assert severity == "Critical"
    assert f"{DNS_TUNNELING_TXT_THRESHOLD} requetes TXT" in message


def test_log_injection_characters_are_removed() -> None:
    engine = DetectionEngine(_ML(), _Prevention(), _Logger())
    event = {
        "protocol": "DNS",
        "dns_query": "abc|def\n.gros.domaine" + "x" * 60,
        "dns_type": "A",
        "src_ip": "198.51.100.66",
        "timestamp": 1000.0,
    }
    attacked, message, _severity = engine._check_dns_tunneling(event)
    assert attacked is True
    assert "|" not in message and "\n" not in message
