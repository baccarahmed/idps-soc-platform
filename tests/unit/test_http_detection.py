"""Tests des detections HTTP equivalentes NIDS (TP1 : Nikto, sqlmap, SQLi).

Le capteur doit extraire la requete HTTP en clair et lever une alerte pour les
outils de scan et les injections SQL, sans dependance supplementaire.
"""

from __future__ import annotations

from scapy.all import IP, TCP, Ether, Raw

from agent.detection import DetectionEngine
from agent.extraction import extract_packet_data
from agent.soc_reporter import alert_payload

TS = 1_800_000_000.0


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


def _engine() -> DetectionEngine:
    return DetectionEngine(_ML(), _Prevention(), _Logger())


def _http_packet(
    uri: str = "/index.html",
    user_agent: str = "Mozilla/5.0",
    method: str = "GET",
    dport: int = 80,
):
    request = (
        f"{method} {uri} HTTP/1.1\r\n"
        "Host: victim.local\r\n"
        f"User-Agent: {user_agent}\r\n"
        "Accept: */*\r\n\r\n"
    ).encode()
    return (
        Ether()
        / IP(src="198.51.100.10", dst="10.0.0.10")
        / TCP(sport=40000, dport=dport, flags="PA")
        / Raw(load=request)
    )


def _data(**kwargs) -> dict:
    packet = _http_packet(**kwargs)
    return extract_packet_data(packet, TS)


# --- Extraction ---------------------------------------------------------------


def test_extraction_parses_plaintext_http_request():
    data = _data(uri="/admin/login.php?user=admin", user_agent="Nikto/2.1.6")
    assert data["http_method"] == "GET"
    assert data["http_uri"] == "/admin/login.php?user=admin"
    assert data["http_user_agent"] == "Nikto/2.1.6"


def test_extraction_ignores_non_http_tcp_payload():
    packet = (
        Ether()
        / IP(src="198.51.100.10", dst="10.0.0.10")
        / TCP(sport=40000, dport=80, flags="PA")
        / Raw(load=b"\x16\x03\x01\x00\xa5binary-tls")
    )
    data = extract_packet_data(packet, TS)
    assert "http_method" not in data
    assert "http_uri" not in data


# --- Detection outils d'attaque ----------------------------------------------


def test_nikto_user_agent_triggers_http_attack_tool():
    engine = _engine()
    is_attack, attack_type, severity = engine._check_http_attack_tool(
        _data(user_agent="Mozilla/5.00 (Nikto/2.1.6) (Evasions:None)")
    )
    assert is_attack is True
    assert "Outil d'attaque HTTP" in attack_type
    assert "Nikto" in attack_type
    assert severity == "High"


def test_sqlmap_user_agent_triggers_http_attack_tool():
    engine = _engine()
    is_attack, attack_type, _ = engine._check_http_attack_tool(
        _data(user_agent="sqlmap/1.8#stable (https://sqlmap.org)")
    )
    assert is_attack is True
    assert "sqlmap" in attack_type.lower()


def test_benign_user_agent_is_not_flagged():
    engine = _engine()
    is_attack, _, _ = engine._check_http_attack_tool(_data())
    assert is_attack is False


# --- Detection injection SQL --------------------------------------------------


def test_union_select_in_uri_triggers_sql_injection():
    engine = _engine()
    is_attack, attack_type, severity = engine._check_sql_injection(
        _data(uri="/item?id=1%20UNION%20SELECT%20password%20FROM%20users")
    )
    assert is_attack is True
    assert "Injection SQL" in attack_type
    assert severity == "Critical"


def test_boolean_or_injection_triggers_sql_injection():
    engine = _engine()
    is_attack, _, _ = engine._check_sql_injection(
        _data(uri="/login?user=admin%27%20OR%20%271%27%3D%271")
    )
    assert is_attack is True


def test_benign_query_is_not_sql_injection():
    engine = _engine()
    is_attack, _, _ = engine._check_sql_injection(
        _data(uri="/search?q=how%20to%20select%20a%20laptop")
    )
    assert is_attack is False


# --- Integration analyze_packet ----------------------------------------------


def test_analyze_packet_returns_critical_sql_injection():
    engine = _engine()
    packet = _http_packet(uri="/item?id=1%20UNION%20SELECT%20password")
    data = extract_packet_data(packet, TS)
    attack_type, decision, severity = engine.analyze_packet(packet, data)
    assert "Injection SQL" in attack_type
    assert severity == "Critical"
    assert decision == "block"
    assert data["_mitre_technique"] == "T1190"


def test_analyze_packet_returns_high_attack_tool_with_mitre():
    engine = _engine()
    packet = _http_packet(user_agent="Nikto/2.1.6")
    data = extract_packet_data(packet, TS)
    attack_type, decision, severity = engine.analyze_packet(packet, data)
    assert "Outil d'attaque HTTP" in attack_type
    assert severity == "High"
    assert decision == "block"
    assert data["_mitre_technique"] == "T1595.002"


# --- Propagation vers le SOC --------------------------------------------------


def test_alert_payload_carries_http_and_mitre_fields():
    payload = alert_payload(
        {
            "attack_type": "Injection SQL detectee",
            "severity": "Critical",
            "http_method": "GET",
            "http_uri": "/item?id=1 UNION SELECT password",
            "http_user_agent": "sqlmap/1.8",
            "mitre_technique": "T1190",
        },
        agent_id="edge-01",
    )
    assert payload["http_method"] == "GET"
    assert payload["http_uri"].endswith("UNION SELECT password")
    assert payload["http_user_agent"] == "sqlmap/1.8"
    assert payload["mitre_technique"] == "T1190"
