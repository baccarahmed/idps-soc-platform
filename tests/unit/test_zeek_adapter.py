"""Tests de l'adaptateur Zeek (Phase 4 D-4.2) : conn.log et dns.log.

Verifient :
  * parse_zeek_tsv extrait les champs et les lignes de donnees ;
  * from_zeek_conn convertit une ligne conn.log en NormalizedEvent ;
  * from_zeek_dns convertit une ligne dns.log avec les champs DNS ;
  * les lignes d'en-tete et les lignes malformees sont ignorees ;
  * le mapping event_type DNS (dns_tunneling pour sous-domaine long/TXT) fonctionne.
"""

from __future__ import annotations

from datetime import UTC, datetime

from soc_platform.normalizer.zeek_adapter import (
    DNS_FIELDS,
    CONN_FIELDS,
    from_zeek_conn,
    from_zeek_dns,
    parse_zeek_tsv,
)

# ------------------------------------------------------------------ parse_zeek_tsv


CONN_SAMPLE = """#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state
#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring
1699910400.000000\tC8y4t31G1tG\t10.0.0.5\t44321\t192.168.1.10\t22\ttcp\t-\t120.5\t400\t600\tSF
1699910401.000000\tF2w3e4r5t6y\t10.0.0.5\t44322\t192.168.1.10\t443\ttcp\thttp\t0.5\t200\t1500\tSF
"""

DNS_SAMPLE = """#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\tqtype\tqtype_name\trcode\trcode_name\tanswers\tTTL
#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tcount\tstring\tcount\tstring\tstring\tcount
1699910400.000000\tD1a2b3c4d5\t10.0.0.5\t33451\t8.8.8.8\t53\tudp\twww.example.com\t1\tA\t0\tNOERROR\t93.184.216.34\t300
1699910401.000000\tE2b3c4d5e6\t10.0.0.5\t33452\t8.8.8.8\t53\tudp\tthisisaverylongsuspendedsubdomainthatexfiltratesdata.evil.com\t1\tTXT\t0\tNOERROR\t-\t60
"""


def test_parse_zeek_tsv_conn() -> None:
    """Extraction des champs et lignes depuis un conn.log Zeek."""
    fields, rows = parse_zeek_tsv(CONN_SAMPLE)
    assert fields == CONN_FIELDS
    assert len(rows) == 2
    assert rows[0]["id.orig_h"] == "10.0.0.5"
    assert rows[0]["id.resp_p"] == "22"
    assert rows[1]["proto"] == "tcp"


def test_parse_zeek_tsv_dns() -> None:
    """Extraction des champs et lignes depuis un dns.log Zeek."""
    fields, rows = parse_zeek_tsv(DNS_SAMPLE)
    assert fields == DNS_FIELDS
    assert len(rows) == 2
    assert rows[0]["query"] == "www.example.com"
    assert rows[1]["qtype_name"] == "TXT"


def test_parse_zeek_tsv_ignores_comments_without_fields() -> None:
    """Les lignes #types / #open sans #fields precedent ne cassent pas le parse."""
    text = "#types\ttime\tstring\n1699910400.0\tC8\t10.0.0.5\t44321\t192.168.1.10\t22\ttcp\t-\t120.5\t400\t600\tSF\n"
    fields, rows = parse_zeek_tsv(text)
    assert fields == []  # pas de #fields => pas de lignes donnees
    assert rows == []


# ------------------------------------------------------------------ from_zeek_conn


def test_from_zeek_conn_normalizes() -> None:
    """Une ligne conn.log devient un NormalizedEvent valide."""
    row = {
        "ts": "1699910400.000000",
        "uid": "C8y4t3",
        "id.orig_h": "10.0.0.5",
        "id.orig_p": "44321",
        "id.resp_h": "192.168.1.10",
        "id.resp_p": "22",
        "proto": "tcp",
        "service": "-",
        "duration": "120.5",
        "orig_bytes": "400",
        "resp_bytes": "600",
        "conn_state": "SF",
    }
    event = from_zeek_conn(row, agent_id="zeek-1")
    assert event is not None
    assert event.event_type == "zeek_conn"
    assert event.source_ip == "10.0.0.5"
    assert event.dest_ip == "192.168.1.10"
    assert event.source_port == 44321
    assert event.dest_port == 22
    assert event.protocol == "tcp"
    assert event.timestamp == datetime(2023, 11, 13, 21, 20, tzinfo=UTC)


def test_from_zeek_conn_missing_ip_returns_none() -> None:
    """Sans IP source ou destination, l'evenement est rejete."""
    assert from_zeek_conn({"id.orig_h": "10.0.0.5"}) is None
    assert from_zeek_conn({"id.resp_h": "192.168.1.10"}) is None
    assert from_zeek_conn({}) is None


# ------------------------------------------------------------------ from_zeek_dns


def test_from_zeek_dns_normal_query() -> None:
    """Une requete DNS classique devient un evenement dns_query."""
    row = {
        "ts": "1699910400.000000",
        "uid": "D1a2b3",
        "id.orig_h": "10.0.0.5",
        "id.orig_p": "33451",
        "id.resp_h": "8.8.8.8",
        "id.resp_p": "53",
        "proto": "udp",
        "query": "www.example.com",
        "qtype": "1",
        "qtype_name": "A",
        "rcode": "0",
        "rcode_name": "NOERROR",
        "answers": "93.184.216.34",
        "TTL": "300",
    }
    event = from_zeek_dns(row, agent_id="zeek-1")
    assert event is not None
    assert event.event_type == "dns_query"
    assert event.source_ip == "10.0.0.5"
    assert event.dest_ip == "8.8.8.8"
    assert event.dest_port == 53
    assert event.dns_query == "www.example.com"
    assert event.dns_type == "A"
    assert event.dns_rcode == "NOERROR"
    assert event.dns_response_ips == ["93.184.216.34"]
    assert event.dns_ttl == 300


def test_from_zeek_dns_tunneling_long_domain() -> None:
    """Sous-domaine long (>50) => dns_tunneling, severity Medium."""
    row = {
        "ts": "1699910401.000000",
        "uid": "E2b3c4",
        "id.orig_h": "10.0.0.5",
        "id.orig_p": "33452",
        "id.resp_h": "8.8.8.8",
        "id.resp_p": "53",
        "proto": "udp",
        "query": "thisisaverylongsuspendedsubdomainthatexfiltratesdata.evil.com",
        "qtype": "1",
        "qtype_name": "TXT",
        "rcode": "0",
        "rcode_name": "NOERROR",
        "answers": "-",
        "TTL": "60",
    }
    event = from_zeek_dns(row, agent_id="zeek-1")
    assert event is not None
    assert event.event_type == "dns_tunneling"
    assert event.severity.value == "Medium"
    assert event.dns_type == "TXT"


def test_from_zeek_dns_missing_src_ip_returns_none() -> None:
    """Sans IP source, l'evenement est rejete."""
    assert from_zeek_dns({"query": "example.com"}) is None
    assert from_zeek_dns({}) is None
