"""Tests du collecteur syslog (V2, BF01/BNF02) : parser + enrichissement actif."""

from datetime import UTC, datetime

from soc_platform.collector.syslog import SyslogParser
from soc_platform.normalizer.assets import AssetRecord, AssetResolver

SSH_FAIL = (
    "<34>Oct 11 22:14:15 ssh-web-01 sshd[12345]: "
    "Failed password for root from 198.51.100.66 port 56789 ssh2"
)


def test_parser_valid_line():
    parser = SyslogParser(probe="syslog-probe-1")
    event = parser.parse(SSH_FAIL)
    assert event is not None
    assert event["agent_id"] == "syslog-probe-1"
    assert event["event_type"] == "ssh_auth_failure"
    assert event["source_ip"] == "198.51.100.66"
    assert event["source_port"] == 56789
    assert event["dest_port"] == 22


def test_parser_ignores_garbage():
    parser = SyslogParser()
    assert parser.parse("garbage line without priority") is None
    assert parser.parse("") is None


def test_parser_enriches_with_asset():
    resolver = AssetResolver(
        [
            AssetRecord(
                ip="198.51.100.66",
                hostname="scanner-malveillant",
                owner="redteam",
                criticality="critical",
                tags=["scan"],
            )
        ]
    )
    parser = SyslogParser(probe="p1", resolver=resolver)
    event = parser.parse(SSH_FAIL)
    assert event is not None
    assert event["asset_criticality"] == "critical"
    assert event["asset_owner"] == "redteam"


def test_parser_enriches_on_victim():
    resolver = AssetResolver(
        [
            {
                "hostname": "ssh-web-01",
                "ip": "10.0.0.10",
                "owner": "web",
                "criticality": "high",
            }
        ]
    )
    parser = SyslogParser(probe="p1", resolver=resolver)
    event = parser.parse(SSH_FAIL)
    assert event is not None
    assert event["asset_criticality"] == "high"


def test_parser_no_asset_keeps_original_fields():
    parser = SyslogParser(probe="p1")
    event = parser.parse(SSH_FAIL, cutoff=datetime(2032, 1, 1, tzinfo=UTC))
    assert event is not None
    assert "asset_criticality" not in event
    assert event["source_ip"] == "198.51.100.66"
