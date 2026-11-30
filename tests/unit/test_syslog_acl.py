"""Tests de l'ACL syslog :514 (P0-1).

Verifie que _parse_trusted_hosts et _is_trusted_host fonctionnent correctement :
- Aucune ACL configuree -> tout acceptee (mode developpement).
- IP dans un CIDR autorise -> acceptee.
- IP exacte autorisee -> acceptee.
- IP non autorisee -> refusee.
- IP None avec ACL configuree -> refusee.
- Entrees invalides ignorees avec warning.
"""

from __future__ import annotations

import logging

import pytest

from soc_platform.collector.syslog import _is_trusted_host, _parse_trusted_hosts


# --------------------------------------------------------------------------- _parse_trusted_hosts


def test_parse_trusted_hosts_empty():
    """Chaine vide -> liste vide."""
    assert _parse_trusted_hosts("") == []
    assert _parse_trusted_hosts("   ") == []
    assert _parse_trusted_hosts(None) == []  # type: ignore[arg-type]


def test_parse_trusted_hosts_single_ip():
    """Une seule IP exacte -> un reseau /32 ou /128."""
    nets = _parse_trusted_hosts("10.0.0.1")
    assert len(nets) == 1
    assert nets[0] == __import__("ipaddress").ip_network("10.0.0.1/32", strict=False)


def test_parse_trusted_hosts_cidr():
    """Un CIDR -> un reseau."""
    nets = _parse_trusted_hosts("192.168.0.0/16")
    assert len(nets) == 1
    assert nets[0] == __import__("ipaddress").ip_network("192.168.0.0/16")


def test_parse_trusted_hosts_multiple():
    """Plusieurs entites separees par des virgules."""
    nets = _parse_trusted_hosts("10.0.0.0/8, 192.168.1.100, 172.16.0.0/12")
    assert len(nets) == 3


def test_parse_trusted_hosts_ignores_invalid(caplog):
    """Une entree invalide est ignoree avec un log WARNING."""
    with caplog.at_level(logging.WARNING):
        nets = _parse_trusted_hosts("10.0.0.0/8, pas-une-ip, 192.168.0.0/16")
    assert len(nets) == 2
    assert "entree invalide ignoree" in caplog.text


# --------------------------------------------------------------------------- _is_trusted_host


def test_is_trusted_host_no_acl_accepts_all():
    """Aucun reseau configure -> tout acceptee (mode dev)."""
    assert _is_trusted_host("1.2.3.4", []) is True
    assert _is_trusted_host(None, []) is True
    assert _is_trusted_host("255.255.255.255", []) is True


def test_is_trusted_host_matching_ip():
    """IP exacte dans la liste -> acceptee."""
    nets = _parse_trusted_hosts("10.0.0.1")
    assert _is_trusted_host("10.0.0.1", nets) is True


def test_is_trusted_host_matching_cidr():
    """IP dans un CIDR autorise -> acceptee."""
    nets = _parse_trusted_hosts("10.0.0.0/8")
    assert _is_trusted_host("10.5.6.7", nets) is True
    assert _is_trusted_host("10.255.255.255", nets) is True


def test_is_trusted_host_non_matching_ip():
    """IP en dehors des CIDR -> refusee."""
    nets = _parse_trusted_hosts("10.0.0.0/8")
    assert _is_trusted_host("192.168.1.1", nets) is False
    assert _is_trusted_host("8.8.8.8", nets) is False


def test_is_trusted_host_none_ip_with_acl():
    """IP None avec ACL configuree -> refusee."""
    nets = _parse_trusted_hosts("10.0.0.0/8")
    assert _is_trusted_host(None, nets) is False


def test_is_trusted_host_ipv6():
    """Support IPv6."""
    nets = _parse_trusted_hosts("::1/128")
    assert _is_trusted_host("::1", nets) is True
    assert _is_trusted_host("2001:db8::1", nets) is False


def test_is_trusted_host_invalid_ip_string():
    """Chaine qui n'est pas une IP valide -> refusee."""
    nets = _parse_trusted_hosts("10.0.0.0/8")
    assert _is_trusted_host("not-an-ip", nets) is False


# --------------------------------------------------------------------------- integration avec Settings (mock)


def test_settings_syslog_trusted_hosts_field():
    """Le champ SYSLOG_TRUSTED_HOSTS est present dans Settings."""
    from soc_platform.config.settings import Settings

    s = Settings(
        syslog_trusted_hosts="10.0.0.0/8",
        db_password="a" * 32,
        soc_api_key="b" * 32,
        agent_1_key="c" * 32,
        agent_2_key="d" * 32,
        agent_3_key="e" * 32,
        agent_block_key="f" * 32,
    )
    assert s.syslog_trusted_hosts == "10.0.0.0/8"
