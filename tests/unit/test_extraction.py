"""Tests unitaires des fondations partagees.

Ces tests verrouillent le refactor de la base temporelle (Phase 1.1). Sans eux,
rien ne garantit qu'un rejeu de pcap et une capture live produisent le meme
dictionnaire de champs, ni que la detection se comporte de facon identique.
"""

import pytest
from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, Ether

from agent.extraction import extract_packet_data, is_blockable_ip

TS = 1700000000.123456


# --- Extraction : parite des champs entre protocole ---------------------------

def _keys(d):
    return set(d.keys())


def test_tcp_extraction():
    pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2", proto=6) / TCP(
        sport=1234, dport=80, flags="S", seq=42
    )
    d = extract_packet_data(pkt, TS)

    assert d["timestamp"] == TS
    assert d["protocol"] == "TCP"
    assert d["src_ip"] == "10.0.0.1"
    assert d["dst_ip"] == "10.0.0.2"
    assert d["src_port"] == 1234
    assert d["dst_port"] == 80
    assert d["tcp_flags"] == "S"
    assert d["tcp_seq"] == 42
    assert d["packet_size"] == len(pkt)


def test_udp_extraction():
    pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2", proto=17) / UDP(
        sport=5353, dport=53
    )
    d = extract_packet_data(pkt, TS)

    assert d["protocol"] == "UDP"
    assert d["src_port"] == 5353
    assert d["dst_port"] == 53


def test_dns_is_labelled_dns_not_udp():
    pkt = (
        Ether()
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / UDP(sport=40000, dport=53)
        / DNS(rd=1, qd="example.com")
    )
    d = extract_packet_data(pkt, TS)
    assert d["protocol"] == "DNS"


def test_icmp_extraction():
    pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2", proto=1) / ICMP()
    d = extract_packet_data(pkt, TS)
    assert d["protocol"] == "ICMP"


def test_arp_extraction_has_mac():
    pkt = Ether() / ARP(psrc="10.0.0.1", pdst="10.0.0.2",
                        hwsrc="aa:bb:cc:dd:ee:01", hwdst="aa:bb:cc:dd:ee:02")
    d = extract_packet_data(pkt, TS)

    assert d["protocol"] == "ARP"
    assert d["src_ip"] == "10.0.0.1"
    assert d["dst_ip"] == "10.0.0.2"
    assert d["src_mac"] == "aa:bb:cc:dd:ee:01"
    assert d["dst_mac"] == "aa:bb:cc:dd:ee:02"


def test_non_ip_traffic_is_unknown_not_crash():
    """Un paquet sans couche IP ne doit pas lever d'exception.

    Regression : la capture live voit du STP, LLC, ou du bruit radio. Le capteur
    ne doit jamais mourir la-dessus.
    """
    d = extract_packet_data(Ether(src="aa:bb:cc:dd:ee:01"), TS)

    assert d["protocol"] == "UNKNOWN"
    assert d["src_ip"] == "N/A"
    assert d["dst_ip"] == "N/A"
    assert d["packet_size"] > 0


def test_ipv6_extraction():
    from scapy.all import IPv6

    pkt = Ether() / IPv6(src="fe80::1", dst="fe80::2", nh=6) / TCP(
        sport=1, dport=2, flags="S"
    )
    d = extract_packet_data(pkt, TS)

    assert d["src_ip"] == "fe80::1"
    assert d["protocol"] == "TCP"


# --- Extraction : contrat de forme (indispensable pour le rejeu) ---------------

def test_tcp_and_udp_share_identical_key_set():
    """Les deux chemins d'ingestion doivent produire le meme schema.

    Si un paquet non-TCP n'a pas la cle 'tcp_flags', l'insertion en base ou le
    rejeu echoueront sur une KeyError plus tard, loin de sa cause.
    """
    tcp = extract_packet_data(
        Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(flags="S"), TS
    )
    udp = extract_packet_data(
        Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / UDP(sport=1, dport=2), TS
    )
    assert _keys(tcp) == _keys(udp)


def test_timestamp_is_exactly_injected_not_regenerated():
    """Le ts fourni doit etre conserve a l'identique.

    C'est le coeur du rejeu : si extract_packet_data ignorait son argument et
    rappelait time.time(), toutes les fenetres glissantes se contracteraient sur
    l'instant de rejeu et les seuils de detection exploseraient.
    """
    ancient = 1000.0
    d = extract_packet_data(
        Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(flags="S"), ancient
    )
    assert d["timestamp"] == ancient


# --- Liste blanche de blocage --------------------------------------------------

@pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "169.254.1.1", "fe80::1",
                                "0.0.0.0", "255.255.255.255", "224.0.0.1",
                                "N/A", "", "pas-une-ip"])
def test_non_blockable_addresses(ip):
    assert is_blockable_ip(ip) is False


@pytest.mark.parametrize("ip", ["203.0.113.5", "8.8.8.8", "10.0.0.66",
                                "172.16.4.4", "192.168.1.10"])
def test_blockable_addresses(ip):
    """Une IP publique comme une IP privee d'attaque doivent rester bloquables.

    Les plages privees sont la cible privilegee d'une attaque interne : les
    exclure rendrait le systeme aveugle aux compromissions de poste interne.
    """
    assert is_blockable_ip(ip) is True


def test_private_range_stays_blockable_despite_docker():
    """Garde-fou explicite : 172.18.0.0/16 est le reseau du labo Docker.

    Il reste techniquement "bloquable" (decision de conception), mais en
    demonstration le blocage est une quarantaine logique et non une regle
    iptables. Ce test documente ce choix pour qu'un futur refactor ne le
    supprime pas par megarde.
    """
    assert is_blockable_ip("172.18.0.5") is True
