"""Extraction de champs a partir d'un paquet Scapy.

Fonction VOLONTAIREMENT partagee par les deux chemins d'ingestion du capteur :

  - capture live      (agent/sniffing.py:PacketSniffer) -> ts = time.time()
  - rejeu de pcap     (scripts/ingest_replay.py)          -> ts = float(pkt.time)

Pourquoi ce partage est obligatoire
-----------------------------------
Avant ce refactor, la logique d'extraction vivait dans
``sniffing.PacketSniffer._process_packet``. La dupliquer pour le rejeu aurait
cree deux chemins de code divergents : la demonstration rejouee aurait pu
detecter des attaques que la capture live ne detecte pas (ou l'inverse). C'est
exactement le piege "ca marche en demo mais pas en prod".

Regle de temps
--------------
``ts`` est l'horodatage *du paquet*, pas l'heure de traitement. Les fenetres de
correlation de ``detection.py`` (SYN flood 5 s, port scan 10 s, ML 5 s) se
calculent sur cette valeur. Injecter l'heure murale a la place contracterait
toutes les fenetres sur l'instant de rejeu et ferait detoner simultanement tous
les seuils : la detection semblerait parfaite et ne vaudrait rien.
"""

from __future__ import annotations

from typing import Any

from scapy.all import ARP, DNS, IP, TCP, UDP, IPv6, Packet, Raw

# Protocoles de transport identifies comme ICMP (v4) ou ICMPv6 (6/58)
_ICMP_PROTOS = (1, 58)

# Methodes HTTP acceptees pour l'analyse en clair (TP1 : Nikto/sqlmap/SQLi).
# HTTPS n'est pas dechiffre : une charge TLS ne commence par aucune de ces
# methodes et reste donc ignoree (limite documentee dans la note de derogation).
_HTTP_METHODS = frozenset(
    {b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"TRACE", b"CONNECT"}
)


def _parse_http_request(payload: bytes) -> dict[str, str] | None:
    """Extrait methode, URI et User-Agent d'une requete HTTP en clair.

    Retourne ``None`` si la charge utile n'est pas une requete HTTP (ex: TLS,
    binaire applicatif), afin de ne jamais inventer de champs.
    """
    if not payload:
        return None
    first_line, _, headers_blob = payload.partition(b"\r\n")
    parts = first_line.split(b" ")
    if len(parts) < 3:
        return None
    method = parts[0].upper()
    if method not in _HTTP_METHODS:
        return None

    fields: dict[str, str] = {
        "http_method": method.decode("ascii", errors="replace"),
        "http_uri": parts[1][:2048].decode("latin-1", errors="replace"),
    }
    for line in headers_blob.split(b"\r\n"):
        if not line:
            break
        name, separator, value = line.partition(b":")
        if separator and name.strip().lower() == b"user-agent":
            fields["http_user_agent"] = value.strip()[:512].decode(
                "latin-1", errors="replace"
            )
            break
    return fields

# F-16 : Scapy expose parfois le qtype sous forme numerique ("16") et parfois
# deja sous forme symbolique ("TXT"). On normalise vers des noms stables.
_DNS_QTYPE_NAMES: dict[str, str] = {
    "1": "A",
    "2": "NS",
    "5": "CNAME",
    "12": "PTR",
    "15": "MX",
    "16": "TXT",
    "28": "AAAA",
    "33": "SRV",
    "65": "HTTPS",
}


def dns_qtype_name(value: object) -> str:
    """Retourne le nom canonique d'un type de requete DNS."""
    text = str(value).strip().upper()
    return _DNS_QTYPE_NAMES.get(text, text)


def extract_packet_data(packet: Packet, ts: float) -> dict[str, Any]:
    """Construit le dictionnaire de champs a partir d'un paquet.

    :param packet: paquet Scapy brut
    :param ts:     horodatage du paquet en epoch (time.time() en live,
                   float(pkt.time) en rejeu)
    :return:       dictionnaire de champs, toujours de memes cles
    """
    data: dict[str, Any] = {
        "timestamp": ts,
        "protocol": "UNKNOWN",
        "src_ip": "N/A",
        "dst_ip": "N/A",
        "src_port": "N/A",
        "dst_port": "N/A",
        "tcp_flags": "N/A",
        "tcp_seq": 0,
        "packet_size": len(packet),
    }

    # --- Couche IP (v4 ou v6) ---
    if IP in packet or IPv6 in packet:
        if IP in packet:
            data["src_ip"] = packet[IP].src
            data["dst_ip"] = packet[IP].dst
            proto = packet[IP].proto
        else:
            data["src_ip"] = packet[IPv6].src
            data["dst_ip"] = packet[IPv6].dst
            proto = packet[IPv6].nh

        if TCP in packet:
            data["protocol"] = "TCP"
            data["src_port"] = packet[TCP].sport
            data["dst_port"] = packet[TCP].dport
            data["tcp_flags"] = str(packet[TCP].flags)
            data["tcp_seq"] = packet[TCP].seq
            # HTTP en clair : la requete est dans la charge utile TCP.
            if Raw in packet:
                http_fields = _parse_http_request(bytes(packet[Raw].load))
                if http_fields:
                    data.update(http_fields)

        elif UDP in packet:
            data["protocol"] = "UDP"
            data["src_port"] = packet[UDP].sport
            data["dst_port"] = packet[UDP].dport

            if DNS in packet:
                data["protocol"] = "DNS"
                dns = packet[DNS]
                # Nom de domaine demande : qd peut etre une chaine (ex: "example.com")
                # ou un objet DNSQR avec attribut qname.
                qd = dns.qd
                if qd is not None:
                    qname = qd.qname if hasattr(qd, "qname") else qd
                    if isinstance(qname, bytes):
                        qname = qname.decode("utf-8", errors="replace")
                    data["dns_query"] = str(qname).rstrip(".")
                    if hasattr(qd, "qtype"):
                        data["dns_type"] = dns_qtype_name(qd.qtype)
                # Code de reponse (rcode) : 0 = NOERROR, 3 = NXDOMAIN, …
                rcode = getattr(dns, "rcode", None)
                if rcode is not None:
                    data["dns_rcode"] = str(rcode)

        elif proto in _ICMP_PROTOS:
            data["protocol"] = "ICMP"

        else:
            data["protocol"] = str(proto)

    # --- Couche ARP (hors IP) ---
    elif ARP in packet:
        data["protocol"] = "ARP"
        data["src_ip"] = packet[ARP].psrc
        data["dst_ip"] = packet[ARP].pdst
        data["src_mac"] = packet[ARP].hwsrc
        data["dst_mac"] = packet[ARP].hwdst

    return data


def is_blockable_ip(ip: str) -> bool:
    """Indique si une adresse IP a le droit d'entrer dans une liste de blocage.

    Garde-fou central du projet. Une adresse qui ne peut pas etre bloquee ne
    doit jamais atteindre le pare-feu, quelle que soit la source de la decision
    (regle de detection, enrichissement TI, consigne d'un playbook, saisie
    manuelle dans l'interface).

    Sont exclus :
      - les adresses non IP ("N/A", chaines vides)
      - le loopback
      - le link-local IPv4 (169.254.0.0/16) et IPv6 (fe80::/10)
      - l'adressage multicast / broadcast (protocoles ARP et ICMP)
      - 0.0.0.0

    Note : une plage privee (10/8, 172.16/12, 192.168/16) reste bloquable.
    C'est meme la cible privilegee d'une attaque, donc la retirer serait
    incorrect. Sur le reseau de demonstration en revanche, tout le trafic est
    prive : le blocage y est traite comme une quarantaine logique par
    PreventionSystem et non comme une regle de pare-feu (voir prevention.py).
    """
    import ipaddress

    if not ip or ip in ("N/A", "None"):
        return False

    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False

    if addr.is_loopback or addr.is_link_local or addr.is_multicast:
        return False
    if addr.is_unspecified:
        return False
    # 255.255.255.255 et les sous-reseaux broadcasts
    if str(addr) == "255.255.255.255":
        return False

    return True
