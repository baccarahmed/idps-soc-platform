"""Garde-fou de blocage, sans aucune dependance de capture.

``is_blockable_ip`` est utilise a la fois par le capteur (``agent/``) et par la
plateforme centrale (``soc_platform/``). Il ne doit donc jamais dependre de
Scapy : l'image Docker ``soc`` exclut volontairement Scapy
(``requirements-soc.lock.txt``), et un import transitif par
``agent/extraction.py`` faisait planter le demarrage de l'API.

Ce module ne contient que de la bibliotheque standard et peut etre importe par
les deux cibles Docker.
"""

from __future__ import annotations

import ipaddress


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
