#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_traffic_generator.py
Génère du trafic d'attaque vers votre propre PC pour tester la détection IDPS.
UNIQUEMENT sur votre propre réseau / votre propre machine.

Ce générateur envoie du trafic qui traverse réellement l'interface réseau
(dest = une IP différente de l'IP source) afin que Npcap/Scapy puisse le
capturer en live sur l'interface Wi-Fi.

Usage :

    python test_traffic_generator.py --quick
    python test_traffic_generator.py --target 192.168.1.1 --syn 150 --udp 600 --scan 15

Variables d'environnement :

    TRAFFIC_TARGET    IP cible par défaut (défaut: passerelle 192.168.1.1)
    TRAFFIC_SOURCE    IP source (défaut: IP Wi-Fi auto-détectée)
"""

from __future__ import annotations

import argparse
import sys
import time
from ipaddress import ip_address

from scapy.all import IP, TCP, UDP, ICMP, conf, get_if_addr, get_if_list, send


# --------------------------------------------------------------------------- helpers réseau

def _local_ip() -> str:
    """Détecte l'IP locale de l'interface par défaut de Scapy."""
    try:
        return get_if_addr(conf.iface)
    except Exception:
        return "127.0.0.1"


def _gateway_ip() -> str:
    """Retourne l'IP de passerelle par défaut (Windows) ou 192.168.1.1 en fallback."""
    import subprocess
    try:
        out = subprocess.check_output(
            ["ipconfig"], text=True, stderr=subprocess.DEVNULL
        )
        for line in out.splitlines():
            if "Passerelle par défaut" in line or "Default Gateway" in line:
                parts = line.split(":")
                if len(parts) == 2:
                    gw = parts[1].strip()
                    if gw and gw != "0.0.0.0":
                        return gw
    except Exception:
        pass
    return "192.168.1.1"


def _same_subnet(target: str, source: str) -> bool:
    """Vérifie que target et source sont sur le même /24."""
    try:
        t = str(ip_address(target)).rsplit(".", 1)[0]
        s = str(ip_address(source)).rsplit(".", 1)[0]
        return t == s
    except Exception:
        return False


# ====================== CONFIGURATION ======================
# Par defaut, on envoie du trafic VERS l'IP locale du PC (traffic entree,
# capturable par Npcap) DEPUIS la passerelle (IP differente). L'envoi depuis
# le PC vers l'exterieur (traffic sortant) n'est pas capture par Npcap
# sous Windows sans configuration particuliere.
DEFAULT_TARGET = _local_ip()
DEFAULT_SOURCE = _gateway_ip()
# ===========================================================


def syn_flood(target: str, source_ip: str, count: int = 150, dport: int = 3389):
    """Simule un SYN Flood (détecté par votre règle syn_flood, seuil 100/5s)."""
    print(f"[*] SYN Flood : {count} paquets SYN vers {target}:{dport} (source {source_ip})")
    for i in range(count):
        pkt = IP(src=source_ip, dst=target) / TCP(
            sport=40000 + i, dport=dport, flags="S"
        )
        send(pkt, verbose=0)
    print(f"[+] {count} paquets SYN envoyés vers {target}.")


def udp_flood(target: str, source_ip: str, count: int = 600, dport: int = 1900):
    """Simule un UDP Flood (détecté par votre règle udp_flood, seuil 500/5s)."""
    print(f"[*] UDP Flood : {count} paquets UDP vers {target}:{dport} (source {source_ip})")
    for i in range(count):
        pkt = IP(src=source_ip, dst=target) / UDP(
            sport=40000 + i, dport=dport
        )
        send(pkt, verbose=0)
    print(f"[+] {count} paquets UDP envoyés vers {target}.")


def port_scan(target: str, source_ip: str, ports: range = range(20, 35)):
    """Simule un scan de ports (détecté par votre règle port_scan, seuil 10/10s)."""
    print(f"[*] Port Scan : {len(ports)} ports vers {target} (source {source_ip})")
    for port in ports:
        pkt = IP(src=source_ip, dst=target) / TCP(
            sport=44444, dport=port, flags="S"
        )
        send(pkt, verbose=0)
    print(f"[+] Scan terminé ({len(ports)} ports).")


def icmp_flood(target: str, source_ip: str, count: int = 50):
    """Simule un Ping Flood (détecté par votre règle ICMP)."""
    print(f"[*] ICMP Flood : {count} paquets vers {target}")
    for i in range(count):
        pkt = IP(src=source_ip, dst=target) / ICMP()
        send(pkt, verbose=0)
    print(f"[+] {count} paquets ICMP envoyés.")


if __name__ == "__main__":
    print("=" * 60)
    print("  GENERATEUR DE TRAFIC DE TEST IDPS")
    print("=" * 60)
    print("ATTENTION : N'exécuter que sur VOTRE propre machine/réseau.")
    print("=" * 60)

    parser = argparse.ArgumentParser(
        description="Génère du trafic d'attaque pour tester la détection IDPS."
    )
    parser.add_argument(
        "--target",
        default=DEFAULT_TARGET,
        help=f"IP cible (défaut: passerelle {DEFAULT_TARGET})",
    )
    parser.add_argument(
        "--source",
        default=DEFAULT_SOURCE,
        help=f"IP source (défaut: IP locale {DEFAULT_SOURCE})",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Test rapide (SYN 150, UDP 600, scan 15 ports)",
    )
    parser.add_argument(
        "--syn",
        type=int,
        default=100,
        help="Nombre de paquets SYN flood (défaut: 100)",
    )
    parser.add_argument(
        "--udp",
        type=int,
        default=100,
        help="Nombre de paquets UDP flood (défaut: 100)",
    )
    parser.add_argument(
        "--scan",
        type=int,
        default=0,
        help="Nombre de ports à scanner (défaut: 0, plage 20-20+N)",
    )
    parser.add_argument(
        "--icmp",
        type=int,
        default=0,
        help="Nombre de paquets ICMP (défaut: 0)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=1.0,
        help="Délai en secondes entre chaque type d'attaque (défaut: 1s)",
    )
    args = parser.parse_args()

    target = args.target
    source_ip = args.source

    # Validation : si source == target, le trafic peut ne pas traverser la carte
    # réseau et être invisible pour Npcap. On force une IP différente.
    if source_ip == target:
        print(
            f"[!] Attention : source == target == {target}. "
            f"Le trafic vers soi-même peut ne pas être capturé par Npcap."
        )
        fallback = "192.168.1.99" if _same_subnet(target, source_ip) else "8.8.8.8"
        print(f"[!] Utilisation de {fallback} comme cible pour garantir la capture.")
        target = fallback

    print(f"Cible      : {target}")
    print(f"Source     : {source_ip}")
    print(f"Interface  : {conf.iface}")
    print("=" * 60)

    if args.quick:
        # Test rapide : volumes suffisants pour franchir tous les seuils
        syn_flood(target, source_ip, count=150)
        time.sleep(args.delay)
        udp_flood(target, source_ip, count=600)
        time.sleep(args.delay)
        port_scan(target, source_ip, ports=range(20, 35))
    else:
        # Test complet
        if args.syn > 0:
            syn_flood(target, source_ip, count=args.syn)
            time.sleep(args.delay)
        if args.udp > 0:
            udp_flood(target, source_ip, count=args.udp)
            time.sleep(args.delay)
        if args.scan > 0:
            port_scan(target, source_ip, ports=range(20, 20 + args.scan))
            time.sleep(args.delay)
        if args.icmp > 0:
            icmp_flood(target, source_ip, count=args.icmp)

    print("=" * 60)
    print("  TEST TERMINE - Verifiez les alertes dans l'agent et via GET /alerts")
    print("=" * 60)