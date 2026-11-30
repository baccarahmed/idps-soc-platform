#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_capture.py
Diagnostic pour identifier quelle interface Scapy peut capturer sous Windows.

Usage :

    python test_capture.py
    python test_capture.py --interface "\\Device\\NPF_{...}"
    python test_capture.py --ip 192.168.1.58

Ce script :
1. Liste toutes les interfaces réseau vues par Scapy (get_if_list)
2. Pour chaque interface avec une IP, tente une capture de 3 secondes
3. Compte les paquets capturés et signale les erreurs
4. Aide à choisir la bonne interface pour agent_live.py
"""

from __future__ import annotations

import argparse
import sys
import time

from scapy.all import conf, get_if_addr, get_if_list, sniff


def _try_interface(iface: str, duration: float = 3.0) -> tuple[int, str | None]:
    """
    Tente une capture sur une interface donnée.

    Retourne (nombre_de_paquets, message_erreur_ou_None).
    """
    count = [0]
    error = None

    def cb(pkt):
        count[0] += 1

    try:
        sniff(
            iface=iface,
            prn=cb,
            store=0,
            timeout=duration,
            filter="not ip dst 127.0.0.1 and not ip src 127.0.0.1",
        )
    except Exception as exc:  # noqa: BLE001 - on veut capturer toute erreur
        error = f"{type(exc).__name__}: {exc}"

    return count[0], error


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Diagnostic de capture Scapy par interface."
    )
    parser.add_argument(
        "--interface",
        default=None,
        help="Interface spécifique à tester (défaut: toutes)",
    )
    parser.add_argument(
        "--ip",
        default=None,
        help="Tester uniquement l'interface ayant cette IP",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=3.0,
        help="Durée de capture par interface en secondes (défaut: 3)",
    )
    args = parser.parse_args()

    interfaces = get_if_list()
    print(f"Scapy voit {len(interfaces)} interface(s) :")
    print("-" * 70)

    results = []

    for iface in interfaces:
        try:
            addr = get_if_addr(iface)
        except Exception:
            addr = "?"

        # Filtrage par IP si demandé
        if args.ip is not None and addr != args.ip:
            continue
        # Filtrage par interface si demandé
        if args.interface is not None and iface != args.interface:
            continue

        is_loopback = addr in ("127.0.0.1", "::1") or "Loopback" in iface
        is_zero = addr in ("0.0.0.0", "")

        marker = "LOOPBACK" if is_loopback else ("NO-IP" if is_zero else "ACTIVE")
        print(f"\nInterface : {iface}")
        print(f"  IP      : {addr} [{marker}]")

        if args.interface or args.ip:
            # Tester cette interface
            print(f"  Capture de {args.duration}s ...")
            pkt_count, err = _try_interface(iface, args.duration)
            if err:
                print(f"  ERREUR  : {err}")
            else:
                print(f"  PAQUETS : {pkt_count} capturés en {args.duration}s")
            results.append((iface, addr, pkt_count, err))
        else:
            # Mode liste uniquement (pas de capture)
            results.append((iface, addr, None, None))

    if not args.interface and not args.ip:
        print("\n" + "=" * 70)
        print("Pour tester la capture sur une interface spécifique :")
        print("  python test_capture.py --interface <NOM_INTERFACE>")
        print()
        print("Exemple avec l'interface Wi-Fi :")
        print("  python test_capture.py --interface \\Device\\NPF_{8B2DAC3E-46EA-4133-BF3E-F67B12DE63F5}")
        print()

    # Résumé des captures effectuées
    captured = [r for r in results if r[2] is not None]
    if captured:
        print("=" * 70)
        print("RESUME :")
        for iface, addr, count, err in captured:
            status = f"ERREUR: {err}" if err else f"{count} paquets"
            print(f"  {iface} ({addr}) : {status}")
        print()

        # Recommandation
        best = max(captured, key=lambda r: r[2] if r[3] is None else -1)
        if best[3] is None:
            print(f"Recommandation : utilisez --interface '{best[0]}'")
        else:
            print("Aucune interface n'a pu capturer de paquets.")
            print("Vérifiez : droits Administrateur, installation Npcap, mode promiscuous.")

    return 0


if __name__ == "__main__":
    sys.exit(main())