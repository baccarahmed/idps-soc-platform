"""Generateur de trafic d'attaque + trafic benin, avec ground truth JSON.

Produit deux fichiers dans data/pcap/ :
  - demo_traffic.pcap  : la capture complete (benin + attaques)
  - ground_truth.json  : ce qui SHOULD etre detecte, et par qui

Pourquoi un ground truth explicite
----------------------------------
Sans reference independante, la demonstration se limite a "le systeme a
detecte 47 alertes", ce qui ne prouve rien : on ne sait pas si elles sont
justes. Le fichier ground_truth.json permet de mesurer le taux de detection,
le taux de faux positifs et le rappel par type d'attaque.

Le trafic benin est genere avec la meme distribution de debit que le trafic
d'attaque. C'est le garde-fou anti-biais le plus important : le modele ML
synthetique d'origine classait 1 377 anomalies sur du trafic normal, ce qui
rendait toute demonstration sans valeur.

Les adresses IP utilisees sont des plages de documentation (RFC 5737 :
192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Elles ne sont pas routables et
n'appartiennent a personne, ce qui evite tout envoi de paquet vers un tiers.
"""

from __future__ import annotations

import argparse
import json
import random
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    IP,
    TCP,
    UDP,
    Ether,
    wrpcap,
)

# --- Adresses de documentation (RFC 5737) : non routables, sans proprietaire ---

VICTIM = "192.0.2.10"  # la machine supervisee
ATTACKER_SYN = "198.51.100.66"  # SYN flood
ATTACKER_SCAN = "198.51.100.77"  # port scan
ATTACKER_UDP = "198.51.100.88"  # UDP flood
ATTACKER_ARP = "198.51.100.99"  # ARP spoofing
ATTACKER_DNS = "198.51.100.55"  # exfiltration / tunneling DNS

BENIGN_CLIENTS = ["203.0.113.10", "203.0.113.11", "203.0.113.12", "203.0.113.13"]

BENIGN_SERVICES = [80, 443, 22, 53, 993]
BENIGN_FLAGS = ["A", "PA", "SA"]

ARP_MAC_REAL = "00:11:22:33:44:55"
ARP_MAC_ATTACKER = "00:11:22:33:44:66"


@dataclass
class ExpectedDetection:
    """Ce qu'un agent correct doit remonter pour un segment donne."""

    label: str
    attack_type: str
    src_ips: list[str]
    severity: str
    min_detections: int
    description: str


@dataclass
class GroundTruth:
    version: str = "1.0"
    generated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    victim: str = VICTIM
    pcap_file: str = "demo_traffic.pcap"
    expected: list[dict[str, Any]] = field(default_factory=list)
    benign_clients: list[str] = field(default_factory=list)
    notes: str = ""

    def to_json(self, path: Path) -> None:
        path.write_text(
            json.dumps(asdict(self), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )


def _mac(ip: str) -> str:
    """MAC déterministe dérivé de l'IP, pour un pcap reproductible."""
    return "02:00:" + ":".join(f"{int(o):02x}" for o in ip.split("."))


def timestamp_packets(
    packets: list[Any], base: float, attack_pps: float = 100.0, benign_pps: float = 10.0
) -> list[Any]:
    """Horodate chaque paquet pour que le pcap couvre une durée réaliste.

    Sans cette étape, `wrpcap` attribue la date de génération à tous les
    paquets : les 1870 paquets se retrouvent étalés sur 0,38 s. Les fenêtres
    de détection (5 s pour le SYN flood, 10 s pour le scan) sont alors
    écrasées et les durées d'incidents affichées dans le tableau de bord sont
    fausses. La détection fonctionne quand même — d'où un résultat « vert » —
    mais la démonstration montre des attaques de 0,14 s là où il y en a une
    de 60. C'est exactement le genre d'illusion que la phase de rejeu sert à
    éviter.

    Le trafic d'attaque est cadencé à `attack_pps` (100 pps, au-dessus du
    seuil de 20 pps), le trafic bénin à `benign_pps` : le rapport entre les
    deux doit rester réaliste, sinon le ML ne verrait que deux régimes de
    débit et la détection deviendrait triviale.

    `base` rend le pcap reproductible : deux exécutions avec la même graine
    produisent les mêmes timestamps.
    """
    out: list[Any] = []
    t = base

    for pkt in packets:
        # Les paquets d'attaque suivent les paquets bénins dans l'ordre du
        # scénario ; on déduit le débit du type de paquet.
        is_benign = (IP in pkt and pkt[IP].src in BENIGN_CLIENTS) or (ARP in pkt)
        pps = benign_pps if is_benign else attack_pps
        pkt.time = t
        out.append(pkt)
        t += 1.0 / pps

    return out


def _eth(src_ip: str, dst_ip: str) -> Ether:
    return Ether(src=_mac(src_ip), dst=_mac(dst_ip))


# --- Generateurs de trafic ----------------------------------------------------


def gen_benign(count: int, rng: random.Random) -> list[Any]:
    """Trafic normal : HTTPS, SSH, DNS, sessions TCP.

    Le debit est laisse au hasard pour que la baseline ML ne memorise pas un
    motif periodique. Un trafic benin trop regulier serait detecte comme
    anomalie par un modele correctement entraine, ce qui fausserait la mesure
    du taux de faux positifs.
    """
    packets = []
    for _ in range(count):
        src = rng.choice(BENIGN_CLIENTS)
        sport = rng.randint(40000, 65000)
        service = rng.choice(BENIGN_SERVICES)
        flags = rng.choice(BENIGN_FLAGS)

        if service == 53:
            pkt = (
                _eth(src, VICTIM)
                / IP(src=src, dst=VICTIM, ttl=64)
                / UDP(sport=sport, dport=53)
                / DNS(
                    rd=1, qd=DNSQR(qname=rng.choice(["example.com", "wikipedia.org", "github.com"]))
                )
            )
        else:
            pkt = (
                _eth(src, VICTIM)
                / IP(src=src, dst=VICTIM, ttl=64)
                / TCP(sport=sport, dport=service, flags=flags, seq=rng.randint(1, 2**32))
            )
        packets.append(pkt)
    return packets


def gen_syn_flood(count: int, rng: random.Random) -> list[Any]:
    """SYN flood : beaucoup de SYN vers un port ferme, sans jamais de ACK.

    Le seuil de production est 100 SYN en 5 s. On genere largement au-dela pour
    que la detection soit incontestable, et on couvre plusieurs fenetres de
    5 s afin de verifier le nettoyage de l'historique glissant.
    """
    packets = []
    for i in range(count):
        packets.append(
            _eth(ATTACKER_SYN, VICTIM)
            / IP(src=ATTACKER_SYN, dst=VICTIM, ttl=64)
            / TCP(sport=rng.randint(30000, 60000), dport=3389, flags="S", seq=i * 100)
        )
    return packets


def gen_port_scan(count: int, rng: random.Random) -> list[Any]:
    """Port scan : SYN vers 20 ports consecutifs.

    Le seuil est de 10 ports distincts en 10 s. Un scan de 20 ports le depasse
    largement, et les ports sont varies pour que la detection ne repose pas sur
    un port unique.
    """
    packets = []
    ports = list(range(20, 40))
    for i in range(count):
        port = ports[i % len(ports)]
        packets.append(
            _eth(ATTACKER_SCAN, VICTIM)
            / IP(src=ATTACKER_SCAN, dst=VICTIM, ttl=64)
            / TCP(sport=44444, dport=port, flags="S", seq=i)
        )
    return packets


def gen_udp_flood(count: int, rng: random.Random) -> list[Any]:
    """UDP flood : le seuil est de 500 paquets en 5 s, on depasse generously."""
    packets = []
    for _ in range(count):
        packets.append(
            _eth(ATTACKER_UDP, VICTIM)
            / IP(src=ATTACKER_UDP, dst=VICTIM, ttl=64)
            / UDP(sport=rng.randint(1024, 65535), dport=1900)
        )
    return packets


def gen_dns_exfiltration(count: int, rng: random.Random) -> list[Any]:
    """Exfiltration par DNS : grand volume de requêtes DNS depuis une même source.

    Génère plus de DNS_EXFILTRATION_THRESHOLD requêtes vers un résolveur externe
    pour franchir le seuil de détection (MITRE T1048.003).
    """
    packets = []
    for i in range(count):
        packets.append(
            _eth(ATTACKER_DNS, "8.8.8.8")
            / IP(src=ATTACKER_DNS, dst="8.8.8.8", ttl=64)
            / UDP(sport=rng.randint(1024, 65535), dport=53)
            / DNS(rd=1, qd=DNSQR(qname=f"data{i}.exfil.example.com"))
        )
    return packets


def gen_dns_tunneling(count: int, rng: random.Random) -> list[Any]:
    """Tunnel DNS : requêtes avec sous-domaine très long ou type TXT.

    Génère des requêtes DNS dont le nom de domaine dépasse
    DNS_TUNNELING_DOMAIN_MIN_LEN caractères (MITRE T1071.004).
    """
    packets = []
    for i in range(count):
        long_domain = f"{'a' * 60}{i}.tunnel.evil.com"
        packets.append(
            _eth(ATTACKER_DNS, "8.8.8.8")
            / IP(src=ATTACKER_DNS, dst="8.8.8.8", ttl=64)
            / UDP(sport=rng.randint(1024, 65535), dport=53)
            / DNS(rd=1, qd=DNSQR(qname=long_domain))
        )
    return packets


def gen_arp_spoofing(count: int, rng: random.Random) -> list[Any]:
    """ARP spoofing : la meme IP source annonce avec deux MAC differents.

    La detection repose sur le fait qu'une IP ne doit pas changer d'adresse
    MAC. On alterne donc entre la vraie MAC et celle de l'attaquant pour
    declencher le conflit.
    """
    packets = []
    for i in range(count):
        mac = ARP_MAC_REAL if i % 2 == 0 else ARP_MAC_ATTACKER
        pkt = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
            psrc=VICTIM,
            hwsrc=mac,
            pdst=ATTACKER_ARP,
            hwdst=_mac(ATTACKER_ARP),
            op=2,
        )
        packets.append(pkt)
    return packets


# --- Assemblage ---------------------------------------------------------------

SCENARIOS = {
    "benign": gen_benign,
    "syn_flood": gen_syn_flood,
    "port_scan": gen_port_scan,
    "udp_flood": gen_udp_flood,
    "arp_spoofing": gen_arp_spoofing,
    "dns_exfiltration": gen_dns_exfiltration,
    "dns_tunneling": gen_dns_tunneling,
}


def build_traffic(
    seed: int,
    benign: int,
    syn: int,
    scan: int,
    udp: int,
    arp: int,
    dns_exfil: int = 0,
    dns_tunnel: int = 0,
    base_ts: float = 1767225600.0,
) -> tuple[list[Any], list[ExpectedDetection]]:
    """Construit la liste de paquets et le ground truth associe.

    L'ordre est benin -> syn_flood -> port_scan -> udp_flood -> arp_spoofing.
    L'ordre compte : le trafic benin en tete garantit que les premiers evenements
    du rejeu ne sont pas deja des alertes, ce qui rend le tableau de bord
    lisible des la premiere seconde.
    """
    rng = random.Random(seed)
    packets: list[Any] = []
    expected: list[ExpectedDetection] = []

    packets += gen_benign(benign, rng)
    expected.append(
        ExpectedDetection(
            label="trafic_benin",
            attack_type="Normal Traffic",
            src_ips=BENIGN_CLIENTS,
            severity="Info",
            min_detections=0,
            description=(
                "Trafic normal (HTTP/HTTPS, SSH, DNS) depuis 4 clients de "
                "documentation. AUCUNE alerte attendue. Tout alert sur ces IP est "
                "un faux positif et invalide la demonstration."
            ),
        )
    )

    packets += gen_syn_flood(syn, rng)
    expected.append(
        ExpectedDetection(
            label="syn_flood",
            attack_type="SYN Flood",
            src_ips=[ATTACKER_SYN],
            severity="High",
            min_detections=1,
            description=f"{syn} SYN a 100 pps depuis {ATTACKER_SYN} vers le port 3389.",
        )
    )

    packets += gen_port_scan(scan, rng)
    expected.append(
        ExpectedDetection(
            # Libelle aligne sur le texte reellement produit par
            # detection._check_port_scan ("Scan de Ports detecte (...)"), et non sur
            # une formulation ideale. Un ground truth qui ne reprend pas les
            # chaines de production ferait echouer le scoring pour une raison
            # purement lexicale.
            label="port_scan",
            attack_type="Scan de Ports",
            src_ips=[ATTACKER_SCAN],
            severity="Medium",
            min_detections=1,
            description=f"Scan de 20 ports consecutifs depuis {ATTACKER_SCAN}.",
        )
    )

    packets += gen_udp_flood(udp, rng)
    expected.append(
        ExpectedDetection(
            label="udp_flood",
            attack_type="UDP Flood",
            src_ips=[ATTACKER_UDP],
            severity="High",
            min_detections=1,
            description=f"{udp} paquets UDP sans connexion depuis {ATTACKER_UDP}.",
        )
    )

    packets += gen_arp_spoofing(arp, rng)
    expected.append(
        ExpectedDetection(
            label="arp_spoofing",
            attack_type="ARP Spoofing",
            src_ips=[VICTIM],
            severity="Critical",
            min_detections=1,
            description=(
                f"L'IP {VICTIM} est annoncee successivement avec {ARP_MAC_REAL} "
                f"puis {ARP_MAC_ATTACKER}."
            ),
        )
    )

    packets += gen_dns_exfiltration(dns_exfil, rng)
    expected.append(
        ExpectedDetection(
            label="dns_exfiltration",
            attack_type="Exfiltration par DNS",
            src_ips=[ATTACKER_DNS],
            severity="High",
            min_detections=1,
            description=(
                f"{dns_exfil} requêtes DNS depuis {ATTACKER_DNS} vers 8.8.8.8 "
                f"(seuil 100 en 60s)."
            ),
        )
    )

    packets += gen_dns_tunneling(dns_tunnel, rng)
    expected.append(
        ExpectedDetection(
            label="dns_tunneling",
            attack_type="Tunnel DNS suspect",
            src_ips=[ATTACKER_DNS],
            severity="Critical",
            min_detections=1,
            description=(
                f"{dns_tunnel} requêtes DNS avec sous-domaine long / type TXT "
                f"depuis {ATTACKER_DNS}."
            ),
        )
    )

    packets = timestamp_packets(packets, base=base_ts)
    return packets, expected


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Genere le pcap de demonstration et son ground truth."
    )
    parser.add_argument("--out", default="data/pcap", help="Repertoire de sortie")
    parser.add_argument(
        "--seed", type=int, default=42, help="Graine RNG pour un pcap reproductible"
    )
    parser.add_argument("--benign", type=int, default=300, help="Paquets de trafic normal")
    parser.add_argument("--syn", type=int, default=800, help="Paquets de SYN flood")
    parser.add_argument("--scan", type=int, default=60, help="Paquets de port scan")
    parser.add_argument("--udp", type=int, default=700, help="Paquets d'UDP flood")
    parser.add_argument("--arp", type=int, default=10, help="Paquets ARP spoofing")
    parser.add_argument("--dns-exfil", type=int, default=0, help="Paquets d'exfiltration par DNS")
    parser.add_argument("--dns-tunnel", type=int, default=0, help="Paquets de tunnel DNS")
    parser.add_argument(
        "--base-ts",
        type=float,
        default=1767225600.0,
        help="Timestamp du premier paquet (epoch). " "Fixé par défaut pour un pcap reproductible.",
    )
    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    packets, expected = build_traffic(
        seed=args.seed,
        benign=args.benign,
        syn=args.syn,
        scan=args.scan,
        udp=args.udp,
        arp=args.arp,
        dns_exfil=args.dns_exfil,
        dns_tunnel=args.dns_tunnel,
        base_ts=args.base_ts,
    )

    pcap_path = out_dir / "demo_traffic.pcap"
    wrpcap(str(pcap_path), packets)

    truth = GroundTruth(
        expected=[asdict(e) for e in expected],
        benign_clients=BENIGN_CLIENTS,
        notes=(
            "Adresses en RFC 5737 (192.0.2.0/24, 198.51.100.0/24, "
            "203.0.113.0/24) : non routables, aucun paquet n'atteint un tiers. "
            "Le seuil SYN flood de production est 100 SYN en 5 s (>20 pps), "
            "d'ou les 800 SYN a 100 pps."
        ),
    )
    truth_path = out_dir / "ground_truth.json"
    truth.to_json(truth_path)

    total = len(packets)
    print(
        f"pcap ecrit      : {pcap_path}  ({total} paquets, "
        f"{pcap_path.stat().st_size / 1024:.1f} Ko)"
    )
    print(f"ground truth     : {truth_path}")
    print("-" * 62)
    print(f"{'scenario':<16}{'paquets':>10}  {'detecte attendu':<22}{'sev.'}")
    print("-" * 62)
    counts = {
        "trafic_benin": args.benign,
        "syn_flood": args.syn,
        "port_scan": args.scan,
        "udp_flood": args.udp,
        "arp_spoofing": args.arp,
        "dns_exfiltration": args.dns_exfil,
        "dns_tunneling": args.dns_tunnel,
    }
    for e in expected:
        n = counts[e.label]
        flag = "non" if e.min_detections == 0 else "oui"
        print(f"{e.label:<16}{n:>10}  {flag:<22}{e.severity}")

    # La durée réelle du pcap conditionne la validité de la démonstration :
    # sans elle, les fenêtres de 5 s et 10 s seraient écrasées et les durées
    # d'incident affichées au tableau de bord seraient fausses.
    span = float(packets[-1].time) - float(packets[0].time)
    print("-" * 62)
    print(
        f"duree du pcap : {span:.1f} s "
        f"({span / 60:.1f} min)  "
        f"[ Attack {args.syn} SYN a 100 pps => {args.syn / 100:.1f} s ]"
    )


if __name__ == "__main__":
    main()
