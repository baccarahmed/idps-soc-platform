"""Conversion d'un fichier pcap en dataset CSV étiqueté pour l'entraînement ML (R1).

Produit un CSV avec les 11 features ML (synchronisé avec agent.ml_model.DEFAULT_FEATURES)
plus une colonne label. Chaque ligne représente une IP source agrégée sur l'ensemble du pcap.

Usage :
    python scripts/pcap_to_dataset.py -i capture.pcap -o dataset.csv --label 0
    python scripts/pcap_to_dataset.py -i capture.pcap -o dataset.csv --attack-threshold 100
    python scripts/pcap_to_dataset.py -i capture.pcap -o dataset.csv --label 1 --label-column is_attack
"""

from __future__ import annotations

import argparse
import csv
import logging
import sys
from collections import defaultdict
from pathlib import Path

from scapy.all import IP, IPv6, TCP, UDP, rdpcap

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
_logger = logging.getLogger("pcap_to_dataset")

# 11 features ML (synchronisé avec agent/ml_model.py : MLModel.DEFAULT_FEATURES).
FEATURES: list[str] = [
    "packet_rate",
    "unique_ports",
    "syn_count",
    "udp_count",
    "packet_size_avg",
    "unique_dst_ips",
    "connection_duration",
    "tcp_flags_variety",
    "payload_size_avg",
    "bytes_in_out_ratio",
    "unique_dst_ports_per_conn",
]

IP_HDR_LEN = 20  # en-tête IP approximatif (octets)
TCP_HDR_LEN = 20  # en-tête TCP approximatif sans options (octets)


def _extract_packet(packet, ts: float) -> dict:
    """Extrait les champs de base d'un paquet Scapy.

    Reprend le même schéma que agent/extraction.py pour que le dataset généré
    soit cohérent avec les features calculées en capture live.
    """
    data: dict = {
        "timestamp": ts,
        "protocol": "UNKNOWN",
        "src_ip": "N/A",
        "dst_ip": "N/A",
        "src_port": "N/A",
        "dst_port": "N/A",
        "tcp_flags": "N/A",
        "packet_size": len(packet),
    }

    if IP in packet:
        data["src_ip"] = packet[IP].src
        data["dst_ip"] = packet[IP].dst
        proto = packet[IP].proto
    elif IPv6 in packet:
        data["src_ip"] = packet[IPv6].src
        data["dst_ip"] = packet[IPv6].dst
        proto = packet[IPv6].nh
    else:
        return data

    if TCP in packet:
        data["protocol"] = "TCP"
        data["src_port"] = packet[TCP].sport
        data["dst_port"] = packet[TCP].dport
        data["tcp_flags"] = str(packet[TCP].flags)
    elif UDP in packet:
        data["protocol"] = "UDP"
        data["src_port"] = packet[UDP].sport
        data["dst_port"] = packet[UDP].dport

    return data


def pcap_to_dataset(
    pcap_path: str,
    output_path: str,
    label: int | None = None,
    label_column: str = "label",
    attack_threshold: float | None = None,
) -> int:
    """Convertit un fichier pcap en CSV étiqueté pour l'entraînement ML.

    :param pcap_path: Chemin vers le fichier pcap d'entrée.
    :param output_path: Chemin vers le fichier CSV de sortie.
    :param label: Label appliqué à toutes les lignes (0=normal, 1=attaque).
                  Si None, le label est déduit via attack_threshold ou 0.
    :param label_column: Nom de la colonne label dans le CSV.
    :param attack_threshold: Seuil de packet_rate au-delà duquel label=1
                             (auto-étiquetage, ignoré si --label est donné).
    :return: Nombre de lignes écrites dans le CSV.
    """
    pcap_path = Path(pcap_path)
    if not pcap_path.exists():
        raise FileNotFoundError(f"Fichier pcap introuvable : {pcap_path}")

    _logger.info("Lecture du pcap : %s", pcap_path)
    packets = rdpcap(str(pcap_path))

    # Agrégation par IP source.
    ip_stats: dict[str, dict] = defaultdict(lambda: {
        "sizes": [],
        "dst_ports": set(),
        "dst_ips": set(),
        "syn": 0,
        "udp": 0,
        "tcp_flags": set(),
        "bytes_out": 0,
        "flows": defaultdict(lambda: {
            "first_ts": None,
            "last_ts": None,
            "dst_ports": set(),
        }),
    })
    # Octets reçus par IP (quand elle est destination d'un paquet capturé).
    ip_bytes_in: dict[str, int] = defaultdict(int)

    for pkt in packets:
        data = _extract_packet(pkt, float(pkt.time))
        src_ip = data["src_ip"]
        dst_ip = data["dst_ip"]
        if src_ip == "N/A" or dst_ip == "N/A":
            continue

        pkt_size = int(data["packet_size"])
        stats = ip_stats[src_ip]
        stats["sizes"].append(pkt_size)
        stats["bytes_out"] += pkt_size

        if dst_ip != "N/A":
            stats["dst_ips"].add(dst_ip)
            ip_bytes_in[dst_ip] += pkt_size

        if data["protocol"] == "TCP":
            if data["tcp_flags"] == "S":
                stats["syn"] += 1
            stats["tcp_flags"].add(data["tcp_flags"])
            sp, dp = data["src_port"], data["dst_port"]
            if sp != "N/A" and dp != "N/A":
                stats["dst_ports"].add(dp)
                flow = stats["flows"][(src_ip, sp, dst_ip, dp, "TCP")]
                if flow["first_ts"] is None:
                    flow["first_ts"] = data["timestamp"]
                flow["last_ts"] = data["timestamp"]
                flow["dst_ports"].add(dp)
        elif data["protocol"] == "UDP":
            stats["udp"] += 1
            sp, dp = data["src_port"], data["dst_port"]
            if sp != "N/A" and dp != "N/A":
                stats["dst_ports"].add(dp)
                flow = stats["flows"][(src_ip, sp, dst_ip, dp, "UDP")]
                if flow["first_ts"] is None:
                    flow["first_ts"] = data["timestamp"]
                flow["last_ts"] = data["timestamp"]
                flow["dst_ports"].add(dp)

    # Construction des lignes CSV (une ligne par IP source).
    rows: list[list] = []
    for src_ip, stats in ip_stats.items():
        sizes = stats["sizes"]
        n = len(sizes)
        if n == 0:
            continue

        timestamps = [
            f["first_ts"] for f in stats["flows"].values() if f["first_ts"] is not None
        ]
        last_ts_list = [
            f["last_ts"] for f in stats["flows"].values() if f["last_ts"] is not None
        ]

        # 7. connection_duration : durée moyenne par flux (dernier - premier ts)
        durations = []
        for f in stats["flows"].values():
            if f["first_ts"] is not None and f["last_ts"] is not None:
                durations.append(f["last_ts"] - f["first_ts"])
        connection_duration = (
            sum(durations) / len(durations) if durations else 0.0
        )

        # 11. unique_dst_ports_per_conn : moyenne des ports dst uniques par flux
        ports_per_conn = [len(f["dst_ports"]) for f in stats["flows"].values()]
        unique_dst_ports_per_conn = (
            sum(ports_per_conn) / len(ports_per_conn) if ports_per_conn else 0.0
        )

        # 1. packet_rate : paquets par seconde sur la durée du capture pour cette IP
        time_span = 1.0
        if timestamps and last_ts_list and len(timestamps) > 1:
            time_span = max(last_ts_list) - min(timestamps)
            if time_span <= 0:
                time_span = 1.0
        packet_rate = n / time_span

        # 5. packet_size_avg
        packet_size_avg = sum(sizes) / len(sizes)

        # 9. payload_size_avg = taille - en-têtes IP/TCP
        payload_sizes = [max(0, s - IP_HDR_LEN - TCP_HDR_LEN) for s in sizes]
        payload_size_avg = sum(payload_sizes) / len(payload_sizes)

        # 10. bytes_in_out_ratio = octets émis / max(octets reçus, 1)
        bytes_in_out_ratio = stats["bytes_out"] / max(ip_bytes_in.get(src_ip, 0), 1)

        # Détermination du label
        if label is not None:
            row_label = int(label)
        elif attack_threshold is not None and packet_rate > attack_threshold:
            row_label = 1
        else:
            row_label = 0

        rows.append([
            round(packet_rate, 4),
            len(stats["dst_ports"]),          # 2. unique_ports
            stats["syn"],                      # 3. syn_count
            stats["udp"],                      # 4. udp_count
            round(packet_size_avg, 4),         # 5. packet_size_avg
            len(stats["dst_ips"]),             # 6. unique_dst_ips
            round(connection_duration, 4),     # 7. connection_duration
            len(stats["tcp_flags"]),           # 8. tcp_flags_variety
            round(payload_size_avg, 4),        # 9. payload_size_avg
            round(bytes_in_out_ratio, 4),      # 10. bytes_in_out_ratio
            round(unique_dst_ports_per_conn, 4),  # 11. unique_dst_ports_per_conn
            row_label,
        ])

    # Écriture du CSV.
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(FEATURES + [label_column])
        writer.writerows(rows)

    _logger.info(
        "Dataset écrit : %s (%d lignes, %d colonnes)",
        output_path,
        len(rows),
        len(FEATURES) + 1,
    )
    return len(rows)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Convertit un pcap en dataset CSV ML (recommandation R1)."
    )
    parser.add_argument("-i", "--input", required=True, help="Fichier pcap d'entrée")
    parser.add_argument(
        "-o", "--output", default="dataset.csv", help="Fichier CSV de sortie"
    )
    parser.add_argument(
        "--label",
        type=int,
        choices=[0, 1],
        default=None,
        help="Label appliqué à toutes les lignes (0=normal, 1=attaque).",
    )
    parser.add_argument(
        "--label-column",
        default="label",
        help="Nom de la colonne label dans le CSV (défaut: label).",
    )
    parser.add_argument(
        "--attack-threshold",
        type=float,
        default=None,
        help="Seuil de packet_rate au-delà duquel label=1 (auto-étiquetage).",
    )
    args = parser.parse_args()

    try:
        n = pcap_to_dataset(
            pcap_path=args.input,
            output_path=args.output,
            label=args.label,
            label_column=args.label_column,
            attack_threshold=args.attack_threshold,
        )
        print(f"OK : {n} lignes écrites dans {args.output}")
    except Exception as exc:  # noqa: BLE001 — rapport d'erreur explicite
        _logger.error("Erreur : %s", exc)
        sys.exit(1)


if __name__ == "__main__":
    main()
