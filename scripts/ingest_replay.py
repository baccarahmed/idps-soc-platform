"""Rejeu d'un pcap dans le moteur de detection, sans sniffing reseau.

Ce script est le substitute du capteur live quand on ne peut pas sniff sur une
interface (Docker, Windows sans Npcap, machine de demonstration). Il lit le
fichier paquet par paquet et appelle exactement le meme chemin de code que la
capture live :

    pcap -> extract_packet_data -> DetectionEngine.analyze_packet

Ce qui garantit que la demonstration rejouee et la production partagent la
meme logique de detection. La seule difference est l'origine de l'horodatage :

    live  : ts = time.time()
    rejeu : ts = float(pkt.time)      <-- indispensable

Si le rejeu injectait time.time(), les fenetres glissantes se contracteraient
sur l'instant de lecture et aucun seuil ne serait franchi de maniere fiable.

Trois roles distincts, volontairement separes
---------------------------------------------
Dans une demonstration SOC, un meme agent ne doit pas etre a la fois la source
du trafic et celui qui l'analyse : la correlation croisee n'aurait aucun sens
et les agents se couvriraient mutuellement. D'ou :
  - agent-1 : genere le trafic benin
  - agent-2 : genere les attaques
  - agent-3 : analyse tout (celui qui alimente la base et le tableau de bord)

Chaque role est un processus separe, lance par docker-compose.

Le script peut aussi :
  - remonter les detections vers le collecteur SOC (``--soc-url``) ;
  - exposer l'API de blocage locale (``AGENT_BLOCK_PORT``, ``AGENT_BLOCK_KEY``)
    pour que le SOAR puisse appliquer un blocage distant (BF06/V8).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scapy.all import PcapReader

# Rend le paquet `agent` importable quand le script est lance directement.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent.extraction import extract_packet_data  # noqa: E402
from agent.soc_reporter import SocReporter


@dataclass
class ReplayStats:
    packets_read: int = 0
    packets_sent: int = 0
    detections: list[dict[str, Any]] = field(default_factory=list)
    started_at: float = 0.0
    ended_at: float = 0.0

    @property
    def duration(self) -> float:
        return self.ended_at - self.started_at

    def add_detection(self, src_ip: str, attack_type: str,
                      severity: str, decision: str, ts: float) -> None:
        self.detections.append({
            "timestamp": ts,
            "src_ip": src_ip,
            "attack_type": attack_type,
            "severity": severity,
            "decision": decision,
        })

    def summary(self) -> str:
        by_type: dict[str, int] = {}
        for d in self.detections:
            by_type[d["attack_type"]] = by_type.get(d["attack_type"], 0) + 1
        return by_type


def _normalise_attack_type(raw: str) -> str:
    """Ramene un message de detection verbose a un libelle court et stable.

    detection.py renvoie des chaines du type
    "SYN Flood detecte (812 paquets SYN en 5s)." avec un compteur qui change a
    chaque paquet. Sans normalisation, le scoring ne pourrait pas regrouper les
    detections et le rapport afficherait des centaines de lignes quasi
    identiques.

    On coupe sur la premiere parenthese et on retire le mot "detecte".
    """
    label = str(raw).split("(")[0]
    label = (label.replace("détectée", "").replace("détecté", "")
               .replace("detecte", ""))
    return " ".join(label.split()).strip()


_SEVERITY_ORDER = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def _severity_rank(severity: str) -> int:
    """Rang numerique d'une severite, pour garder la plus forte d'un groupe."""
    return _SEVERITY_ORDER.get(str(severity), 0)


def iter_packets(pcap_path: str):
    """Itère sur un pcap sans jamais tout charger en mémoire.

    PcapReader est un flux : un pcap de 2 Go est traite avec la même
    consommation mémoire qu'un pcap de 2 Mo. C'est ce qui permet de rejouer un
    jeu de données public volumineux sur une machine de labs.
    """
    with PcapReader(pcap_path) as reader:
        yield from reader


def replay(pcap_path: str, speed: float = 0.0, limit: int = 0,
           on_packet=None) -> ReplayStats:
    """Rejoue un pcap en appelant on_packet pour chaque paquet.

    :param speed: multiplicateur de vitesse. 0 = aussi vite que possible
        (defaut, utilise pour la demo). 1.0 = temps reel.
    :param limit: nombre maximum de paquets, 0 = illimite.
    :param on_packet: callable(packet_scapy, data_dict) -> None

    :return: statistiques du rejeu, detections comprises.
    """
    stats = ReplayStats(started_at=time.time())
    first_ts: float | None = None

    for packet in iter_packets(pcap_path):
        if limit and stats.packets_read >= limit:
            break

        stats.packets_read += 1

        # Horodatage du paquet, jamais l'heure de lecture.
        packet_ts = float(packet.time)
        if first_ts is None:
            first_ts = packet_ts

        data = extract_packet_data(packet, packet_ts)

        # Ralentit le rejeu pour approcher la cadence d'une capture reelle.
        if speed > 0:
            target = first_ts + (packet_ts - first_ts) / speed
            drift = target - time.time()
            if drift > 0:
                time.sleep(drift)

        if on_packet is not None:
            on_packet(packet, data)
            stats.packets_sent += 1

    stats.ended_at = time.time()
    return stats


def load_ground_truth(path: str) -> dict[str, Any] | None:
    """Charge le ground truth pour comparer les detections aux expectations."""
    p = Path(path)
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def score_against_ground_truth(stats: ReplayStats,
                               truth: dict[str, Any]) -> dict[str, Any]:
    """Compare les detections au ground truth.

    Deux mesures, et surtout une verification du taux de faux positifs :

      - rappel : chaque attaque du ground truth a-t-elle ete detectee ?
      - faux positifs : des alertes ont-elles ete levees sur les IP benignes ?

    Un taux de faux positif non nul n'invalide pas la demo, mais il doit etre
    chiffre et affiche : c'est lui qui distingue une detection serieuse d'une
    demonstration qui « detecte tout ».
    """
    expected = {e["label"]: e for e in truth.get("expected", [])}
    benign_ips = set(truth.get("benign_clients", []))

    # On raisonne sur le libelle normalise ("SYN Flood", "Port Scan") et non
    # sur le message complet, qui contient un compteur variable.
    detected_types = set()
    for d in stats.detections:
        label_norm = _normalise_attack_type(d["attack_type"])
        for label, exp in expected.items():
            want = _normalise_attack_type(exp["attack_type"])
            if want and want == label_norm:
                detected_types.add(label)
                break

    # Faux positifs : alertes sur une IP qui ne doit jamais etre alertee.
    false_positives = [
        d for d in stats.detections if d["src_ip"] in benign_ips
    ]

    recall = {}
    for label, exp in expected.items():
        if exp["min_detections"] == 0:
            continue
        recall[label] = label in detected_types

    attacks_found = sum(1 for v in recall.values() if v)
    benign_clean = len(false_positives) == 0

    return {
        "packets_read": stats.packets_read,
        "detections": len(stats.detections),
        "by_type": stats.summary(),
        "attacks_expected": len(recall),
        "attacks_detected": attacks_found,
        "recall": recall,
        "false_positives": len(false_positives),
        "false_positive_samples": false_positives[:5],
        "benign_clean": benign_clean,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Rejoue un pcap dans le moteur de detection."
    )
    parser.add_argument("--pcap", default="data/pcap/demo_traffic.pcap")
    parser.add_argument("--speed", type=float, default=0.0,
                        help="0 = vitesse maximale, 1.0 = temps reel")
    parser.add_argument("--limit", type=int, default=0,
                        help="Nombre max de paquets (0 = tout)")
    parser.add_argument("--agent-id", default="agent-local",
                        help="Identite de l'agent, portee dans les evenements")
    parser.add_argument("--segment", default="default",
                        help="Segment reseau de l'agent (metadata, non utilise par la detection)")
    parser.add_argument("--soc-url", default="",
                        help="URL de l'API SOC (ex http://soc-api:8001) pour remonter les detections")
    parser.add_argument("--wait-pcap", type=int, default=0,
                        help="Attendre en secondes que le fichier pcap existe avant de commencer")
    parser.add_argument("--truth", default="data/pcap/ground_truth.json",
                        help="Fichier de reference pour le scoring")
    parser.add_argument("--no-detection", action="store_true",
                        help="Ne lance que la lecture et l'extraction")
    args = parser.parse_args()

    # Attendre que le pcap soit disponible (utile quand le conteneur demarre
    # avant le service pcapgen dans docker-compose).
    if args.wait_pcap > 0:
        pcap_path = Path(args.pcap)
        deadline = time.time() + args.wait_pcap
        while not pcap_path.exists() and time.time() < deadline:
            time.sleep(1)
        if not pcap_path.exists():
            print(f"pcap introuvable apres {args.wait_pcap}s : {pcap_path}", file=sys.stderr)
            sys.exit(1)

    engine = None
    reporter: SocReporter | None = None
    block_thread: threading.Thread | None = None

    if not args.no_detection:
        from agent.detection import DetectionEngine
        from agent.logger import Logger
        from agent.ml_model import MLModel
        from agent.prevention import PreventionSystem

        # Signatures reelles de l'agent existant :
        #   Logger(log_level) et PreventionSystem() ne prennent pas la base.
        # PreventionSystem lit et ecrit sa blacklist via ses propres chemins.
        ml = MLModel()
        prevention = PreventionSystem()
        logger = Logger()
        engine = DetectionEngine(ml, prevention, logger)

        # Entrainement du modele d'ensemble ML hybride (RandomForest + Isolation
        # Forest) si absent. Le DetectionEngine cree une instance MLEnsemble
        # mais ne l'entraine pas lui-meme (l'entrainement est couteux et doit
        # rester explicite).
        if not engine.ml_ensemble.is_trained:
            print("  entrainement du modele ML d'ensemble (RandomForest + Isolation Forest)...")
            try:
                engine.ml_ensemble.train_model(n_samples=2000)
                print("  modele ML d'ensemble entraine.")
            except Exception as exc:  # noqa: BLE001 — ne doit pas bloquer le rejeu
                print(f"  ERREUR entrainement ML d'ensemble : {exc}")

        # Remontee des detections vers le SOC (best-effort, non bloquant).
        if args.soc_url:
            api_key = os.environ.get("AGENT_API_KEY", "")
            reporter = SocReporter(args.soc_url, args.agent_id, api_key)
            print(f"  soc-url : {args.soc_url} (agent={args.agent_id})")

        # API de blocage locale exposee au SOAR (BF06/V8).
        block_port = os.environ.get("AGENT_BLOCK_PORT", "")
        if block_port:
            from agent.block_server import serve as serve_block

            # SECURITE (P0-5) : l'API de blocage lie par defaut l'interface
            # loopback (127.0.0.1) pour eviter l'exposition reseau non
            # restreinte. Surcharge via AGENT_BLOCK_HOST si besoin.
            host = os.environ.get("AGENT_BLOCK_HOST", "127.0.0.1")

            def _run_block_server() -> None:
                api_key = os.environ.get("AGENT_BLOCK_KEY", "")
                if not api_key:
                    print(
                        "AGENT_BLOCK_KEY non definie : l'API de blocage ne sera "
                        "pas demarree (acces non authentifie refuse)."
                    )
                    return
                try:
                    serve_block(host, int(block_port), prevention, api_key)
                except OSError as exc:
                    print(
                        f"Impossible de demarrer l'API de blocage sur "
                        f"{host}:{block_port} : {exc}. "
                        f"Le rejet des evenements continue sans l'API de blocage."
                    )

            block_thread = threading.Thread(target=_run_block_server, daemon=True)
            block_thread.start()
            print(f"  block-api : {host}:{block_port}")

    def on_packet(packet, data):
        if engine is None:
            return
        result = engine.analyze_packet(packet, data)
        if result is None:
            return
        attack_type, decision, severity = result
        if attack_type and attack_type != "Normal Traffic":
            detection = {
                "agent_id": args.agent_id,
                "ts": data["timestamp"],
                "attack_type": str(attack_type),
                "severity": severity,
                "src_ip": data.get("src_ip"),
                "dst_ip": data.get("dst_ip"),
                "src_port": data.get("src_port"),
                "dst_port": data.get("dst_port"),
                "protocol": data.get("protocol"),
                "rule_id": str(attack_type).split(" ")[0].lower().replace(" ", "_") if attack_type else None,
                "message": str(attack_type),
                "ml_score": None,
                "mitre_technique": data.get("_mitre_technique"),
                "http_method": data.get("http_method"),
                "http_uri": data.get("http_uri"),
                "http_user_agent": data.get("http_user_agent"),
            }
            stats_ref[0].add_detection(
                data["src_ip"], str(attack_type), severity, decision,
                data["timestamp"],
            )
            # Remontee best-effort vers le SOC.
            if reporter is not None:
                reporter.report_one(detection)

    stats_ref = [ReplayStats()]

    print(f"rejeu de {args.pcap}")
    print(f"  agent   : {args.agent_id}")
    print(f"  segment : {args.segment}")
    print(f"  vitesse : {'maximale' if args.speed == 0 else f'{args.speed}x'}")
    if args.limit:
        print(f"  limite  : {args.limit} paquets")
    print("-" * 62)

    result = replay(args.pcap, speed=args.speed, limit=args.limit,
                    on_packet=on_packet)
    # on_packet écrit dans stats_ref[0] ; on fusionne les compteurs de flux.
    result.detections = stats_ref[0].detections

    print(f"paquets lus     : {result.packets_read}")
    print(f"paquets analyses: {result.packets_sent}")
    print(f"duree           : {result.duration:.2f} s")
    print(f"detections      : {len(result.detections)}")

    if result.detections:
        print("-" * 74)
        print(f"{'type (tronque)':<28}{'nb':>5}  {'sev.':<9}{'src_ip'}")
        print("-" * 74)

        # Les messages de detection sont volontairement bavards (ils sont
        # destines a un humain dans le tableau de bord). On regroupe par
        # libelle normalise plutot que d'afficher des centaines de lignes
        # quasi identiques, ce qui rendrait la sortie illisible.
        grouped: dict[str, list[dict[str, Any]]] = {}
        for d in result.detections:
            base = _normalise_attack_type(d["attack_type"])
            grouped.setdefault(base, []).append(d)

        for atype, items in sorted(grouped.items(),
                                   key=lambda kv: -len(kv[1])):
            sev = max(items, key=lambda i: _severity_rank(i["severity"]))["severity"]
            ips = ", ".join(sorted({i["src_ip"] for i in items}))
            print(f"{atype:<28}{len(items):>5}  {sev:<9}{ips}")

    truth = load_ground_truth(args.truth)
    if truth:
        score = score_against_ground_truth(result, truth)
        print("-" * 62)
        print("SCORING vs GROUND TRUTH")
        print(f"  attaques detectees : {score['attacks_detected']}"
              f"/{score['attacks_expected']}")
        for label, ok in score["recall"].items():
            print(f"    {'OK ' if ok else 'MANQUE'} {label}")
        print(f"  faux positifs       : {score['false_positives']}")
        if score["false_positives"]:
            for fp in score["false_positive_samples"]:
                print(f"    {fp['attack_type'][:30]} sur {fp['src_ip']}")
        print(f"  trafic benin propre : {'OUI' if score['benign_clean'] else 'NON'}")


if __name__ == "__main__":
    main()
