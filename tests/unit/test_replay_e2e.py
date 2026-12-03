"""Tests de bout en bout du rejeu de pcap.

Ces tests verifient la chaine complete :

    generate_attacks.py  ->  demo_traffic.pcap
                         ->  ingest_replay.py
                         ->  extract_packet_data + DetectionEngine
                         ->  scoring contre ground_truth.json

C'est le test le plus utile du projet : il prouve que les attaques generees
sont reellement detectees ET que le trafic benin ne declenche rien. Sans le
test de faux positif, une demonstration « le systeme detecte 951 alertes »
ne prouverait strictement rien.
"""

import json
from pathlib import Path

import pytest

from scripts.ingest_replay import (
    ReplayStats,
    _normalise_attack_type,
    replay,
    score_against_ground_truth,
)


@pytest.fixture(scope="module")
def pcap_path(tmp_path_factory):
    """Genere un pcap de demonstration dans un dossier temporaire."""
    from scapy.all import wrpcap

    from scripts.generate_attacks import build_traffic

    # Volumes reduits mais suffisants pour franchir les seuils :
    # SYN 800 (seuil 100), UDP 700 (seuil 500), scan 60 (seuil 10),
    # ARP 10, benin 300, DNS exfil 120 (seuil 100/60s), DNS tunnel 40.
    packets, expected = build_traffic(
        seed=42,
        benign=300,
        syn=800,
        scan=60,
        udp=700,
        arp=10,
        dns_exfil=120,
        dns_tunnel=40,
    )
    out = tmp_path_factory.mktemp("pcap") / "demo.pcap"
    wrpcap(str(out), packets)

    truth = tmp_path_factory.mktemp("truth") / "ground_truth.json"
    truth.write_text(
        json.dumps(
            {
                "expected": [
                    {
                        "label": e.label,
                        "attack_type": e.attack_type,
                        "src_ips": e.src_ips,
                        "severity": e.severity,
                        "min_detections": e.min_detections,
                        "description": e.description,
                    }
                    for e in expected
                ],
                "benign_clients": [
                    "203.0.113.10",
                    "203.0.113.11",
                    "203.0.113.12",
                    "203.0.113.13",
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return str(out), str(truth)


@pytest.fixture(scope="module")
def engine():
    """Moteur reel, ML desactive, blocage desactive.

    Le blocage est neutralise parce que PreventionSystem manipule le pare-feu
    de la machine : un test ne doit jamais modifier l'etat reseau de la poste
    qui l'execute.
    """
    from agent.detection import DetectionEngine

    class _ML:
        is_trained = False

        def predict(self, *a, **k):
            return "normal", 0.0

        def get_feature_importances(self, *a, **k):
            return []

    class _Prevention:
        def is_blocked(self, ip):
            return False

        def block_ip(self, ip, reason=""):
            pass

        def unblock_ip(self, ip):
            pass

        def get_blocked_ips(self):
            return set()

    class _Logger:
        def __getattr__(self, name):
            return lambda *a, **k: None

    return DetectionEngine(
        ml_model_system=_ML(),
        prevention_system=_Prevention(),
        logger_system=_Logger(),
    )


@pytest.fixture(scope="module")
def replay_result(pcap_path, engine):
    """Rejoue le pcap complet et collecte les detections."""
    path, _ = pcap_path
    stats_ref = ReplayStats()

    def on_packet(packet, data):
        attack_type, decision, severity = engine.analyze_packet(packet, data)
        if attack_type and attack_type != "Normal Traffic":
            stats_ref.add_detection(
                data["src_ip"],
                str(attack_type),
                severity,
                decision,
                data["timestamp"],
            )

    result = replay(path, speed=0.0, on_packet=on_packet)
    result.detections = stats_ref.detections
    return result


# --- Normalisation des libelles ----------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("SYN Flood détecté (812 paquets SYN en 5s).\nExplication: x", "SYN Flood"),
        ("Scan de Ports détecté (20 ports différents en 10s).", "Scan de Ports"),
        ("UDP Flood détecté (701 paquets UDP en 5s).", "UDP Flood"),
        ("ARP Spoofing détecté (L'IP change de MAC).", "ARP Spoofing"),
        (
            "Exfiltration par DNS détectée (120 requêtes DNS en 60s depuis 198.51.100.55).",
            "Exfiltration par DNS",
        ),
        (
            "Tunnel DNS suspect détecté (domaine 'aaaa...tunnel.evil.com' de 68 caractères, type A) depuis 198.51.100.55.",
            "Tunnel DNS suspect",
        ),
        ("Normal Traffic", "Normal Traffic"),
        ("BLOCKED (Pre-check)", "BLOCKED"),
    ],
)
def test_normalise_attack_type(raw, expected):
    assert _normalise_attack_type(raw) == expected


# --- Chaine complete ----------------------------------------------------------


def test_replay_reads_every_packet(replay_result):
    assert replay_result.packets_read == 2030


def test_all_attacks_are_detected(replay_result, pcap_path):
    _, truth_path = pcap_path
    truth = json.loads(open(truth_path, encoding="utf-8").read())
    score = score_against_ground_truth(replay_result, truth)

    # Seuil non-regression Phase 4 : rappel >= 0.9 pour toutes les attaques
    expected_count = score["attacks_expected"]
    detected_count = score["attacks_detected"]
    recall = detected_count / expected_count if expected_count else 1.0
    assert recall >= 0.9, (
        f"rappel trop faible : {recall:.0%} "
        f"({detected_count}/{expected_count} attaques détectées). "
        f"Manquantes : {[k for k, ok in score['recall'].items() if not ok]}. "
        f"Détectées : {score['by_type']}"
    )
    missing = [k for k, ok in score["recall"].items() if not ok]
    assert not missing, f"attaques non détectées : {missing}. " f"Détectées : {score['by_type']}"


def test_no_false_positive_on_benign_traffic(replay_result, pcap_path):
    """Le point le plus important de la demonstration.

    Le modele ML synthetique d'origine levait 1 377 anomalies sur du trafic
    normal. Si du trafic HTTPS/DNS normal leve une alerte ici, la demo n'a
    aucune valeur quelle que soit la qualite du reste.

    Seuil non-regression Phase 4 : 0 faux positif sur le trafic benin.
    """
    _, truth_path = pcap_path
    truth = json.loads(open(truth_path, encoding="utf-8").read())
    score = score_against_ground_truth(replay_result, truth)

    assert score["false_positives"] == 0, (
        f"{score['false_positives']} faux positifs sur trafic benin : "
        f"{score['false_positive_samples']}"
    )
    assert score["benign_clean"] is True


def test_detections_come_from_expected_source_ips(replay_result):
    """Chaque type d'attaque doit venir de l'IP attendue, pas d'une autre.

    Sans ce controle, un bug d'attribution (par exemple un IP source mal lue)
    pourrait faire « detecter » l'attaque tout en attribuant l'alerte a la
    victime : la demo semblerait fonctionner et serait fausse.
    """
    expected_sources = {
        "SYN Flood": "198.51.100.66",
        "Scan de Ports": "198.51.100.77",
        "UDP Flood": "198.51.100.88",
        "ARP Spoofing": "192.0.2.10",
        "Exfiltration par DNS": "198.51.100.55",
        "Tunnel DNS suspect": "198.51.100.55",
    }

    for det in replay_result.detections:
        label = _normalise_attack_type(det["attack_type"])
        if label in expected_sources:
            assert det["src_ip"] == expected_sources[label], (
                f"{label} attribue a {det['src_ip']} " f"au lieu de {expected_sources[label]}"
            )


def test_benign_clients_never_alerted(replay_result):
    benign = {"203.0.113.10", "203.0.113.11", "203.0.113.12", "203.0.113.13"}
    offenders = {d["src_ip"] for d in replay_result.detections} & benign
    assert not offenders, f"clients benins alertes : {offenders}"


def test_packets_span_a_realistic_duration(pcap_path):
    """Le pcap doit couvrir plusieurs dizaines de secondes.

    `wrpcap` horodate les paquets à l'instant de la generation : sans
    timestampement explicite, les 1870 paquets se retrouvent étales sur 0,38 s.
    Les fenêtres de 5 s (SYN flood) et 10 s (scan) seraient alors écrasées,
    les durées d'incidents affichées fausses, et la démonstration donnerait
    l'impression d'attaques de 0,14 s.

    Ce test attrape précisément cette régression.
    """
    from scapy.all import PcapReader

    path, _ = pcap_path
    with PcapReader(path) as reader:
        stamps = [float(p.time) for p in reader]

    span = max(stamps) - min(stamps)
    assert span > 20.0, (
        f"le pcap ne couvre que {span:.2f} s : les fenêtres de détection "
        "sont écrasées et les durées d'incidents sont fausses"
    )


def test_attack_windows_are_spanned_multiple_times(pcap_path):
    """Le flux d'attaque doit traverser plusieurs fenêtres de 5 s.

    Une fenêtre unique ne permettrait pas de vérifier le nettoyage de
    l'historique glissant : c'est en traversant plusieurs fenêtres qu'un bug
    de purge se remarque (les compteurs se vident, la détection s'éteint).
    """
    from scapy.all import IP, TCP, PcapReader

    path, _ = pcap_path
    with PcapReader(path) as reader:
        syn = [
            float(p.time)
            for p in reader
            if TCP in p and p[TCP].flags == "S" and IP in p and p[IP].src == "198.51.100.66"
        ]

    assert syn, "aucun SYN de l'attaquant dans le pcap"
    span = max(syn) - min(syn)
    assert span > 5.0, (
        f"le SYN flood ne couvre que {span:.2f} s : une seule fenêtre de 5 s, "
        "impossible de vérifier le comportement glissant"
    )


def test_replay_is_fast_without_sleeping(replay_result):
    """Le rejeu a vitesse maximale doit rester rapide.

    1870 paquets representant plusieurs secondes de trafic doivent etre
    traites en moins de 5 s. Un rejeu qui dormirait proportionnellement au
    trafic serait inutilisable pour une demonstration.
    """
    assert replay_result.duration < 5.0, f"rejeu trop lent : {replay_result.duration:.2f} s"


def test_arp_spoofing_is_critical(replay_result):
    """L'ARP spoofing doit etre classe Critical, pas High.

    C'est l'attaque qui permet le deplacement lateral (man-in-the-middle) :
    elle justifie une priorite de traitement differente d'un flood.
    """
    arp = [
        d
        for d in replay_result.detections
        if _normalise_attack_type(d["attack_type"]) == "ARP Spoofing"
    ]
    assert arp, "ARP spoofing non detecte"
    assert arp[0]["severity"] == "Critical"


# ------------------------------------------------------------------
# Validation contre les vrais fichiers livres (non-regression P0)
# ------------------------------------------------------------------


def test_replay_against_shipped_ground_truth():
    """Valide le pcap livre (data/pcap/demo_traffic.pcap) contre le vrai
    ground_truth.json avec seuils de non-regression stricts.

    Ce test est la preuve formelle que le pcap de demonstration detecte
    toutes les attaques referencees et ne leve aucun faux positif sur le
    trafic benign. Il utilise les fichiers reellement deplaces dans le depot,
    pas un pcap genere a la volee.
    """
    project_root = Path(__file__).resolve().parent.parent.parent
    pcap_path = project_root / "data" / "pcap" / "demo_traffic.pcap"
    truth_path = project_root / "data" / "pcap" / "ground_truth.json"

    assert pcap_path.exists(), f"pcap introuvable : {pcap_path}"
    assert truth_path.exists(), f"ground truth introuvable : {truth_path}"

    truth = json.loads(truth_path.read_text(encoding="utf-8"))

    # Moteur reel, ML desactive, blocage desactive (pas de modification du pare-feu).
    from agent.detection import DetectionEngine

    class _ML:
        is_trained = False

        def predict(self, *a, **k):
            return "normal", 0.0

        def get_feature_importances(self, *a, **k):
            return []

    class _Prevention:
        def is_blocked(self, ip):
            return False

        def block_ip(self, ip, reason=""):
            pass

        def unblock_ip(self, ip):
            pass

        def get_blocked_ips(self):
            return set()

    class _Logger:
        def __getattr__(self, name):
            return lambda *a, **k: None

    engine = DetectionEngine(_ML(), _Prevention(), _Logger())
    stats = ReplayStats()

    def on_packet(packet, data):
        attack_type, decision, severity = engine.analyze_packet(packet, data)
        if attack_type and attack_type != "Normal Traffic":
            stats.add_detection(
                data["src_ip"],
                str(attack_type),
                severity,
                decision,
                data["timestamp"],
            )

    replay(str(pcap_path), speed=0.0, on_packet=on_packet)

    score = score_against_ground_truth(stats, truth)

    # Seuil non-regression strict : rappel = 1.0 (trafic maitrise, attaques connues)
    assert score["attacks_detected"] == score["attacks_expected"], (
        f"rappel incomplet : {score['attacks_detected']}/{score['attacks_expected']} "
        f"attaques detectees. "
        f"Manquantes : {[k for k, ok in score['recall'].items() if not ok]}. "
        f"Detectees : {score['by_type']}"
    )

    # Zero faux positif sur le trafic benin
    assert score["false_positives"] == 0, (
        f"{score['false_positives']} faux positifs sur trafic benin : "
        f"{score['false_positive_samples']}"
    )
    assert score["benign_clean"] is True
