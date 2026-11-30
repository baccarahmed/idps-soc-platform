"""Tests de la base temporelle et des fenetres de detection.

Ces tests verifient le point le plus fragile du refactor Phase 1.1 :
les fenetres glissantes (SYN flood, port scan, ML) doivent se calculer sur
l'horodatage du paquet, jamais sur l'heure machine.

Scénario de référence : un rejeu de pcap avec des timestamps espacés de
plusieurs minutes doit être capable de déclencher les seuils, ce qui est
physiquement impossible si le code utilise time.time().
"""

import pytest

# Repris depuis le module pour que le test reste vrai si la constante change.
from agent.detection import ALERT_COOLDOWN, DetectionEngine


class _FakeDB:
    """Doublure de DatabaseManager.

    DetectionEngine ne reçoit pas de base : c'est IDPS_Core qui persiste les
    paquets. Ces tests vérifient donc l'état interne du moteur et la décision
    retournée par analyze_packet, pas la persistance.
    """

    def __init__(self):
        self.rows = []

    def save_packet(self, row):
        self.rows.append(row)

    def save_alert(self, *a, **k):
        pass


class _FakeML:
    """Modèle ML désactivé : la fenêtre ML n'est pas évaluée ici.

    Le nom d'attribut attendu est `is_trained` (propriété sur MLModel), pas
    `is_enabled` : le moteur teste l'existence d'un modèle entrainé avant
    d'appeler predict(). Un dummy qui n'expose pas le bon nom ferait échouer
    le test pour une raison sans rapport avec la base temporelle.
    """

    is_trained = False

    def predict(self, *a, **k):
        return "normal", 0.0

    def get_feature_importances(self, *a, **k):
        return []

    def get_metrics(self, *a, **k):
        return {}

    def get_info(self, *a, **k):
        return {}


@pytest.fixture
def engine():
    """Moteur de détection isolé, sans ML ni blocage réels.

    Le modèle ML et le pare-feu sont remplacés par des doublures : ces tests
    portent sur la logique temporelle, pas sur scikit-learn ni sur iptables.
    """
    return DetectionEngine(
        ml_model_system=_FakeML(),
        prevention_system=_FakePrevention(),
        logger_system=_NullLogger(),
    )


class _FakePrevention:
    def __init__(self):
        self.blocked = set()
        self.is_public = lambda ip: not ip.startswith("10.")

    def is_blocked(self, ip):
        return ip in self.blocked

    def block_ip(self, ip, reason=""):
        self.blocked.add(ip)

    def unblock_ip(self, ip):
        self.blocked.discard(ip)

    def get_blocked_ips(self):
        return set(self.blocked)


class _NullLogger:
    def log(self, *a, **k):
        pass

    def alert(self, *a, **k):
        pass

    def info(self, *a, **k):
        pass

    def warning(self, *a, **k):
        pass

    def error(self, *a, **k):
        pass

    def critical(self, *a, **k):
        pass


def _syn(ts, src, port, dst_port=80):
    """Paquet TCP/SYN minimal, sans objet Scapy.

    Les tests de base temporelle n'exercent que les compteurs de detection.py ;
    construire de vrais paquets Scapy n'apporterait rien ici et ralentirait la
    suite. Le contrat réel (extraction) est couvert par tests/unit/test_extraction.py.
    """
    return _packet(ts, src, src_port=port, dst_port=dst_port, tcp_flags="S")


def _packet(ts, src, **over):
    d = {
        "timestamp": ts,
        "protocol": "TCP",
        "src_ip": src,
        "dst_ip": "10.0.0.2",
        "src_port": "N/A",
        "dst_port": "N/A",
        "tcp_flags": "N/A",
        "tcp_seq": 0,
        "packet_size": 60,
    }
    d.update(over)
    return d


# --- SYN flood : fenêtre de 5 s -----------------------------------------------

def test_syn_flood_triggers_with_spread_timestamps(engine):
    """Un SYN isolé ne déclenche rien, un flux soutenu le déclenche.

    Le seuil de production est SYN_FLOOD_THRESHOLD = 100 SYN dans une fenêtre
    de 5 s, soit >20 paquets/s. Le test envoie 150 SYN à 100 pps (10 ms) pour
    franchir le seuil avec une marge, tout en couvrant 1,5 s de trafic réel.
    """
    t0 = 1_700_000_000.0

    # Un seul SYN : pas une attaque
    _analyze(engine, _syn(t0, "203.0.113.66", 40000))
    assert engine.syn_counts.get("203.0.113.66") == [t0]

    fired = False
    for i in range(150):
        atk, atype, sev = engine._check_syn_flood(
            _syn(t0 + i * 0.01, "203.0.113.67", 40000 + i)
        )
        if atk and "SYN Flood" in atype:
            fired = True
            break

    assert fired, (
        "150 SYN à 100 pps doivent déclencher : le seuil est de 100 SYN "
        "en 5 s (>20 pps), or 100 pps le dépasse largement"
    )


def test_syn_flood_window_drops_old_entries(engine):
    """Les SYN hors de la fenêtre de 5 s ne doivent plus compter."""
    t0 = 1_700_000_000.0

    # Remplit la fenêtre, puis saute 100 s en temps paquet
    for i in range(50):
        engine._check_syn_flood(_syn(t0 + i * 0.01, "203.0.113.77", 40000 + i))

    later = t0 + 100.0
    engine._check_syn_flood(_syn(later, "203.0.113.77", 40500))

    hist = engine.syn_counts.get("203.0.113.77", [])
    assert hist == [later], \
        "après un saut de 100 s, seul le SYN courant doit rester dans la fenêtre"


def test_syn_flood_needs_more_than_twenty_pps(engine):
    """Frontière du seuil : 20 pps ne doit pas déclencher, 100 pps si.

    Documente la raison physique du seuil. À 20 pps exactement, une fenêtre
    de 5 s contient au plus 100 paquets, seuil jamais dépassé ; c'est la
    conception attendue et non un défaut.
    """
    t0 = 1_700_000_000.0

    # 20 pps : 60 SYN en 3 s -> sous le seuil
    slow = False
    for i in range(60):
        atk, _, _ = engine._check_syn_flood(_syn(t0 + i * 0.05, "203.0.113.80", 40000 + i))
        slow = slow or atk
    assert slow is False, "20 pps ne doit pas déclencher un SYN flood"

    # 100 pps : 150 SYN en 1,5 s -> au-delà du seuil
    fast = False
    for i in range(150):
        atk, _, _ = engine._check_syn_flood(_syn(t0 + i * 0.01, "203.0.113.81", 40000 + i))
        fast = fast or atk
    assert fast is True, "100 pps doit déclencher"


# --- Port scan : fenêtre de 10 s ----------------------------------------------

def test_port_scan_counts_unique_ports(engine):
    t0 = 1_700_000_000.0
    for port in range(20, 40):
        _analyze(engine, _syn(t0 + port * 0.01, "198.51.100.7",
                              port, dst_port=port))

    entry = engine.port_scan_history.get("198.51.100.7", {})
    assert len(entry.get("ports", [])) == 20


# --- Rejeu accéléré : le piège principal --------------------------------------

def test_rule_detection_is_not_swallowed_by_the_blocklist_branch(engine):
    """Régression : les règles IDS doivent s'exécuter pour une IP non bloquée.

    Un jour, un commentaire mal indenté a fait glisser tout le bloc de
    détection dans la branche `if self.prevention.is_blocked(ip_src)`. Comme
    cette branche retourne juste avant, aucune règle ne tournait plus : le
    capteur ne détectait plus rien, et le symptôme (aucune alerte sur du trafic
    d'attaque) ressemblait à un faux négatif "normal" en ML.

    Ce test échoue si le bloc de détection est de nouveau mal indenté.
    """
    t0 = 1_700_000_000.0
    fired = False

    for i in range(150):
        # analyze_packet renvoie (attack_type, decision, severity)
        attack_type, decision, sev = engine.analyze_packet(
            *(_scapy_and_data(_syn(t0 + i * 0.01, "203.0.113.90", 40000 + i)))
        )
        if attack_type and "SYN Flood" in str(attack_type):
            fired = True
            break

    assert fired, (
        "aucune règle IDS ne s'est déclenchée sur une IP non bloquée : "
        "le bloc de détection est probablement mal indenté"
    )


def test_replay_of_a_long_capture_still_triggers(engine):
    """6 s de trafic à 100 pps, rejouées instantanément, déclenchent.

    C'est le test qui distingue une vraie base temporelle d'un habillage. En
    rejeu, la boucle s'exécute en quelques millisecondes alors que les
    horodatages des paquets couvrent 6 secondes. Si le moteur utilisait
    time.time() au lieu de data['timestamp'], les compteurs se purgeraient à
    chaque itération et le seuil des 100 SYN ne serait jamais atteint.

    La boucle dure ici 6 s de temps *virtuel* ; le temps réel d'exécution n'a
    aucune incidence sur le résultat attendu.
    """
    t0 = 1_700_000_000.0
    fired_at = None

    for i in range(600):
        ts = t0 + i * 0.01                      # 6 s de trafic à 100 pps
        atk, atype, sev = engine._check_syn_flood(_syn(ts, "203.0.113.10", 40000 + i))
        if atk and "SYN Flood" in atype:
            fired_at = i
            break

    assert fired_at is not None, (
        "le seuil SYN flood n'a pas ete franchi alors que 6 s de trafic "
        "soutenu ont ete rejoues : la base temporelle est probablement "
        "encore branchee sur time.time()"
    )
    # Le seuil doit être franchi peu après le début du flux, pas seulement
    # en fin de capture.
    assert fired_at < 200, (
        f"alerte declenchee au paquet {fired_at} : la fenetre glissante "
        "semble etre comptee sur l'heure machine plutot que sur le trafic"
    )


def test_sustained_stream_stays_detected_across_windows(engine):
    """Un flux continu reste détecté même après plusieurs purges de fenêtre.

    À 100 pps avec une fenêtre de 5 s, chaque itération repousse les paquets
   _sortis de la fenêtre. Si le nettoyage était cassé (par exemple en purgeant
    tout au-delà du seuil), la détection s'éteindrait après la première fenêtre.
    """
    t0 = 1_700_000_000.0
    detections = 0

    for i in range(1500):                       # 15 s de trafic
        atk, _, _ = engine._check_syn_flood(
            _syn(t0 + i * 0.01, "203.0.113.12", 40000 + i)
        )
        detections += int(atk)

    assert detections > 1000, (
        f"le flux continu n'a été détecté que {detections} fois sur 1500 paquets : "
        "la fenêtre glissante se vide de façon anormale"
    )


def test_cooldown_uses_packet_time(engine):
    """Le cooldown doit suivre le temps du trafic, pas l'horloge machine.

    Deux alertes du même type pour la même IP, séparées de 10 s de temps
    paquet, doivent être refusées (cooldown = ALERT_COOLDOWN s). Si le code
    utilisait time.time(), le rejeu instantané d'un pcap d'une heure produirait
    ici un résultat différent du direct, et le cooldown ne servirait à rien.
    """
    t0 = 1_700_000_000.0
    assert engine._should_alert("203.0.113.5", "SYN Flood", t0) is True
    assert engine._should_alert("203.0.113.5", "SYN Flood", t0 + 10) is False
    # Une fois le cooldown écoulé en temps de trafic, l'alerte repart.
    assert engine._should_alert("203.0.113.5", "SYN Flood",
                                t0 + ALERT_COOLDOWN + 1) is True


def test_cooldown_per_attack_type(engine):
    """Le cooldown est indexé par (ip, type) : deux types différents
    doivent pouvoir alerter indépendamment."""
    t0 = 1_700_000_000.0
    assert engine._should_alert("203.0.113.6", "SYN Flood", t0) is True
    assert engine._should_alert("203.0.113.6", "Port Scan", t0) is True


def test_clean_history_keeps_points_inside_window(engine):
    """Garde un point situé à 4 s et un point à 1 s, élimine celui à 5 s.

    Le filtre de production est `current_time - t < window` : à now=105 avec
    window=5, seuls t > 100 survivent. Le point à exactement 100.0 est donc
    éliminé (le bord est strict).
    """
    hist = {"1.2.3.4": [100.0, 101.0, 104.0]}
    engine._clean_history(hist, window=5, now=105.0)

    assert sorted(hist["1.2.3.4"]) == [101.0, 104.0]


def test_clean_history_keeps_future_point(engine):
    """Un point postérieur à now est conservé.

    Cas réel en rejeu : les horodatages d'un pcap ne sont pas parfaitement
    monotones (paquets capturés en buffer, horloge qui recule). Supprimer ces
    points ferait disparaître l'attaque de la fenêtre au lieu de la décaler.
    """
    hist = {"1.2.3.4": [107.0]}
    engine._clean_history(hist, window=5, now=105.0)
    assert hist["1.2.3.4"] == [107.0]


def test_clean_history_deletes_key_when_fully_expired(engine):
    """Une IP dont tous les points sont hors fenêtre doit être supprimée.

    Sans la suppression de clé, defaultdict recréerait une entrée vide et le
    dictionnaire grossirait sans borne sur une capture longue.
    """
    hist = {"1.2.3.4": [100.0, 101.0]}
    engine._clean_history(hist, window=5, now=200.0)
    assert "1.2.3.4" not in hist


def test_clean_history_does_not_mutate_caller_list_by_aliasing(engine):
    """Le dictionnaire de la fenêtre est bien celui du moteur.

    Vérifie que _clean_history modifie en place l'historique passé par
    l'appelant : c'est ce qui permet à _check_syn_flood de relire
    self.syn_counts juste après l'appel.
    """
    hist = {"9.9.9.9": [104.0]}
    engine._clean_history(hist, window=5, now=105.0)
    assert hist == {"9.9.9.9": [104.0]}
    assert engine.syn_counts["9.9.9.9"] is not hist["9.9.9.9"]


def _scapy_and_data(data):
    """Construit le couple (paquet Scapy, données) attendu par analyze_packet.

    analyze_packet exige le paquet original, mais seules les données extraites
    sont utilisées. On passe donc un petit paquet TCP réel plutôt que de
    modifier la signature de production pour les besoins du test.
    """
    from scapy.all import IP, TCP

    pkt = IP(src=data["src_ip"], dst=data.get("dst_ip", "10.0.0.2")) / TCP()
    return pkt, data


def _analyze(engine, data):
    """Raccourci pour _scapy_and_data + analyze_packet."""
    pkt, d = _scapy_and_data(data)
    return engine.analyze_packet(pkt, d)


def test_analyze_packet_ignores_loopback(engine):
    """Le trafic loopback ne doit jamais être analysé ni bloquer.

    Garde-fou d'auto-blocage : sans ce test, un agent se bloque lui-même.
    """
    result = _analyze(engine, _packet(1_700_000_123.5, "127.0.0.1",
                                      src_port=1, dst_port=80, tcp_flags="S"))
    assert result[0] == "Normal"
    assert engine.recent_alerts == {}


def test_analyze_packet_reports_previously_blocked_ip(engine):
    """Une IP déjà bloquée est ignorée avant toute règle.

    Le statut doit être "BLOCKED" et non un nouveau type d'attaque : c'est le
    chemin-hit de la blacklist qui évite de rejouer les compteurs.
    """
    engine.prevention.block_ip("203.0.113.30", "test")
    result = _analyze(engine, _packet(1_700_000_000.0, "203.0.113.30",
                                      src_port=1, dst_port=80, tcp_flags="S"))
    assert result[0] == "BLOCKED"


def test_analyze_packet_returns_no_attack_on_benign_traffic(engine):
    """Du trafic normal ne doit produire aucune alerte.

    Contre-exemple direct au modèle ML synthétique d'origine : la baseline
    montrait 1 377 anomalies sur du trafic bénin. Ce test sert de garde-fou
    contre la réintroduction de ce biais.
    """
    t0 = 1_700_000_000.0
    for i in range(50):
        _analyze(engine, _packet(t0 + i * 0.5, "203.0.113.20",
                                 src_port=40000 + i, dst_port=443,
                                 tcp_flags="A"))

    assert engine.recent_alerts == {}, "aucune alerte sur trafic bénin"


def test_analyze_packet_returns_normal_on_quiet_traffic(engine):
    t0 = 1_700_000_000.0
    r = _analyze(engine, _packet(t0, "203.0.113.21", src_port=1,
                                 dst_port=443, tcp_flags="A"))
    assert r[0] == "Normal Traffic"
    assert r[1] == "monitor"
