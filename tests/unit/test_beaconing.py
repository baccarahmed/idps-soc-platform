"""Tests de détection de balisage C2 (beaconing) — Phase 4 D-4.4.

Verifient :
  * Des connexions periodiques vers la meme destination declenchent une alerte
    beaconing quand le coefficient de variation est faible ;
  * Des connexions irregulieres ne declenchent rien ;
  * Trop peu de connexions ne declenchent rien ;
  * Un intervalle en dehors de la plage [BEACON_MIN_INTERVAL, BEACON_MAX_INTERVAL]
    est ignore.
"""

from __future__ import annotations

from datetime import UTC, datetime

from agent.detection import DetectionEngine

T0_EPOCH = datetime(2032, 1, 1, 0, 0, tzinfo=UTC).timestamp()


class _ML:
    is_trained = False

    def predict(self, *a, **k):
        return "normal", 0.0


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


def _make_engine() -> DetectionEngine:
    return DetectionEngine(_ML(), _Prevention(), _Logger())


def _conn_event(
    i: int,
    src_ip: str = "10.0.0.5",
    dst_ip: str = "203.0.113.99",
    dst_port: int = 4444,
    proto: str = "TCP",
    offset_seconds: float = 0.0,
) -> dict:
    return {
        "agent_id": "test-agent",
        "timestamp": T0_EPOCH + offset_seconds,
        "event_type": "zeek_conn",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": 40000 + i,
        "dst_port": dst_port,
        "protocol": proto,
        # Champs attendus par DetectionEngine (extraction Scapy complete).
        "tcp_flags": "N/A",
        "tcp_seq": 0,
        "packet_size": 100,
    }


def _fired(engine: DetectionEngine, events: list[dict]):
    fired = []
    for ev in events:
        # analyze_packet prend un paquet Scapy et un dict de champs ; le paquet
        # n'est pas utilise par la logique de detection (tout vient de data).
        attack_type, decision, severity = engine.analyze_packet(None, ev)
        if attack_type and attack_type != "Normal Traffic":
            fired.append((attack_type, decision, severity))
    return fired


def test_beaconing_regular_intervals_fires() -> None:
    """Connexions periodiques (intervalle constant) declenchent une alerte."""
    engine = _make_engine()
    # 6 connexions toutes les 30 secondes => intervalle regulier, CV ≈ 0.
    events = [_conn_event(i, offset_seconds=i * 30.0) for i in range(6)]
    fired = _fired(engine, events)
    beacon = [f for f in fired if f[0].startswith("Balisage C2")]
    assert len(beacon) >= 1
    attack_type, decision, severity = beacon[0]
    assert severity == "High"


def test_beaconing_irregular_intervals_no_fire() -> None:
    """Connexions irregulieres (CV eleve) ne declenchent pas d'alerte."""
    engine = _make_engine()
    # Intervalles varies : 10s, 100s, 10s, 300s, 10s => CV eleve.
    offsets = [0.0, 10.0, 110.0, 120.0, 420.0, 430.0]
    events = [_conn_event(i, offset_seconds=o) for i, o in enumerate(offsets)]
    fired = _fired(engine, events)
    beacon = [f for f in fired if f[0].startswith("Balisage C2")]
    assert beacon == []


def test_beaconing_too_few_connections_no_fire() -> None:
    """Moins de BEACON_MIN_CONNECTIONS connexions ne declenchent rien."""
    engine = _make_engine()
    events = [_conn_event(i, offset_seconds=i * 30.0) for i in range(4)]
    fired = _fired(engine, events)
    beacon = [f for f in fired if f[0].startswith("Balisage C2")]
    assert beacon == []


def test_beaconing_interval_outside_range_ignored() -> None:
    """Intervalles trop courts (< 5s) ou trop longs (> 3600s) sont ignores."""
    engine = _make_engine()
    # 6 connexions toutes les 2 secondes => intervalle < BEACON_MIN_INTERVAL.
    events = [_conn_event(i, offset_seconds=i * 2.0) for i in range(6)]
    fired = _fired(engine, events)
    beacon = [f for f in fired if f[0].startswith("Balisage C2")]
    assert beacon == []


def test_beaconing_per_destination() -> None:
    """Deux destinations différentes : balisage sur l'une seulement."""
    engine = _make_engine()
    events: list[dict] = []
    # Destination A : balisage regulier (6 connexions, 30s)
    for i in range(6):
        events.append(
            _conn_event(
                i, src_ip="10.0.0.5", dst_ip="203.0.113.99", dst_port=4444, offset_seconds=i * 30.0
            )
        )
    # Destination B : seulement 2 connexions (pas assez)
    for i in range(2):
        events.append(
            _conn_event(
                i + 10,
                src_ip="10.0.0.5",
                dst_ip="203.0.113.88",
                dst_port=8080,
                offset_seconds=i * 30.0,
            )
        )
    fired = _fired(engine, events)
    beacon = [f for f in fired if f[0].startswith("Balisage C2")]
    assert len(beacon) >= 1
    # La destination balisee est bien 203.0.113.99:4444 (pas 203.0.113.88:8080)
    assert any("203.0.113.99:4444" in f[0] for f in beacon)
