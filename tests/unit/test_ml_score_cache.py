"""Tests du cache de score ML exposé dans la colonne « Score ML » du SOC.

Le score doit être renseigné même quand une règle signature déclenche
l'alerte, sans relancer une inférence coûteuse (~114 ms) à chaque paquet.
La détection d'alertes ML, elle, ne doit jamais être court-circuitée.
"""

from __future__ import annotations

import pytest

from agent.detection import ML_SCORE_TTL, DetectionEngine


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


class _DriftMonitor:
    def observe(self, features):
        pass

    def check_if_due(self, now):
        pass


class _Ensemble:
    """Ensemble factice : compte les inférences et renvoie un score connu."""

    def __init__(self, score: float = 0.87):
        self.is_trained = True
        self.confidence_threshold = 0.75
        self.drift_monitor = _DriftMonitor()
        self.score = score
        self.calls = 0

    def predict_with_confidence(self, features):
        self.calls += 1
        return 1, self.score

    def predict_with_explanation(self, features):
        self.calls += 1
        return 1, self.score, None

    def explain_with_shap(self, features):
        return None


@pytest.fixture
def engine() -> DetectionEngine:
    detection = DetectionEngine(
        ml_model_system=_ML(),
        prevention_system=_Prevention(),
        logger_system=_Logger(),
    )
    detection.ml_ensemble = _Ensemble()
    return detection


def _data(timestamp: float, ip: str = "198.51.100.66") -> dict:
    return {
        "src_ip": ip,
        "timestamp": timestamp,
        "protocol": "TCP",
        "tcp_flags": "S",
        "dst_port": 443,
        "dst_ip": "10.0.0.10",
        "src_port": 50000,
        "packet_size": 120,
    }


def test_score_expose_et_reutilise_sans_nouvelle_inference(engine) -> None:
    """Le score calculé une fois est réutilisé pendant ML_SCORE_TTL."""
    engine._check_ml_anomaly(_data(1000.0), include_explanation=False, score_only=True)
    assert engine.last_ml_score == 0.87
    assert engine.ml_ensemble.calls == 1

    # Plusieurs paquets dans la fenêtre de cache : aucune inférence supplémentaire.
    for delta in (1.0, 2.0, 5.0, ML_SCORE_TTL - 0.1):
        engine._check_ml_anomaly(
            _data(1000.0 + delta), include_explanation=False, score_only=True
        )
    assert engine.ml_ensemble.calls == 1
    assert engine.last_ml_score == 0.87

    # Au-delà du TTL, le score est recalculé.
    engine._check_ml_anomaly(
        _data(1000.0 + ML_SCORE_TTL + 1.0),
        include_explanation=False,
        score_only=True,
    )
    assert engine.ml_ensemble.calls == 2


def test_evaluation_complete_n_est_pas_court_circuitee_par_le_cache(engine) -> None:
    """Une évaluation ML complète continue de détecter les attaques."""
    engine._check_ml_anomaly(_data(2000.0), include_explanation=False, score_only=True)
    assert engine.ml_ensemble.calls == 1

    is_attack, attack_type, severity = engine._check_ml_anomaly(
        _data(2001.1), include_explanation=False, score_only=False
    )
    assert is_attack is True
    assert "Anomalie comportementale" in attack_type
    assert severity == "High"
    assert engine.ml_ensemble.calls == 2


def test_cache_est_separe_par_ip(engine) -> None:
    """Deux IP distinctes ont chacune leur score, sans réutilisation croisée."""
    engine.ml_ensemble.score = 0.20
    engine._check_ml_anomaly(_data(3000.0, "198.51.100.1"), score_only=True)
    assert engine.last_ml_score == 0.20

    engine.ml_ensemble.score = 0.95
    engine._check_ml_anomaly(_data(3000.0, "198.51.100.2"), score_only=True)
    assert engine.last_ml_score == 0.95
    assert engine.ml_ensemble.calls == 2
