"""Tests de l'IA/ML amelioree : explications SHAP et surveillance du drift.

Ces tests verifient que :
  * les alertes ML considerent les contributions locales SHAP ;
  * SHAP n'est calcule que sur les alertes confirmees (temps reel) ;
  * la reference de drift detecte une vraie derive sans faux positif sur un
    trafic normal ;
  * le JSON de reference reste strictement valide (pas d'Infinity).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import numpy as np
import pytest

pytest.importorskip("shap")

import agent.ml_ensemble as ml_ensemble_module  # noqa: E402
from agent.drift_monitor import FeatureDriftMonitor  # noqa: E402


# --------------------------------------------------------------------------- fixtures


@pytest.fixture
def ensemble_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Isole tous les artefacts ML dans tmp_path."""
    monkeypatch.setenv("ML_DRIFT_REFERENCE_FILE", str(tmp_path / "drift_reference.json"))
    monkeypatch.setenv("ML_MODEL_HMAC_KEY", "test-hmac-key-unitaire")
    for env_name in (
        "ML_MODEL_ONNX_HMAC",
        "ML_ENSEMBLE_HMAC",
        "ML_ENSEMBLE_RF_ONNX_HMAC",
        "ML_ENSEMBLE_ISO_ONNX_HMAC",
        "ML_ENSEMBLE_FEATURES_HMAC",
    ):
        monkeypatch.delenv(env_name, raising=False)

    artefacts = {
        "ENSEMBLE_MODEL_FILE": "ml_ensemble.pkl",
        "ENSEMBLE_MODEL_HMAC_FILE": "ml_ensemble.pkl.sha256",
        "ENSEMBLE_FEATURES_FILE": "ml_ensemble_features.json",
        "ENSEMBLE_FEATURES_HMAC_FILE": "ml_ensemble_features.json.sha256",
        "ENSEMBLE_RF_ONNX_FILE": "ml_ensemble_rf.onnx",
        "ENSEMBLE_ISO_ONNX_FILE": "ml_ensemble_iso.onnx",
    }
    for attr, name in artefacts.items():
        monkeypatch.setattr(ml_ensemble_module, attr, str(tmp_path / name))
    return tmp_path


def _attack_features() -> list[int | float]:
    """Feature vector representant une attaque syn_flood / port_scan."""
    return [300, 40, 100, 80, 80, 15, 5, 5, 40, 0.1, 30, 2, 45, 0.01, 3]


def _normal_features() -> list[int | float]:
    """Feature vector de trafic legitim."""
    return [50, 5, 2, 1, 150, 2, 60, 2, 120, 1.0, 2, 1, 3, 0.5, 12]


# --------------------------------------------------------------------------- SHAP


def test_shap_explains_confirmed_alert(ensemble_env: Path) -> None:
    """Une alerte ML confirmee doit indiquer les features poussant a l'attaque."""
    ensemble = ml_ensemble_module.MLEnsemble()
    ensemble.train_model(n_samples=250)

    assert ensemble.shap_explainer is not None, "TreeExplainer non initialise"

    prediction, confidence, contributions = ensemble.predict_with_explanation(
        _attack_features()
    )
    assert prediction == 1
    assert confidence >= ensemble.confidence_threshold
    assert contributions, "Aucune contribution SHAP retournee"
    assert set(contributions).issubset(set(ensemble.features))
    # Ordre : impact absolu decroissant.
    values = list(contributions.values())
    assert values == sorted(values, key=abs, reverse=True)


def test_shap_not_computed_on_normal_traffic(
    ensemble_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Le calcul SHAP est limite aux alertes pour preserver le temps reel."""
    ensemble = ml_ensemble_module.MLEnsemble()
    ensemble.train_model(n_samples=250)

    calls: list[Any] = []

    def _counted_explain(features: list[int | float]) -> dict[str, float] | None:
        calls.append(features)
        return {"dummy": 1.0}

    monkeypatch.setattr(ensemble, "explain_with_shap", _counted_explain)

    prediction, _confidence, contributions = ensemble.predict_with_explanation(
        _normal_features()
    )
    assert prediction == 0
    assert contributions is None
    assert calls == []


# --------------------------------------------------------------------------- drift


def test_drift_reference_detects_shift_without_normal_false_positive(
    ensemble_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reference normal-only : trafic normal sain, trafic attaque en derive."""
    monkeypatch.delenv("ML_DRIFT_MIN_SAMPLES", raising=False)
    monkeypatch.delenv("ML_DRIFT_PSI_THRESHOLD", raising=False)
    monkeypatch.delenv("ML_DRIFT_KS_P_VALUE_THRESHOLD", raising=False)

    feature_names = list(ml_ensemble_module.ENSEMBLE_FEATURES)
    reference_path = Path(os.environ["ML_DRIFT_REFERENCE_FILE"])

    # Distribution d'entrainement : trafic normal uniquement (comme en production).
    rng = np.random.default_rng(42)
    normal_train = np.column_stack(
        [
            rng.normal(50, 10, 400),
            rng.integers(1, 10, 400),
            rng.integers(0, 5, 400),
            rng.integers(0, 5, 400),
            rng.normal(150, 50, 400),
            rng.integers(1, 3, 400),
            rng.normal(60, 20, 400),
            rng.integers(1, 4, 400),
            rng.normal(120, 40, 400),
            rng.normal(1.0, 0.3, 400),
            rng.integers(1, 3, 400),
            rng.integers(0, 2, 400),
            rng.integers(1, 5, 400),
            rng.exponential(0.5, 400),
            rng.integers(0, 24, 400),
        ]
    )
    assert FeatureDriftMonitor.save_reference(
        feature_names, normal_train, output_file=str(reference_path)
    )

    # JSON strict : aucun token Infinity/-Infinity.
    def _reject_constants(token: str) -> None:
        raise ValueError(f"JSON non strict : {token}")

    json.loads(reference_path.read_text(encoding="utf-8"), parse_constant=_reject_constants)

    monitor = FeatureDriftMonitor(feature_names)
    assert monitor.reference is not None

    # Trafic normal similaire a l'entrainement : pas de drift.
    rng = np.random.default_rng(7)
    for _ in range(150):
        monitor.observe(
            [
                rng.normal(50, 10),
                rng.integers(1, 10),
                rng.integers(0, 5),
                rng.integers(0, 5),
                rng.normal(150, 50),
                rng.integers(1, 3),
                rng.normal(60, 20),
                rng.integers(1, 4),
                rng.normal(120, 40),
                rng.normal(1.0, 0.3),
                rng.integers(1, 3),
                rng.integers(0, 2),
                rng.integers(1, 5),
                rng.exponential(0.5),
                rng.integers(0, 24),
            ]
        )
    normal_result = monitor.check_now()
    assert normal_result is not None
    assert normal_result["drift_detected"] is False

    # Trafic d'attaque : derive massive detectee.
    monitor._window.clear()
    for _ in range(150):
        monitor.observe(
            [
                rng.normal(500, 50),
                rng.integers(20, 60),
                rng.integers(80, 150),
                rng.integers(50, 100),
                rng.normal(600, 100),
                rng.integers(5, 20),
                rng.normal(5, 2),
                rng.integers(5, 10),
                rng.normal(500, 100),
                rng.normal(0.1, 0.1),
                rng.integers(10, 50),
                rng.integers(5, 20),
                rng.integers(30, 60),
                rng.exponential(0.01),
                3,
            ]
        )
    attack_result = monitor.check_now()
    assert attack_result is not None
    assert attack_result["drift_detected"] is True
    assert attack_result["features_above_threshold"]
