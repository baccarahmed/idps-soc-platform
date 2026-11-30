"""Tests de la migration ONNX : parite de prediction et integrite HMAC.

Verifie que :
  * les modeles ONNX produisent les memes resultats que les modeles sklearn ;
  * le chargement se fait bien via onnxruntime (aucun joblib.load) ;
  * un fichier .onnx modifie est refuse.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

import agent.ml_ensemble as ml_ensemble_module
import agent.ml_model as ml_model_module


# --------------------------------------------------------------------------- fixtures


@pytest.fixture
def onnx_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Redirige tous les artefacts ONNX/pkl vers tmp_path."""
    monkeypatch.setenv("ML_MODEL_HMAC_KEY", "test-hmac-key-onnx")
    monkeypatch.setenv("ML_DRIFT_REFERENCE_FILE", str(tmp_path / "drift_reference.json"))
    for env_name in (
        "ML_MODEL_ONNX_HMAC",
        "ML_BEACONING_ONNX_HMAC",
        "ML_ENSEMBLE_HMAC",
        "ML_ENSEMBLE_RF_ONNX_HMAC",
        "ML_ENSEMBLE_ISO_ONNX_HMAC",
        "ML_ENSEMBLE_FEATURES_HMAC",
    ):
        monkeypatch.delenv(env_name, raising=False)

    ml_paths = {
        "MODEL_FILE": "ml_model.pkl",
        "MODEL_HMAC_FILE": "ml_model.sha256",
        "ONNX_MODEL_FILE": "ml_model.onnx",
        "ONNX_MODEL_HMAC_FILE": "ml_model.onnx.sha256",
        "BEACON_MODEL_FILE": "ml_beaconing.pkl",
        "BEACON_MODEL_HMAC_FILE": "ml_beaconing.sha256",
        "BEACON_ONNX_MODEL_FILE": "ml_beaconing.onnx",
        "BEACON_ONNX_HMAC_FILE": "ml_beaconing.onnx.sha256",
    }
    for attr, name in ml_paths.items():
        monkeypatch.setattr(ml_model_module.MLModel, attr, str(tmp_path / name))

    ensemble_paths = {
        "ENSEMBLE_MODEL_FILE": "ml_ensemble.pkl",
        "ENSEMBLE_MODEL_HMAC_FILE": "ml_ensemble.pkl.sha256",
        "ENSEMBLE_FEATURES_FILE": "ml_ensemble_features.json",
        "ENSEMBLE_FEATURES_HMAC_FILE": "ml_ensemble_features.json.sha256",
        "ENSEMBLE_RF_ONNX_FILE": "ml_ensemble_rf.onnx",
        "ENSEMBLE_ISO_ONNX_FILE": "ml_ensemble_iso.onnx",
    }
    for attr, name in ensemble_paths.items():
        monkeypatch.setattr(ml_ensemble_module, attr, str(tmp_path / name))
    return tmp_path


# --------------------------------------------------------------------------- MLModel


def test_mlmodel_onnx_parity_and_no_joblib_on_load(onnx_env: Path) -> None:
    """Apres rechargement, la prediction ONNX egale le modele sklearn."""
    model = ml_model_module.MLModel()
    model.train_model(n_samples=250)
    assert model.onnx_session is not None

    sample = [250, 3, 80, 5, 100, 1, 5, 1, 40, 0.1, 10]
    before = model.predict_attack_with_confidence(sample)

    reloaded = ml_model_module.MLModel()
    assert reloaded.is_trained is True
    assert reloaded.model is None, "Le .pkl ne doit pas etre charge si ONNX present"
    assert reloaded.onnx_session is not None

    after = reloaded.predict_attack_with_confidence(sample)
    assert after == before


def test_tampered_onnx_is_refused(onnx_env: Path) -> None:
    """Un .onnx modifie apres signature doit etre refuse au chargement."""
    model = ml_model_module.MLModel()
    model.train_model(n_samples=250)

    onnx_path = Path(ml_model_module.MLModel.ONNX_MODEL_FILE)
    raw = bytearray(onnx_path.read_bytes())
    raw[0] ^= 0xFF
    onnx_path.write_bytes(bytes(raw))

    with pytest.raises(ValueError, match="Integrite du modele ML compromise"):
        ml_model_module.MLModel()


# --------------------------------------------------------------------------- MLEnsemble


def test_ensemble_onnx_parity(onnx_env: Path) -> None:
    """Les scores ONNX de l'ensemble sont identiques au chemin sklearn."""
    ensemble = ml_ensemble_module.MLEnsemble()
    ensemble.train_model(n_samples=250)
    reloaded = ml_ensemble_module.MLEnsemble()

    assert reloaded.rf_onnx_session is not None
    assert reloaded.iso_onnx_session is not None

    rng = np.random.default_rng(3)
    for _ in range(20):
        features = [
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
        onnx_result = reloaded.predict_with_confidence(features)

        rf_session = reloaded.rf_onnx_session
        iso_session = reloaded.iso_onnx_session
        reloaded.rf_onnx_session = None
        reloaded.iso_onnx_session = None
        sklearn_result = reloaded.predict_with_confidence(features)
        reloaded.rf_onnx_session = rf_session
        reloaded.iso_onnx_session = iso_session

        assert onnx_result[0] == sklearn_result[0]
        assert abs(onnx_result[1] - sklearn_result[1]) < 1e-6


def test_tampered_ensemble_onnx_disables_model(onnx_env: Path) -> None:
    """Un ONNX d'ensemble altere desactive la detection fail-safe."""
    ensemble = ml_ensemble_module.MLEnsemble()
    ensemble.train_model(n_samples=250)

    rf_path = Path(ml_ensemble_module.ENSEMBLE_RF_ONNX_FILE)
    raw = bytearray(rf_path.read_bytes())
    raw[0] ^= 0xFF
    rf_path.write_bytes(bytes(raw))

    reloaded = ml_ensemble_module.MLEnsemble()
    assert reloaded.is_trained is False
    assert reloaded.rf_onnx_session is None
    assert reloaded.iso_onnx_session is None
