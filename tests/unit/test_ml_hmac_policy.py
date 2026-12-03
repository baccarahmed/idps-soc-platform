"""Tests F-13 : signature HMAC obligatoire et fin de la clé faible figée.

Vérifie que :
  * aucun artefact signé avec l'ancienne clé publique n'est accepté en production ;
  * ML_MODEL_HMAC_KEY est obligatoire (et assez longue) en production ;
  * un modèle présent sans fichier .sha256 est refusé au chargement.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent.ml_model import (
    _LEGACY_VERIFICATION_KEY,
    MLModel,
    compute_file_hmac,
    verify_file_hmac,
)


def _model(tmp_path: Path) -> MLModel:
    model = MLModel.__new__(MLModel)
    model.MODEL_FILE = str(tmp_path / "ml_model.pkl")
    model.MODEL_HMAC_FILE = str(tmp_path / "ml_model.sha256")
    model.ONNX_MODEL_FILE = str(tmp_path / "absent.onnx")
    model.BEACON_MODEL_FILE = str(tmp_path / "absent_beacon.pkl")
    model.BEACON_ONNX_MODEL_FILE = str(tmp_path / "absent_beacon.onnx")
    model.model_type = "RandomForest"
    model.features = MLModel.DEFAULT_FEATURES
    model.target = "label"
    model.last_accuracy = 0.0
    model.is_trained = False
    return model


def test_production_requires_configured_hmac_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("ML_MODEL_HMAC_KEY", raising=False)
    payload = tmp_path / "artefact.bin"
    payload.write_bytes(b"modele")

    with pytest.raises(ValueError, match="ML_MODEL_HMAC_KEY est obligatoire"):
        compute_file_hmac(str(payload))

    monkeypatch.setenv("ML_MODEL_HMAC_KEY", "trop-court")
    with pytest.raises(ValueError, match="32 caracteres"):
        compute_file_hmac(str(payload))


def test_legacy_key_is_verify_only_and_rejected_in_production(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import hashlib
    import hmac

    payload = tmp_path / "artefact.bin"
    payload.write_bytes(b"modele historique")
    legacy_digest = hmac.new(
        _LEGACY_VERIFICATION_KEY, payload.read_bytes(), hashlib.sha256
    ).hexdigest()

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("ML_MODEL_HMAC_KEY", raising=False)
    assert verify_file_hmac(str(payload), legacy_digest) is True

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ML_MODEL_HMAC_KEY", "x" * 32)
    assert verify_file_hmac(str(payload), legacy_digest) is False


def test_model_without_signature_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("ML_MODEL_HMAC_KEY", raising=False)
    model = _model(tmp_path)
    Path(model.MODEL_FILE).write_bytes(b"pkl non signe")

    with pytest.raises(ValueError, match="Integrite du modele ML compromise"):
        model._load_model()
