"""Tests adverses C2 : détection d'altération du fichier .pkl via HMAC-SHA-256.

Vérifie que le chargement d'un modèle ML dont l'empreinte ne correspond pas
lève ValueError("Intégrité du modèle ML compromise") et refuse le chargement.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import joblib
import pytest
from sklearn.ensemble import RandomForestClassifier

from agent.ml_model import MLModel


def _train_and_save_model(tmp_path: Path) -> tuple[Path, Path]:
    """Entraîne un petit modèle RandomForest et le sauvegarde dans tmp_path.

    Retourne (chemin_pkl, chemin_sha256).
    """
    model_file = tmp_path / "ml_model.pkl"
    hmac_file = tmp_path / "ml_model.sha256"

    model = RandomForestClassifier(n_estimators=5, random_state=42)
    import numpy as np

    X = np.random.RandomState(42).rand(100, 11)
    y = (X[:, 0] > 0.5).astype(int)
    model.fit(X, y)

    joblib.dump(model, model_file)

    # Générer l'empreinte HMAC avec la clé par défaut (utilisée par _hmac_key).
    from agent.ml_model import MLModel as _MM

    tmp_model = MLModel.__new__(MLModel)
    tmp_model.MODEL_FILE = str(model_file)
    digest = tmp_model._compute_file_hmac(str(model_file))
    hmac_file.write_text(digest + "\n", encoding="utf-8")

    return model_file, hmac_file


def test_tampered_pkl_raises_integrity_error(tmp_path: Path) -> None:
    """C2 : un .pkl altéré doit être refusé au chargement."""
    model_file, hmac_file = _train_and_save_model(tmp_path)

    # 1. Chargement légitime doit réussir.
    os.environ.pop("ML_MODEL_HMAC", None)
    os.environ["APP_ENV"] = "development"
    model = MLModel.__new__(MLModel)
    model.MODEL_FILE = str(model_file)
    model.MODEL_HMAC_FILE = str(hmac_file)
    model.BEACON_MODEL_FILE = str(tmp_path / "ml_beaconing.pkl")
    model.BEACON_MODEL_HMAC_FILE = str(tmp_path / "ml_beaconing.sha256")
    model.model_type = "RandomForest"
    model.features = MLModel.DEFAULT_FEATURES
    model.target = "label"
    model.last_accuracy = 0.0
    model.is_trained = False
    model._load_model()
    assert model.is_trained is True
    assert model.model is not None

    # 2. Altérer un octet du .pkl.
    raw = model_file.read_bytes()
    corrupted = bytearray(raw)
    corrupted[10] ^= 0xFF  # Flip un octet
    model_file.write_bytes(bytes(corrupted))

    # 3. Le chargement doit maintenant lever ValueError.
    model2 = MLModel.__new__(MLModel)
    model2.MODEL_FILE = str(model_file)
    model2.MODEL_HMAC_FILE = str(hmac_file)
    model2.BEACON_MODEL_FILE = str(tmp_path / "ml_beaconing.pkl")
    model2.BEACON_MODEL_HMAC_FILE = str(tmp_path / "ml_beaconing.sha256")
    model2.model_type = "RandomForest"
    model2.features = MLModel.DEFAULT_FEATURES
    model2.target = "label"
    model2.last_accuracy = 0.0
    model2.is_trained = False

    with pytest.raises(ValueError, match="Integrite du modele ML compromise"):
        model2._load_model()

    # L'exception propage avant l'assignation self.model = None ; l'essentiel
    # est que le chargement soit refusé.


def test_hmac_env_var_mismatch_raises(tmp_path: Path) -> None:
    """C2 : une empreinte HMAC via variable d'env qui ne correspond pas doit être refusée."""
    model_file, _hmac_file = _train_and_save_model(tmp_path)

    # Définir une empreinte fausse via variable d'environnement.
    os.environ["ML_MODEL_HMAC"] = "0000000000000000000000000000000000000000000000000000000000000000"
    os.environ["APP_ENV"] = "development"

    model = MLModel.__new__(MLModel)
    model.MODEL_FILE = str(model_file)
    model.MODEL_HMAC_FILE = str(tmp_path / "ml_model.sha256")
    model.BEACON_MODEL_FILE = str(tmp_path / "ml_beaconing.pkl")
    model.BEACON_MODEL_HMAC_FILE = str(tmp_path / "ml_beaconing.sha256")
    model.model_type = "RandomForest"
    model.features = MLModel.DEFAULT_FEATURES
    model.target = "label"
    model.last_accuracy = 0.0
    model.is_trained = False

    with pytest.raises(ValueError, match="Integrite du modele ML compromise"):
        model._load_model()

    del os.environ["ML_MODEL_HMAC"]
