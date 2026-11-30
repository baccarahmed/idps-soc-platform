"""Tests adverses H4 : blocage du ré-entraînement ML en production sans approbation.

Vérifie que :
1. En production (APP_ENV=production) sans ML_RETRAINING_APPROVED=1,
   retrain_on_new_data() retourne {"status": "skipped", "reason": "retraining_not_approved"}.
2. Avec ML_RETRAINING_APPROVED=1 en production, le ré-entraînement peut proceedre.
3. En développement, le ré-entraînement fonctionne normalement.
"""

from __future__ import annotations

import os

import pytest

from agent.ml_model import MLModel


@pytest.fixture(autouse=True)
def _env_cleanup():
    """Nettoie les variables d'environnement entre les tests."""
    # F-13 : cle HMAC de test pour les cas en APP_ENV=production.
    os.environ["ML_MODEL_HMAC_KEY"] = "test-hmac-key-retraining-production-32chars"
    yield
    for key in (
        "APP_ENV",
        "ML_RETRAINING_APPROVED",
        "ML_RETRAIN_MIN_ACCURACY",
        "ML_MODEL_HMAC_KEY",
    ):
        os.environ.pop(key, None)


def _create_signed_model(tmp_path, model_type="RandomForest"):
    """Crée un modèle entraîné, le sauvegarde et génère son empreinte HMAC.

    Retourne (chemin_pkl, chemin_sha256).
    """
    import joblib
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.svm import SVC

    model_file = tmp_path / "ml_model.pkl"
    hmac_file = tmp_path / "ml_model.sha256"

    if model_type == "RandomForest":
        model = RandomForestClassifier(n_estimators=5, random_state=42)
    else:
        model = SVC(kernel="linear", random_state=42, probability=True)

    X = np.random.RandomState(42).rand(100, 11)
    y = (X[:, 0] > 0.5).astype(int)
    model.fit(X, y)
    joblib.dump(model, model_file)

    ml = MLModel.__new__(MLModel)
    ml.MODEL_FILE = str(model_file)
    digest = ml._compute_file_hmac(str(model_file))
    hmac_file.write_text(digest + "\n", encoding="utf-8")

    return model_file, hmac_file


def _load_model_instance(tmp_path, model_file, hmac_file):
    """Instancie un MLModel pointant vers les fichiers de tmp_path."""
    ml = MLModel.__new__(MLModel)
    ml.MODEL_FILE = str(model_file)
    ml.MODEL_HMAC_FILE = str(hmac_file)
    ml.BEACON_MODEL_FILE = str(tmp_path / "ml_beaconing.pkl")
    ml.BEACON_MODEL_HMAC_FILE = str(tmp_path / "ml_beaconing.sha256")
    ml.model_type = "RandomForest"
    ml.features = list(MLModel.DEFAULT_FEATURES)
    ml.target = "label"
    ml.last_accuracy = 0.0
    ml.is_trained = False
    ml._load_model()
    return ml


def test_retraining_blocked_in_production_without_approval(tmp_path) -> None:
    """H4 : en production sans approbation, le ré-entraînement est refusé."""
    os.environ["APP_ENV"] = "production"
    os.environ["ML_RETRAINING_APPROVED"] = "0"

    model_file, hmac_file = _create_signed_model(tmp_path)
    ml = _load_model_instance(tmp_path, model_file, hmac_file)
    assert ml.is_trained is True

    # Appeler retrain_on_new_data : doit être bloqué.
    result = ml.retrain_on_new_data()
    assert result["status"] == "skipped"
    assert result["reason"] == "retraining_not_approved"
    assert result["n_samples"] == 0


def test_retraining_allowed_in_production_with_approval(tmp_path) -> None:
    """H4 : en production avec ML_RETRAINING_APPROVED=1, le ré-entraînement peut proceedre."""
    os.environ["APP_ENV"] = "production"
    os.environ["ML_RETRAINING_APPROVED"] = "1"

    model_file, hmac_file = _create_signed_model(tmp_path)
    ml = _load_model_instance(tmp_path, model_file, hmac_file)
    assert ml.is_trained is True

    # Avec approbation, retrain_on_new_data ne doit pas retourner "retraining_not_approved".
    result = ml.retrain_on_new_data()
    assert result["reason"] != "retraining_not_approved"


def test_retraining_allowed_in_development_without_approval(tmp_path) -> None:
    """H4 : en développement, le ré-entraînement fonctionne sans approbation."""
    os.environ["APP_ENV"] = "development"
    os.environ.pop("ML_RETRAINING_APPROVED", None)

    model_file, hmac_file = _create_signed_model(tmp_path)
    ml = _load_model_instance(tmp_path, model_file, hmac_file)
    assert ml.is_trained is True

    # En développement sans approbation, pas de blocage "retraining_not_approved".
    result = ml.retrain_on_new_data()
    assert result["reason"] != "retraining_not_approved"
