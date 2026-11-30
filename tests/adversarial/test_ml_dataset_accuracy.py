"""Tests adverses L3 : dataset ML simulé documenté + validation accuracy minimale.

Vérifie que :
1. .env.example documente l'obligation de configurer ML_DATASET_PATH vers un dataset réel.
2. _enforce_production_accuracy lève ValueError en production si accuracy < seuil.
3. En développement, l'accuracy faible est seulement loggée (pas de refus).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agent.ml_model import MLModel


@pytest.fixture(autouse=True)
def _env_cleanup():
    # F-13 : la signature HMAC exige une cle (>= 32 caracteres) en production.
    os.environ["ML_MODEL_HMAC_KEY"] = "test-hmac-key-ml-dataset-accuracy-32chars"
    yield
    for key in ("APP_ENV", "ML_RETRAIN_MIN_ACCURACY", "ML_MODEL_HMAC_KEY"):
        os.environ.pop(key, None)


def test_env_example_documents_ml_dataset_path() -> None:
    """L3 : .env.example doit documenter ML_DATASET_PATH."""
    env_example = (
        Path(__file__).resolve().parent.parent.parent / ".env.example"
    )
    content = env_example.read_text(encoding="utf-8")
    assert "ML_DATASET_PATH" in content
    assert "UNSW-NB15" in content or "CIC-IDS" in content


def test_env_example_warns_simulated_dataset() -> None:
    """L3 : .env.example doit documenter le dataset simulé comme fallback."""
    env_example = (
        Path(__file__).resolve().parent.parent.parent / ".env.example"
    )
    content = env_example.read_text(encoding="utf-8")
    assert "fallback" in content.lower() or "simulé" in content.lower() or "simulated" in content.lower()


def test_enforce_production_accuracy_blocks_low_accuracy(tmp_path) -> None:
    """L3 : en production, accuracy sous le seuil doit lever ValueError."""
    os.environ["APP_ENV"] = "production"
    os.environ["ML_RETRAIN_MIN_ACCURACY"] = "0.80"

    model_file = tmp_path / "ml_model.pkl"
    hmac_file = tmp_path / "ml_model.sha256"

    import joblib
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier

    model = RandomForestClassifier(n_estimators=5, random_state=42)
    X = np.random.RandomState(42).rand(100, 11)
    y = (X[:, 0] > 0.5).astype(int)
    model.fit(X, y)
    joblib.dump(model, model_file)

    ml = MLModel.__new__(MLModel)
    ml.MODEL_FILE = str(model_file)
    digest = ml._compute_file_hmac(str(model_file))
    hmac_file.write_text(digest + "\n", encoding="utf-8")

    ml2 = MLModel.__new__(MLModel)
    ml2.MODEL_FILE = str(model_file)
    ml2.MODEL_HMAC_FILE = str(hmac_file)
    ml2.BEACON_MODEL_FILE = str(tmp_path / "ml_beaconing.pkl")
    ml2.BEACON_MODEL_HMAC_FILE = str(tmp_path / "ml_beaconing.sha256")
    ml2.model_type = "RandomForest"
    ml2.features = list(MLModel.DEFAULT_FEATURES)
    ml2.target = "label"
    ml2.last_accuracy = 0.0
    ml2.is_trained = False
    ml2._load_model()
    assert ml2.is_trained is True

    # Appeler _enforce_production_accuracy avec une accuracy faible.
    with pytest.raises(ValueError, match="sous le seuil minimal"):
        ml2._enforce_production_accuracy(0.50)


def test_enforce_production_accuracy_allows_high_accuracy(tmp_path) -> None:
    """L3 : en production, accuracy au-dessus du seuil est acceptée."""
    os.environ["APP_ENV"] = "production"
    os.environ["ML_RETRAIN_MIN_ACCURACY"] = "0.80"

    model_file = tmp_path / "ml_model.pkl"
    hmac_file = tmp_path / "ml_model.sha256"

    import joblib
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier

    model = RandomForestClassifier(n_estimators=5, random_state=42)
    X = np.random.RandomState(42).rand(100, 11)
    y = (X[:, 0] > 0.5).astype(int)
    model.fit(X, y)
    joblib.dump(model, model_file)

    ml = MLModel.__new__(MLModel)
    ml.MODEL_FILE = str(model_file)
    digest = ml._compute_file_hmac(str(model_file))
    hmac_file.write_text(digest + "\n", encoding="utf-8")

    ml2 = MLModel.__new__(MLModel)
    ml2.MODEL_FILE = str(model_file)
    ml2.MODEL_HMAC_FILE = str(hmac_file)
    ml2.BEACON_MODEL_FILE = str(tmp_path / "ml_beaconing.pkl")
    ml2.BEACON_MODEL_HMAC_FILE = str(tmp_path / "ml_beaconing.sha256")
    ml2.model_type = "RandomForest"
    ml2.features = list(MLModel.DEFAULT_FEATURES)
    ml2.target = "label"
    ml2.last_accuracy = 0.0
    ml2.is_trained = False
    ml2._load_model()
    assert ml2.is_trained is True

    # Accuracy élevée ne doit pas lever d'erreur.
    ml2._enforce_production_accuracy(0.90)


def test_enforce_production_accuracy_development_warns_only(tmp_path, caplog) -> None:
    """L3 : en développement, accuracy faible est loggée mais pas bloquante."""
    os.environ["APP_ENV"] = "development"
    os.environ["ML_RETRAIN_MIN_ACCURACY"] = "0.80"

    model_file = tmp_path / "ml_model.pkl"
    hmac_file = tmp_path / "ml_model.sha256"

    import joblib
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier

    model = RandomForestClassifier(n_estimators=5, random_state=42)
    X = np.random.RandomState(42).rand(100, 11)
    y = (X[:, 0] > 0.5).astype(int)
    model.fit(X, y)
    joblib.dump(model, model_file)

    ml = MLModel.__new__(MLModel)
    ml.MODEL_FILE = str(model_file)
    digest = ml._compute_file_hmac(str(model_file))
    hmac_file.write_text(digest + "\n", encoding="utf-8")

    ml2 = MLModel.__new__(MLModel)
    ml2.MODEL_FILE = str(model_file)
    ml2.MODEL_HMAC_FILE = str(hmac_file)
    ml2.BEACON_MODEL_FILE = str(tmp_path / "ml_beaconing.pkl")
    ml2.BEACON_MODEL_HMAC_FILE = str(tmp_path / "ml_beaconing.sha256")
    ml2.model_type = "RandomForest"
    ml2.features = list(MLModel.DEFAULT_FEATURES)
    ml2.target = "label"
    ml2.last_accuracy = 0.0
    ml2.is_trained = False
    ml2._load_model()
    assert ml2.is_trained is True

    # En développement, pas d'erreur même avec accuracy faible.
    ml2._enforce_production_accuracy(0.30)
