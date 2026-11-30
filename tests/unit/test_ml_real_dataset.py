"""Tests d'entraînement ML sur dataset réel (UNSW-NB15 / CIC-IDS).

Vérifie que MLModel.train_from_csv fonctionne avec un CSV contenant
les 11 features DEFAULT_FEATURES et une colonne label.

Les fichiers de modèle (.pkl / .sha256) sont isolés dans tmp_path pour
éviter toute interférence avec le fichier ml_model.pkl du répertoire racine.
"""

from __future__ import annotations

import os
from pathlib import Path

import joblib
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

from agent.ml_model import MLModel


def _make_tmp_csv(tmp_path: Path, n_samples: int = 200) -> Path:
    """Génère un CSV temporaire avec les 11 features + label."""
    import numpy as np

    np.random.seed(42)
    n_normal = int(n_samples * 0.8)
    n_attack = n_samples - n_normal

    data = {
        "packet_rate": np.concatenate(
            [np.random.normal(50, 10, n_normal), np.random.normal(200, 30, n_attack)]
        ),
        "unique_ports": np.concatenate(
            [np.random.randint(1, 10, n_normal), np.random.randint(20, 50, n_attack)]
        ),
        "syn_count": np.concatenate(
            [np.random.randint(0, 5, n_normal), np.random.randint(50, 100, n_attack)]
        ),
        "udp_count": np.concatenate(
            [np.random.randint(0, 5, n_normal), np.random.randint(50, 100, n_attack)]
        ),
        "packet_size_avg": np.concatenate(
            [np.random.normal(150, 50, n_normal), np.random.normal(100, 30, n_attack)]
        ),
        "unique_dst_ips": np.concatenate(
            [np.random.randint(1, 3, n_normal), np.random.randint(5, 20, n_attack)]
        ),
        "connection_duration": np.concatenate(
            [np.random.normal(60, 20, n_normal), np.random.normal(5, 3, n_attack)]
        ),
        "tcp_flags_variety": np.concatenate(
            [np.random.randint(1, 4, n_normal), np.random.randint(5, 10, n_attack)]
        ),
        "payload_size_avg": np.concatenate(
            [np.random.normal(120, 40, n_normal), np.random.normal(40, 15, n_attack)]
        ),
        "bytes_in_out_ratio": np.concatenate(
            [np.random.normal(1.0, 0.3, n_normal), np.random.normal(0.1, 0.1, n_attack)]
        ),
        "unique_dst_ports_per_conn": np.concatenate(
            [np.random.randint(1, 3, n_normal), np.random.randint(10, 50, n_attack)]
        ),
        "label": [0] * n_normal + [1] * n_attack,
    }
    df = pd.DataFrame(data)
    path = tmp_path / "test_dataset.csv"
    df.to_csv(path, index=False)
    return path


def _make_ml_model_isolated(tmp_path: Path) -> MLModel:
    """Crée une MLModel isolée sur tmp_path (évite le .pkl du répertoire racine)."""
    model_file = tmp_path / "ml_model.pkl"
    hmac_file = tmp_path / "ml_model.sha256"
    beacon_file = tmp_path / "ml_beaconing.pkl"
    beacon_hmac_file = tmp_path / "ml_beaconing.sha256"

    ml = MLModel.__new__(MLModel)
    ml.model_type = "RandomForest"
    ml.features = list(MLModel.DEFAULT_FEATURES)
    ml.target = "label"
    ml.is_trained = False
    ml.last_accuracy = 0.0
    ml.model = None
    ml.MODEL_FILE = str(model_file)
    ml.MODEL_HMAC_FILE = str(hmac_file)
    ml.BEACON_MODEL_FILE = str(beacon_file)
    ml.BEACON_MODEL_HMAC_FILE = str(beacon_hmac_file)
    ml.beacon_model = None
    ml.beacon_is_trained = False
    # Ne pas appeler _load_model / _load_beacon_model (isolation).
    return ml


def test_train_from_csv_real_dataset(tmp_path: Path):
    """Entraînement sur un CSV réel avec les 11 features : accuracy >= 0.80."""
    csv_path = _make_tmp_csv(tmp_path)
    ml = _make_ml_model_isolated(tmp_path)
    result = ml.train_from_csv(csv_path=str(csv_path))

    assert ml.is_trained is True
    assert result["accuracy"] >= 0.80
    assert 0.0 <= result["precision"] <= 1.0
    assert 0.0 <= result["recall"] <= 1.0
    assert 0.0 <= result["f1"] <= 1.0
    assert os.path.exists(str(tmp_path / "ml_model.pkl"))
    assert os.path.exists(str(tmp_path / "ml_model.sha256"))


def test_train_from_csv_missing_file_raises(tmp_path: Path):
    """Un fichier CSV inexistant lève FileNotFoundError."""
    ml = _make_ml_model_isolated(tmp_path)
    with pytest.raises(FileNotFoundError):
        ml.train_from_csv(csv_path="/chemin/inexistant/dataset.csv")


def test_train_from_csv_missing_columns_raises(tmp_path: Path):
    """Des colonnes manquantes lèvent ValueError avec la liste des colonnes disponibles."""
    path = tmp_path / "bad.csv"
    pd.DataFrame({"a": [1, 2], "b": [3, 4]}).to_csv(path, index=False)
    ml = _make_ml_model_isolated(tmp_path)
    with pytest.raises(ValueError) as exc:
        ml.train_from_csv(csv_path=str(path))
    assert "Colonnes manquantes" in str(exc.value)


def test_train_from_csv_predict_after_training(tmp_path: Path):
    """Après entraînement sur CSV, predict_attack retourne des prédictions cohérentes."""
    csv_path = _make_tmp_csv(tmp_path)
    ml = _make_ml_model_isolated(tmp_path)
    ml.train_from_csv(csv_path=str(csv_path))

    # Un vecteur "normal" (valeurs basses) devrait prédire 0 (Normal)
    normal_features = [50, 5, 2, 1, 150, 2, 60, 2, 120, 1.0, 2]
    pred_normal = ml.predict_attack(normal_features)
    assert pred_normal == 0

    # Un vecteur "attaque" (valeurs élevées) devrait prédire 1 (Attaque)
    attack_features = [250, 40, 80, 80, 100, 15, 5, 8, 40, 0.1, 40]
    pred_attack = ml.predict_attack(attack_features)
    assert pred_attack == 1
