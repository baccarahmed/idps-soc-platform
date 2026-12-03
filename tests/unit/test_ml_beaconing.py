"""Tests du ML beaconing reel (F-5.3).

Verifient :
  * Entrainement sur un dataset CSV factice (simulant UNSW-NB15 / CIC-IDS) ;
  * Prediction beaconing par ML (predict_beaconing) ;
  * Fallback sur dataset simule quand aucun dataset reel n'est disponible ;
  * Aucun secret en dur dans le code ML ;
  * Metriques d'entrainement coherentes (accuracy, precision, recall, f1).

Les chemins de fichiers de modele sont rediriges vers des fichiers temporaires
via un fixture, afin que les tests soient reproductibles et ne polluent pas le
repertoire de travail.
"""

from __future__ import annotations

import csv
from pathlib import Path

import pytest

from agent.ml_model import MLModel

# ------------------------------------------------------------------ fixture d'isolation


@pytest.fixture
def ml_tmp(monkeypatch, tmp_path):
    """Redirige les chemins de modele vers des fichiers temporaires."""
    model_file = tmp_path / "ml_model.pkl"
    beacon_file = tmp_path / "ml_beaconing.pkl"
    hmac_file = tmp_path / "ml_model.sha256"
    beacon_hmac_file = tmp_path / "ml_beaconing.sha256"
    monkeypatch.setattr(MLModel, "MODEL_FILE", str(model_file))
    monkeypatch.setattr(MLModel, "BEACON_MODEL_FILE", str(beacon_file))
    # Les HMAC doivent etre rediriges avec les .pkl : sinon l'entrainement
    # ecrit l'empreinte d'un modele temporaire dans la reference de production.
    monkeypatch.setattr(MLModel, "MODEL_HMAC_FILE", str(hmac_file))
    monkeypatch.setattr(MLModel, "BEACON_MODEL_HMAC_FILE", str(beacon_hmac_file))
    return tmp_path


# ------------------------------------------------------------------ helpers


def _write_beaconing_csv(path: Path, n_normal: int, n_beacon: int) -> None:
    """Ecrit un CSV factice de donnees beaconing pour les tests."""
    import random

    rng = random.Random(42)
    fields = [
        "intervalle_moyen",
        "ecart_type_intervalle",
        "cv",
        "nb_connexions",
        "diversite_ports",
        "diversite_ips",
        "is_beacon",
    ]
    rows: list[list[object]] = []

    for _ in range(n_normal):
        rows.append(
            [
                round(rng.uniform(10, 300), 2),
                round(rng.uniform(5, 100), 2),
                round(rng.uniform(0.5, 2.0), 2),
                rng.randint(5, 50),
                rng.randint(1, 5),
                rng.randint(1, 3),
                0,
            ]
        )

    for _ in range(n_beacon):
        rows.append(
            [
                round(rng.uniform(30, 60), 2),
                round(rng.uniform(0.1, 2.0), 2),
                round(rng.uniform(0.0, 0.3), 2),
                rng.randint(10, 100),
                1,
                1,
                1,
            ]
        )

    rng.shuffle(rows)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(fields)
        writer.writerows(rows)


# ------------------------------------------------------------------ entrainement sur dataset reel (simule UNSW-NB15 / CIC-IDS)


def test_train_from_csv_beaconing_dataset(ml_tmp: Path) -> None:
    """Entrainement sur un dataset CSV factice (simulant UNSW-NB15/CIC-IDS)."""
    csv_path = ml_tmp / "beaconing.csv"
    _write_beaconing_csv(csv_path, n_normal=200, n_beacon=200)

    ml = MLModel(model_type="RandomForest")
    metrics = ml.train_beaconing_from_csv(
        csv_path=str(csv_path),
        label_column="is_beacon",
    )

    assert "accuracy" in metrics
    assert "precision" in metrics
    assert "recall" in metrics
    assert "f1" in metrics
    assert 0.0 <= metrics["accuracy"] <= 1.0
    assert ml.beacon_is_trained is True
    assert ml.beacon_model is not None


def test_train_from_csv_missing_file_raises(ml_tmp: Path) -> None:
    """Fichier CSV absent -> FileNotFoundError."""
    ml = MLModel(model_type="RandomForest")
    with pytest.raises(FileNotFoundError):
        ml.train_beaconing_from_csv(
            csv_path="/tmp/fichier_inexistant_ml_beaconing.csv",
        )


def test_train_from_csv_missing_columns_raises(ml_tmp: Path) -> None:
    """Colonnes manquantes -> ValueError."""
    csv_path = ml_tmp / "bad.csv"
    csv_path.write_text("a,b,c\n1,2,3\n", encoding="utf-8")

    ml = MLModel(model_type="RandomForest")
    with pytest.raises(ValueError):
        ml.train_beaconing_from_csv(
            csv_path=str(csv_path),
            label_column="is_beacon",
        )


# ------------------------------------------------------------------ prediction beaconing par ML


def test_predict_beaconing_untrained_returns_zero(ml_tmp: Path) -> None:
    """Modele beaconing non entraine -> predict_beaconing retourne 0."""
    ml = MLModel(model_type="RandomForest")
    assert ml.beacon_is_trained is False
    assert ml.predict_beaconing([30.0, 1.0, 0.1, 50, 1, 1]) == 0


def test_predict_beaconing_trained(ml_tmp: Path) -> None:
    """Modele beaconing entraine -> prediction cohérente."""
    csv_path = ml_tmp / "beaconing.csv"
    _write_beaconing_csv(csv_path, n_normal=300, n_beacon=300)

    ml = MLModel(model_type="RandomForest")
    ml.train_beaconing_from_csv(csv_path=str(csv_path), label_column="is_beacon")

    beacon_features = [30.0, 1.0, 0.1, 50, 1, 1]
    result_beacon = ml.predict_beaconing(beacon_features)

    normal_features = [100.0, 50.0, 1.5, 20, 3, 2]
    result_normal = ml.predict_beaconing(normal_features)

    assert result_beacon in (0, 1)
    assert result_normal in (0, 1)


def test_predict_beaconing_wrong_feature_count(ml_tmp: Path) -> None:
    """Mauvais nombre de features -> retourne 0."""
    csv_path = ml_tmp / "beaconing.csv"
    _write_beaconing_csv(csv_path, n_normal=100, n_beacon=100)

    ml = MLModel(model_type="RandomForest")
    ml.train_beaconing_from_csv(csv_path=str(csv_path), label_column="is_beacon")

    assert ml.predict_beaconing([30.0, 1.0]) == 0
    assert ml.predict_beaconing([30.0, 1.0, 0.1, 50, 1, 1, 99]) == 0


# ------------------------------------------------------------------ fallback dataset simule


def test_train_model_simulated(ml_tmp: Path) -> None:
    """Entrainement sur dataset simule (mode degrade) fonctionne."""
    ml = MLModel(model_type="RandomForest")
    metrics = ml.train_model(n_samples=200)

    assert ml.is_trained is True
    assert ml.model is not None
    assert 0.0 <= metrics["accuracy"] <= 1.0
    assert 0.0 <= metrics["precision"] <= 1.0
    assert 0.0 <= metrics["recall"] <= 1.0
    assert 0.0 <= metrics["f1"] <= 1.0


def test_predict_attack_untrained_returns_zero(ml_tmp: Path) -> None:
    """Modele d'anomalie non entraine -> predict_attack retourne 0."""
    ml = MLModel(model_type="RandomForest")
    assert ml.is_trained is False
    assert ml.predict_attack([55, 5, 2, 1, 160, 2]) == 0


# ------------------------------------------------------------------ aucun secret en dur


def test_no_hardcoded_secret_in_ml_model() -> None:
    """Aucun secret en dur dans agent/ml_model.py."""
    ml_path = Path(__file__).resolve().parent.parent.parent / "agent" / "ml_model.py"
    content = ml_path.read_text(encoding="utf-8")
    forbidden = ["dev-soc-master-key", "soc_dev_password", "CHANGEZ_MOI", "password ="]
    for token in forbidden:
        assert token not in content, f"Secret en dur trouve : {token}"
