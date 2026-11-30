"""Tests du petit rapport d'efficacité renvoyé après un entraînement IA.

Le rapport est construit par ``build_ml_training_report`` puis exposé dans
``GET /ml/status`` sous la clé ``report``. Ces tests verrouillent le format
et les valeurs qualitatives affichées dans l'interface française.
"""

from __future__ import annotations

import pytest

from soc_platform.api.server import build_ml_training_report, ml_quality_rating


@pytest.fixture
def ensemble_result() -> dict:
    return {
        "accuracy": 0.8725,
        "precision": 0.8811,
        "recall": 0.8690,
        "f1": 0.8749,
        "n_samples": 2000,
        "dataset_format": "unsw-nb15",
        "n_normal": 1000,
        "n_attack": 1000,
    }


def test_rapport_contient_les_metriques_d_efficacite(ensemble_result: dict) -> None:
    report = build_ml_training_report(
        model_type="ensemble",
        result=ensemble_result,
        started_at=100.0,
        completed_at=229.4,
        requested_samples=3000,
    )

    assert report["model"] == "Ensemble (RF + Isolation Forest)"
    assert report["accuracy"] == 0.8725
    assert report["precision"] == 0.8811
    assert report["recall"] == 0.8690
    assert report["f1"] == 0.8749
    assert report["n_samples"] == 2000
    assert report["n_normal"] == 1000
    assert report["n_attack"] == 1000
    assert report["dataset_format"] == "unsw-nb15"
    assert report["duration_seconds"] == 129.4
    assert report["rating"] == "bonne"


def test_rapport_utilise_les_metadonnees_du_dataset_en_repli() -> None:
    """RandomForest ne renvoie pas le volume : le registre d'upload le fournit."""
    report = build_ml_training_report(
        model_type="randomforest",
        result={"accuracy": 0.91},
        started_at=None,
        completed_at=10.0,
        requested_samples=3000,
        fallback_meta={
            "n_rows": 2000,
            "n_normal": 1000,
            "n_attack": 1000,
            "format": "unsw-nb15",
        },
    )

    assert report["model"] == "RandomForest"
    assert report["n_samples"] == 2000
    assert report["n_normal"] == 1000
    assert report["n_attack"] == 1000
    assert report["dataset_format"] == "unsw-nb15"
    assert report["duration_seconds"] == 0.0
    assert report["rating"] == "excellente"
    assert report["precision"] is None


@pytest.mark.parametrize(
    ("accuracy", "expected"),
    [
        (0.95, "excellente"),
        (0.90, "excellente"),
        (0.87, "bonne"),
        (0.80, "bonne"),
        (0.75, "moyenne"),
        (0.60, "faible"),
        (None, "indéterminée"),
        ("invalide", "indéterminée"),
    ],
)
def test_appreciation_qualitative(accuracy: object, expected: str) -> None:
    assert ml_quality_rating(accuracy) == expected


def test_metriques_invalides_sont_normalisees_a_none() -> None:
    report = build_ml_training_report(
        model_type="ensemble",
        result={
            "accuracy": "invalide",
            "precision": float("nan"),
            "recall": None,
            "f1": float("inf"),
        },
        started_at=1.0,
        completed_at=0.0,
        requested_samples=3000,
    )

    assert report["accuracy"] is None
    assert report["precision"] is None
    assert report["recall"] is None
    assert report["f1"] is None
    assert report["rating"] == "indéterminée"
    assert report["duration_seconds"] == 0.0
    assert report["n_samples"] == 3000
