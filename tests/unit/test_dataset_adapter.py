"""Tests de l'adaptation automatique des datasets réels vers les features ML.

Vérifie qu'un CSV UNSW-NB15 brut (45 colonnes) peut être entraîné directement
sans étape de préparation manuelle, et qu'un CSV déjà au format natif reste
inchangé.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from agent.dataset_adapter import (
    ENSEMBLE_FEATURES_FROM_UNSW,
    NEUTRAL_HOUR,
    load_dataset,
)
from agent.ml_ensemble import ENSEMBLE_FEATURES


def _unsw_csv(tmp_path: Path, n_rows: int = 60) -> Path:
    """Génère un mini dataset au format UNSW-NB15 (colonnes du dataset réel)."""
    rng = np.random.default_rng(42)
    normal = n_rows // 2
    attack = n_rows - normal
    df = pd.DataFrame(
        {
            "id": range(n_rows),
            "dur": np.concatenate([rng.normal(1.0, 0.2, normal), rng.normal(0.1, 0.02, attack)]),
            "proto": ["tcp"] * normal + ["udp"] * attack,
            "service": ["-"] * n_rows,
            "state": ["FIN"] * n_rows,
            "spkts": np.concatenate([rng.integers(1, 5, normal), rng.integers(50, 100, attack)]),
            "dpkts": np.full(n_rows, 2),
            "sbytes": np.concatenate([rng.normal(500, 50, normal), rng.normal(9000, 500, attack)]),
            "dbytes": np.full(n_rows, 300),
            "rate": np.concatenate([rng.normal(10, 2, normal), rng.normal(300, 20, attack)]),
            "synack": np.zeros(n_rows),
            "ackdat": np.zeros(n_rows),
            "smean": np.full(n_rows, 100),
            "sinpkt": np.full(n_rows, 0.1),
            "ct_dst_ltm": np.full(n_rows, 2),
            "ct_src_dport_ltm": np.full(n_rows, 3),
            "ct_dst_sport_ltm": np.full(n_rows, 4),
            "attack_cat": ["Normal"] * normal + ["Fuzzers"] * attack,
            "label": [0] * normal + [1] * attack,
        }
    )
    path = tmp_path / "unsw_nb15.csv"
    df.to_csv(path, index=False)
    return path


def test_unsw_csv_is_converted_to_all_ensemble_features(tmp_path: Path) -> None:
    prepared = load_dataset(_unsw_csv(tmp_path), ENSEMBLE_FEATURES)

    assert prepared.source_format == "unsw-nb15"
    assert prepared.features == ENSEMBLE_FEATURES
    assert list(prepared.X.columns) == ENSEMBLE_FEATURES
    assert prepared.n_rows == 60
    assert prepared.n_normal == 30
    assert prepared.n_attack == 30
    # Features directes.
    assert float(prepared.X["hour_of_day"].iloc[0]) == NEUTRAL_HOUR
    assert set(prepared.X["udp_count"].unique()).issubset({0.0, 1.0})
    assert float(prepared.X["packet_rate"].min()) > 0.0
    assert not prepared.X.isna().any().any()
    assert set(prepared.y.unique()) == {0, 1}


def test_unsw_label_text_is_encoded_as_binary(tmp_path: Path) -> None:
    """Sans colonne `label`, `attack_cat` sert de cible binaire."""
    path = _unsw_csv(tmp_path)
    df = pd.read_csv(path).drop(columns=["label"])
    df.to_csv(path, index=False)

    prepared = load_dataset(path, ENSEMBLE_FEATURES)
    assert prepared.label_column == "attack_cat"
    assert prepared.n_normal == 30
    assert prepared.n_attack == 30


def test_native_dataset_is_kept_as_is(tmp_path: Path) -> None:
    df = pd.DataFrame({feature: np.arange(30, dtype=float) for feature in ENSEMBLE_FEATURES})
    df["label"] = [0] * 15 + [1] * 15
    path = tmp_path / "native.csv"
    df.to_csv(path, index=False)

    prepared = load_dataset(path, ENSEMBLE_FEATURES)
    assert prepared.source_format == "native"
    assert prepared.X.shape == (30, len(ENSEMBLE_FEATURES))


def test_max_rows_keeps_both_classes(tmp_path: Path) -> None:
    prepared = load_dataset(_unsw_csv(tmp_path), ENSEMBLE_FEATURES, max_rows=10)
    assert prepared.n_rows == 10
    assert prepared.n_normal == 5
    assert prepared.n_attack == 5


def test_unknown_dataset_raises_clear_error(tmp_path: Path) -> None:
    path = tmp_path / "inconnu.csv"
    pd.DataFrame({"col_a": [1, 2], "label": [0, 1]}).to_csv(path, index=False)

    with pytest.raises(ValueError, match="Colonnes manquantes"):
        load_dataset(path, ENSEMBLE_FEATURES)


def test_every_ensemble_feature_has_a_mapping() -> None:
    """Garde le mapping synchronisé avec la liste des features du modèle."""
    assert set(ENSEMBLE_FEATURES) == set(ENSEMBLE_FEATURES_FROM_UNSW)
