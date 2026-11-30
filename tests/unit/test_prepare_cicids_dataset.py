"""Tests unitaires pour scripts/prepare_cicids_dataset.py.

Vérifient :
  * Sélection exacte de 30 features + colonne label ;
  * Encodage binaire du label (BENIGN -> 0, autre -> 1) ;
  * Nettoyage des valeurs inf / NaN (aucune ne subsiste en sortie) ;
  * Lever d'erreur ValueError quand une colonne requise est manquante ;
  * Fichier d'entrée introuvable -> FileNotFoundError.
"""

from __future__ import annotations

import os
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

# Ajout du répertoire racine au path pour importer le script.
sys_path_insert = None


def _import_prepare():
    import importlib.util

    script_path = (
        Path(__file__).resolve().parent.parent.parent
        / "scripts"
        / "prepare_cicids_dataset.py"
    )
    spec = importlib.util.spec_from_file_location("prepare_cicids_dataset", script_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.prepare


@pytest.fixture()
def cicids_columns() -> list[str]:
    return [
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Total Length of Fwd Packets",
        "Total Length of Bwd Packets",
        "Fwd Packet Length Max",
        "Fwd Packet Length Min",
        "Fwd Packet Length Mean",
        "Fwd Packet Length Std",
        "Bwd Packet Length Max",
        "Bwd Packet Length Min",
        "Bwd Packet Length Mean",
        "Bwd Packet Length Std",
        "Flow Bytes/s",
        "Flow Packets/s",
        "Flow IAT Mean",
        "Flow IAT Std",
        "Flow IAT Max",
        "Flow IAT Min",
        "Fwd PSH Flags",
        "Bwd PSH Flags",
        "Fwd URG Flags",
        "Bwd URG Flags",
        "Fwd Header Length",
        "Bwd Header Length",
        "Packet Length Mean",
        "Packet Length Std",
        "Packet Length Max",
        "Packet Length Min",
        "Init_Win_bytes_forward",
        "Label",
    ]


def _write_fake_csv(tmp_path: Path, columns: list[str], n_rows: int = 100) -> Path:
    import numpy as np

    rng = np.random.default_rng(7)
    data = {c: rng.integers(0, 1000, size=n_rows) for c in columns[:-1]}
    data["Label"] = ["BENIGN"] * (n_rows - 20) + ["DoS"] * 20
    df = pd.DataFrame(data)
    path = tmp_path / "cicids_fake.csv"
    df.to_csv(path, index=False, encoding="utf-8")
    return path


def test_prepare_creates_30_features_plus_label(tmp_path, cicids_columns):
    """Le CSV de sortie contient exactement 30 features + label (0/1)."""
    prepare = _import_prepare()
    input_path = _write_fake_csv(tmp_path, cicids_columns, n_rows=100)
    output_path = tmp_path / "out" / "cicids_30f.csv"

    metrics = prepare(
        input_path=str(input_path),
        output_path=str(output_path),
        label_col="Label",
        binary=True,
    )

    assert metrics["n_features"] == 30
    assert metrics["n_rows"] == 100
    assert metrics["n_normal"] == 80
    assert metrics["n_attack"] == 20

    df_out = pd.read_csv(output_path)
    assert list(df_out.columns)[-1] == "Label"
    assert len(df_out.columns) == 31  # 30 features + label
    assert set(df_out["Label"].unique()) == {0, 1}
    assert not df_out.isna().any().any()
    assert not np.isinf(df_out.select_dtypes(include="number")).any().any()


def test_prepare_missing_column_raises(tmp_path, cicids_columns):
    """Une colonne manquante lève ValueError listant les colonnes manquantes."""
    prepare = _import_prepare()
    # Retirer une feature critique.
    bad_cols = [c for c in cicids_columns if c != "Flow Duration"]
    input_path = _write_fake_csv(tmp_path, bad_cols, n_rows=50)
    output_path = tmp_path / "out" / "bad.csv"

    with pytest.raises(ValueError, match="Colonnes manquantes"):
        prepare(
            input_path=str(input_path),
            output_path=str(output_path),
            label_col="Label",
            binary=True,
        )


def test_prepare_input_missing_raises(tmp_path):
    """Fichier d'entrée introuvable lève FileNotFoundError."""
    prepare = _import_prepare()
    output_path = tmp_path / "out" / "x.csv"
    with pytest.raises(FileNotFoundError):
        prepare(
            input_path=str(tmp_path / "inexistant.csv"),
            output_path=str(output_path),
        )


def test_prepare_inf_and_nan_are_cleaned(tmp_path, cicids_columns):
    """Les valeurs +inf / -inf / NaN sont remplacées, aucune ne subsiste."""
    import numpy as np

    prepare = _import_prepare()
    input_path = _write_fake_csv(tmp_path, cicids_columns, n_rows=50)
    df = pd.read_csv(input_path)
    # Injecter des valeurs aberrantes.
    df.loc[0, "Flow Duration"] = np.inf
    df.loc[1, "Total Fwd Packets"] = -np.inf
    df.loc[2, "Flow Bytes/s"] = np.nan
    df.to_csv(input_path, index=False, encoding="utf-8")

    output_path = tmp_path / "out" / "clean.csv"
    prepare(
        input_path=str(input_path),
        output_path=str(output_path),
        label_col="Label",
        binary=True,
    )

    df_out = pd.read_csv(output_path)
    numeric = df_out.select_dtypes(include="number")
    assert not np.isinf(numeric).any().any()
    assert not numeric.isna().any().any()


def test_prepare_shuffle_is_deterministic(tmp_path, cicids_columns):
    """Même random_state -> même ordre de lignes."""
    prepare = _import_prepare()
    input_path = _write_fake_csv(tmp_path, cicids_columns, n_rows=200)
    out1 = tmp_path / "out" / "a.csv"
    out2 = tmp_path / "out" / "b.csv"

    prepare(input_path=str(input_path), output_path=str(out1), random_state=42)
    prepare(input_path=str(input_path), output_path=str(out2), random_state=42)

    df1 = pd.read_csv(out1)
    df2 = pd.read_csv(out2)
    pd.testing.assert_frame_equal(df1, df2)
