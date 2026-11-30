#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Préparation d'un dataset CIC-IDS (2017 / 2018) pour l'entraînement ML de l'agent IDPS.

Ce script lit un export brut CIC-IDS (CSV, ~78 colonnes), sélectionne 30 features
réseau pertinentes, encode le label en binaire (0 = normal, 1 = attaque), nettoie
les valeurs numériques et exporte un CSV prêt à être consommé par
``agent.ml_model.MLModel.train_from_csv()``.

Usage :
    python scripts/prepare_cicids_dataset.py \
        --input "CIC-IDS-2017/CSV/01-12/Working_Traffic_Flows.csv" \
        --output data/datasets/cicids-2017-30f.csv \
        --label-col Label \
        --binary-label

Dépendances : pandas, numpy (déjà dans requirements-agent.txt).
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd


# ---------------------------------------------------------------------------
# 30 features réseau retenues (compatibles avec un RandomForest / SVM).
# Ces colonnes existent dans les exports CIC-IDS-2017 / CIC-IDS-2018.
# ---------------------------------------------------------------------------
CICIDS_30_FEATURES: list[str] = [
    # Temporalité / débit de flux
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
    # Flags TCP (compteurs)
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    # Statistiques de paquets / intervalles
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Max",
    "Packet Length Min",
    # 30ème feature : taille de la fenêtre TCP initiale (sens forward)
    "Init_Win_bytes_forward",
]

# Valeurs de label CIC-IDS considérées comme "normales".
BENIGN_LABELS: set[str] = {"BENIGN", "Benign", "benign", "0", 0, "Normal", "normal"}

# Features de remplacement si la 30ème feature principale est absente.
_FALLBACK_FEATURE_30: list[str] = [
    "Fwd Avg Bytes/Bulk",
    "Bwd Avg Bytes/Bulk",
    "Init_Win_bytes_backward",
]


def _clean_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Supprime les espaces blancs autour des noms de colonnes (CIC-IDS en contient souvent)."""
    df.columns = [str(c).strip() for c in df.columns]
    return df


def _resolve_feature_30(df: pd.DataFrame) -> str:
    """Retourne la 30ème feature disponible, avec mécanisme de fallback."""
    primary = CICIDS_30_FEATURES[-1]  # "Init_Win_bytes_forward"
    if primary in df.columns:
        return primary
    for fallback in _FALLBACK_FEATURE_30:
        if fallback in df.columns:
            return fallback
    raise ValueError(
        f"Aucune 30ème feature disponible. Colonnes testées : {primary}, "
        f"{_FALLBACK_FEATURE_30}. Colonnes disponibles : {list(df.columns)}"
    )


def _select_features(df: pd.DataFrame, label_col: str) -> tuple[pd.DataFrame, str]:
    """
    Ne garde que les 29 features fixes + la 30ème feature résolue, ainsi que la
    colonne label.
    Retourne (dataframe_reduit, nom_feature_30).
    """
    fixed_features = CICIDS_30_FEATURES[:-1]  # 29 premières
    feature_30 = _resolve_feature_30(df)
    feature_cols = fixed_features + [feature_30]

    missing = [c for c in feature_cols if c not in df.columns]
    if missing:
        raise ValueError(
            f"Colonnes manquantes dans le dataset CIC-IDS : {missing}. "
            f"Colonnes disponibles (aperçu) : {list(df.columns)[:30]}..."
        )
    cols_to_keep = feature_cols + [label_col]
    return df[cols_to_keep].copy(), feature_30


def _encode_labels(df: pd.DataFrame, label_col: str, binary: bool = True) -> pd.DataFrame:
    """Transforme la colonne label en 0 (normal) / 1 (attaque) ou encodage multiclasse."""
    if binary:
        df[label_col] = df[label_col].apply(
            lambda v: 0 if str(v).strip() in BENIGN_LABELS else 1
        )
    else:
        # Encodage multiclasse simple (mapping alphabétique des valeurs uniques).
        uniq = sorted(df[label_col].astype(str).str.strip().unique())
        mapping = {v: i for i, v in enumerate(uniq)}
        df[label_col] = df[label_col].astype(str).str.strip().map(mapping)
    return df


def _clean_numeric(df: pd.DataFrame, feature_cols: list[str]) -> pd.DataFrame:
    """
    Convertit en numérique, remplace les infinis par NaN, puis remplit par la médiane
    de chaque colonne (ou 0 si la médiane est NaN). Supprime les lignes sans label.
    """
    for col in feature_cols:
        if col == "Label":
            continue
        df[col] = pd.to_numeric(df[col], errors="coerce")

    df.replace([np.inf, -np.inf], np.nan, inplace=True)

    for col in feature_cols:
        if col == "Label":
            continue
        median = df[col].median()
        if pd.isna(median):
            median = 0.0
        df[col] = df[col].fillna(median)

    df = df.dropna(subset=["Label"])
    df["Label"] = df["Label"].astype(int)
    return df


def prepare(
    input_path: str,
    output_path: str,
    label_col: str = "Label",
    binary: bool = True,
    max_rows: int | None = None,
    shuffle: bool = True,
    random_state: int = 42,
) -> dict:
    """
    Lit le CSV CIC-IDS, sélectionne 30 features, encode le label, nettoie
    et écrit le CSV de sortie.

    Retourne un dictionnaire de métriques (nombre de lignes, répartition des classes).
    """
    input_path = os.path.expanduser(input_path)
    output_path = os.path.expanduser(output_path)

    if not os.path.exists(input_path):
        raise FileNotFoundError(f"Fichier d'entrée introuvable : {input_path}")

    print(f"[+] Lecture du dataset CIC-IDS : {input_path}")
    df = pd.read_csv(input_path, low_memory=False, encoding="utf-8")
    df = _clean_columns(df)

    if max_rows is not None:
        df = df.head(max_rows)

    print(f"    Lignes lues : {len(df):,} | Colonnes : {len(df.columns)}")

    # Détection de la colonne label.
    if label_col not in df.columns:
        candidates = [c for c in df.columns if c.lower() == "label"]
        if candidates:
            label_col = candidates[0]
            print(f"    Colonne label détectée : '{label_col}'")
        else:
            raise ValueError(
                f"Colonne label '{label_col}' introuvable. "
                f"Colonnes disponibles : {list(df.columns)}"
            )

    # Sélection des 29 features fixes + 30ème résolue, plus le label.
    df, feature_30 = _select_features(df, label_col)
    feature_cols = [c for c in df.columns if c != label_col]

    # Encodage du label.
    df = _encode_labels(df, label_col, binary=binary)

    # Nettoyage numérique.
    all_cols = feature_cols + [label_col]
    df = _clean_numeric(df, all_cols)

    # Mélange.
    if shuffle:
        df = df.sample(frac=1, random_state=random_state).reset_index(drop=True)

    # Création du dossier de sortie si nécessaire.
    out_dir = os.path.dirname(output_path)
    if out_dir and not os.path.exists(out_dir):
        os.makedirs(out_dir, exist_ok=True)

    df.to_csv(output_path, index=False, encoding="utf-8")
    print(f"[+] Dataset écrit : {output_path}")
    print(f"    Lignes finales : {len(df):,} | Features : {len(feature_cols)}")

    # Métriques de répartition.
    counts = df["Label"].value_counts().sort_index()
    total = len(df)
    metrics: dict = {
        "input": input_path,
        "output": output_path,
        "n_rows": int(total),
        "n_features": len(feature_cols),
        "feature_30": feature_30,
        "n_normal": int(counts.get(0, 0)) if binary else None,
        "n_attack": int(counts.get(1, 0)) if binary else None,
        "ratio_normal": (
            round(float(counts.get(0, 0)) / total, 4) if total and binary else None
        ),
        "ratio_attack": (
            round(float(counts.get(1, 0)) / total, 4) if total and binary else None
        ),
        "label_col": label_col,
        "binary": binary,
    }
    for k, v in metrics.items():
        if k not in ("input", "output", "label_col", "binary", "feature_30"):
            print(f"    {k} = {v}")
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Prépare un dataset CIC-IDS à 30 features pour l'agent IDPS."
    )
    parser.add_argument("--input", required=True, help="Chemin du CSV CIC-IDS source.")
    parser.add_argument("--output", required=True, help="Chemin du CSV de sortie préparé.")
    parser.add_argument(
        "--label-col", default="Label", help="Nom de la colonne label (défaut: Label)."
    )
    parser.add_argument(
        "--no-binary-label",
        action="store_true",
        help="Conserve l'encodage multiclasse au lieu de 0/1 binaire.",
    )
    parser.add_argument(
        "--max-rows", type=int, default=None, help="Nombre max de lignes (débogage)."
    )
    parser.add_argument(
        "--no-shuffle", action="store_true", help="Désactive le mélange des lignes."
    )
    parser.add_argument(
        "--random-state", type=int, default=42, help="Graine aléatoire."
    )
    args = parser.parse_args()

    prepare(
        input_path=args.input,
        output_path=args.output,
        label_col=args.label_col,
        binary=not args.no_binary_label,
        max_rows=args.max_rows,
        shuffle=not args.no_shuffle,
        random_state=args.random_state,
    )


if __name__ == "__main__":
    main()
