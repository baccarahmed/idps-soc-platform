#!/usr/bin/env python3
"""Préparation du dataset UNSW-NB15 pour l'entraînement ML de l'agent IDPS.

La conversion est désormais assurée par ``agent.dataset_adapter``, la même
logique que celle utilisée lors d'un upload via l'API SOC. Le script n'est plus
qu'un wrapper CLI : il n'y a qu'une seule source de vérité pour le mapping
UNSW-NB15 → features SOC.

Usage :
    python scripts/prepare_unsw_dataset.py \
        --input data/unsw_train.csv \
        --output data/unsw_train_prepared.csv \
        --label-col label

Dépendances : pandas, numpy (déjà dans requirements-agent.txt).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Permettre l'exécution directe depuis la racine du dépôt.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent.dataset_adapter import load_dataset  # noqa: E402
from agent.ml_ensemble import ENSEMBLE_FEATURES  # noqa: E402
from agent.ml_model import MLModel  # noqa: E402


def prepare(
    input_path: str,
    output_path: str,
    label_col: str = "label",
    binary: bool = True,
    max_rows: int | None = None,
    shuffle: bool = True,
    random_state: int = 42,
    narrow_features: bool = False,
) -> dict:
    """Lit un CSV UNSW-NB15 brut et écrit un CSV SOC prêt à l'entraînement."""
    if not binary:
        print(
            "[!] L'encodage binaire est obligatoire (0=normal, 1=attaque) : "
            "l'option --no-binary-label est ignorée."
        )

    features = list(MLModel.DEFAULT_FEATURES) if narrow_features else list(ENSEMBLE_FEATURES)
    prepared = load_dataset(
        input_path,
        features,
        label_column=label_col,
        max_rows=max_rows,
        random_state=random_state if shuffle else 42,
    )

    output = Path(output_path).expanduser()
    output.parent.mkdir(parents=True, exist_ok=True)
    frame = prepared.X.copy()
    frame[prepared.label_column] = prepared.y
    frame.to_csv(output, index=False, encoding="utf-8")

    metrics: dict = {
        "input": input_path,
        "output": str(output),
        "n_rows": prepared.n_rows,
        "n_features": len(features),
        "n_normal": prepared.n_normal,
        "n_attack": prepared.n_attack,
        "format": prepared.source_format,
        "label_col": prepared.label_column,
    }
    print(f"[+] Dataset préparé écrit : {output}")
    for key, value in metrics.items():
        print(f"    {key} = {value}")
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Prépare un dataset UNSW-NB15 pour l'agent IDPS (15 features par défaut)."
    )
    parser.add_argument("--input", required=True, help="Chemin du CSV UNSW-NB15 source.")
    parser.add_argument("--output", required=True, help="Chemin du CSV de sortie préparé.")
    parser.add_argument(
        "--label-col", default="label", help="Nom de la colonne label (défaut: label)."
    )
    parser.add_argument(
        "--no-binary-label",
        action="store_true",
        help="Option conservée pour compatibilité (l'encodage reste binaire).",
    )
    parser.add_argument(
        "--11-features",
        dest="eleven_features",
        action="store_true",
        help="Produit les 11 features de MLModel au lieu des 15 de MLEnsemble.",
    )
    parser.add_argument(
        "--max-rows",
        type=int,
        default=None,
        help="Nombre max de lignes (échantillonnage stratifié).",
    )
    parser.add_argument("--no-shuffle", action="store_true", help="Désactive le mélange.")
    parser.add_argument("--random-state", type=int, default=42, help="Graine aléatoire.")
    args = parser.parse_args()

    prepare(
        input_path=args.input,
        output_path=args.output,
        label_col=args.label_col,
        binary=not args.no_binary_label,
        max_rows=args.max_rows,
        shuffle=not args.no_shuffle,
        random_state=args.random_state,
        narrow_features=args.eleven_features,
    )


if __name__ == "__main__":
    main()
