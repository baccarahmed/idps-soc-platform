"""Adaptation automatique des datasets réels (UNSW-NB15) aux features ML du SOC.

Les modèles de l'agent attendent des colonnes propres à la plateforme
(``packet_rate``, ``unique_ports``, etc. — voir ``ml_ensemble.ENSEMBLE_FEATURES``
et ``ml_model.MLModel.DEFAULT_FEATURES``). Les datasets publics comme
UNSW-NB15 utilisent leurs propres noms (``rate``, ``dur``, ``sbytes``, ...).

Ce module fait le pont, sans fichier intermédiaire : il détecte le format du
CSV, calcule les features dérivées manquantes et encode le label en binaire
(``0 = trafic normal``, ``1 = attaque``).

Dépendances : pandas / numpy, déjà utilisées par l'agent.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

# Colonnes caractéristiques d'UNSW-NB15 : leur présence identifie le format.
UNSW_SIGNATURE_COLUMNS: tuple[str, ...] = (
    "dur",
    "proto",
    "sbytes",
    "dbytes",
    "spkts",
    "rate",
    "ct_dst_sport_ltm",
)

# Correspondance feature SOC -> colonne UNSW-NB15 (None = feature calculée).
UNSW_FEATURE_MAP: dict[str, str | None] = {
    "packet_rate": "rate",
    "unique_ports": "ct_dst_sport_ltm",
    "syn_count": "synack",
    "udp_count": None,  # 1 si proto == udp
    "packet_size_avg": None,  # (sbytes + dbytes) / (spkts + dpkts)
    "unique_dst_ips": "ct_dst_ltm",
    "connection_duration": "dur",
    "tcp_flags_variety": None,  # synack + ackdat
    "payload_size_avg": "smean",
    "bytes_in_out_ratio": None,  # sbytes / max(dbytes, 1)
    "unique_dst_ports_per_conn": "ct_dst_sport_ltm",
    "icmp_count": None,  # 1 si proto == icmp
    "src_port_variety": "ct_src_dport_ltm",
    "time_between_packets": "sinpkt",  # intervalle moyen source -> destination
    "hour_of_day": None,  # absent du dataset : valeur neutre (12 h)
}

# Liste des features couvertes par le mapping UNSW-NB15 (contrôle de synchro).
ENSEMBLE_FEATURES_FROM_UNSW: tuple[str, ...] = tuple(UNSW_FEATURE_MAP.keys())

# Libellés considérés comme du trafic légitime.
BENIGN_LABELS: frozenset[str] = frozenset(
    {
        "0",
        "0.0",
        "normal",
        "benign",
        "non-attaque",
        "non attaque",
        "none",
    }
)

# Valeur neutre pour ``hour_of_day`` : UNSW-NB15 ne porte pas d'horodatage.
NEUTRAL_HOUR = 12.0


@dataclass(frozen=True)
class PreparedDataset:
    """Dataset prêt à l'entraînement.

    ``source_format`` vaut ``"native"`` quand le CSV contenait déjà toutes les
    features attendues, ou ``"unsw-nb15"`` après adaptation automatique.
    """

    X: pd.DataFrame
    y: pd.Series
    features: list[str]
    label_column: str
    source_format: str
    n_rows: int
    n_normal: int
    n_attack: int

    @property
    def class_counts(self) -> dict[int, int]:
        return {0: self.n_normal, 1: self.n_attack}


def _clean_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Supprime BOM et espaces autour des noms de colonnes."""
    df.columns = [str(col).strip().replace("\ufeff", "") for col in df.columns]
    return df


def _numeric(series: pd.Series) -> pd.Series:
    """Convertit une série en numérique, en remplaçant les infinis par NaN."""
    values = pd.to_numeric(series, errors="coerce").replace([np.inf, -np.inf], np.nan)
    return values.astype(float)


def _encode_label(series: pd.Series) -> pd.Series:
    """Encode un label hétérogène en binaire : 0 = normal, 1 = attaque."""
    if pd.api.types.is_numeric_dtype(series):
        return series.fillna(0).astype(int).clip(lower=0, upper=1)

    def _one(value: object) -> int:
        token = str(value).strip().lower()
        return 0 if token in BENIGN_LABELS else 1

    return series.map(_one).astype(int)


def _add_unsw_derived(df: pd.DataFrame) -> pd.DataFrame:
    """Calcule les features UNSW-NB15 absentes du CSV brut."""
    proto = (
        df["proto"].astype(str).str.strip().str.lower()
        if "proto" in df.columns
        else pd.Series("", index=df.index)
    )

    df["_udp_count"] = (proto == "udp").astype(float)
    df["_icmp_count"] = (proto == "icmp").astype(float)

    if {"sbytes", "dbytes", "spkts", "dpkts"}.issubset(df.columns):
        total_bytes = _numeric(df["sbytes"]) + _numeric(df["dbytes"])
        total_packets = _numeric(df["spkts"]) + _numeric(df["dpkts"])
        df["_packet_size_avg"] = (total_bytes / total_packets.replace(0, np.nan)).fillna(0.0)
    else:
        df["_packet_size_avg"] = 0.0

    if {"synack", "ackdat"}.issubset(df.columns):
        df["_tcp_flags_variety"] = (_numeric(df["synack"]) + _numeric(df["ackdat"])).fillna(0.0)
    else:
        df["_tcp_flags_variety"] = 0.0

    if {"sbytes", "dbytes"}.issubset(df.columns):
        sbytes = _numeric(df["sbytes"])
        dbytes = _numeric(df["dbytes"])
        df["_bytes_in_out_ratio"] = (sbytes / dbytes.replace(0, np.nan)).fillna(0.0)
    else:
        df["_bytes_in_out_ratio"] = 0.0

    df["_hour_of_day"] = float(NEUTRAL_HOUR)
    return df


def _find_label_column(df: pd.DataFrame, label_column: str) -> str:
    """Trouve la colonne cible, avec repli sur ``attack_cat`` (UNSW-NB15)."""
    if label_column in df.columns:
        return label_column
    lowered = {str(col).lower(): col for col in df.columns}
    if label_column.lower() in lowered:
        return lowered[label_column.lower()]
    if "attack_cat" in lowered:
        return lowered["attack_cat"]
    raise ValueError(
        f"Colonnes manquantes dans le dataset : ['{label_column}'] "
        f"(label ou attack_cat attendu). Colonnes disponibles : {list(df.columns)}"
    )


def _stratified_sample(
    df: pd.DataFrame, label: str, max_rows: int, random_state: int
) -> pd.DataFrame:
    """Réduit un gros dataset en conservant la proportion des deux classes."""
    if max_rows <= 0 or len(df) <= max_rows:
        return df
    n_classes = max(1, int(df[label].nunique()))
    per_class = max(1, max_rows // n_classes)
    parts = [
        group.sample(n=min(len(group), per_class), random_state=random_state)
        for _, group in df.groupby(label, sort=False)
    ]
    sampled = pd.concat(parts, ignore_index=True)
    return sampled.sample(frac=1, random_state=random_state).reset_index(drop=True)


def load_dataset(
    csv_path: str | Path,
    feature_columns: Iterable[str],
    label_column: str = "label",
    max_rows: int | None = None,
    random_state: int = 42,
) -> PreparedDataset:
    """Lit un CSV et retourne ses features SOC prêtes à l'entraînement.

    Deux formats sont acceptés :

    * **natif** : le CSV contient déjà toutes les colonnes de ``feature_columns`` ;
    * **UNSW-NB15** : les colonnes du dataset sont détectées et converties.

    :raises FileNotFoundError: fichier absent.
    :raises ValueError: label absent, classes manquantes ou format inconnu.
    """
    path = Path(csv_path).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"Dataset introuvable : {path}")

    df = _clean_columns(pd.read_csv(path, low_memory=False))
    if df.empty:
        raise ValueError("Le dataset est vide.")

    features = list(feature_columns)
    label = _find_label_column(df, label_column)
    df["__label__"] = _encode_label(df[label])
    df = df.dropna(subset=["__label__"])
    df["__label__"] = df["__label__"].astype(int)

    is_native = all(feature in df.columns for feature in features)
    is_unsw = all(col in df.columns for col in UNSW_SIGNATURE_COLUMNS)

    if is_native:
        source_format = "native"
        for feature in features:
            df[feature] = _numeric(df[feature])
    elif is_unsw:
        source_format = "unsw-nb15"
        df = _add_unsw_derived(df)
        for feature in features:
            source = UNSW_FEATURE_MAP.get(feature)
            if source and source in df.columns:
                df[feature] = _numeric(df[source])
            elif f"_{feature}" in df.columns:
                df[feature] = _numeric(df[f"_{feature}"])
            else:
                # Feature non calculable depuis UNSW-NB15 (ex: hour_of_day).
                df[feature] = float(NEUTRAL_HOUR) if feature == "hour_of_day" else 0.0
    else:
        missing = [feature for feature in features if feature not in df.columns]
        raise ValueError(
            f"Colonnes manquantes dans le dataset : {missing}. "
            f"Colonnes disponibles : {list(df.columns)}"
        )

    # Nettoyage numérique : médiane par colonne pour éviter les NaN/inf.
    for feature in features:
        df[feature] = _numeric(df[feature])
        median = df[feature].median()
        df[feature] = df[feature].fillna(0.0 if pd.isna(median) else median)

    if max_rows:
        df = _stratified_sample(df, "__label__", int(max_rows), random_state)

    counts = df["__label__"].value_counts()
    n_normal = int(counts.get(0, 0))
    n_attack = int(counts.get(1, 0))
    if n_normal == 0 or n_attack == 0:
        raise ValueError(
            "Le dataset doit contenir les deux classes (0=normal, 1=attaque). "
            f"Classes trouvées : {sorted(counts.to_dict().keys())}"
        )

    return PreparedDataset(
        X=df[features].astype(float).reset_index(drop=True),
        y=df["__label__"].astype(int).reset_index(drop=True),
        features=features,
        label_column=label,
        source_format=source_format,
        n_rows=len(df),
        n_normal=n_normal,
        n_attack=n_attack,
    )
