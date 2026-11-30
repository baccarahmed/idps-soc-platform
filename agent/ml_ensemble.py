"""Système d'ensemble ML hybride pour détection d'intrusions avancée.

En tant que système de détection hybride, ce module combine :

1. **RandomForest supervisé** — détecte les motifs d'attaque connus (appris sur
   dataset synthétique ou réel) avec une précision élevée.
2. **Isolation Forest non supervisé** — détecte les anomalies inconnues (zero-day)
   en identifiant les points qui s'écartent significativement de la normale.
3. **Calibrage de confiance** — le score final combine la probabilité du
   RandomForest avec le score d'anomalie de l'Isolation Forest, donnant un
   score de confiance calibré en [0, 1].

Le système expose une API compatible avec ``MLModel`` pour une intégration
transparente dans ``detection.py``.
"""

from __future__ import annotations

import json
import logging
import math
import os
import pickle
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import accuracy_score
from sklearn.model_selection import cross_val_score, train_test_split

try:
    import shap
    _SHAP_AVAILABLE = True
except ImportError:  # pragma: no cover — shap est une dependance optionnelle
    shap = None  # type: ignore[assignment]
    _SHAP_AVAILABLE = False

from agent.database import DatabaseManager
from agent.drift_monitor import DEFAULT_REFERENCE_FILE, FeatureDriftMonitor
from agent.ml_model import (
    read_reference_hmac,
    verify_file_hmac,
    write_reference_hmac,
)
from agent.onnx_converter import (
    convert_model_to_onnx,
    is_available as onnx_is_available,
    load_session as load_onnx_session,
    predict_proba as predict_onnx_proba,
    predict_score as predict_onnx_score,
)

class _KwargLogger:
    """Wrapper de logger acceptant des arguments nommes (logger standard compatible).

    Le logging standard Python ne supporte pas ``logger.info("msg", key=value)``.
    Ce wrapper transforme les arguments nommes en suffixe ``key=value`` dans le
    message avant de deleguer au logger standard.
    """

    def __init__(self, name: str) -> None:
        self._logger = logging.getLogger(name)

    def _format(self, msg: str, kwargs: dict) -> str:
        if not kwargs:
            return msg
        suffix = " ".join(f"{k}={v}" for k, v in kwargs.items())
        return f"{msg} {suffix}"

    def info(self, msg: str, *args, **kwargs) -> None:
        self._logger.info(self._format(msg, kwargs), *args)

    def warning(self, msg: str, *args, **kwargs) -> None:
        self._logger.warning(self._format(msg, kwargs), *args)

    def error(self, msg: str, *args, **kwargs) -> None:
        self._logger.error(self._format(msg, kwargs), *args)

    def debug(self, msg: str, *args, **kwargs) -> None:
        self._logger.debug(self._format(msg, kwargs), *args)


logger = _KwargLogger("ml-ensemble")


# --------------------------------------------------------------------------- configuration

ENSEMBLE_MODEL_FILE = "ml_ensemble.pkl"
ENSEMBLE_FEATURES_FILE = "ml_ensemble_features.json"

# Artefacts ONNX (deploiement) et leurs empreintes HMAC.
ENSEMBLE_RF_ONNX_FILE = "ml_ensemble_rf.onnx"
ENSEMBLE_ISO_ONNX_FILE = "ml_ensemble_iso.onnx"
ENSEMBLE_MODEL_HMAC_FILE = "ml_ensemble.pkl.sha256"
ENSEMBLE_FEATURES_HMAC_FILE = "ml_ensemble_features.json.sha256"

# Seuils de confiance par défaut
DEFAULT_CONFIDENCE_THRESHOLD = 0.75
DEFAULT_ANOMALY_THRESHOLD = -0.5  # Score Isolation Forest (plus bas = plus anomal)

# Features étendues (15 colonnes) pour une meilleure détection
ENSEMBLE_FEATURES: list[str] = [
    "packet_rate",           # paquets/seconde
    "unique_ports",          # ports dst uniques
    "syn_count",             # nb SYN dans la fenêtre
    "udp_count",             # nb UDP dans la fenêtre
    "packet_size_avg",       # taille moyenne paquets
    "unique_dst_ips",        # IPs dst uniques
    "connection_duration",   # durée connexion moyenne
    "tcp_flags_variety",     # variété flags TCP
    "payload_size_avg",      # taille payload moyenne
    "bytes_in_out_ratio",    # ratio octets entrants/sortants
    "unique_dst_ports_per_conn",  # ports dst uniques par connexion
    "icmp_count",            # nb ICMP dans la fenêtre (NOUVEAU)
    "src_port_variety",      # variété ports src (NOUVEAU)
    "time_between_packets",  # intervalle moyen entre paquets (NOUVEAU)
    "hour_of_day",           # heure de la journée (NOUVEAU, détection patterns horaires)
]


class MLEnsemble:
    """
    Système d'ensemble ML hybride pour détection d'intrusions.

    Combine :
      * RandomForest (supervisé) — détection motifs connus
      * Isolation Forest (non supervisé) — détection anomalies inconnues

    Le score de confiance final est une combinaison pondérée :
        confidence = w_rf * proba_rf + w_iso * anomaly_score_norm
    """

    def __init__(
        self,
        confidence_threshold: float = DEFAULT_CONFIDENCE_THRESHOLD,
        anomaly_threshold: float = DEFAULT_ANOMALY_THRESHOLD,
        rf_weight: float = 0.7,
        iso_weight: float = 0.3,
        feature_columns: list[str] | None = None,
    ) -> None:
        self.confidence_threshold = confidence_threshold
        self.anomaly_threshold = anomaly_threshold
        self.rf_weight = rf_weight
        self.iso_weight = iso_weight
        self.features = feature_columns or list(ENSEMBLE_FEATURES)

        self.rf_model: Any = None
        self.iso_model: Any = None
        self.rf_calibrated: Any = None  # RandomForest avec calibrage de probabilité
        # Sessions ONNX : chemin de prediction, sans deserialisation Python.
        self.rf_onnx_session: Any = None
        self.iso_onnx_session: Any = None
        self._last_train_X_sample: np.ndarray | None = None
        self.is_trained = False
        self.last_accuracy: float = 0.0
        self.training_history: list[dict[str, Any]] = []
        self.shap_explainer: Any = None  # Explainer SHAP initialisé après entraînement/chargement
        # Surveillance du drift : compare les features entrantes à la reference.
        self.drift_monitor = FeatureDriftMonitor(self.features)

        self._load_ensemble()

    # ------------------------------------------------------------------ chargement / sauvegarde

    def _load_ensemble(self) -> None:
        """Charge l'ensemble.

        Les predictions utilisent exclusivement les sessions ONNX lorsque
        les deux artefacts sont presents et authentifies. Le .pkl n'est
        alors charge que pour construire l'explainer SHAP, et uniquement si
        son empreinte HMAC est disponible et valide.
        """
        rf_onnx = ENSEMBLE_RF_ONNX_FILE
        iso_onnx = ENSEMBLE_ISO_ONNX_FILE

        if os.path.exists(rf_onnx) and os.path.exists(iso_onnx):
            try:
                for path, env_name in (
                    (rf_onnx, "ML_ENSEMBLE_RF_ONNX_HMAC"),
                    (iso_onnx, "ML_ENSEMBLE_ISO_ONNX_HMAC"),
                ):
                    reference = read_reference_hmac(path + ".sha256", env_name)
                    if reference is None:
                        raise ValueError(
                            f"Empreinte HMAC absente pour {path} : chargement refuse."
                        )
                    if not verify_file_hmac(path, reference):
                        raise ValueError(
                            f"Integrite du modele ONNX compromise : {path}"
                        )

                rf_session = load_onnx_session(rf_onnx)
                iso_session = load_onnx_session(iso_onnx)
                if rf_session is None or iso_session is None:
                    raise ValueError("Session ONNX indisponible pour l'ensemble.")

                # Ordre des features : signer le JSON evite un decalage
                # silencieux entre l'entrainement et l'inference.
                if os.path.exists(ENSEMBLE_FEATURES_FILE):
                    feature_ref = read_reference_hmac(
                        ENSEMBLE_FEATURES_HMAC_FILE, "ML_ENSEMBLE_FEATURES_HMAC"
                    )
                    if not verify_file_hmac(ENSEMBLE_FEATURES_FILE, feature_ref):
                        raise ValueError(
                            "Empreinte HMAC absente ou invalide pour les features."
                        )
                    with open(
                        ENSEMBLE_FEATURES_FILE, "r", encoding="utf-8"
                    ) as f:
                        saved_features = json.load(f)
                    if saved_features:
                        self.features = saved_features

                self.rf_onnx_session = rf_session
                self.iso_onnx_session = iso_session
                self.is_trained = True
                logger.info(
                    "Modele d'ensemble charge depuis ONNX.",
                    rf_model=rf_onnx,
                    iso_model=iso_onnx,
                    n_features=len(self.features),
                )
                self._load_sklearn_for_shap()
                return
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "Erreur lors du chargement ONNX de l'ensemble.",
                    error=str(exc),
                )
                self.rf_onnx_session = None
                self.iso_onnx_session = None
                self.is_trained = False
                return

        # --- Fallback legacy .pkl (HMAC si disponible) ---------------------
        if not os.path.exists(ENSEMBLE_MODEL_FILE):
            logger.info(
                "Aucun modèle d'ensemble existant : entraînement requis.",
                model_file=ENSEMBLE_MODEL_FILE,
            )
            return
        logger.warning(
            "Artefacts ONNX absents : fallback .pkl deprecated (HMAC verifie).",
            model_file=ENSEMBLE_MODEL_FILE,
        )
        try:
            reference = read_reference_hmac(
                ENSEMBLE_MODEL_HMAC_FILE, "ML_ENSEMBLE_HMAC"
            )
            if not verify_file_hmac(ENSEMBLE_MODEL_FILE, reference):
                raise ValueError(
                    "Signature HMAC absente ou invalide pour l'ensemble."
                )
            with open(ENSEMBLE_MODEL_FILE, "rb") as f:
                data = joblib.load(f)
            self.rf_model = data.get("rf_model")
            self.iso_model = data.get("iso_model")
            self.rf_calibrated = data.get("rf_calibrated")
            self.is_trained = data.get("is_trained", False)
            self.last_accuracy = data.get("last_accuracy", 0.0)
            self.training_history = data.get("training_history", [])
            if os.path.exists(ENSEMBLE_FEATURES_FILE):
                with open(ENSEMBLE_FEATURES_FILE, "r", encoding="utf-8") as f:
                    saved_features = json.load(f)
                if saved_features:
                    self.features = saved_features
            logger.info(
                "Modèle d'ensemble ML chargé (legacy .pkl).",
                model_file=ENSEMBLE_MODEL_FILE,
                is_trained=self.is_trained,
                n_features=len(self.features),
            )
            if self.is_trained:
                self._init_shap_explainer()
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "Erreur lors du chargement du modèle d'ensemble.",
                error=str(exc),
            )
            self.rf_model = None
            self.iso_model = None
            self.rf_calibrated = None
            self.is_trained = False

    def save_ensemble(self) -> None:
        """Sauvegarde l'ensemble : ONNX pour l'inference, .pkl pour SHAP."""
        if self.rf_model is None and self.iso_model is None:
            logger.warning("Aucun modèle d'ensemble à sauvegarder.")
            return
        data = {
            "rf_model": self.rf_model,
            "iso_model": self.iso_model,
            "rf_calibrated": self.rf_calibrated,
            "is_trained": self.is_trained,
            "last_accuracy": self.last_accuracy,
            "training_history": self.training_history,
            "features": self.features,
        }
        with open(ENSEMBLE_MODEL_FILE, "wb") as f:
            joblib.dump(data, f)
        write_reference_hmac(ENSEMBLE_MODEL_HMAC_FILE, ENSEMBLE_MODEL_FILE)

        with open(ENSEMBLE_FEATURES_FILE, "w", encoding="utf-8") as f:
            json.dump(self.features, f, ensure_ascii=False, indent=2)
        write_reference_hmac(
            ENSEMBLE_FEATURES_HMAC_FILE, ENSEMBLE_FEATURES_FILE
        )

        if onnx_is_available():
            X_sample = self._last_train_X_sample
            if X_sample is None:
                X_sample = np.zeros((1, len(self.features)), dtype=np.float32)

            rf_data = convert_model_to_onnx(
                self.rf_calibrated or self.rf_model,
                X_sample,
                model_kind="classifier",
                output_path=ENSEMBLE_RF_ONNX_FILE,
            )
            iso_data = None
            if self.iso_model is not None:
                iso_data = convert_model_to_onnx(
                    self.iso_model,
                    X_sample,
                    model_kind="isolation_forest",
                    output_path=ENSEMBLE_ISO_ONNX_FILE,
                )
            if rf_data and iso_data:
                write_reference_hmac(
                    ENSEMBLE_RF_ONNX_FILE + ".sha256", ENSEMBLE_RF_ONNX_FILE
                )
                write_reference_hmac(
                    ENSEMBLE_ISO_ONNX_FILE + ".sha256", ENSEMBLE_ISO_ONNX_FILE
                )
                self.rf_onnx_session = load_onnx_session(ENSEMBLE_RF_ONNX_FILE)
                self.iso_onnx_session = load_onnx_session(ENSEMBLE_ISO_ONNX_FILE)
                logger.info(
                    "Modèle d'ensemble converti en ONNX.",
                    rf_model=ENSEMBLE_RF_ONNX_FILE,
                    iso_model=ENSEMBLE_ISO_ONNX_FILE,
                )
            else:
                logger.warning(
                    "Conversion ONNX incomplète : fallback .pkl pour l'ensemble."
                )
        else:
            logger.warning(
                "ONNX indisponible : sauvegarde d'ensemble .pkl seule (fallback)."
            )

        logger.info(
            "Modèle d'ensemble ML sauvegardé.",
            model_file=ENSEMBLE_MODEL_FILE,
            n_features=len(self.features),
        )
        self._init_shap_explainer()

    # ------------------------------------------------------------------ reference de drift

    def _save_drift_reference(self, X_train: np.ndarray, dataset_source: str) -> None:
        """Sauvegarde les statistiques d'entrainement pour la surveillance de drift."""
        try:
            FeatureDriftMonitor.save_reference(
                feature_names=list(self.features),
                X=X_train,
                output_file=os.environ.get(
                    "ML_DRIFT_REFERENCE_FILE", DEFAULT_REFERENCE_FILE
                ),
                model_info={
                    "model_version": "ensemble_rf_iso_v1",
                    "model_type": "RandomForest + IsolationForest",
                    "rf_estimators": 200,
                    "rf_max_depth": 20,
                    "rf_calibration": "isotonic",
                    "iso_contamination": 0.1,
                    "confidence_threshold": self.confidence_threshold,
                    "rf_weight": self.rf_weight,
                    "iso_weight": self.iso_weight,
                },
                dataset_source=dataset_source,
            )
            # Recharger la reference fraichement ecrite (nouveaux bins).
            self.drift_monitor = FeatureDriftMonitor(self.features)
        except Exception as exc:  # noqa: BLE001 — fail-open
            logger.warning(
                "Impossible de generer la reference de drift.", error=str(exc)
            )

    # ------------------------------------------------------------------ helper : RF entraîné

    def _get_trained_rf(self) -> Any | None:
        """Retourne le RandomForest entraîné depuis le modèle calibré.

        ``CalibratedClassifierCV`` stocke ses estimateurs entraînés dans
        ``calibrated_classifiers_[i].estimator`` (sklearn >= 0.24). Le
        ``base_estimator``/``estimator`` de premier niveau n'est qu'un
        template non entraîné et ne peut donc pas être utilisé pour SHAP.
        """
        if self.rf_calibrated is None:
            return None
        try:
            calibrated = getattr(self.rf_calibrated, "calibrated_classifiers_", None)
            if calibrated is not None and len(calibrated) > 0:
                estimator = getattr(calibrated[0], "estimator", None)
                if estimator is not None and hasattr(estimator, "feature_importances_"):
                    return estimator
        except Exception:  # noqa: BLE001
            pass
        # Fallback : RandomForestClassifier utilisé directement (non calibré).
        if hasattr(self.rf_calibrated, "feature_importances_"):
            return self.rf_calibrated
        return None

    # ------------------------------------------------------------------ chargement sklearn pour SHAP

    def _load_sklearn_for_shap(self) -> None:
        """Charge le .pkl signe uniquement pour construire l'explainer SHAP.

        Les predictions ne utilisent jamais ces objets : ils servent seulement
        a ``shap.TreeExplainer``. Si l'empreinte HMAC est absente ou invalide,
        on desactive les explications sans compromettre la detection ONNX.
        """
        if not _SHAP_AVAILABLE:
            logger.warning(
                "SHAP non installe : explications des alertes ML desactivees."
            )
            return
        if not os.path.exists(ENSEMBLE_MODEL_FILE):
            logger.warning(
                "Artefact sklearn absent : explications SHAP desactivees."
            )
            return
        reference = read_reference_hmac(
            ENSEMBLE_MODEL_HMAC_FILE, "ML_ENSEMBLE_HMAC"
        )
        if not verify_file_hmac(ENSEMBLE_MODEL_FILE, reference):
            logger.warning(
                "Empreinte HMAC du modele sklearn absente ou invalide : "
                "explications SHAP desactivees."
            )
            return
        try:
            with open(ENSEMBLE_MODEL_FILE, "rb") as f:
                data = joblib.load(f)
            self.rf_model = data.get("rf_model")
            self.iso_model = data.get("iso_model")
            self.rf_calibrated = data.get("rf_calibrated")
            self._init_shap_explainer()
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Chargement sklearn pour SHAP impossible.", error=str(exc)
            )
            self.rf_calibrated = None
            self.shap_explainer = None

    # ------------------------------------------------------------------ initialisation explainer SHAP

    def _init_shap_explainer(self) -> None:
        """Initialise l'explainer SHAP sur le RandomForest entraîné.

        Utilise TreeExplainer (optimisé pour les arbres de décision) pour
        calculer les contributions locales de chaque feature à une prédiction.
        L'explainer est initialisé uniquement si shap est disponible et que
        le modèle RF est présent.
        """
        if not _SHAP_AVAILABLE:
            logger.warning(
                "SHAP non installé : explications des alertes ML désactivées.",
            )
            self.shap_explainer = None
            return
        if self.rf_calibrated is None:
            self.shap_explainer = None
            return
        try:
            base_estimator = self._get_trained_rf()
            if base_estimator is None:
                self.shap_explainer = None
                return
            self.shap_explainer = shap.TreeExplainer(base_estimator)
            logger.info(
                "Explainer SHAP initialisé.",
                n_features=len(self.features),
            )
        except Exception as exc:  # noqa: BLE001 — ne doit pas bloquer l'ensemble
            logger.warning(
                "Impossible d'initialiser l'explainer SHAP.", error=str(exc)
            )
            self.shap_explainer = None

    # ------------------------------------------------------------------ explications SHAP locales

    def explain_with_shap(
        self, features: list[int | float]
    ) -> dict[str, float] | None:
        """Retourne les contributions SHAP locales pour un échantillon.

        :param features: Valeurs des features (1D, longueur == len(self.features)).
        :return: Dictionnaire {nom_feature: contribution} trié par impact
            absolu décroissant, ou None si SHAP est indisponible.
        """
        if self.shap_explainer is None:
            return None
        if len(features) != len(self.features):
            return None
        try:
            data = np.array([features], dtype=float).reshape(1, -1)
            shap_values = self.shap_explainer.shap_values(data)
            # TreeExplainer retourne une liste (une par classe) pour binaire ;
            # on prend la classe "attaque" (index 1) si disponible.
            if isinstance(shap_values, list):
                values = shap_values[1] if len(shap_values) > 1 else shap_values[0]
            else:
                values = shap_values
            values = np.array(values).ravel()
            contributions = {
                feat: float(val)
                for feat, val in zip(self.features, values)
            }
            return dict(
                sorted(contributions.items(), key=lambda kv: abs(kv[1]), reverse=True)
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Erreur calcul SHAP local.", error=str(exc)
            )
            return None

    # ------------------------------------------------------------------ génération dataset simulé amélioré

    def _generate_simulated_dataset(
        self, n_samples: int = 2000
    ) -> pd.DataFrame:
        """Génère un dataset simulé réaliste avec 15 features.

        Génère 3 classes :
          * normal (0) : trafic légitime
          * attaque_known (1) : attaques connues (syn_flood, port_scan, etc.)
          * attaque_unknown (2) : attaques inconnues (zero-day, patterns rares)
        """
        np.random.seed(42)
        n_normal = int(n_samples * 0.6)
        n_known = int(n_samples * 0.3)
        n_unknown = n_samples - n_normal - n_known

        # --- Trafic normal
        normal = {
            "packet_rate": np.random.normal(50, 10, n_normal),
            "unique_ports": np.random.randint(1, 10, n_normal),
            "syn_count": np.random.randint(0, 5, n_normal),
            "udp_count": np.random.randint(0, 5, n_normal),
            "icmp_count": np.random.randint(0, 2, n_normal),
            "packet_size_avg": np.random.normal(150, 50, n_normal),
            "unique_dst_ips": np.random.randint(1, 3, n_normal),
            "connection_duration": np.random.normal(60, 20, n_normal),
            "tcp_flags_variety": np.random.randint(1, 4, n_normal),
            "payload_size_avg": np.random.normal(120, 40, n_normal),
            "bytes_in_out_ratio": np.random.normal(1.0, 0.3, n_normal),
            "unique_dst_ports_per_conn": np.random.randint(1, 3, n_normal),
            "src_port_variety": np.random.randint(1, 5, n_normal),
            "time_between_packets": np.random.exponential(0.5, n_normal),
            "hour_of_day": np.random.randint(0, 24, n_normal),
            "label": np.zeros(n_normal, dtype=int),
        }

        # --- Attaques connues (syn_flood, port_scan, udp_flood)
        known = {
            "packet_rate": np.random.normal(300, 50, n_known),
            "unique_ports": np.random.randint(20, 60, n_known),
            "syn_count": np.random.randint(50, 150, n_known),
            "udp_count": np.random.randint(30, 100, n_known),
            "icmp_count": np.random.randint(0, 3, n_known),
            "packet_size_avg": np.random.normal(80, 30, n_known),
            "unique_dst_ips": np.random.randint(5, 20, n_known),
            "connection_duration": np.random.normal(5, 3, n_known),
            "tcp_flags_variety": np.random.randint(1, 3, n_known),
            "payload_size_avg": np.random.normal(40, 15, n_known),
            "bytes_in_out_ratio": np.random.normal(0.1, 0.1, n_known),
            "unique_dst_ports_per_conn": np.random.randint(10, 50, n_known),
            "src_port_variety": np.random.randint(30, 60, n_known),
            "time_between_packets": np.random.exponential(0.01, n_known),
            "hour_of_day": np.random.randint(0, 24, n_known),
            "label": np.ones(n_known, dtype=int),
        }

        # --- Attaques inconnues (zero-day, patterns rares)
        unknown = {
            "packet_rate": np.random.normal(150, 40, n_unknown),
            "unique_ports": np.random.randint(5, 25, n_unknown),
            "syn_count": np.random.randint(10, 40, n_unknown),
            "udp_count": np.random.randint(0, 20, n_unknown),
            "icmp_count": np.random.randint(5, 20, n_unknown),
            "packet_size_avg": np.random.normal(500, 200, n_unknown),
            "unique_dst_ips": np.random.randint(1, 5, n_unknown),
            "connection_duration": np.random.normal(300, 100, n_unknown),
            "tcp_flags_variety": np.random.randint(5, 10, n_unknown),
            "payload_size_avg": np.random.normal(800, 300, n_unknown),
            "bytes_in_out_ratio": np.random.normal(5.0, 2.0, n_unknown),
            "unique_dst_ports_per_conn": np.random.randint(1, 5, n_unknown),
            "src_port_variety": np.random.randint(1, 10, n_unknown),
            "time_between_packets": np.random.exponential(5.0, n_unknown),
            "hour_of_day": np.random.randint(2, 5, n_unknown),  # nuit = suspect
            "label": np.ones(n_unknown, dtype=int),
        }

        df = pd.concat(
            [
                pd.DataFrame(normal),
                pd.DataFrame(known),
                pd.DataFrame(unknown),
            ],
            ignore_index=True,
        )
        for col in self.features:
            if col in df.columns:
                df[col] = df[col].apply(lambda x: max(0, float(x)) if x is not None else 0.0)

        return df.sample(frac=1).reset_index(drop=True)

    # ------------------------------------------------------------------ entraînement

    def train_model(self, n_samples: int = 2000) -> dict[str, float]:
        """Entraîne l'ensemble sur un dataset simulé amélioré.

        Entraîne :
          1. RandomForest (supervisé) — distingue normal vs attaque
          2. Isolation Forest (non supervisé) — détecte les anomalies sur
             uniquement les données normales
        """
        logger.info(
            "Génération du dataset simulé amélioré.", n_samples=n_samples
        )
        df = self._generate_simulated_dataset(n_samples)

        X = df[self.features].values
        y = df["label"].values

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )

        logger.info(
            "Entraînement du modèle d'ensemble.",
            model_type="RandomForest + IsolationForest",
            n_train=len(X_train),
            n_test=len(X_test),
            n_features=len(self.features),
        )

        # --- RandomForest supervisé (avec calibrage de probabilité)
        rf_base = RandomForestClassifier(
            n_estimators=200, max_depth=20, random_state=42, n_jobs=1
        )
        # Calibrage des probabilités avec CalibratedClassifierCV (Platt scaling)
        self.rf_calibrated = CalibratedClassifierCV(
            rf_base, method="isotonic", cv=3
        )
        self.rf_calibrated.fit(X_train, y_train)
        self.rf_model = self.rf_calibrated  # Référence pour compatibilité
        self._last_train_X_sample = np.asarray(X_train, dtype=np.float32)[:1]

        # --- Isolation Forest non supervisé (entraîné sur normal uniquement)
        X_normal = X_train[y_train == 0]
        if len(X_normal) > 10:
            self.iso_model = IsolationForest(
                contamination=0.1, random_state=42, n_jobs=1
            )
            self.iso_model.fit(X_normal)
        else:
            self.iso_model = None

        self.is_trained = True

        # Évaluation sur le jeu de test
        y_pred = self.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        self.last_accuracy = float(accuracy)

        # Précision par classe
        from sklearn.metrics import classification_report
        report = classification_report(
            y_test, y_pred, zero_division=0, output_dict=True
        )
        precision = report.get("weighted avg", {}).get("precision", 0.0)
        recall = report.get("weighted avg", {}).get("recall", 0.0)
        f1 = report.get("weighted avg", {}).get("f1-score", 0.0)

        self.training_history.append({
            "timestamp": time.time(),
            "accuracy": float(accuracy),
            "precision": float(precision),
            "recall": float(recall),
            "f1": float(f1),
            "n_samples": n_samples,
            "model_type": "ensemble_rf_iso",
        })

        logger.info(
            "Entraînement d'ensemble terminé.",
            accuracy=round(float(accuracy), 4),
            precision=round(float(precision), 4),
            recall=round(float(recall), 4),
            f1=round(float(f1), 4),
        )

        # Generer la reference de drift depuis le trafic NORMAL uniquement.
        # Le drift mesure l'ecart au comportement legitim appris (comme
        # l'Isolation Forest), pas a la distribution globale qui inclut
        # les attaques.
        self._save_drift_reference(X_train[y_train == 0], "dataset_simule")

        self.save_ensemble()

        return {
            "accuracy": float(accuracy),
            "precision": float(precision),
            "recall": float(recall),
            "f1": float(f1),
            "n_samples": n_samples,
        }

    # ------------------------------------------------------------------ entraînement sur dataset CSV réel (upload analyste)

    def train_from_csv(
        self,
        csv_path: str,
        label_column: str = "label",
        feature_columns: list[str] | None = None,
        test_size: float = 0.2,
        random_state: int = 42,
        max_rows: int | None = 2000,
    ) -> dict[str, Any]:
        """Entraîne l'ensemble sur un dataset CSV réel uploadé par l'analyste SOC.

        Deux formats sont acceptés :

        * CSV natif contenant les 15 features de l'ensemble et un ``label`` ;
        * CSV UNSW-NB15 brut, adapté automatiquement par ``dataset_adapter``.

        ``max_rows`` limite le nombre de lignes (échantillonnage stratifié)
        pour garder l'entraînement réactif sur les datasets volumineux.
        """
        from pathlib import Path

        from agent.dataset_adapter import load_dataset

        path = Path(csv_path)
        prepared = load_dataset(
            path,
            feature_columns or list(self.features),
            label_column=label_column,
            max_rows=max_rows,
            random_state=random_state,
        )
        features = prepared.features
        X = prepared.X.values
        y = prepared.y.values

        logger.info(
            "Chargement du dataset CSV pour entraînement ensemble.",
            csv_path=str(path),
            format=prepared.source_format,
            n_rows=prepared.n_rows,
            n_features=len(features),
        )

        # Le calibrage probabiliste utilise une validation croisée à 3 plis :
        # chaque classe doit donc contenir au moins 3 exemples.
        min_per_class = min(prepared.class_counts.values())
        if min_per_class < 3:
            raise ValueError(
                "Chaque classe doit contenir au moins 3 exemples "
                "(calibrage probabiliste à 3 plis). "
                f"Classes trouvées : {prepared.class_counts}"
            )

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )

        logger.info(
            "Entraînement du modèle d'ensemble sur CSV réel.",
            n_train=len(X_train),
            n_test=len(X_test),
            n_features=len(features),
        )

        # --- RandomForest supervisé (avec calibrage de probabilité)
        rf_base = RandomForestClassifier(
            n_estimators=200, max_depth=20, random_state=42, n_jobs=1
        )
        self.rf_calibrated = CalibratedClassifierCV(
            rf_base, method="isotonic", cv=3
        )
        self.rf_calibrated.fit(X_train, y_train)
        self.rf_model = self.rf_calibrated
        self._last_train_X_sample = np.asarray(X_train, dtype=np.float32)[:1]

        # --- Isolation Forest non supervisé (entraîné sur normal uniquement)
        X_normal = X_train[y_train == 0]
        if len(X_normal) > 10:
            self.iso_model = IsolationForest(
                contamination=0.1, random_state=42, n_jobs=1
            )
            self.iso_model.fit(X_normal)
        else:
            self.iso_model = None

        self.is_trained = True
        self.features = features

        # Évaluation sur le jeu de test
        y_pred = self.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        self.last_accuracy = float(accuracy)

        from sklearn.metrics import classification_report
        report = classification_report(
            y_test, y_pred, zero_division=0, output_dict=True
        )
        precision = report.get("weighted avg", {}).get("precision", 0.0)
        recall = report.get("weighted avg", {}).get("recall", 0.0)
        f1 = report.get("weighted avg", {}).get("f1-score", 0.0)

        self.training_history.append({
            "timestamp": time.time(),
            "accuracy": float(accuracy),
            "precision": float(precision),
            "recall": float(recall),
            "f1": float(f1),
            "n_samples": prepared.n_rows,
            "model_type": "ensemble_rf_iso_csv",
            "csv_path": str(path),
            "dataset_format": prepared.source_format,
        })

        # Generer la reference de drift depuis le trafic NORMAL uniquement.
        self._save_drift_reference(X_normal, str(path))
        # Recharger la reference desormais ecrite sur disque.
        self.drift_monitor = FeatureDriftMonitor(self.features)

        self.save_ensemble()

        logger.info(
            "Entraînement d'ensemble sur CSV terminé.",
            accuracy=round(float(accuracy), 4),
            precision=round(float(precision), 4),
            recall=round(float(recall), 4),
            f1=round(float(f1), 4),
        )

        return {
            "accuracy": float(accuracy),
            "precision": float(precision),
            "recall": float(recall),
            "f1": float(f1),
            "n_samples": prepared.n_rows,
            "dataset_format": prepared.source_format,
            "n_normal": prepared.n_normal,
            "n_attack": prepared.n_attack,
        }

    # ------------------------------------------------------------------ prédiction

    def predict(self, features: list[int | float] | np.ndarray) -> int | list[int]:
        """Prédit si un ensemble de features indique une attaque (0=normal, 1=attaque).

        Accepte soit un échantillon unique (liste 1D) et retourne un int,
        soit un lot (numpy 2D) et retourne une liste d'int.
        """
        if isinstance(features, np.ndarray) and features.ndim == 2:
            return [self.predict(row.tolist()) for row in features]
        _, proba = self.predict_with_confidence(features)
        return 1 if proba >= self.confidence_threshold else 0

    def predict_with_confidence(
        self, features: list[int | float]
    ) -> tuple[int, float]:
        """
        Prédit avec un score de confiance calibré.

        Combine :
          * Probabilité du RandomForest (calibrée par isotonic regression)
          * Score d'anomalie de l'Isolation Forest (normalisé en [0, 1])

        Retourne (classe, confiance) avec classe in {0, 1} et confiance in [0, 1].
        """
        if not self.is_trained:
            return (0, 0.0)

        if len(features) != len(self.features):
            logger.error(
                "Nombre de features incorrect (attendu=%s, recu=%s).",
                len(self.features),
                len(features),
            )
            return (0, 0.0)

        data = np.array([features], dtype=float).reshape(1, -1)

        # --- RandomForest : probabilité calibrée (ONNX prioritaire)
        rf_proba = 0.0
        if getattr(self, "rf_onnx_session", None) is not None:
            probs = predict_onnx_proba(self.rf_onnx_session, data)
            if probs is not None and len(probs) > 1:
                # Classes triees par skl2onnx : l'index 1 = "attaque".
                rf_proba = float(probs[1])
            else:
                logger.warning(
                    "Probabilites ONNX indisponibles : RF neutre."
                )
        elif self.rf_calibrated is not None:
            try:
                proba_array = self.rf_calibrated.predict_proba(data)[0]
                # La classe 1 correspond à "attaque"
                classes = list(self.rf_calibrated.classes_)
                if 1 in classes:
                    idx = classes.index(1)
                    rf_proba = float(proba_array[idx])
                else:
                    rf_proba = float(max(proba_array))
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Erreur prédiction RF.", error=str(exc)
                )

        # --- Isolation Forest : score d'anomalie normalisé (ONNX prioritaire)
        iso_score = 0.0
        raw_score: float | None = None
        if getattr(self, "iso_onnx_session", None) is not None:
            raw_score = predict_onnx_score(self.iso_onnx_session, data)
            if raw_score is None:
                logger.warning(
                    "Score ONNX indisponible : Isolation Forest neutre."
                )
        elif self.iso_model is not None:
            try:
                # decision_function : plus bas = plus anomal
                raw_score = float(self.iso_model.decision_function(data)[0])
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Erreur prédiction Isolation Forest.", error=str(exc)
                )
        if raw_score is not None:
            # Normalisation sigmoïde : score proche de 1 = très anomal
            iso_score = 1.0 / (1.0 + math.exp(raw_score * 3))

        # --- Combinaison pondérée
        confidence = (
            self.rf_weight * rf_proba
            + self.iso_weight * iso_score
        )
        confidence = max(0.0, min(1.0, confidence))

        prediction = 1 if confidence >= self.confidence_threshold else 0
        return (prediction, confidence)

    def predict_with_explanation(
        self, features: list[int | float]
    ) -> tuple[int, float, dict[str, float] | None]:
        """Prédit avec confiance et explications SHAP locales.

        Les contributions SHAP ne sont calculées QUE si une alerte est
        confirmée (classe=1 et confiance >= seuil), pour ne pas pénaliser
        le temps réel sur le trafic normal.

        :return: (classe, confiance, contributions) où contributions est un
            dict {feature: shap_value} trié par impact absolu, ou None.
        """
        prediction, confidence = self.predict_with_confidence(features)
        contributions: dict[str, float] | None = None
        if prediction == 1 and confidence >= self.confidence_threshold:
            contributions = self.explain_with_shap(features)
        return (prediction, confidence, contributions)

    def get_feature_importance(self) -> dict[str, float]:
        """Retourne l'importance des features (RandomForest)."""
        base_estimator = self._get_trained_rf()
        if base_estimator is None:
            return {}
        try:
            importances = base_estimator.feature_importances_
            return {
                feature: float(imp)
                for feature, imp in zip(self.features, importances)
            }
        except Exception:  # noqa: BLE001
            return {}

    # ------------------------------------------------------------------ réentraînement continu

    def retrain_on_new_data(
        self,
        min_samples: int | None = None,
        accuracy_margin: float = 0.02,
    ) -> dict[str, Any] | None:
        """Ré-entraîne l'ensemble sur les données capturées avec protection
        anti-empoisonnement (même logique que MLModel.retrain_on_new_data)."""
        if min_samples is None:
            min_samples = int(os.environ.get("ML_MIN_TRAINING_SAMPLES", "50"))

        app_env = os.environ.get("APP_ENV", "development").lower()
        retraining_approved = os.environ.get("ML_RETRAINING_APPROVED", "0") == "1"

        if app_env == "production" and not retraining_approved:
            logger.warning(
                "Ré-entraînement continu bloqué en production.",
                reason="retraining_not_approved",
            )
            return {
                "status": "skipped",
                "reason": "retraining_not_approved",
                "n_samples": 0,
            }

        db = DatabaseManager()
        samples = db.get_ml_training_data(limit=5000)

        if len(samples) < min_samples:
            logger.info(
                "Ré-entraînement ignoré : pas assez d'échantillons.",
                n_samples=len(samples),
                min_samples=min_samples,
            )
            return {
                "status": "skipped",
                "reason": "insufficient_samples",
                "n_samples": len(samples),
            }

        # Parser les échantillons
        X_rows: list[list[float]] = []
        y_rows: list[int] = []
        for features_json, label in samples:
            try:
                feats = json.loads(features_json)
                if len(feats) != len(self.features):
                    continue
                X_rows.append([float(v) for v in feats])
                y_rows.append(int(label))
            except (json.JSONDecodeError, ValueError, TypeError):
                continue

        if len(X_rows) < min_samples:
            return {
                "status": "skipped",
                "reason": "insufficient_valid_samples",
                "n_samples": len(X_rows),
            }

        X = np.array(X_rows, dtype=float)
        y = np.array(y_rows, dtype=int)

        try:
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )
        except ValueError:
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42
            )

        # Nouvel ensemble candidat
        rf_base = RandomForestClassifier(
            n_estimators=200, max_depth=20, random_state=42, n_jobs=1
        )
        candidate_rf = CalibratedClassifierCV(
            rf_base, method="isotonic", cv=3
        )
        candidate_rf.fit(X_train, y_train)

        X_normal = X_train[y_train == 0]
        candidate_iso = None
        if len(X_normal) > 10:
            candidate_iso = IsolationForest(
                contamination=0.1, random_state=42, n_jobs=1
            )
            candidate_iso.fit(X_normal)

        y_pred = candidate_rf.predict(X_test)
        test_accuracy = float(accuracy_score(y_test, y_pred))

        try:
            cv_scores = cross_val_score(
                candidate_rf, X_train, y_train, cv=3, n_jobs=1
            )
            cv_accuracy = float(cv_scores.mean())
        except Exception:
            cv_accuracy = test_accuracy

        current_acc = self.last_accuracy if self.last_accuracy > 0 else 0.0
        deployed = False
        reason = ""

        if cv_accuracy < 0.80:
            reason = "rejected_below_min_accuracy"
            logger.warning(
                "Ré-entraînement continu : candidat rejeté (accuracy sous seuil).",
                cv_accuracy=round(cv_accuracy, 4),
                min_accuracy=0.80,
            )
        elif cv_accuracy >= current_acc - accuracy_margin:
            self.rf_calibrated = candidate_rf
            self.rf_model = candidate_rf
            self.iso_model = candidate_iso
            self.is_trained = True
            self.last_accuracy = cv_accuracy
            self._last_train_X_sample = np.asarray(X_train, dtype=np.float32)[:1]
            self.save_ensemble()
            deployed = True
            reason = "deployed"
            logger.info(
                "Ré-entraînement continu : nouveau modèle déployé.",
                cv_accuracy=round(cv_accuracy, 4),
            )
        else:
            reason = "rejected"
            logger.warning(
                "Ré-entraînement continu : candidat rejeté (dégradation).",
                cv_accuracy=round(cv_accuracy, 4),
                current_accuracy=round(current_acc, 4),
            )

        self.training_history.append({
            "timestamp": time.time(),
            "accuracy": float(cv_accuracy),
            "deployed": deployed,
            "reason": reason,
            "n_samples": len(X_rows),
        })

        return {
            "status": "completed",
            "reason": reason,
            "deployed": deployed,
            "n_samples": len(X_rows),
            "cv_accuracy": round(cv_accuracy, 4),
            "test_accuracy": round(test_accuracy, 4),
            "previous_accuracy": round(current_acc, 4),
        }
