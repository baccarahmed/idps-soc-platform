"""Surveillance du drift de distribution des features pour la couche IA/ML.

Compare la distribution des features entrantes (fenetre glissante) avec la
distribution d'entrainement sauvegardee dans ``drift_reference.json``.

Deux tests sont utilises :
  * **PSI** (Population Stability Index) par feature : mesure le deplacement
    de la distribution par bins de percentiles. Seuil par defaut 0.2
    (configurable via ``ML_DRIFT_PSI_THRESHOLD``).
  * **Test de Kolmogorov-Smirnov** : test non parametrique sur les echantillons
    bruts. Seuil p-valeur par defaut 0.05
    (configurable via ``ML_DRIFT_KS_P_VALUE_THRESHOLD``).

Le module est **fail-open** : toute erreur est journalisee et ne bloque jamais
la detection. Un nombre minimum d'echantillons est requis avant evaluation
(``ML_DRIFT_MIN_SAMPLES``, defaut 100) pour eviter les faux positifs.

Les logs sont emis au format JSON via le logger de ``agent.ml_model`` pour
coherence avec le reste de la couche ML.
"""
from __future__ import annotations

import json
import logging
import math
import os
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

try:
    from scipy import stats
    _SCIPY_AVAILABLE = True
except ImportError:  # pragma: no cover — scipy est une dependance de shap
    stats = None  # type: ignore[assignment]
    _SCIPY_AVAILABLE = False

from agent.ml_model import log

# --------------------------------------------------------------------------- configuration

DEFAULT_REFERENCE_FILE = "drift_reference.json"
DEFAULT_PSI_THRESHOLD = 0.2
DEFAULT_KS_P_VALUE_THRESHOLD = 0.05
DEFAULT_MIN_SAMPLES = 100
DEFAULT_CHECK_INTERVAL_SECONDS = 300
N_BINS = 10  # nombre de bins pour le calcul du PSI


class FeatureDriftMonitor:
    """Surveille le drift de distribution des features entrantes.

    :param feature_names: Liste ordonnee des noms de features (doit correspondre
        a celle utilisee par le modele).
    :param reference_file: Chemin du fichier de reference JSON.
    """

    def __init__(
        self,
        feature_names: list[str],
        reference_file: str | None = None,
    ) -> None:
        self.feature_names = list(feature_names)
        self.reference_file = reference_file or os.environ.get(
            "ML_DRIFT_REFERENCE_FILE", DEFAULT_REFERENCE_FILE
        )
        self.reference: dict[str, Any] | None = None
        self._window: list[list[float]] = []
        self._max_window = max(
            int(os.environ.get("ML_DRIFT_WINDOW_SIZE", "1000")),
            self._min_samples(),
        )
        self._last_check: float = 0.0
        self.drift_detected = False
        self.overall_psi = 0.0
        self.features_above_threshold: list[str] = []
        self._load_reference()

    # ------------------------------------------------------------------ configuration helpers

    @staticmethod
    def _min_samples() -> int:
        return int(os.environ.get("ML_DRIFT_MIN_SAMPLES", str(DEFAULT_MIN_SAMPLES)))

    @staticmethod
    def _psi_threshold() -> float:
        return float(os.environ.get("ML_DRIFT_PSI_THRESHOLD", str(DEFAULT_PSI_THRESHOLD)))

    @staticmethod
    def _ks_threshold() -> float:
        return float(
            os.environ.get(
                "ML_DRIFT_KS_P_VALUE_THRESHOLD", str(DEFAULT_KS_P_VALUE_THRESHOLD)
            )
        )

    @staticmethod
    def _check_interval() -> float:
        return float(
            os.environ.get(
                "ML_DRIFT_CHECK_INTERVAL_SECONDS", str(DEFAULT_CHECK_INTERVAL_SECONDS)
            )
        )

    # ------------------------------------------------------------------ reference

    def _load_reference(self) -> None:
        """Charge le fichier de reference s'il existe."""
        if not os.path.exists(self.reference_file):
            log(
                logging.INFO,
                "Aucune reference de drift trouvee : surveillance inactive.",
                reference_file=self.reference_file,
            )
            return
        try:
            with open(self.reference_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            stats_ref = data.get("training_statistics", {})
            if not all(name in stats_ref for name in self.feature_names):
                log(
                    logging.WARNING,
                    "Reference de drift incomplete : surveillance inactive.",
                    attendu=len(self.feature_names),
                    present=len(stats_ref),
                )
                return
            self.reference = data
            log(
                logging.INFO,
                "Reference de drift chargee.",
                reference_file=self.reference_file,
                n_features=len(self.feature_names),
            )
        except Exception as exc:  # noqa: BLE001
            log(
                logging.WARNING,
                "Erreur chargement reference de drift.",
                error=str(exc),
            )
            self.reference = None

    @staticmethod
    def save_reference(
        feature_names: list[str],
        X: np.ndarray,
        output_file: str | None = None,
        model_info: dict[str, Any] | None = None,
        dataset_source: str = "",
    ) -> bool:
        """Genere le fichier de reference depuis les donnees d'entrainement.

        :param feature_names: Noms des features dans l'ordre des colonnes de X.
        :param X: Matrice (n_samples, n_features) des donnees d'entrainement.
        :param output_file: Chemin de sortie.
        :param model_info: Informations sur le modele (hyperparametres).
        :param dataset_source: Nom/source du dataset.
        :return: True si la sauvegarde a reussi.
        """
        try:
            output_file = output_file or os.environ.get(
                "ML_DRIFT_REFERENCE_FILE", DEFAULT_REFERENCE_FILE
            )
            rng = np.random.default_rng(42)  # echantillonnage reproductible
            X = np.asarray(X, dtype=float)
            if X.ndim != 2 or X.shape[1] != len(feature_names):
                raise ValueError(
                    f"Dimensions incoherentes : X={X.shape}, features={len(feature_names)}"
                )
            stats_by_feature: dict[str, Any] = {}
            for idx, name in enumerate(feature_names):
                col = X[:, idx]
                # Bins PSI bases sur les percentiles de la distribution reelle.
                # Les bornes restent FINIES : json.dump ecrirait sinon
                # Infinity, invalide pour les validateurs JSON stricts.
                p_values = [float(np.percentile(col, p)) for p in (5, 25, 50, 75, 95)]
                span = max(float(np.ptp(col)), 1.0)
                edges = (
                    [float(np.min(col)) - span]
                    + p_values
                    + [float(np.max(col)) + span]
                )
                ref_counts, _ = np.histogram(col, bins=edges)
                ref_proportions = ref_counts / max(len(col), 1)
                stats_by_feature[name] = {
                    "type": "numeric",
                    "count": int(len(col)),
                    "mean": round(float(np.mean(col)), 6),
                    "std": round(float(np.std(col)), 6),
                    "min": round(float(np.min(col)), 6),
                    "max": round(float(np.max(col)), 6),
                    "percentiles": {
                        "p5": round(p_values[0], 6),
                        "p25": round(p_values[1], 6),
                        "p50": round(p_values[2], 6),
                        "p75": round(p_values[3], 6),
                        "p95": round(p_values[4], 6),
                    },
                    "psi_edges": [round(v, 6) for v in edges],
                    "psi_ref_proportions": [
                        round(float(v), 6) for v in ref_proportions
                    ],
                    # Echantillon reel (max 200 valeurs) pour le test KS.
                    # Sans cela, une approximation normale donnerait des
                    # faux positifs sur les features discretes/asymetriques.
                    "ks_reference_sample": [
                        round(float(v), 6)
                        for v in rng.choice(col, size=min(200, len(col)), replace=False)
                    ],
                    "skewness": round(float(_skewness(col)), 6),
                    "kurtosis": round(float(_kurtosis(col)), 6),
                }

            from datetime import datetime, timezone

            payload = {
                "metadata": {
                    "generated_at": datetime.now(timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                    "generator": "idps-ml-drift-monitor v1.0.0",
                    "model_version": (model_info or {}).get(
                        "model_version", "ensemble_rf_iso_v1"
                    ),
                    "dataset_source": dataset_source,
                    "n_training_samples": int(X.shape[0]),
                    "feature_count": len(feature_names),
                    "schema_version": "1.0",
                },
                "model_info": model_info or {},
                "drift_thresholds": {
                    "psi_threshold": FeatureDriftMonitor._psi_threshold(),
                    "ks_p_value_threshold": FeatureDriftMonitor._ks_threshold(),
                    "min_samples_for_drift_check": FeatureDriftMonitor._min_samples(),
                    "drift_check_interval_seconds": FeatureDriftMonitor._check_interval(),
                    "severity_levels": {
                        "low": 0.1,
                        "medium": 0.2,
                        "high": 0.3,
                        "critical": 0.5,
                    },
                },
                "training_statistics": stats_by_feature,
                "drift_results_placeholder": {
                    "last_check": None,
                    "drift_detected": False,
                    "overall_psi": None,
                    "features_above_threshold": [],
                    "status": "pending",
                },
            }
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
            log(
                logging.INFO,
                "Reference de drift sauvegardee.",
                reference_file=output_file,
                n_features=len(feature_names),
            )
            return True
        except Exception as exc:  # noqa: BLE001 — fail-open
            log(
                logging.WARNING,
                "Impossible de sauvegarder la reference de drift.",
                error=str(exc),
            )
            return False

    # ------------------------------------------------------------------ observation

    def observe(self, features: list[float]) -> None:
        """Ajoute un echantillon de features a la fenetre glissante."""
        if len(features) != len(self.feature_names):
            return
        try:
            self._window.append([float(v) for v in features])
        except (ValueError, TypeError):
            return
        if len(self._window) > self._max_window:
            self._window.pop(0)

    def check_if_due(self, now: float | None = None) -> dict[str, Any] | None:
        """Declenche la verification si l'intervalle est ecoule.

        :return: Dictionnaire de resultat ou None si aucune verification.
        """
        now = now if now is not None else time.time()
        if self.reference is None:
            return None
        if now - self._last_check < self._check_interval():
            return None
        self._last_check = now
        return self.check_now()

    def check_now(self) -> dict[str, Any] | None:
        """Compare la fenetre courante a la reference.

        :return: Resultat du test de drift ou None si pas assez d'echantillons.
        """
        if self.reference is None:
            return None
        min_samples = self._min_samples()
        if len(self._window) < min_samples:
            return None

        X = np.asarray(self._window, dtype=float)  # (n_samples, n_features)
        psi_threshold = self._psi_threshold()
        # Correction de Bonferroni : 15 tests KS simultanes avec un seuil
        # de 0.05 donneraient ~0.75 faux positifs par verification.
        ks_threshold = self._ks_threshold() / max(len(self.feature_names), 1)

        above: list[str] = []
        psi_scores: dict[str, float] = {}
        ks_pvalues: dict[str, float] = {}

        for idx, name in enumerate(self.feature_names):
            ref = self.reference["training_statistics"][name]
            current = X[:, idx]

            # --- PSI sur les bins sauvegardes a l'entrainement ---
            edges = ref.get("psi_edges")
            ref_proportions = ref.get("psi_ref_proportions")
            if edges is None or ref_proportions is None:
                # Reference ancienne format : PSI neutre (pas de faux positif).
                psi_scores[name] = 0.0
            else:
                cur_counts, _ = np.histogram(current, bins=edges)
                cur_proportions = cur_counts / max(len(current), 1)
                psi = 0.0
                for r, c in zip(ref_proportions, cur_proportions):
                    r_safe = max(float(r), 1e-6)
                    c_safe = max(float(c), 1e-6)
                    psi += (c_safe - r_safe) * math.log(c_safe / r_safe)
                psi_scores[name] = round(float(psi), 6)

            # --- Test KS (si scipy disponible) ---
            p_value = 1.0
            if _SCIPY_AVAILABLE:
                try:
                    ref_sample = ref.get("ks_reference_sample")
                    if ref_sample:
                        # Echantillon reel de l'entrainement : test KS fiable.
                        p_value = float(
                            stats.ks_2samp(current, np.asarray(ref_sample, dtype=float)).pvalue
                        )
                    else:
                        # Ancienne reference : approximation normale (a priori
                        # moins fiable sur features discretes).
                        ref_sample = _approx_reference_sample(
                            ref, n=min(len(current), 500)
                        )
                        p_value = float(stats.ks_2samp(current, ref_sample).pvalue)
                except Exception:  # noqa: BLE001
                    p_value = 1.0
            ks_pvalues[name] = round(p_value, 6)

            if psi > psi_threshold or (
                _SCIPY_AVAILABLE and p_value < ks_threshold
            ):
                above.append(name)

        overall_psi = round(float(np.mean(list(psi_scores.values()))), 6)
        detected = len(above) > 0
        self.drift_detected = detected
        self.overall_psi = overall_psi
        self.features_above_threshold = above

        result = {
            "timestamp": time.time(),
            "drift_detected": detected,
            "overall_psi": overall_psi,
            "n_samples": len(self._window),
            "psi_by_feature": psi_scores,
            "ks_pvalues": ks_pvalues,
            "features_above_threshold": above,
        }

        if detected:
            log(
                logging.WARNING,
                "Drift de distribution detecte sur les features ML.",
                status="drift_detected",
                overall_psi=overall_psi,
                n_features_concernees=len(above),
                features=above[:5],
            )
        else:
            log(
                logging.INFO,
                "Verification de drift : aucune derive detectee.",
                status="no_drift",
                overall_psi=overall_psi,
                n_samples=len(self._window),
            )
        return result


# --------------------------------------------------------------------------- helpers


def _skewness(values: np.ndarray) -> float:
    """Asymetrie (moment d'ordre 3 standardise)."""
    m = float(np.mean(values))
    s = float(np.std(values))
    if s == 0.0:
        return 0.0
    return float(np.mean(((values - m) / s) ** 3))


def _kurtosis(values: np.ndarray) -> float:
    """Kurtosis (moment d'ordre 4 standardise, convention Pearson)."""
    m = float(np.mean(values))
    s = float(np.std(values))
    if s == 0.0:
        return 0.0
    return float(np.mean(((values - m) / s) ** 4) - 3.0)


def _approx_reference_sample(ref: dict[str, Any], n: int = 500) -> np.ndarray:
    """Reconstruit un echantillon approximatif depuis les statistiques sauvegardees.

    Genere des valeurs normales autour de la moyenne avec l'ecart-type de
    reference, bornees entre min et max. Utilise uniquement pour le test KS
    lorsque les donnees brutes d'entrainement ne sont pas disponibles.
    """
    np.random.seed(42)
    mean = float(ref["mean"])
    std = max(float(ref["std"]), 1e-6)
    lo = float(ref["min"])
    hi = float(ref["max"])
    sample = np.random.normal(mean, std, n)
    return np.clip(sample, lo, hi)
