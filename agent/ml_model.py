"""Gestion du modèle de Machine Learning pour la détection d'anomalies et de balisage C2 (beaconing).

Supporte deux modes d'entrainement :

  * Dataset simule (mode degrade, pas de dependance externe) ;
  * Dataset reel UNSW-NB15 / CIC-IDS via un fichier CSV (chemin dans la
    variable d'environnement ``ML_DATASET_PATH``).

SECURITE (P0-1 / migration ONNX) : l'ancienne sérialisation ``pickle``
permettait l'exécution de code arbitraire lors du chargement d'un fichier
piégé car pickle invoque des méthodes arbitraires (reduce, __reduce__…).
Le format de déploiement est désormais **ONNX** : les fichiers .onnx sont
vérifiés par HMAC-SHA-256 puis exécutés par ``onnxruntime``, sans jamais
désérialiser de code Python. Les .pkl ne subsistent que comme artefact
d'entraînement / d'explicabilité (SHAP) et ne sont chargés qu'en fallback
explicitement vérifié par HMAC.

Aucun secret n'est en dur. Les logs sont emis au format JSON (niveau INFO
minimum) pour l'observabilite du SOC.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import secrets
import sys
import warnings
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import cross_val_score, train_test_split
from sklearn.svm import SVC

from agent.database import DatabaseManager
from agent.onnx_converter import (
    convert_model_to_onnx,
)
from agent.onnx_converter import (
    is_available as onnx_is_available,
)
from agent.onnx_converter import (
    load_session as load_onnx_session,
)
from agent.onnx_converter import (
    predict_classification as predict_onnx_classification,
)

# --------------------------------------------------------------------------- helpers HMAC partages

_HMAC_KEY_ENV = "ML_MODEL_HMAC_KEY"
# F-13 : plus aucune clé faible figée dans le code pour SIGNER un artefact.
# En développement, une clé éphémère par processus permet aux tests de signer
# puis recharger un modèle ; elle n'est jamais réutilisable entre deux processus.
_DEV_SIGNING_KEY = secrets.token_bytes(32)
# Ancienne clé publique, acceptée en lecture SEULEMENT en développement afin de
# pouvoir charger les artefacts historiques. Production : refusée (voir
# verify_file_hmac). Cette valeur n'est jamais utilisée pour signer.
_LEGACY_VERIFICATION_KEY = b"idps-ml-model-default-key-change-me"
# Valeurs d'origine, avant tout monkeypatch de test sur MLModel.MODEL_FILE.
_DEFAULT_MODEL_FILE = "ml_model.pkl"
_DEFAULT_BEACON_MODEL_FILE = "ml_beaconing.pkl"


def _is_production() -> bool:
    return os.environ.get("APP_ENV", "development") == "production"


def _hmac_key() -> bytes:
    """Cle HMAC de signature : configuration obligatoire en production (F-13)."""
    configured = os.environ.get(_HMAC_KEY_ENV, "").strip()
    if configured:
        if _is_production() and len(configured) < 32:
            raise ValueError(
                "ML_MODEL_HMAC_KEY doit contenir au moins 32 caracteres en production."
            )
        return configured.encode("utf-8")
    if _is_production():
        raise ValueError("ML_MODEL_HMAC_KEY est obligatoire en production (F-13).")
    return _DEV_SIGNING_KEY


def verify_file_hmac(path: str, reference: str | None) -> bool:
    """Verifie une empreinte avec la cle courante (et l'ancienne en dev uniquement).

    La cle historique ne sert qu'a la verification de compatibilite : elle ne
    peut plus etre utilisee pour produire une nouvelle signature.
    """
    if not reference:
        return False
    try:
        with open(path, "rb") as handle:
            content = handle.read()
    except OSError:
        return False
    keys = [_hmac_key()]
    if not _is_production():
        keys.append(_LEGACY_VERIFICATION_KEY)
    for key in keys:
        digest = hmac.new(key, content, hashlib.sha256).hexdigest()
        if hmac.compare_digest(digest, reference):
            return True
    return False


def compute_file_hmac(path: str) -> str:
    """Calcule l'empreinte HMAC-SHA-256 d'un fichier (modele ONNX ou .pkl)."""
    with open(path, "rb") as f:
        return hmac.new(_hmac_key(), f.read(), hashlib.sha256).hexdigest()


def read_reference_hmac(hmac_file: str, env_name: str | None = None) -> str | None:
    """Lit l'empreinte de reference depuis l'env ou le fichier .sha256.

    ``env_name`` permet de donner un nom explicite pour les artefacts ONNX
    (``ML_MODEL_ONNX_HMAC``) car ``Path(...).stem`` contiendrait un point.
    """
    name = env_name or Path(hmac_file).stem.upper() + "_HMAC"
    env_value = os.environ.get(name, "").strip()
    if env_value:
        return env_value
    if os.path.exists(hmac_file):
        try:
            return Path(hmac_file).read_text(encoding="utf-8").strip()
        except OSError:
            return None
    return None


def write_reference_hmac(hmac_file: str, model_path: str) -> None:
    """Ecrit l'empreinte HMAC du fichier de modele apres sauvegarde fiable."""
    try:
        digest = compute_file_hmac(model_path)
        Path(hmac_file).write_text(digest + "\n", encoding="utf-8")
        log(
            logging.INFO,
            "Empreinte d'integrite ML mise a jour.",
            hmac_file=hmac_file,
        )
    except OSError as exc:
        log(
            logging.WARNING,
            "Impossible d'ecrire l'empreinte d'integrite ML.",
            hmac_file=hmac_file,
            error=str(exc),
        )


# --------------------------------------------------------------------------- logging JSON structure


class _JsonFormatter(logging.Formatter):
    """Formateur de logs JSON pour l'observabilite du composant ML."""

    def format(self, record: logging.LogRecord) -> str:
        log_obj: dict[str, Any] = {
            "level": record.levelname,
            "timestamp": self.formatTime(record, datefmt="%Y-%m-%dT%H:%M:%SZ"),
            "service": "ml-model",
            "message": record.getMessage(),
        }
        if record.exc_info:
            log_obj["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_obj, ensure_ascii=False)


_logger = logging.getLogger("ml-model")
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(_JsonFormatter())
_logger.addHandler(_handler)
_logger.setLevel(logging.INFO)


def log(level: int, msg: str, **extra: Any) -> None:
    """Emet un log JSON structure."""
    _logger.log(level, msg, extra=extra)


# --------------------------------------------------------------------------- modele ML


class MLModel:
    """
    Gestion du modele de Machine Learning pour la detection d'anomalies.
    Utilise RandomForestClassifier ou SVM.

    Caracteristiques par defaut (11 colonnes) :
        packet_rate, unique_ports, syn_count, udp_count, packet_size_avg,
        unique_dst_ips, connection_duration, tcp_flags_variety, payload_size_avg,
        bytes_in_out_ratio, unique_dst_ports_per_conn
    """

    # Artefacts de deploiement : ONNX (sur, non executable) puis .pkl
    # (legacy / SHAP uniquement, charge sous verification HMAC).
    MODEL_FILE = _DEFAULT_MODEL_FILE
    BEACON_MODEL_FILE = _DEFAULT_BEACON_MODEL_FILE
    ONNX_MODEL_FILE = "ml_model.onnx"
    BEACON_ONNX_MODEL_FILE = "ml_beaconing.onnx"

    # Empreintes HMAC separees des fichiers de modele.
    MODEL_HMAC_FILE = "ml_model.sha256"
    BEACON_MODEL_HMAC_FILE = "ml_beaconing.sha256"
    ONNX_MODEL_HMAC_FILE = "ml_model.onnx.sha256"
    BEACON_ONNX_HMAC_FILE = "ml_beaconing.onnx.sha256"

    # Aliases conserves pour compatibilite avec les tests/tests adverses.
    _HMAC_KEY_ENV = _HMAC_KEY_ENV
    # Alias legacy : valeur generatee par processus, jamais une cle figee.
    _DEFAULT_HMAC_KEY = _DEV_SIGNING_KEY

    # C2 : seuil d'acceptation d'un modele re-entraine en production (H4).
    ML_RETRAIN_MIN_ACCURACY_DEFAULT = 0.80

    DEFAULT_FEATURES: list[str] = [
        "packet_rate",
        "unique_ports",
        "syn_count",
        "udp_count",
        "packet_size_avg",
        "unique_dst_ips",
        "connection_duration",
        "tcp_flags_variety",
        "payload_size_avg",
        "bytes_in_out_ratio",
        "unique_dst_ports_per_conn",
    ]

    def __init__(
        self,
        model_type: str = "RandomForest",
        feature_columns: list[str] | None = None,
    ) -> None:
        """
        Initialise le modele.

        :param model_type: Type de modele ('RandomForest' ou 'SVM').
        :param feature_columns: Colonnes de features (défaut : DEFAULT_FEATURES).
        """
        self.model_type = model_type
        self.model: Any = None
        self.onnx_session: Any = None
        self._last_train_X_sample: np.ndarray | None = None
        self.features = feature_columns or list(self.DEFAULT_FEATURES)
        self.target = "label"
        self.is_trained = False
        # R3 : accuracy du modèle courant (utilisée pour la protection anti-empoisonnement).
        self.last_accuracy: float = 0.0
        self._load_model()

        # Modele beaconing separat (entraine sur des sequences de connexions).
        self.beacon_model: Any = None
        self.beacon_onnx_session: Any = None
        self._last_beacon_X_sample: np.ndarray | None = None
        self.beacon_is_trained = False
        self._load_beacon_model()

    # ------------------------------------------------------------------ chargement / sauvegarde

    def _load_model(self) -> None:
        """Charge le modele d'anomalie.

        Ordre de priorite :
          1. **ONNX** (format de deploiement) : HMAC verifie puis session
             ``onnxruntime``, sans aucune deserialisation Python ;
          2. **.pkl legacy** : uniquement si aucun .onnx n'est present, avec
             verification HMAC avant ``joblib.load``. Ce chemin est deprecie
             et journalise ; il assure la retrocompatibilite des anciens
             artefacts.
        """
        if not hasattr(self, "onnx_session"):
            self.onnx_session = None
        onnx_path = self._deployment_onnx_path(
            self.MODEL_FILE, _DEFAULT_MODEL_FILE, self.ONNX_MODEL_FILE
        )
        onnx_hmac_file = onnx_path + ".sha256"

        # --- 1. Chargement ONNX (chemin sur) -------------------------------
        if os.path.exists(onnx_path):
            reference_hmac = read_reference_hmac(onnx_hmac_file, "ML_MODEL_ONNX_HMAC")
            # F-13 : une signature absente est refusee au meme titre qu'une
            # signature invalide (plus de chargement a l'aveugle).
            if not verify_file_hmac(onnx_path, reference_hmac):
                log(
                    logging.ERROR,
                    "Signature HMAC ONNX absente ou invalide : chargement refuse.",
                    model_file=onnx_path,
                )
                raise ValueError("Integrite du modele ML compromise")
            session = load_onnx_session(onnx_path)
            if session is None:
                log(
                    logging.ERROR,
                    "Session ONNX indisponible pour le modele d'anomalie.",
                    model_file=onnx_path,
                )
                raise ValueError("Session ONNX indisponible")
            self.onnx_session = session
            self.model = None
            self.is_trained = True
            log(
                logging.INFO,
                "Modele d'anomalie charge depuis ONNX.",
                model_file=onnx_path,
            )
            return

        # --- 2. Fallback .pkl legacy (HMAC oblige) -------------------------
        if not os.path.exists(self.MODEL_FILE):
            log(
                logging.INFO,
                "Aucun modele d'anomalie existant : entrainement requis.",
                model_file=self.MODEL_FILE,
            )
            return
        log(
            logging.WARNING,
            "Modele ONNX absent : fallback .pkl deprecated (HMAC verifie).",
            model_file=self.MODEL_FILE,
        )
        reference_hmac = self._read_reference_hmac(self.MODEL_HMAC_FILE)
        if not verify_file_hmac(self.MODEL_FILE, reference_hmac):
            log(
                logging.ERROR,
                "Signature HMAC absente ou invalide : chargement refuse.",
                model_file=self.MODEL_FILE,
            )
            raise ValueError("Integrite du modele ML compromise")
        try:
            with warnings.catch_warnings(record=True) as w:
                warnings.simplefilter("always")
                with open(self.MODEL_FILE, "rb") as f:
                    self.model = joblib.load(f)
                for warning in w:
                    if "InconsistentVersionWarning" in str(warning.message):
                        log(
                            logging.WARNING,
                            "Modele cree avec une version differente de scikit-learn : reentrainement requis.",
                            model_file=self.MODEL_FILE,
                        )
                        self.model = None
                        self.is_trained = False
                        return
            # R2 retrocompatibilite : ancien .pkl avec un nombre de features different.
            if hasattr(self.model, "n_features_in_"):
                n_features_pkl = int(self.model.n_features_in_)
                if n_features_pkl != len(self.features):
                    log(
                        logging.WARNING,
                        "Incoherence de features : le .pkl contient %d features, le modele en attend %d. Re-entrainement requis.",
                        n_features_pkl,
                        len(self.features),
                    )
                    self.model = None
                    self.is_trained = False
                    return
            self.is_trained = True
            log(
                logging.INFO,
                "Modele d'anomalie charge (legacy .pkl).",
                model_file=self.MODEL_FILE,
            )
        except ValueError:
            raise
        except Exception as exc:  # noqa: BLE001 — log explicite requis
            log(
                logging.ERROR,
                "Erreur lors du chargement du modele d'anomalie.",
                model_file=self.MODEL_FILE,
                error=str(exc),
            )
            self.model = None
            self.is_trained = False

    def save_model(self) -> None:
        """Sauvegarde le modele d'anomalie.

        Le fichier **.onnx** est l'artefact de deploiement : il est signe par
        HMAC et sera utilise au chargement suivant. Le .pkl est conserve
        uniquement pour le retraining / SHAP et reste signe lui aussi.
        """
        if self.model is None:
            log(logging.WARNING, "Aucun modele d'anomalie a sauvegarder.")
            return
        onnx_path = self._deployment_onnx_path(
            self.MODEL_FILE, _DEFAULT_MODEL_FILE, self.ONNX_MODEL_FILE
        )
        onnx_hmac_file = onnx_path + ".sha256"

        # Artefact legacy / SHAP (jamais charge en production si ONNX present).
        with open(self.MODEL_FILE, "wb") as f:
            joblib.dump(self.model, f)
        self._write_reference_hmac(self.MODEL_HMAC_FILE)

        # Artefact de deploiement ONNX.
        if onnx_is_available():
            X_sample = self._last_train_X_sample
            if X_sample is None:
                n = len(self.features)
                X_sample = np.zeros((1, n), dtype=np.float32)
            data = convert_model_to_onnx(
                self.model,
                X_sample,
                model_kind="classifier",
                output_path=onnx_path,
            )
            if data is None:
                log(
                    logging.WARNING,
                    "Conversion ONNX impossible : le modele restera en fallback .pkl.",
                    model_file=self.MODEL_FILE,
                )
            else:
                self._write_reference_hmac(onnx_hmac_file, onnx_path)
                # Rafraichir la session courante pour rester coherent apres
                # un re-entrainement en cours de processus.
                self.onnx_session = load_onnx_session(onnx_path)
                log(
                    logging.INFO,
                    "Modele d'anomalie sauvegarde au format ONNX.",
                    model_file=onnx_path,
                )
        else:
            log(
                logging.WARNING,
                "ONNX indisponible : sauvegarde .pkl seule (fallback).",
                model_file=self.MODEL_FILE,
            )

        log(
            logging.INFO,
            "Modele d'anomalie sauvegarde.",
            model_file=self.MODEL_FILE,
        )

    # ------------------------------------------------------------------ C2 : helpers d'integrite HMAC

    def _hmac_key(self) -> bytes:
        """Retourne la cle HMAC (variable d'env ou defaut pedagogique)."""
        return _hmac_key()

    def _compute_file_hmac(self, path: str) -> str:
        """Calcule l'empreinte HMAC-SHA-256 d'un fichier."""
        return compute_file_hmac(path)

    def _read_reference_hmac(self, hmac_file: str) -> str | None:
        """Lit l'empreinte de reference depuis l'env ou le fichier .sha256."""
        return read_reference_hmac(hmac_file)

    def _write_reference_hmac(self, hmac_file: str, model_path: str | None = None) -> None:
        """Ecrit l'empreinte du modele apres sauvegarde fiable.

        ``model_path`` permet de signer un artefact ONNX ; sans argument,
        conserve le comportement legacy (.pkl) attendu par les tests C2.
        """
        if model_path is None:
            model_path = (
                self.MODEL_FILE if hmac_file == self.MODEL_HMAC_FILE else self.BEACON_MODEL_FILE
            )
        write_reference_hmac(hmac_file, model_path)

    @staticmethod
    def _deployment_onnx_path(pkl_path: str, default_pkl: str, default_onnx: str) -> str:
        """Resout le .onnx associe a un .pkl (chemins temporaires inclus).

        Quand un test remplace ``MODEL_FILE`` par un chemin temporaire, on
        cherche le .onnx a cote de ce fichier plutot que dans le repertoire
        courant : cela preserve l'isolation des tests.
        """
        if pkl_path == default_pkl:
            return default_onnx
        return str(Path(pkl_path).with_suffix(".onnx"))

    def _enforce_production_accuracy(self, accuracy: float) -> None:
        """L3 : en production, refuser de deploiement un modele dont l'accuracy
        est sous le seuil minimal configure (ML_RETRAIN_MIN_ACCURACY, defaut
        0.80). En developpement, seule une alerte est loggee.
        """
        if os.environ.get("APP_ENV", "development").lower() != "production":
            return
        min_acc = float(
            os.environ.get("ML_RETRAIN_MIN_ACCURACY", str(self.ML_RETRAIN_MIN_ACCURACY_DEFAULT))
        )
        if accuracy < min_acc:
            log(
                logging.ERROR,
                "Accuracy du modele sous le seuil minimal en production : deploiement refuse.",
                accuracy=round(float(accuracy), 4),
                min_accuracy=min_acc,
            )
            raise ValueError(
                f"L3 : accuracy du modele ({accuracy:.4f}) sous le seuil minimal "
                f"en production ({min_acc}). Deploiement refuse."
            )

    def _load_beacon_model(self) -> None:
        """Charge le modele beaconing (ONNX prioritaire, .pkl legacy HMAC)."""
        if not hasattr(self, "beacon_onnx_session"):
            self.beacon_onnx_session = None
        onnx_path = self._deployment_onnx_path(
            self.BEACON_MODEL_FILE,
            _DEFAULT_BEACON_MODEL_FILE,
            self.BEACON_ONNX_MODEL_FILE,
        )
        onnx_hmac_file = onnx_path + ".sha256"

        # --- 1. Chargement ONNX --------------------------------------------
        if os.path.exists(onnx_path):
            reference_hmac = read_reference_hmac(onnx_hmac_file, "ML_BEACONING_ONNX_HMAC")
            if not verify_file_hmac(onnx_path, reference_hmac):
                log(
                    logging.ERROR,
                    "Signature HMAC beaconing ONNX absente ou invalide : chargement refuse.",
                    model_file=onnx_path,
                )
                raise ValueError("Integrite du modele ML compromise")
            session = load_onnx_session(onnx_path)
            if session is None:
                log(
                    logging.ERROR,
                    "Session ONNX indisponible pour le modele beaconing.",
                    model_file=onnx_path,
                )
                raise ValueError("Session ONNX indisponible")
            self.beacon_onnx_session = session
            self.beacon_model = None
            self.beacon_is_trained = True
            log(
                logging.INFO,
                "Modele beaconing charge depuis ONNX.",
                model_file=onnx_path,
            )
            return

        # --- 2. Fallback .pkl legacy ---------------------------------------
        if not os.path.exists(self.BEACON_MODEL_FILE):
            log(
                logging.INFO,
                "Aucun modele beaconing existant : entrainement requis.",
                model_file=self.BEACON_MODEL_FILE,
            )
            return
        log(
            logging.WARNING,
            "Modele beaconing ONNX absent : fallback .pkl deprecated (HMAC verifie).",
            model_file=self.BEACON_MODEL_FILE,
        )
        reference_hmac = self._read_reference_hmac(self.BEACON_MODEL_HMAC_FILE)
        if not verify_file_hmac(self.BEACON_MODEL_FILE, reference_hmac):
            log(
                logging.ERROR,
                "Signature HMAC beaconing absente ou invalide : chargement refuse.",
                model_file=self.BEACON_MODEL_FILE,
            )
            raise ValueError("Integrite du modele ML compromise")
        try:
            with warnings.catch_warnings(record=True) as w:
                warnings.simplefilter("always")
                with open(self.BEACON_MODEL_FILE, "rb") as f:
                    self.beacon_model = joblib.load(f)
                for warning in w:
                    if "InconsistentVersionWarning" in str(warning.message):
                        log(
                            logging.WARNING,
                            "Modele beaconing cree avec une version differente de scikit-learn.",
                            model_file=self.BEACON_MODEL_FILE,
                        )
                        self.beacon_model = None
                        self.beacon_is_trained = False
                        return
            self.beacon_is_trained = True
            log(
                logging.INFO,
                "Modele beaconing charge (legacy .pkl).",
                model_file=self.BEACON_MODEL_FILE,
            )
        except ValueError:
            raise
        except Exception as exc:  # noqa: BLE001 — log explicite requis
            log(
                logging.ERROR,
                "Erreur lors du chargement du modele beaconing.",
                model_file=self.BEACON_MODEL_FILE,
                error=str(exc),
            )
            self.beacon_model = None
            self.beacon_is_trained = False

    def save_beacon_model(self) -> None:
        """Sauvegarde le modele beaconing (ONNX + .pkl legacy/SHAP)."""
        if self.beacon_model is None:
            log(logging.WARNING, "Aucun modele beaconing a sauvegarder.")
            return
        onnx_path = self._deployment_onnx_path(
            self.BEACON_MODEL_FILE,
            _DEFAULT_BEACON_MODEL_FILE,
            self.BEACON_ONNX_MODEL_FILE,
        )
        onnx_hmac_file = onnx_path + ".sha256"
        with open(self.BEACON_MODEL_FILE, "wb") as f:
            joblib.dump(self.beacon_model, f)
        self._write_reference_hmac(self.BEACON_MODEL_HMAC_FILE)

        if onnx_is_available():
            X_sample = self._last_beacon_X_sample
            if X_sample is None:
                X_sample = np.zeros((1, 6), dtype=np.float32)
            data = convert_model_to_onnx(
                self.beacon_model,
                X_sample,
                model_kind="classifier",
                output_path=onnx_path,
            )
            if data is None:
                log(
                    logging.WARNING,
                    "Conversion ONNX beaconing impossible : fallback .pkl.",
                    model_file=self.BEACON_MODEL_FILE,
                )
            else:
                self._write_reference_hmac(onnx_hmac_file, onnx_path)
                self.beacon_onnx_session = load_onnx_session(onnx_path)
                log(
                    logging.INFO,
                    "Modele beaconing sauvegarde au format ONNX.",
                    model_file=onnx_path,
                )
        else:
            log(
                logging.WARNING,
                "ONNX indisponible : sauvegarde beaconing .pkl seule (fallback).",
                model_file=self.BEACON_MODEL_FILE,
            )

        log(
            logging.INFO,
            "Modele beaconing sauvegarde.",
            model_file=self.BEACON_MODEL_FILE,
        )

    # ------------------------------------------------------------------ generation dataset simule (mode degrade)

    def _generate_simulated_dataset(self, n_samples: int = 1000) -> pd.DataFrame:
        """Genere un dataset simule pour l'entrainement (mode degrade)."""
        np.random.seed(42)

        n_normal = int(n_samples * 0.8)
        normal_data = {
            "packet_rate": np.random.normal(loc=50, scale=10, size=n_normal),
            "unique_ports": np.random.randint(low=1, high=10, size=n_normal),
            "syn_count": np.random.randint(low=0, high=5, size=n_normal),
            "udp_count": np.random.randint(low=0, high=5, size=n_normal),
            "packet_size_avg": np.random.normal(loc=150, scale=50, size=n_normal),
            "unique_dst_ips": np.random.randint(low=1, high=3, size=n_normal),
            # --- Nouvelles features (R2) : trafic normal, valeurs basses/stables ---
            "connection_duration": np.random.normal(loc=60, scale=20, size=n_normal),
            "tcp_flags_variety": np.random.randint(low=1, high=4, size=n_normal),
            "payload_size_avg": np.random.normal(loc=120, scale=40, size=n_normal),
            "bytes_in_out_ratio": np.random.normal(loc=1.0, scale=0.3, size=n_normal),
            "unique_dst_ports_per_conn": np.random.randint(low=1, high=3, size=n_normal),
            "label": np.zeros(n_normal, dtype=int),
        }

        n_attack = n_samples - n_normal
        attack_data = {
            "packet_rate": np.concatenate(
                [
                    np.random.normal(loc=200, scale=30, size=n_attack // 2),
                    np.random.normal(loc=100, scale=20, size=n_attack - n_attack // 2),
                ]
            ),
            "unique_ports": np.concatenate(
                [
                    np.random.randint(low=1, high=5, size=n_attack // 2),
                    np.random.randint(low=20, high=50, size=n_attack - n_attack // 2),
                ]
            ),
            "syn_count": np.concatenate(
                [
                    np.random.randint(low=50, high=100, size=n_attack // 2),
                    np.random.randint(low=0, high=10, size=n_attack - n_attack // 2),
                ]
            ),
            "udp_count": np.concatenate(
                [
                    np.random.randint(low=0, high=5, size=n_attack // 2),
                    np.random.randint(low=50, high=100, size=n_attack - n_attack // 2),
                ]
            ),
            "packet_size_avg": np.random.normal(loc=100, scale=30, size=n_attack),
            "unique_dst_ips": np.concatenate(
                [
                    np.random.randint(low=1, high=2, size=n_attack // 2),
                    np.random.randint(low=5, high=20, size=n_attack - n_attack // 2),
                ]
            ),
            # --- Nouvelles features (R2) : trafic attaque, valeurs élevées/volatiles ---
            "connection_duration": np.concatenate(
                [
                    np.random.normal(
                        loc=5, scale=3, size=n_attack // 2
                    ),  # connexions éclairs (scan)
                    np.random.normal(
                        loc=300, scale=100, size=n_attack - n_attack // 2
                    ),  # connexions longues (C2/exfil)
                ]
            ),
            "tcp_flags_variety": np.concatenate(
                [
                    np.random.randint(low=1, high=3, size=n_attack // 2),
                    np.random.randint(low=5, high=10, size=n_attack - n_attack // 2),
                ]
            ),
            "payload_size_avg": np.concatenate(
                [
                    np.random.normal(loc=40, scale=15, size=n_attack // 2),
                    np.random.normal(loc=500, scale=200, size=n_attack - n_attack // 2),
                ]
            ),
            "bytes_in_out_ratio": np.concatenate(
                [
                    np.random.normal(
                        loc=0.1, scale=0.1, size=n_attack // 2
                    ),  # beaucoup plus de in que out (scan)
                    np.random.normal(
                        loc=5.0, scale=2.0, size=n_attack - n_attack // 2
                    ),  # exfil vers l'extérieur
                ]
            ),
            "unique_dst_ports_per_conn": np.concatenate(
                [
                    np.random.randint(low=10, high=50, size=n_attack // 2),  # scan de ports
                    np.random.randint(low=1, high=5, size=n_attack - n_attack // 2),
                ]
            ),
            "label": np.ones(n_attack, dtype=int),
        }

        df = pd.concat(
            [pd.DataFrame(normal_data), pd.DataFrame(attack_data)],
            ignore_index=True,
        )
        for col in self.features:
            df[col] = df[col].apply(lambda x: max(0, x))

        return df.sample(frac=1).reset_index(drop=True)

    # ------------------------------------------------------------------ entrainement sur dataset reel (CSV)

    def train_from_csv(
        self,
        csv_path: str,
        label_column: str = "label",
        feature_columns: list[str] | None = None,
        test_size: float = 0.2,
        random_state: int = 42,
        max_rows: int | None = None,
    ) -> dict[str, float]:
        """Entraine le modele sur un dataset CSV reel (UNSW-NB15 / CIC-IDS).

        :param csv_path: Chemin vers le fichier CSV du dataset.
        :param label_column: Nom de la colonne cible (defaut: 'label').
        :param feature_columns: Colonnes de features (defaut: DEFAULT_FEATURES).
        :param test_size: Proportion de donnees de test.
        :param random_state: Graine pour la reproductibilite.
        :return: Dictionnaire metriques (accuracy, precision, recall, f1).
        """
        path = os.path.expanduser(csv_path)
        if not os.path.exists(path):
            raise FileNotFoundError(f"Dataset introuvable : {path}")

        log(
            logging.INFO,
            "Chargement du dataset reel.",
            csv_path=path,
            label_column=label_column,
        )

        from agent.dataset_adapter import load_dataset

        prepared = load_dataset(
            path,
            feature_columns or list(self.DEFAULT_FEATURES),
            label_column=label_column,
            max_rows=max_rows,
            random_state=random_state,
        )
        features = prepared.features
        X = prepared.X
        y = prepared.y

        log(
            logging.INFO,
            "Dataset reel adapte.",
            format=prepared.source_format,
            n_rows=prepared.n_rows,
            n_features=len(features),
        )

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )

        log(
            logging.INFO,
            "Entrainement du modele sur dataset reel.",
            model_type=self.model_type,
            n_train=len(X_train),
            n_test=len(X_test),
        )

        if self.model_type == "RandomForest":
            self.model = RandomForestClassifier(n_estimators=100, random_state=random_state)
        elif self.model_type == "SVM":
            self.model = SVC(kernel="linear", random_state=random_state)
        else:
            raise ValueError("Type de modele non supporte. Utilisez 'RandomForest' ou 'SVM'.")

        self.model.fit(X_train, y_train)
        self.is_trained = True
        self.features = features
        self.target = label_column
        self._last_train_X_sample = np.asarray(X_train, dtype=np.float32)[:1]

        y_pred = self.model.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        self.last_accuracy = float(accuracy)
        report = classification_report(y_test, y_pred, zero_division=0, output_dict=True)

        precision = report.get("weighted avg", {}).get("precision", 0.0)
        recall = report.get("weighted avg", {}).get("recall", 0.0)
        f1 = report.get("weighted avg", {}).get("f1-score", 0.0)

        log(
            logging.INFO,
            "Entrainement termine.",
            model_type=self.model_type,
            accuracy=round(float(accuracy), 4),
            precision=round(float(precision), 4),
            recall=round(float(recall), 4),
            f1=round(float(f1), 4),
        )

        # L3 : en production, refuser de deploiement un modele dont l'accuracy
        # est sous le seuil minimal (ML_RETRAIN_MIN_ACCURACY).
        self._enforce_production_accuracy(accuracy)

        self.save_model()

        return {
            "accuracy": float(accuracy),
            "precision": float(precision),
            "recall": float(recall),
            "f1": float(f1),
        }

    def train_model(self, n_samples: int = 1000) -> dict[str, float]:
        """Entraine le modele sur des donnees simulees (mode degrade)."""
        log(
            logging.INFO,
            "Generation du dataset simule.",
            n_samples=n_samples,
        )
        df = self._generate_simulated_dataset(n_samples)

        X = df[self.features]
        y = df[self.target]

        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

        log(
            logging.INFO,
            "Entrainement du modele (simule).",
            model_type=self.model_type,
            n_train=len(X_train),
            n_test=len(X_test),
        )

        if self.model_type == "RandomForest":
            self.model = RandomForestClassifier(n_estimators=100, random_state=42)
        elif self.model_type == "SVM":
            self.model = SVC(kernel="linear", random_state=42)
        else:
            raise ValueError("Type de modele non supporte. Utilisez 'RandomForest' ou 'SVM'.")

        self.model.fit(X_train, y_train)
        self.is_trained = True
        self._last_train_X_sample = np.asarray(X_train, dtype=np.float32)[:1]

        y_pred = self.model.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        self.last_accuracy = float(accuracy)
        report = classification_report(y_test, y_pred, zero_division=0, output_dict=True)

        precision = report.get("weighted avg", {}).get("precision", 0.0)
        recall = report.get("weighted avg", {}).get("recall", 0.0)
        f1 = report.get("weighted avg", {}).get("f1-score", 0.0)

        log(
            logging.INFO,
            "Entrainement simule termine.",
            model_type=self.model_type,
            accuracy=round(float(accuracy), 4),
            precision=round(float(precision), 4),
            recall=round(float(recall), 4),
            f1=round(float(f1), 4),
        )

        # L3 : en production, refuser de deploiement un modele dont l'accuracy
        # est sous le seuil minimal (ML_RETRAIN_MIN_ACCURACY).
        self._enforce_production_accuracy(accuracy)

        self.save_model()

        return {
            "accuracy": float(accuracy),
            "precision": float(precision),
            "recall": float(recall),
            "f1": float(f1),
        }

    # ------------------------------------------------------------------ prediction anomalie

    def predict_attack(self, features: list[int | float]) -> int:
        """
        Predit si un ensemble de caracteristiques indique une attaque.

        :param features: Liste des valeurs de caracteristiques.
        :return: 1 si attaque, 0 si normal.
        """
        onnx_session = getattr(self, "onnx_session", None)
        if not self.is_trained or (self.model is None and onnx_session is None):
            log(
                logging.WARNING,
                "Modele d'anomalie non entraine : retour 0 (Normal).",
            )
            return 0

        if len(features) != len(self.features):
            log(
                logging.ERROR,
                "Nombre de caracteristiques incorrect.",
                attendu=len(self.features),
                recu=len(features),
            )
            return 0

        # Chemin sur : inference ONNX, aucune deserialisation Python.
        if onnx_session is not None:
            result = predict_onnx_classification(onnx_session, features)
            if result is None:
                log(logging.ERROR, "Inference ONNX impossible : retour 0 (Normal).")
                return 0
            return result[0]

        data = pd.DataFrame([features], columns=self.features)
        prediction = self.model.predict(data)
        return int(prediction[0])

    def predict_attack_with_confidence(self, features: list[int | float]) -> tuple[int, float]:
        """
        Predit si un ensemble de caracteristiques indique une attaque avec un
        score de confiance (probabilite).

        Utilise predict_proba() quand disponible (RandomForest) ; sinon
        decision_function() passe dans une sigmoïde (SVM) ; sinon retourne
        1.0 / 0.0 selon la classe prédite.

        :param features: Liste des valeurs de caracteristiques.
        :return: Tuple (classe, proba) avec classe in {0, 1} et proba in [0, 1].
        """
        onnx_session = getattr(self, "onnx_session", None)
        if not self.is_trained or (self.model is None and onnx_session is None):
            log(
                logging.WARNING,
                "Modele d'anomalie non entraine : retour (0, 0.0).",
            )
            return (0, 0.0)

        if len(features) != len(self.features):
            log(
                logging.ERROR,
                "Nombre de caracteristiques incorrect.",
                attendu=len(self.features),
                recu=len(features),
            )
            return (0, 0.0)

        # Chemin sur : inference ONNX avec confiance calibree par le modele.
        if onnx_session is not None:
            result = predict_onnx_classification(onnx_session, features)
            if result is None:
                log(
                    logging.ERROR,
                    "Inference ONNX impossible : retour (0, 0.0).",
                )
                return (0, 0.0)
            return result

        data = pd.DataFrame([features], columns=self.features)
        prediction = int(self.model.predict(data)[0])

        proba = 0.0
        try:
            if hasattr(self.model, "predict_proba"):
                probas = self.model.predict_proba(data)[0]
                classes = list(self.model.classes_)
                if prediction in classes:
                    idx = classes.index(prediction)
                    proba = float(probas[idx])
                else:
                    proba = float(max(probas))
            elif hasattr(self.model, "decision_function"):
                # SVM : score brute passe dans une sigmoïde pour obtenir une proba
                df = float(self.model.decision_function(data)[0])
                proba = 1.0 / (1.0 + math.exp(-df))
            else:
                proba = 1.0 if prediction == 1 else 0.0
        except Exception as exc:  # noqa: BLE001 — fallback prudent
            log(
                logging.WARNING,
                "Impossible de calculer la proba de confiance, fallback binaire.",
                error=str(exc),
            )
            proba = 1.0 if prediction == 1 else 0.0

        # Clamp dans [0, 1] par securite
        proba = max(0.0, min(1.0, proba))
        return (prediction, proba)

    # ------------------------------------------------------------------ detection beaconing par ML

    def train_beaconing_from_csv(
        self,
        csv_path: str,
        label_column: str = "is_beacon",
        feature_columns: list[str] | None = None,
        test_size: float = 0.2,
        random_state: int = 42,
    ) -> dict[str, float]:
        """Entraine un modele de detection beaconing sur un dataset CSV.

        Les features attendues pour le beaconing sont typiquement :
        intervalle_moyen, ecart_type_intervalle, cv, nb_connexions,
        diversite_ports, diversite_ips.

        :param csv_path: Chemin vers le fichier CSV du dataset beaconing.
        :param label_column: Colonne cible (defaut: 'is_beacon').
        :param feature_columns: Colonnes de features (defaut: beacon features).
        :param test_size: Proportion de donnees de test.
        :param random_state: Graine pour la reproductibilite.
        :return: Dictionnaire metriques.
        """
        path = os.path.expanduser(csv_path)
        if not os.path.exists(path):
            raise FileNotFoundError(f"Dataset beaconing introuvable : {path}")

        log(
            logging.INFO,
            "Chargement du dataset beaconing reel.",
            csv_path=path,
            label_column=label_column,
        )

        df = pd.read_csv(path)
        beacon_features = feature_columns or [
            "intervalle_moyen",
            "ecart_type_intervalle",
            "cv",
            "nb_connexions",
            "diversite_ports",
            "diversite_ips",
        ]

        missing = [c for c in beacon_features + [label_column] if c not in df.columns]
        if missing:
            raise ValueError(
                f"Colonnes manquantes dans le dataset beaconing : {missing}. "
                f"Colonnes disponibles : {list(df.columns)}"
            )

        X = df[beacon_features]
        y = df[label_column]

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )

        log(
            logging.INFO,
            "Entrainement du modele beaconing.",
            model_type=self.model_type,
            n_train=len(X_train),
            n_test=len(X_test),
        )

        if self.model_type == "RandomForest":
            self.beacon_model = RandomForestClassifier(n_estimators=100, random_state=random_state)
        elif self.model_type == "SVM":
            self.beacon_model = SVC(kernel="linear", random_state=random_state)
        else:
            raise ValueError("Type de modele non supporte. Utilisez 'RandomForest' ou 'SVM'.")

        self.beacon_model.fit(X_train, y_train)
        self.beacon_is_trained = True
        self._last_beacon_X_sample = np.asarray(X_train, dtype=np.float32)[:1]

        y_pred = self.beacon_model.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        report = classification_report(y_test, y_pred, zero_division=0, output_dict=True)

        precision = report.get("weighted avg", {}).get("precision", 0.0)
        recall = report.get("weighted avg", {}).get("recall", 0.0)
        f1 = report.get("weighted avg", {}).get("f1-score", 0.0)

        log(
            logging.INFO,
            "Entrainement beaconing termine.",
            model_type=self.model_type,
            accuracy=round(float(accuracy), 4),
            precision=round(float(precision), 4),
            recall=round(float(recall), 4),
            f1=round(float(f1), 4),
        )

        self.save_beacon_model()

        return {
            "accuracy": float(accuracy),
            "precision": float(precision),
            "recall": float(recall),
            "f1": float(f1),
        }

    def predict_beaconing(self, features: list[int | float]) -> int:
        """
        Predit si une sequence de connexions est un balisage C2 (beaconing).

        :param features: [intervalle_moyen, ecart_type_intervalle, cv, nb_connexions,
                         diversite_ports, diversite_ips].
        :return: 1 si beaconing, 0 si normal.
        """
        beacon_session = getattr(self, "beacon_onnx_session", None)
        if not self.beacon_is_trained or (self.beacon_model is None and beacon_session is None):
            log(
                logging.WARNING,
                "Modele beaconing non entraine : retour 0 (Normal).",
            )
            return 0

        expected = len(
            [
                "intervalle_moyen",
                "ecart_type_intervalle",
                "cv",
                "nb_connexions",
                "diversite_ports",
                "diversite_ips",
            ]
        )
        if len(features) != expected:
            log(
                logging.ERROR,
                "Nombre de caracteristiques beaconing incorrect.",
                attendu=expected,
                recu=len(features),
            )
            return 0

        if beacon_session is not None:
            result = predict_onnx_classification(beacon_session, features)
            if result is None:
                log(logging.ERROR, "Inference ONNX beaconing impossible : retour 0.")
                return 0
            return result[0]

        data = pd.DataFrame(
            [features],
            columns=[
                "intervalle_moyen",
                "ecart_type_intervalle",
                "cv",
                "nb_connexions",
                "diversite_ports",
                "diversite_ips",
            ],
        )
        prediction = self.beacon_model.predict(data)
        return int(prediction[0])

    # ------------------------------------------------------------------ R3 : apprentissage continu (ré-entraînement périodique)

    def retrain_on_new_data(
        self,
        min_samples: int | None = None,
        cv_folds: int = 3,
        accuracy_margin: float = 0.02,
    ) -> dict[str, Any] | None:
        """
        Ré-entraîne le modèle sur les données capturées (ml_training_data) avec
        protection anti-empoisonnement.

        Le nouveau modèle (candidat) n'est déployé que si sa précision estimée
        par validation croisée n'est pas significativement inférieure à celle du
        modèle courant. Sinon, rollback (le modèle courant est conservé).

        :param min_samples: Nombre minimum d'échantillons requis (défaut :
            variable ML_MIN_TRAINING_SAMPLES, 50).
        :param cv_folds: Nombre de plis pour la validation croisée.
        :param accuracy_margin: Marge de tolérance sous laquelle le candidat
            est rejeté (dégradation relative au modèle courant).
        :return: Dictionnaire avec le résultat (ou None si pas assez de données).
        """
        # H4 : en production, le ré-entraînement automatique est désactivé
        # tant qu'un analyste senior n'a pas approuvé le nouveau jeu
        # d'entraînement (flag ML_RETRAINING_APPROVED=1).
        if min_samples is None:
            min_samples = int(os.environ.get("ML_MIN_TRAINING_SAMPLES", "50"))

        app_env = os.environ.get("APP_ENV", "development").lower()
        retraining_approved = os.environ.get("ML_RETRAINING_APPROVED", "0") == "1"
        min_accuracy = float(
            os.environ.get("ML_RETRAIN_MIN_ACCURACY", str(self.ML_RETRAIN_MIN_ACCURACY_DEFAULT))
        )

        if app_env == "production" and not retraining_approved:
            log(
                logging.WARNING,
                "Ré-entraînement continu bloqué en production : approbation "
                "analyste senior requise (ML_RETRAINING_APPROVED=1).",
            )
            return {
                "status": "skipped",
                "reason": "retraining_not_approved",
                "n_samples": 0,
                "min_samples": min_samples,
            }

        db = DatabaseManager()
        samples = db.get_ml_training_data(limit=5000)

        if len(samples) < min_samples:
            log(
                logging.INFO,
                "Ré-entraînement ignoré : pas assez d'échantillons.",
                n_samples=len(samples),
                min_samples=min_samples,
            )
            return {
                "status": "skipped",
                "reason": "insufficient_samples",
                "n_samples": len(samples),
                "min_samples": min_samples,
            }

        # Parse des échantillons (features JSON + label).
        X_rows: list[list[float]] = []
        y_rows: list[int] = []
        for features_json, label in samples:
            try:
                feats = json.loads(features_json)
                if len(feats) != len(self.features):
                    continue  # ignore les échantillons au mauvais format
                X_rows.append([float(v) for v in feats])
                y_rows.append(int(label))
            except (json.JSONDecodeError, ValueError, TypeError):
                continue  # ignore les échantillons corrompus

        if len(X_rows) < min_samples:
            log(
                logging.WARNING,
                "Ré-entraînement ignoré : trop peu d'échantillons valides après parse.",
                n_valid=len(X_rows),
                min_samples=min_samples,
            )
            return {
                "status": "skipped",
                "reason": "insufficient_valid_samples",
                "n_samples": len(X_rows),
                "min_samples": min_samples,
            }

        X = np.array(X_rows, dtype=float)
        y = np.array(y_rows, dtype=int)

        # Split train/test (stratifié si les deux classes sont présentes).
        try:
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )
        except ValueError:
            # Pas assez de classes pour stratifier : split simple.
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42
            )

        # Entraînement du candidat (même type que le modèle courant).
        if self.model_type == "RandomForest":
            candidate = RandomForestClassifier(n_estimators=100, random_state=42)
        elif self.model_type == "SVM":
            candidate = SVC(kernel="linear", random_state=42, probability=True)
        else:
            raise ValueError("Type de modèle non supporté. Utilisez 'RandomForest' ou 'SVM'.")

        candidate.fit(X_train, y_train)
        y_pred = candidate.predict(X_test)
        test_accuracy = float(accuracy_score(y_test, y_pred))

        # Validation croisée sur le candidat pour estimer la généralisation.
        try:
            cv_scores = cross_val_score(candidate, X_train, y_train, cv=cv_folds, n_jobs=1)
            cv_accuracy = float(cv_scores.mean())
        except Exception as exc:  # noqa: BLE001
            log(
                logging.WARNING,
                "Validation croisée impossible, utilisation de l'accuracy de test.",
                error=str(exc),
            )
            cv_accuracy = test_accuracy

        # Protection anti-empoisonnement : le candidat doit égaler ou dépasser
        # le modèle courant (dans la marge de tolérance) ET respecter le seuil
        # d'accuracy minimal configuré (H4).
        current_acc = self.last_accuracy if self.last_accuracy > 0 else 0.0
        deployed = False
        reason = ""

        if cv_accuracy < min_accuracy:
            # Seuil d'accuracy minimal non atteint : rejet pour éviter
            # le déploiement d'un modèle trop dégradé (empoisonnement).
            reason = "rejected_below_min_accuracy"
            log(
                logging.WARNING,
                "Ré-entraînement continu : candidat rejeté (accuracy sous le seuil minimal).",
                cv_accuracy=round(cv_accuracy, 4),
                test_accuracy=round(test_accuracy, 4),
                min_accuracy=min_accuracy,
                current_accuracy=round(current_acc, 4),
            )
        elif cv_accuracy >= current_acc - accuracy_margin:
            # Déploiement du candidat.
            self.model = candidate
            self.is_trained = True
            self.last_accuracy = cv_accuracy
            self._last_train_X_sample = np.asarray(X_train, dtype=np.float32)[:1]
            self.save_model()
            deployed = True
            reason = "deployed"
            log(
                logging.INFO,
                "Ré-entraînement continu : nouveau modèle déployé.",
                cv_accuracy=round(cv_accuracy, 4),
                test_accuracy=round(test_accuracy, 4),
                previous_accuracy=round(current_acc, 4),
            )
        else:
            # Rejet : le modèle courant est conservé (rollback).
            reason = "rejected"
            log(
                logging.WARNING,
                "Ré-entraînement continu : candidat rejeté (risque d'empoisonnement / dégradation).",
                cv_accuracy=round(cv_accuracy, 4),
                test_accuracy=round(test_accuracy, 4),
                current_accuracy=round(current_acc, 4),
                margin=accuracy_margin,
            )

        return {
            "status": "completed",
            "reason": reason,
            "deployed": deployed,
            "n_samples": len(X_rows),
            "cv_accuracy": round(cv_accuracy, 4),
            "test_accuracy": round(test_accuracy, 4),
            "previous_accuracy": round(current_acc, 4),
        }


# Exemple d'utilisation (pour les tests)
if __name__ == "__main__":
    ml_system = MLModel(model_type="RandomForest")

    if not ml_system.is_trained:
        ml_system.train_model(n_samples=2000)

    normal_features = [55, 5, 2, 1, 160, 2, 60, 2, 120, 1.0, 2]
    pred_normal = ml_system.predict_attack(normal_features)
    log(
        logging.INFO,
        "Prediction ML (exemple __main__).",
        features=normal_features,
        prediction="Attaque" if pred_normal == 1 else "Normal",
    )

    syn_flood_features = [250, 3, 80, 5, 100, 1, 5, 1, 40, 0.1, 10]
    pred_attack = ml_system.predict_attack(syn_flood_features)
    log(
        logging.INFO,
        "Prediction ML (exemple __main__).",
        features=syn_flood_features,
        prediction="Attaque" if pred_attack == 1 else "Normal",
    )
