"""Utilitaires de conversion et d'inférence ONNX pour la couche ML.

Remplace la deserialisation ``joblib.load`` a chaud par des sessions
``onnxruntime.InferenceSession``, supprimant la surface d'attaque liee
a pickle/joblib sur les fichiers de deploiement (voir TODO dans ml_model.py).

Les modeles sklearn restent serialises en .pkl pour l'entrainement interne,
mais les fichiers de deploiement sont des .onnx verifies par HMAC.
"""

from __future__ import annotations

import logging
import os
from typing import Any

import numpy as np

try:
    import onnxruntime as ort

    _ORT_AVAILABLE = True
except ImportError:  # pragma: no cover — dependance optionnelle
    ort = None  # type: ignore[assignment]
    _ORT_AVAILABLE = False

try:
    from skl2onnx import to_onnx

    _SKL2ONNX_AVAILABLE = True
except ImportError:  # pragma: no cover
    to_onnx = None  # type: ignore[assignment]
    _SKL2ONNX_AVAILABLE = False

logger = logging.getLogger("ml-onnx")


def is_available() -> bool:
    """Retourne True si ONNX Runtime et skl2onnx sont installes."""
    return _ORT_AVAILABLE and _SKL2ONNX_AVAILABLE


def convert_model_to_onnx(
    model: Any,
    X_sample: np.ndarray,
    model_kind: str = "classifier",
    output_path: str | None = None,
) -> bytes | None:
    """Convertit un modele sklearn en ONNX.

    :param model: Modele sklearn entraine (RandomForest, CalibratedClassifierCV,
        IsolationForest, SVC).
    :param X_sample: Echantillon de features pour inferer le schema d'entree
        (dtype float32 recommande).
    :param model_kind: 'classifier' ou 'isolation_forest'.
    :param output_path: Si fourni, ecrit le modele ONNX sur disque.
    :return: Bytes du modele ONNX, ou None si conversion impossible.
    """
    if not _SKL2ONNX_AVAILABLE:
        logger.warning("skl2onnx non installe : conversion ONNX ignoree.")
        return None
    try:
        X = np.asarray(X_sample, dtype=np.float32)
        if X.ndim == 1:
            X = X.reshape(1, -1)
        if model_kind == "isolation_forest":
            # ai.onnx.ml domaine v3 requis pour IsolationForest.
            onx = to_onnx(model, X, target_opset={"": 15, "ai.onnx.ml": 3})
        else:
            onx = to_onnx(model, X, target_opset=15)
        data = onx.SerializeToString()
        if output_path:
            with open(output_path, "wb") as f:
                f.write(data)
        logger.info(
            "Modele converti en ONNX.",
            extra={"kind": model_kind, "bytes": len(data), "path": output_path},
        )
        return data
    except Exception as exc:  # noqa: BLE001 — fail-open
        logger.warning(
            "Conversion ONNX impossible : %s",
            exc,
            extra={"kind": model_kind},
        )
        return None


def load_session(path: str) -> Any | None:
    """Charge un modele ONNX dans une session d'inference.

    :return: InferenceSession ou None si indisponible/erreur.
    """
    if not _ORT_AVAILABLE:
        return None
    if not os.path.exists(path):
        return None
    try:
        options = ort.SessionOptions()
        options.log_severity_level = 3  # reduire le bruit ONNX Runtime
        session = ort.InferenceSession(
            path,
            sess_options=options,
            providers=["CPUExecutionProvider"],
        )
        return session
    except Exception as exc:  # noqa: BLE001
        logger.warning("Chargement ONNX impossible (%s) : %s", path, exc)
        return None


def _outputs_for(session: Any, features: list[float] | np.ndarray) -> list[Any] | None:
    """Execute la session sur un echantillon et retourne les sorties brutes."""
    if session is None:
        return None
    try:
        X = np.asarray(features, dtype=np.float32)
        if X.ndim == 1:
            X = X.reshape(1, -1)
        input_name = session.get_inputs()[0].name
        return session.run(None, {input_name: X})
    except Exception as exc:  # noqa: BLE001
        logger.warning("Inference ONNX impossible : %s", exc)
        return None


def _as_probability_vector(output: Any) -> tuple[np.ndarray, list[int]]:
    """Convertit une sortie ONNX en vecteur de probabilites + classes.

    ``skl2onnx`` serialize les probabilites sklearn sous forme d'une
    sequence de dictionnaires (``[{0: 0.2, 1: 0.8}]``). Les runtimes ou
    conversions externes peuvent aussi produire un tableau dense
    ``[[0.2, 0.8]]`` : les deux formats sont normalises ici.
    """
    arr = np.asarray(output, dtype=object).ravel()
    if arr.size and isinstance(arr[0], dict):
        mapping = arr[0]
        classes = sorted(int(k) for k in mapping.keys())
        values = np.asarray([float(mapping[k]) for k in classes], dtype=float)
        return values, classes
    values = np.asarray(output, dtype=float).ravel()
    return values, list(range(len(values)))


def _looks_like_probabilities(values: np.ndarray) -> bool:
    """True si le vecteur est une distribution de probabilites valide."""
    if values.size == 0:
        return False
    return bool(np.all(values >= -1e-6) and np.all(values <= 1.0 + 1e-6))


def predict_proba(session: Any, features: list[float] | np.ndarray) -> np.ndarray | None:
    """Retourne les probabilites de classe via la session ONNX.

    :return: Array (n_classes,) dans l'ordre des classes triees, ou None.
    """
    outputs = _outputs_for(session, features)
    if outputs is None:
        return None
    try:
        prob_output = None
        for out, meta in zip(outputs, session.get_outputs(), strict=False):
            if "prob" in meta.name.lower():
                prob_output = out
                break
        if prob_output is None:
            prob_output = outputs[0]
        values, _classes = _as_probability_vector(prob_output)
        return values
    except Exception as exc:  # noqa: BLE001
        logger.warning("Inference ONNX (proba) impossible : %s", exc)
        return None


def predict_classification(
    session: Any, features: list[float] | np.ndarray
) -> tuple[int, float] | None:
    """Retourne (classe, confiance) pour un classifieur ONNX.

    La classe est lue dans la sortie ``output_label`` (coherente avec
    ``model.predict`` meme pour un SVC non calibre). La confiance est la
    probabilite de cette classe quand la sortie est une vraie distribution,
    sinon 1.0 (score de decision non calibrage : on ne peut pas le transformer
    en probabilite fiable).
    """
    outputs = _outputs_for(session, features)
    if outputs is None:
        return None
    try:
        label_output = outputs[0]
        for out, meta in zip(outputs, session.get_outputs(), strict=False):
            if "label" in meta.name.lower():
                label_output = out
                break
        prediction = int(np.asarray(label_output).ravel()[0])

        prob_output = None
        for out, meta in zip(outputs, session.get_outputs(), strict=False):
            if "prob" in meta.name.lower():
                prob_output = out
                break
        confidence = 1.0
        if prob_output is not None:
            values, classes = _as_probability_vector(prob_output)
            if _looks_like_probabilities(values):
                if prediction in classes:
                    confidence = float(values[classes.index(prediction)])
                elif 0 <= prediction < len(values):
                    confidence = float(values[prediction])
        return (prediction, max(0.0, min(1.0, confidence)))
    except Exception as exc:  # noqa: BLE001
        logger.warning("Inference ONNX (classification) impossible : %s", exc)
        return None


def predict_score(session: Any, features: list[float] | np.ndarray) -> float | None:
    """Retourne le score de decision (IsolationForest) via la session ONNX.

    Ce score correspond a ``IsolationForest.decision_function`` : plus il est
    bas, plus l'echantillon est anomal.
    """
    outputs = _outputs_for(session, features)
    if outputs is None:
        return None
    try:
        # IsolationForest ONNX produit 'scores' (sortie brute) ; la classe
        # est dans outputs[0]. On retourne le score.
        for out, meta in zip(outputs, session.get_outputs(), strict=False):
            if "score" in meta.name.lower():
                return float(np.asarray(out).ravel()[0])
        return float(np.asarray(outputs[0]).ravel()[0])
    except Exception as exc:  # noqa: BLE001
        logger.warning("Inference ONNX (score) impossible : %s", exc)
        return None
