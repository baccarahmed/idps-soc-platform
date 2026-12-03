"""Indicateur de menace v1 : agrégation déterministe et explicable de signaux existants.

Ce module est volontairement pur (aucune E/S, aucune dépendance) : il ne fait que
normaliser des signaux déjà calculés par la plateforme. Il n'introduit aucun
nouveau modèle opaque : le score ML reste un signal pondéré parmi d'autres.

Propriété centrale : la somme des contributions des facteurs est égale au score.
Un signal absent n'est jamais considéré comme « sûr » : il reçoit une valeur
neutre (0,5 pour TI/ML, 0 pour les signaux d'absence de pression) et fait baisser
la confiance.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

FORMULA_VERSION = "v1"
TREND_LIMIT = 10.0

# clé, libellé français, poids, valeur de repli si le signal est absent
FACTOR_SPECS: tuple[tuple[str, str, float, float], ...] = (
    ("severity", "Pression de sévérité", 0.30, 0.0),
    ("threat_intelligence", "Verdicts threat intelligence", 0.20, 0.5),
    ("ml", "Score de détection IA", 0.15, 0.5),
    ("critical_assets", "Actifs critiques ciblés", 0.15, 0.0),
    ("lateral_movement", "Mouvement latéral", 0.10, 0.0),
    ("mitre_breadth", "Étendue des techniques MITRE", 0.10, 0.0),
)

LEVEL_LABELS: dict[str, str] = {
    "faible": "Faible",
    "modere": "Modéré",
    "eleve": "Élevé",
    "critique": "Critique",
}


def _unit(value: Any) -> float:
    """Conversion robuste d'une valeur numérique dans [0, 1]."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0
    if number != number:  # NaN
        return 0.0
    return max(0.0, min(1.0, number))


def _score(value: Any) -> float:
    """Conversion d'un score 0..100 pour la fenêtre précédente."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0
    if number != number:
        return 0.0
    return max(0.0, min(100.0, number))


def _level(score: float) -> str:
    if score >= 75.0:
        return "critique"
    if score >= 50.0:
        return "eleve"
    if score >= 25.0:
        return "modere"
    return "faible"


def compute_threat_indicator(
    signals: Mapping[str, Any],
    previous_score: float | None = None,
    window_hours: int = 24,
) -> dict[str, Any]:
    """Calcule l'indicateur de menace.

    ``signals`` contient six clés numériques dans [0, 1]. Une valeur ``None``
    signale une donnée absente. ``previous_score`` est le score de la fenêtre
    précédente (0..100) ; la tendance est plafonnée à ±10 points.

    Retourne un dictionnaire sérialisable, dont la somme des
    ``contribution`` des ``factors`` est égale à ``score`` au dixième près
    (les contributions sont des flottants arrondis à une décimale).
    """
    factors: list[dict[str, Any]] = []
    available_weight = 0.0
    warnings: list[str] = []

    for key, label, weight, fallback in FACTOR_SPECS:
        raw = signals.get(key)
        available = raw is not None
        if available:
            available_weight += weight
        else:
            warnings.append(f"Signal indisponible : {label.lower()}.")
        effective = _unit(raw) if available else fallback
        factors.append(
            {
                "key": key,
                "label": label,
                "value": round(effective, 4) if available else None,
                "weight": weight,
                "available": available,
                "contribution": round(weight * 100.0 * effective, 1),
            }
        )

    base = sum(factor["contribution"] for factor in factors)
    if previous_score is None:
        warnings.append("Aucune fenêtre précédente : tendance non calculable.")
        trend = 0.0
    else:
        trend = round(max(-TREND_LIMIT, min(TREND_LIMIT, base - _score(previous_score))), 1)

    score = round(max(0.0, min(100.0, base + trend)), 1)
    # Le facteur « tendance » absorbe le bornage éventuel du score : l'égalité
    # somme(contributions) == score reste vraie même aux bornes 0 et 100.
    applied_trend = round(score - base, 1)
    factors.append(
        {
            "key": "trend",
            "label": "Tendance (fenêtre précédente)",
            "value": None,
            "weight": 0.0,
            "available": previous_score is not None,
            "contribution": applied_trend,
        }
    )

    total_weight = sum(weight for _, _, weight, _ in FACTOR_SPECS)
    confidence = round(available_weight / total_weight, 2)
    if confidence < 0.75:
        warnings.append("Confiance faible : score à interpréter avec prudence.")

    level = _level(score)
    return {
        "score": score,
        "level": level,
        "level_label": LEVEL_LABELS[level],
        "trend": applied_trend,
        "confidence": confidence,
        "factors": factors,
        "warnings": warnings,
        "formula_version": FORMULA_VERSION,
        "window_hours": window_hours,
    }
