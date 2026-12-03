"""Tests de la formule v1 de l'indicateur de menace (module pur, sans base de données)."""

from __future__ import annotations

import pytest

from soc_platform.threat.indicator import FACTOR_SPECS, compute_threat_indicator


def _signals(**overrides: float | None) -> dict[str, float | None]:
    values: dict[str, float | None] = {key: 0.0 for key, _, _, _ in FACTOR_SPECS}
    values.update(overrides)
    return values


def test_all_signals_max_gives_critical_score():
    result = compute_threat_indicator(_signals(**{key: 1.0 for key, *_ in FACTOR_SPECS}))
    assert result["score"] == 100.0
    assert result["level"] == "critique"
    assert result["level_label"] == "Critique"
    assert result["confidence"] == 1.0
    assert result["trend"] == 0.0


def test_no_pressure_gives_faible_score():
    result = compute_threat_indicator(_signals())
    assert result["score"] == 0.0
    assert result["level"] == "faible"
    assert result["confidence"] == 1.0


@pytest.mark.parametrize(
    ("signals", "previous"),
    [
        (
            _signals(
                severity=0.8,
                threat_intelligence=1.0,
                ml=0.6,
                critical_assets=0.4,
                lateral_movement=0.2,
                mitre_breadth=0.5,
            ),
            50.0,
        ),
        (_signals(**{key: 1.0 for key, *_ in FACTOR_SPECS}), 0.0),  # bornage à 100
        (_signals(), 100.0),  # bornage à 0
        (_signals(threat_intelligence=None, ml=None), None),
    ],
)
def test_factor_contributions_always_sum_to_score(signals, previous):
    result = compute_threat_indicator(signals, previous_score=previous)
    assert sum(factor["contribution"] for factor in result["factors"]) == pytest.approx(
        result["score"]
    )
    assert 0.0 <= result["score"] <= 100.0


def test_missing_ti_and_ml_are_neutral_and_reduce_confidence():
    result = compute_threat_indicator(
        _signals(
            severity=1.0,
            critical_assets=1.0,
            lateral_movement=1.0,
            mitre_breadth=1.0,
            threat_intelligence=None,
            ml=None,
        )
    )
    by_key = {factor["key"]: factor for factor in result["factors"]}
    assert by_key["threat_intelligence"]["contribution"] == 10.0  # 0,5 × 20
    assert by_key["ml"]["contribution"] == 7.5  # 0,5 × 15
    assert by_key["threat_intelligence"]["available"] is False
    assert result["confidence"] == 0.65
    assert any("threat intelligence" in warning for warning in result["warnings"])
    assert any("prudence" in warning for warning in result["warnings"])


def test_trend_is_signed_capped_and_absent_without_previous_window():
    signals = _signals(severity=1.0, threat_intelligence=1.0, ml=1.0)
    base = 65.0
    up = compute_threat_indicator(signals, previous_score=20.0)
    assert up["trend"] == 10.0  # plafonné malgré un delta de +45
    assert up["score"] == pytest.approx(base + 10.0)

    down = compute_threat_indicator(signals, previous_score=90.0)
    assert down["trend"] == -10.0  # plancher malgré un delta de -25
    assert down["score"] == pytest.approx(base - 10.0)

    without_previous = compute_threat_indicator(signals)
    assert without_previous["trend"] == 0.0
    assert any("fenêtre précédente" in w for w in without_previous["warnings"])


@pytest.mark.parametrize(
    ("signals", "expected_level"),
    [
        (_signals(severity=0.83), "faible"),  # 24,9
        (_signals(severity=0.834), "modere"),  # 25,0
        (_signals(severity=1.0, threat_intelligence=0.997), "modere"),  # 49,9
        (_signals(severity=1.0, threat_intelligence=1.0), "eleve"),  # 50,0
        (
            _signals(severity=1.0, threat_intelligence=1.0, ml=1.0, critical_assets=0.663),
            "eleve",
        ),  # 74,9
        (
            _signals(severity=1.0, threat_intelligence=1.0, ml=1.0, critical_assets=0.667),
            "critique",
        ),  # 75,0
    ],
)
def test_level_thresholds(signals, expected_level):
    assert compute_threat_indicator(signals)["level"] == expected_level


def test_invalid_values_are_clamped_and_result_is_deterministic():
    signals = _signals(
        severity=float("nan"), threat_intelligence="abc", ml=42.0, critical_assets=-3.0
    )
    first = compute_threat_indicator(signals, window_hours=48)
    assert first == compute_threat_indicator(signals, window_hours=48)
    by_key = {factor["key"]: factor for factor in first["factors"]}
    assert by_key["severity"]["value"] == 0.0
    assert by_key["threat_intelligence"]["contribution"] == 0.0
    assert by_key["ml"]["contribution"] == 15.0
    assert by_key["critical_assets"]["contribution"] == 0.0
    assert first["formula_version"] == "v1"
    assert first["window_hours"] == 48
