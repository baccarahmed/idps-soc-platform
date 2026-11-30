"""Vérification de l'ordre de sévérité utilisé par les colonnes « Sév. max ».

Les colonnes ``max_severity`` sont calculées avec ``MAX(severity)`` sur
l'enum PostgreSQL ``severity_level``. Le résultat n'est correct que si
l'enum est déclarée du moins au plus grave — ce test verrouille ce contrat
et la correspondance avec le rang utilisé dans le moteur de corrélation.
"""

from __future__ import annotations

from soc_platform.db.models import SeverityLevel


SEVERITY_RANK = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def test_enum_est_ordonne_du_moins_au_plus_grave() -> None:
    assert [level.value for level in SeverityLevel] == list(SEVERITY_RANK)
    assert list(SeverityLevel) == sorted(SeverityLevel, key=lambda level: SEVERITY_RANK[level.value])


def test_le_rang_le_plus_eleve_est_critical() -> None:
    """En Python, ``max()`` sur un StrEnum compare les chaînes (ordre
    alphabétique) : c'est pourquoi le SOC utilise ``MAX(severity)`` en SQL,
    où l'enum PostgreSQL suit l'ordre de déclaration ci-dessus.
    """
    echantillon = [SeverityLevel.LOW, SeverityLevel.CRITICAL, SeverityLevel.MEDIUM]
    maximum = max(echantillon, key=lambda level: SEVERITY_RANK[level.value])
    assert maximum == SeverityLevel.CRITICAL
    assert SEVERITY_RANK[maximum.value] == max(
        SEVERITY_RANK[level.value] for level in echantillon
    )


def test_toutes_les_severites_sont_des_valeurs_connues() -> None:
    assert set(SEVERITY_RANK) == set(SeverityLevel._value2member_map_)
