"""Tests de securite des reglages : refus des secrets par defaut en production (S-0.1).

Verifient que le chargeur de configuration refuse de demarrer quand une valeur
par defaut non securisee ou une valeur vide est detectee alors que
APP_ENV=production.
"""

from __future__ import annotations

import pytest

from soc_platform.config.settings import Settings, get_settings


def _strong_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Definit des secrets forts pour tous les champs sensibles en production."""
    monkeypatch.setenv("APP_ENV", "production")
    # AUTH_DISABLED doit etre false en production pour que le validateur
    # _reject_insecure_defaults s'execute (sinon il sort tot sans verifier).
    monkeypatch.setenv("AUTH_DISABLED", "false")
    monkeypatch.setenv("DB_PASSWORD", "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2")
    monkeypatch.setenv("SOC_API_KEY", "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3")
    monkeypatch.setenv("AGENT_1_KEY", "c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4")
    monkeypatch.setenv("AGENT_2_KEY", "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5")
    monkeypatch.setenv("AGENT_3_KEY", "e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6")
    monkeypatch.setenv("AGENT_BLOCK_KEY", "f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7")


def test_development_tolerates_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """En developpement, les valeurs par defaut sont tolerees (avertissement only).

    DB_PASSWORD peut venir du .env local ou de la valeur par defaut du code;
    l'important est qu'elle soit presente et non vide.
    """
    monkeypatch.setenv("APP_ENV", "development")
    get_settings.cache_clear()
    settings = Settings()
    assert settings.app_env == "development"
    assert settings.db_password  # non vide (par defaut ou depuis .env)


def test_production_rejects_empty_db_password(monkeypatch: pytest.MonkeyPatch) -> None:
    _strong_settings(monkeypatch)
    # POSTGRES_PASSWORD est l'alias verifie en premier par AliasChoices et
    # vient du .env ; il faut aussi le vider.
    monkeypatch.setenv("POSTGRES_PASSWORD", "")
    monkeypatch.setenv("DB_PASSWORD", "")
    get_settings.cache_clear()
    try:
        Settings()
    except Exception as exc:  # ValueError, ou ValidationError enveloppe par Pydantic v2
        assert "Refus de demarrage" in str(exc)
    else:
        raise AssertionError(
            "Settings() aurait du lever en production avec DB_PASSWORD vide"
        )


def test_production_rejects_empty_soc_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    _strong_settings(monkeypatch)
    monkeypatch.setenv("SOC_API_KEY", "")
    get_settings.cache_clear()
    try:
        Settings()
    except Exception as exc:
        assert "Refus de demarrage" in str(exc)
    else:
        raise AssertionError(
            "Settings() aurait du lever en production avec SOC_API_KEY vide"
        )


def test_production_rejects_empty_agent_block_key(monkeypatch: pytest.MonkeyPatch) -> None:
    _strong_settings(monkeypatch)
    monkeypatch.setenv("AGENT_BLOCK_KEY", "")
    get_settings.cache_clear()
    try:
        Settings()
    except Exception as exc:
        assert "Refus de demarrage" in str(exc)
    else:
        raise AssertionError(
            "Settings() aurait du lever avec AGENT_BLOCK_KEY vide en production"
        )


def test_production_accepts_strong_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    _strong_settings(monkeypatch)
    get_settings.cache_clear()
    settings = Settings()
    assert settings.app_env == "production"
    assert settings.database_url.startswith("postgresql+asyncpg://")
    assert "soc_dev_password" not in settings.database_url


def test_production_rejects_empty_agent_key(monkeypatch: pytest.MonkeyPatch) -> None:
    _strong_settings(monkeypatch)
    monkeypatch.setenv("AGENT_2_KEY", "")
    get_settings.cache_clear()
    try:
        Settings()
    except Exception as exc:
        assert "Refus de demarrage" in str(exc)
    else:
        raise AssertionError(
            "Settings() aurait du lever avec une cle agent vide en production"
        )
