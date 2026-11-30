"""Tests adverses L1 : base SQLite idps_data.db — recommandation chiffrement au repos.

Vérifie que :
1. Le commentaire/TODO de recommandation SQLCipher ou chiffrement disque est présent dans database.py.
2. La base de données est créée par défaut (pour pouvoir appliquer chmod 600 au déploiement).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agent.database import DatabaseManager


def test_database_encryption_todo_present() -> None:
    """L1 : la recommandation de chiffrement au repos (SQLCipher/disque) doit être documentée."""
    db_path = Path(__file__).resolve().parent.parent.parent / "agent" / "database.py"
    content = db_path.read_text(encoding="utf-8")
    assert "SQLCipher" in content or "chiffrement au repos" in content.lower()
    assert "chmod 600" in content.lower() or "chmod" in content.lower()


def test_db_file_created_with_default_permissions(tmp_path) -> None:
    """L1 : la base SQLite est créée (les permissions chmod 600 sont à appliquer au déploiement)."""
    db_file = tmp_path / "idps_data.db"

    # Monkeypatch DB_FILE vers un fichier temporaire
    import agent.database as db_module

    original_db_file = db_module.DatabaseManager.DB_FILE
    db_module.DatabaseManager.DB_FILE = str(db_file)

    try:
        db = DatabaseManager()
        # Forcer la création d'une table pour s'assurer que le fichier est écrit
        db._init_db()
        db.close()

        assert db_file.exists(), "Le fichier de base de données doit être créé"

        # Note : en production, il faudrait appliquer chmod 600 sur ce fichier.
        # Ce test vérifie simplement que le fichier existe pour que les permissions puissent être restreintes.
    finally:
        db_module.DatabaseManager.DB_FILE = original_db_file
        if db_file.exists():
            db_file.unlink()
