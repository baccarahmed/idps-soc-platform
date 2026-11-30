"""Tests adverses M4 : blacklist.txt chemin absolu canonique + validation liste blanche.

Vérifie que :
1. BLACKLIST_FILE est un chemin absolu canonique (plus de chemin relatif).
2. _validate_blacklist_path rejette le path traversal (../, ../etc/passwd).
3. _validate_blacklist_path rejette les chemins absolus hors des répertoires autorisés.
4. _validate_blacklist_path accepte les chemins dans data/ et la racine du projet.
"""

from __future__ import annotations

import os

import pytest

from agent.prevention import PreventionSystem


def test_blacklist_file_is_absolute_canonical() -> None:
    """M4 : BLACKLIST_FILE doit être un chemin absolu."""
    ps = PreventionSystem.__new__(PreventionSystem)
    assert os.path.isabs(ps.BLACKLIST_FILE)
    assert "data" in ps.BLACKLIST_FILE
    assert "blacklist.txt" in ps.BLACKLIST_FILE


def test_validate_blacklist_path_rejects_traversal() -> None:
    """M4 : ../ doit être rejeté (traversal de chemin)."""
    ps = PreventionSystem.__new__(PreventionSystem)
    with pytest.raises(ValueError, match="Chemin de liste noire non autorisé"):
        ps._validate_blacklist_path("../etc/passwd")


def test_validate_blacklist_path_rejects_double_dot() -> None:
    """M4 : ..\\ sur Windows ou .. sur Linux doit être rejeté."""
    ps = PreventionSystem.__new__(PreventionSystem)
    with pytest.raises(ValueError, match="Chemin de liste noire non autorisé"):
        ps._validate_blacklist_path("data/../../etc/passwd")


def test_validate_blacklist_path_rejects_absolute_outside() -> None:
    """M4 : un chemin absolu hors zones autorisées doit être rejeté."""
    ps = PreventionSystem.__new__(PreventionSystem)
    with pytest.raises(ValueError, match="Chemin de liste noire non autorisé"):
        ps._validate_blacklist_path("/tmp/blacklist.txt")


def test_validate_blacklist_path_accepts_data_dir(tmp_path) -> None:
    """M4 : un chemin sous data/ est autorisé."""
    ps = PreventionSystem.__new__(PreventionSystem)
    # Créer un répertoire data temporaire
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    # On force les allowed dirs à inclure notre tmp data dir
    ps._BLACKLIST_ALLOWED_DIRS = (
        os.path.abspath(str(data_dir)),
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")),
    )
    result = ps._validate_blacklist_path(str(data_dir / "blacklist.txt"))
    assert os.path.isabs(result)
    assert "data" in result


def test_validate_blacklist_path_accepts_project_root() -> None:
    """M4 : le répertoire racine du projet est autorisé."""
    ps = PreventionSystem.__new__(PreventionSystem)
    project_root = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..")
    )
    result = ps._validate_blacklist_path(os.path.join(project_root, "blacklist.txt"))
    assert os.path.isabs(result)
    assert result == os.path.realpath(project_root + os.sep + "blacklist.txt")
