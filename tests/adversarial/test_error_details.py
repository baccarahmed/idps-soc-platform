"""Tests adverses L2 : détails d'erreur non exposés aux clients.

Vérifie que :
1. server.py ne contient plus `raise HTTPException(500, detail=str(exc))` — les détails sont loggés, pas exposés.
2. main.py ne contient plus `traceback.print_exc()` — logging structuré utilisé à la place.
3. Une erreur interne retourne "Erreur interne du serveur" (ou message générique) sans détail technique.
"""

from __future__ import annotations

from pathlib import Path

import pytest


def test_server_no_str_exc_in_http_exception() -> None:
    """L2 : server.py ne doit pas exposer str(exc) dans HTTPException(500, ...)."""
    server_path = (
        Path(__file__).resolve().parent.parent.parent
        / "soc_platform" / "api" / "server.py"
    )
    content = server_path.read_text(encoding="utf-8")
    # Le pattern dangereux doit être absent
    assert 'detail=str(exc)' not in content
    assert 'detail=str(exc))' not in content


def test_main_no_traceback_print_exc() -> None:
    """L2 : main.py ne doit pas utiliser traceback.print_exc()."""
    main_path = (
        Path(__file__).resolve().parent.parent.parent / "agent" / "main.py"
    )
    content = main_path.read_text(encoding="utf-8")
    assert "traceback.print_exc()" not in content


def test_main_uses_structured_logging() -> None:
    """L2 : main.py doit utiliser le logging structuré (_logger.exception) plutôt que print/traceback."""
    main_path = (
        Path(__file__).resolve().parent.parent.parent / "agent" / "main.py"
    )
    content = main_path.read_text(encoding="utf-8")
    assert "_logger.exception" in content or "logger.exception" in content


def test_server_block_500_generic_message() -> None:
    """L2 : l'erreur 500 dans server.py doit avoir un message générique, pas str(exc)."""
    server_path = (
        Path(__file__).resolve().parent.parent.parent
        / "soc_platform" / "api" / "server.py"
    )
    content = server_path.read_text(encoding="utf-8")
    # Vérifier qu'il y a au moins une erreur 500 avec un message générique
    assert "Erreur interne du serveur" in content
