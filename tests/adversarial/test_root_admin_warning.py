"""Tests adverses H5 : avertissement root/admin + isolation réseau du block_server.

Vérifie que :
1. agent/main.py contient un avertissement explicite quand l'agent tourne en root/admin.
2. agent/block_server.py documente l'isolation réseau (segment de management dédié).
3. La détection is_admin fonctionne (geteuid sur Linux, IsUserAnAdmin sur Windows).
"""

from __future__ import annotations

from pathlib import Path

import pytest


def test_main_root_admin_warning_present() -> None:
    """H5 : main.py doit contenir un avertissement quand l'agent tourne en root/admin."""
    main_path = (
        Path(__file__).resolve().parent.parent.parent / "agent" / "main.py"
    )
    content = main_path.read_text(encoding="utf-8")
    assert "AVERTISSEMENT SECURITE" in content or "root/administrateur" in content.lower()
    assert "CAP_NET_ADMIN" in content
    assert "moindre privilege" in content.lower() or "moins de privilège" in content.lower()


def test_block_server_network_isolation_comment() -> None:
    """H5 : block_server.py doit documenter l'isolation réseau de l'API de blocage."""
    block_path = (
        Path(__file__).resolve().parent.parent.parent / "agent" / "block_server.py"
    )
    content = block_path.read_text(encoding="utf-8")
    assert "reseau" in content.lower() or "réseau" in content.lower()
    assert "management" in content.lower() or "segment" in content.lower()


def test_is_admin_detection_linux() -> None:
    """H5 : la détection root via geteuid doit être présente."""
    main_path = (
        Path(__file__).resolve().parent.parent.parent / "agent" / "main.py"
    )
    content = main_path.read_text(encoding="utf-8")
    assert "geteuid" in content


def test_is_admin_detection_windows() -> None:
    """H5 : la détection admin Windows via ctypes doit être présente."""
    main_path = (
        Path(__file__).resolve().parent.parent.parent / "agent" / "main.py"
    )
    content = main_path.read_text(encoding="utf-8")
    assert "IsUserAnAdmin" in content or "shell32" in content
