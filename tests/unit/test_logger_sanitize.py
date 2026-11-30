"""Tests unitaires pour Logger._sanitize (P2-2 : anti CRLF injection)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from agent.logger import Logger


class TestLoggerSanitize:
    """Le sanitizer doit supprimer CR et LF des champs de log."""

    def test_sanitize_removes_crlf(self):
        """Des sauts de ligne dans un champ ne doivent pas polluer le journal."""
        dirty = "10.0.0.1\r\nSYN Flood\r\nalert"
        clean = Logger._sanitize(dirty)
        assert "\r" not in clean
        assert "\n" not in clean
        assert clean == "10.0.0.1 SYN Flood alert"

    def test_sanitize_removes_lone_cr(self):
        """Un retour chariot seul doit etre remplace par un espace."""
        clean = Logger._sanitize("ip\rvalue")
        assert "\r" not in clean
        assert clean == "ip value"

    def test_sanitize_removes_lone_lf(self):
        """Un saut de ligne seul doit etre remplace par un espace."""
        clean = Logger._sanitize("ip\nvalue")
        assert "\n" not in clean
        assert clean == "ip value"

    def test_sanitize_none_returns_empty(self):
        """None doit renvoyer une chaine vide, pas lever d'exception."""
        assert Logger._sanitize(None) == ""

    def test_sanitize_clean_value_unchanged(self):
        """Une valeur propre reste identique."""
        assert Logger._sanitize("192.168.1.1") == "192.168.1.1"
        assert Logger._sanitize("SYN Flood") == "SYN Flood"
