"""Tests unitaires pour IDPS_Core._validate_export_path (P2-3 : anti path traversal)."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from agent.main import IDPS_Core


class TestValidateExportPath:
    """Le chemin d'export doit rester dans les repertoires autorises."""

    def setup_method(self):
        self.core = IDPS_Core.__new__(IDPS_Core)

    def test_allowed_data_dir(self):
        """data/ est autorise."""
        result = self.core._validate_export_path("data/export.log")
        assert os.path.isabs(result)
        assert "data" in result

    def test_allowed_logs_dir(self):
        """logs/ est autorise."""
        result = self.core._validate_export_path("logs/export.log")
        assert os.path.isabs(result)
        assert "logs" in result

    def test_allowed_current_dir(self):
        """Le repertoire courant . est autorise."""
        result = self.core._validate_export_path("export.log")
        assert os.path.isabs(result)

    def test_rejects_parent_traversal(self):
        """../ doit etre rejete (traversal de chemin)."""
        try:
            self.core._validate_export_path("../etc/passwd")
            raise AssertionError("Devrait lever ValueError")
        except ValueError:
            pass

    def test_rejects_absolute_outside(self):
        """Un chemin absolu hors zones autorisees doit etre rejete."""
        try:
            self.core._validate_export_path("/tmp/export.log")
            raise AssertionError("Devrait lever ValueError")
        except ValueError:
            pass

    def test_rejects_double_dot(self):
        """..\\ sur Windows ou .. sur Linux doit etre rejete."""
        try:
            self.core._validate_export_path("data/../../etc/passwd")
            raise AssertionError("Devrait lever ValueError")
        except ValueError:
            pass
