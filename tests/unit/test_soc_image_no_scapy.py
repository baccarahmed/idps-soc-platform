"""Garde-fou d'architecture : la plateforme SOC ne doit pas exiger Scapy.

L'image Docker ``soc`` (``docker/Dockerfile``, target ``soc``) installe
``requirements-soc.lock.txt``, qui exclut volontairement Scapy. Or le garde-fou
``is_blockable_ip`` vivait dans ``agent/extraction.py``, un module qui importe
``scapy.all`` au chargement. Résultat observé : ``soc_platform.soar.actions``
faisait planter le démarrage de l'API avec ``ModuleNotFoundError: scapy``.

Ces tests rejouent l'image ``soc`` (Scapy indisponible) dans un sous-processus
et vérifient que les modules SOC restent importables.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# ``None`` dans sys.modules force CPython à lever ImportError à la première
# tentative d'import de ``scapy`` ou de ``scapy.all`` : c'est exactement ce que
# produit l'image ``soc``, qui n'installe pas le paquet.
_SOC_IMAGE_PROLOGUE = "import sys; sys.modules['scapy'] = None\n"


def _run_soc_image(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", _SOC_IMAGE_PROLOGUE + script],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_soar_actions_import_without_scapy():
    result = _run_soc_image(
        "import soc_platform.soar.actions as actions\n"
        "assert actions.is_blockable_ip('10.0.0.5') is True\n"
        "assert actions.is_blockable_ip('127.0.0.1') is False\n"
        "assert actions.is_blockable_ip('scapy') is False\n"
    )

    assert result.returncode == 0, result.stderr


def test_api_server_import_without_scapy():
    result = _run_soc_image(
        "import soc_platform.api.server\n"
        "from agent.netguard import is_blockable_ip\n"
        "assert is_blockable_ip('192.168.1.10') is True\n"
    )

    assert result.returncode == 0, result.stderr


def test_extraction_still_exposes_the_same_guardrail():
    from agent import extraction, netguard

    assert extraction.is_blockable_ip is netguard.is_blockable_ip
