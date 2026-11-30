"""Lecture des secrets de développement/environnement (fail-fast).

Les scripts de diagnostic du projet ne doivent jamais contenir de clé API ou
de mot de passe en dur. Ce helper lit les valeurs depuis l'environnement, puis
depuis le fichier ``.env`` du projet (sans écraser une variable déjà définie).
"""

from __future__ import annotations

import os
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_ENV_FILE = _PROJECT_ROOT / ".env"


def load_env(path: str | Path | None = None) -> None:
    """Charge ``KEY=VALUE`` depuis .env sans remplacer l'environnement réel."""
    target = Path(path) if path is not None else _ENV_FILE
    if not target.is_file():
        return
    for line in target.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name = name.strip()
        if not name or name in os.environ:
            continue
        value = value.strip().strip('"').strip("'")
        os.environ[name] = value


def secret(name: str) -> str:
    """Retourne un secret obligatoire ; lève une erreur explicite si absent."""
    load_env()
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(
            f"{name} manquante : définir la variable dans l'environnement ou dans .env (fail-fast)."
        )
    return value
