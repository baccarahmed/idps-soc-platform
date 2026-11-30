"""Tracing distribé léger pour la plateforme SOC (Phase 3 P3).

Génère un identifiant de corrélation (``trace_id``) à l'entrée de chaque
requête HTTP, le propage via l'en-tête ``X-Trace-ID`` vers les composants
avaliers (worker, corrélation, incident, SOAR), et l'expose dans les logs
JSON structurés (champ ``trace_id``) afin de retrouver l'ensemble des traces
liées à un même événement à travers le pipeline.

Aucune dépendance externe : implémentation en pur stdlib avec un
``ContextVar`` (sécurisé en asyncio).
"""

from __future__ import annotations

import uuid
from contextvars import ContextVar, Token
from typing import Optional

# Nom de l'en-tête HTTP transportant le trace_id entre les composants.
TRACE_ID_HEADER: str = "X-Trace-ID"

# Contexte d'exécution du trace_id courant (un par tâche asyncio).
_trace_id: ContextVar[Optional[str]] = ContextVar("trace_id", default=None)


def generate_trace_id() -> str:
    """Génère un identifiant de traçage unique (hexadécimal, 32 car.)."""
    return uuid.uuid4().hex


def get_trace_id() -> Optional[str]:
    """Retourne le trace_id du contexte courant, ou None s'il n'est pas défini."""
    return _trace_id.get()


def set_trace_id(value: str) -> Token:
    """Définit le trace_id pour le contexte courant et retourne un jeton de restauration."""
    return _trace_id.set(value)


def reset_trace_id(token: Token) -> None:
    """Restaure le trace_id précédent (appelé dans le ``finally`` du middleware)."""
    _trace_id.reset(token)


def trace_id_extra() -> dict[str, str | None]:
    """Retourne un dictionnaire ``extra`` prêt à être passé à ``logging``.

    Utilisé par les composants SOC pour enrichir chaque log de requête avec
    le trace_id courant, sans le repasser explicitement à chaque appel.
    """
    tid = get_trace_id()
    return {"trace_id": tid} if tid is not None else {}
