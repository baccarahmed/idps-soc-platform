"""Configuration du logging structuré JSON (S-0.2).

Tous les logs de la plateforme SOC sont émis sur stdout au format JSON
structuré (niveau INFO minimum), prêts à être ingérés par un collecteur
de logs (Fluentbit, Vector, journald, etc.). Aucun print n'est utilisé en
production ; ce module est le seul point de configuration du logging racine.

Aucune dépendance externe n'est requise (pas de python-json-logger) : le
formateur JSON est implémenté en pur stdlib.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime

from soc_platform.monitoring.tracing import get_trace_id

# Champs enrichis acceptés via logging.extra et reproduits dans le JSON.
_EXTRA_FIELDS: tuple[str, ...] = (
    "source_ip",
    "rule_id",
    "incident_id",
    "agent_id",
    "duration_ms",
    "event_type",
    "severity",
    "trace_id",
)


class JsonFormatter(logging.Formatter):
    """Formateur qui émet un enregistrement de log JSON sur une seule ligne.

    Exemple de sortie :
        {"timestamp":"2026-11-04T10:15:30+00:00","level":"INFO","logger":"soc.api","message":"requête reçue","path":"/events","method":"GET","status":200}
    """

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        # Champs standards utiles, s'ils sont présents.
        for std in ("path", "method", "status", "duration_ms"):
            if hasattr(record, std):
                payload[std] = getattr(record, std)

        # Champ trace_id issu du contexte de tracing distribué (si présent).
        trace_id = get_trace_id()
        if trace_id is not None:
            payload["trace_id"] = trace_id

        # Champs métier passés via extra=.
        for key in _EXTRA_FIELDS:
            if key != "trace_id" and hasattr(record, key):
                payload[key] = getattr(record, key)

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, ensure_ascii=False)


def configure_logging(
    level: int = logging.INFO,
    json_format: bool = True,
) -> None:
    """Configure le logging racine en JSON structuré (niveau INFO mini).

    Les logs sortent sur stdout (capturés par le conteneur ou journald).
    ``force=True`` remplace toute configuration préalable (idempotent).
    """
    handler = logging.StreamHandler(sys.stdout)
    if json_format:
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S",
            )
        )
    logging.basicConfig(level=level, handlers=[handler], force=True)
