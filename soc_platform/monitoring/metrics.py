"""Registre de metriques métier SOC (Phase 3 P3).

Compteurs et jauges exposes sous /metrics au format texte Prometheus natif.
Aucune dependance externe : implentation en pur stdlib, protegee par un verrou
thread-safe pour etre utilisable depuis plusieurs workers threads/asynchros.

Exemple de sortie Prometheus :
    # HELP soc_events_ingested_total Nombre d'evenements ingérés dans la file durable.
    # TYPE soc_events_ingested_total counter
    soc_events_ingested_total{agent_id="agent-1"} 1234
    # HELP soc_dlq_size Nombre de messages presents dans le dead-letter stream.
    # TYPE soc_dlq_size gauge
    soc_dlq_size 0
"""

from __future__ import annotations

from collections import defaultdict
from threading import Lock
from typing import Any


class MetricSample:
    """Une echantillon de metrique (nom, libelles, valeur)."""

    __slots__ = ("name", "labels", "value")

    def __init__(self, name: str, labels: dict[str, str], value: float) -> None:
        self.name = name
        self.labels = dict(labels)
        self.value = value


class MetricsRegistry:
    """Registre de compteurs (counter) et jauges (gauge) thread-safe."""

    def __init__(self) -> None:
        self._counters: dict[tuple[str, frozenset[tuple[str, str]]], int] = defaultdict(int)
        self._gauges: dict[tuple[str, frozenset[tuple[str, str]]], float] = {}
        self._lock = Lock()

    def inc(
        self,
        name: str,
        labels: dict[str, str] | None = None,
        value: int = 1,
    ) -> None:
        """Incrémente un compteur."""
        key = (name, frozenset((labels or {}).items()))
        with self._lock:
            self._counters[key] += value

    def gauge(
        self,
        name: str,
        value: float,
        labels: dict[str, str] | None = None,
    ) -> None:
        """Définit la valeur d'une jauge (dernière valeur l'emporte)."""
        key = (name, frozenset((labels or {}).items()))
        with self._lock:
            self._gauges[key] = value

    def snapshot(self) -> list[MetricSample]:
        """Retourne une copie instantanée de toutes les métriques."""
        with self._lock:
            samples: list[MetricSample] = []
            for (name, labels_frozen), count in self._counters.items():
                samples.append(MetricSample(name, dict(labels_frozen), float(count)))
            for (name, labels_frozen), value in self._gauges.items():
                samples.append(MetricSample(name, dict(labels_frozen), value))
            return samples


# Instance unique du registre, partagee par tous les composants SOC.
METRICS = MetricsRegistry()

# Noms de métriques métier (constantes pour éviter les fautes de frappe).
SOC_EVENTS_INGESTED_TOTAL = "soc_events_ingested_total"
SOC_ALERTS_FIRED_TOTAL = "soc_alerts_fired_total"
SOC_INCIDENTS_CREATED_TOTAL = "soc_incidents_created_total"
SOC_PERSISTENCE_FAILURES_TOTAL = "soc_persistence_failures_total"
SOC_DLQ_MESSAGES_TOTAL = "soc_dlq_messages_total"
SOC_DLQ_SIZE = "soc_dlq_size"
SOC_PROCESSING_LATENCY_SECONDS = "soc_processing_latency_seconds"
SOC_WORKER_HEALTH = "soc_worker_health"
SOC_WORKER_DLQ_SIZE = "soc_worker_dlq_size"

# Noms de métriques HTTP (déjà dans server.py, réutilisées ici pour cohérence).
HTTP_REQUESTS_TOTAL = "http_requests_total"


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def render_prometheus() -> str:
    """Rend le registre au format texte Prometheus natif (version 0.0.4)."""
    lines: list[str] = []
    seen_help: set[str] = set()
    # Noms de métriques connues comme des gauges (valeur instantanée, pas cumulative).
    GAUGE_NAMES = {
        SOC_DLQ_SIZE,
        SOC_WORKER_HEALTH,
        SOC_WORKER_DLQ_SIZE,
        SOC_PROCESSING_LATENCY_SECONDS,
    }
    for sample in METRICS.snapshot():
        if sample.name not in seen_help:
            lines.append(f"# HELP {sample.name} Métrique métier SOC.")
            metric_type = "gauge" if sample.name in GAUGE_NAMES else "counter"
            lines.append(f"# TYPE {sample.name} {metric_type}")
            seen_help.add(sample.name)
        labels = ",".join(
            f'{k}="{_escape_label(v)}"' for k, v in sorted(sample.labels.items())
        )
        suffix = f"{{{labels}}}" if labels else ""
        lines.append(f"{sample.name}{suffix} {sample.value}")
    if not lines:
        lines.append("# Aucune métrique exposée.")
    return "\n".join(lines) + "\n"
