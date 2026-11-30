"""Capteur Zeek : ingestion de fichiers conn.log/dns.log vers l'API SOC.

Lit les fichiers de logs Zeek au format TSV, les normalise via l'adaptateur
``zeek_adapter``, et les envoie par lots vers l'API SOC
(``POST /events/batch``).

Usage :

    python scripts/zeek_ingest.py \
        --conn-log data/zeek/sample_conn.log \
        --dns-log data/zeek/sample_dns.log \
        --soc-url http://localhost:8001 \
        --agent-id zeek-1

Variables d'environnement :

    SOC_API_KEY     Clé d'authentification X-API-Key (requise, jamais en dur).
    SOC_API_URL     URL de l'API SOC (défaut: http://localhost:8001).
    ZEEK_AGENT_ID   Identifiant de l'agent Zeek (défaut: zeek-1).
    ZEEK_BATCH_SIZE Taille du lot d'envoi (défaut: 100).
    ZEEK_FOLLOW     Mode surveillance temps réel (true/false, défaut: false).

Fail-fast : le capteur refuse de demarrer si SOC_API_KEY est absente.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

import urllib.request
import urllib.error
from dataclasses import dataclass

# Rend le paquet `soc_platform` importable quand le script est lance directement.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc_platform.normalizer.zeek_adapter import (  # noqa: E402
    parse_zeek_tsv,
    from_zeek_conn,
    from_zeek_dns,
)

# --------------------------------------------------------------------------- logging JSON structuré


class _JsonFormatter(logging.Formatter):
    """Formateur de logs JSON pour l'observabilite du capteur."""

    def format(self, record: logging.LogRecord) -> str:
        log_obj: dict[str, Any] = {
            "level": record.levelname,
            "timestamp": self.formatTime(record, datefmt="%Y-%m-%dT%H:%M:%SZ"),
            "service": "zeek-ingest",
            "message": record.getMessage(),
        }
        if record.exc_info:
            log_obj["exception"] = self.formatException(record.exc_info)
        for extra in ("agent_id", "file", "events_sent", "events_dropped"):
            if hasattr(record, extra):
                log_obj[extra] = getattr(record, extra)
        return json.dumps(log_obj, ensure_ascii=False)


_logger = logging.getLogger("zeek-ingest")
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(_JsonFormatter())
_logger.addHandler(_handler)
_logger.setLevel(logging.INFO)


def log(level: int, msg: str, **extra: Any) -> None:
    """Emet un log JSON structuré."""
    _logger.log(level, msg, extra=extra)


# --------------------------------------------------------------------------- configuration


@dataclass
class ZeekConfig:
    """Configuration du capteur Zeek, issue exclusivement de l'environnement
    et des arguments de ligne de commande (jamais de secret en dur)."""

    soc_api_url: str
    soc_api_key: str
    agent_id: str
    batch_size: int
    follow: bool

    @classmethod
    def from_env_and_args(
        cls,
        soc_url: str,
        agent_id: str,
        batch_size: int,
        follow: bool,
    ) -> ZeekConfig:
        api_key = os.environ.get("SOC_API_KEY", "")
        if not api_key:
            log(
                logging.CRITICAL,
                "SOC_API_KEY manquante : refus de demarrer (fail-fast).",
            )
            raise SystemExit(2)
        return cls(
            soc_api_url=soc_url or os.environ.get("SOC_API_URL", "http://localhost:8001"),
            soc_api_key=api_key,
            agent_id=agent_id or os.environ.get("ZEEK_AGENT_ID", "zeek-1"),
            batch_size=batch_size or int(os.environ.get("ZEEK_BATCH_SIZE", "100")),
            follow=follow or os.environ.get("ZEEK_FOLLOW", "false").lower() == "true",
        )


# --------------------------------------------------------------------------- envoi vers l'API SOC


def send_events_batch(
    config: ZeekConfig,
    events: list[dict[str, Any]],
) -> tuple[int, int]:
    """Envoie un lot d'evenements normalises vers POST /events/batch.

    :return: (events_envoyes, events_rejetes)
    """
    if not events:
        return 0, 0

    payload = json.dumps({"events": events}, ensure_ascii=False).encode("utf-8")
    url = config.soc_api_url.rstrip("/") + "/events/batch"
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "X-API-Key": config.soc_api_key,
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            if 200 <= resp.status < 300:
                return len(events), 0
            log(
                logging.WARNING,
                "API SOC retourne un statut non succces",
                agent_id=config.agent_id,
                status=resp.status,
            )
            return 0, len(events)
    except urllib.error.URLError as exc:
        log(
            logging.ERROR,
            "Echec envoi lot vers API SOC",
            agent_id=config.agent_id,
            error=str(exc),
        )
        return 0, len(events)
    except Exception as exc:  # noqa: BLE001 — log explicite requis
        log(
            logging.ERROR,
            "Erreur inattendue lors de l'envoi vers l'API SOC",
            agent_id=config.agent_id,
            error=str(exc),
        )
        return 0, len(events)


# --------------------------------------------------------------------------- ingestion


def ingest_file(
    config: ZeekConfig,
    path: Path,
    parser_func: Any,
    log_type: str,
) -> tuple[int, int]:
    """Lit un fichier Zeek TSV, normalise et envoie par lots.

    :return: (events_envoyes, events_dropped)
    """
    if not path.exists():
        log(
            logging.ERROR,
            "Fichier Zeek introuvable",
            agent_id=config.agent_id,
            file=str(path),
            log_type=log_type,
        )
        return 0, 0

    if not path.is_file():
        log(
            logging.ERROR,
            "Le chemin n'est pas un fichier regulier",
            agent_id=config.agent_id,
            file=str(path),
            log_type=log_type,
        )
        return 0, 0

    sent = 0
    dropped = 0
    batch: list[dict[str, Any]] = []
    lines_read = 0
    lines_valid = 0

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        log(
            logging.ERROR,
            "Impossible de lire le fichier Zeek",
            agent_id=config.agent_id,
            file=str(path),
            error=str(exc),
        )
        return 0, 0

    fields, rows = parse_zeek_tsv(text)
    lines_read = len(rows)

    for row in rows:
        try:
            event = parser_func(row, agent_id=config.agent_id)
        except Exception as exc:  # noqa: BLE001 — log et continue
            log(
                logging.WARNING,
                "Echec normalisation d'une ligne Zeek",
                agent_id=config.agent_id,
                file=str(path),
                log_type=log_type,
                error=str(exc),
            )
            dropped += 1
            continue

        if event is None:
            dropped += 1
            continue

        lines_valid += 1
        batch.append(event.as_dict())

        if len(batch) >= config.batch_size:
            s, d = send_events_batch(config, batch)
            sent += s
            dropped += d
            batch = []

    # Envoi du lot restant
    if batch:
        s, d = send_events_batch(config, batch)
        sent += s
        dropped += d

    log(
        logging.INFO,
        "Fichier Zeek ingere",
        agent_id=config.agent_id,
        file=str(path),
        log_type=log_type,
        lines_read=lines_read,
        lines_valid=lines_valid,
        events_sent=sent,
        events_dropped=dropped,
    )
    return sent, dropped


def run(config: ZeekConfig, conn_log: Path | None, dns_log: Path | None) -> int:
    """Point d'entree principal du capteur Zeek.

    :return: code de sortie (0 = succes, non-zero = echec)
    """
    total_sent = 0
    total_dropped = 0

    if conn_log:
        s, d = ingest_file(config, conn_log, from_zeek_conn, "conn")
        total_sent += s
        total_dropped += d

    if dns_log:
        s, d = ingest_file(config, dns_log, from_zeek_dns, "dns")
        total_sent += s
        total_dropped += d

    log(
        logging.INFO,
        "Ingestion Zeek terminee",
        agent_id=config.agent_id,
        events_sent=total_sent,
        events_dropped=total_dropped,
    )

    if total_sent == 0 and total_dropped == 0:
        return 1  # aucun evenement n'a pu etre lu
    return 0 if total_dropped == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Capteur Zeek : ingestion conn.log/dns.log vers l'API SOC.",
    )
    parser.add_argument(
        "--conn-log",
        type=Path,
        default=None,
        help="Chemin du fichier conn.log Zeek (optionnel)",
    )
    parser.add_argument(
        "--dns-log",
        type=Path,
        default=None,
        help="Chemin du fichier dns.log Zeek (optionnel)",
    )
    parser.add_argument(
        "--soc-url",
        default="",
        help="URL de l'API SOC (défaut: SOC_API_URL ou http://localhost:8001)",
    )
    parser.add_argument(
        "--agent-id",
        default="",
        help="Identifiant de l'agent Zeek (défaut: ZEEK_AGENT_ID ou zeek-1)",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=0,
        help="Taille du lot d'envoi (défaut: ZEEK_BATCH_SIZE ou 100)",
    )
    parser.add_argument(
        "--follow",
        action="store_true",
        help="Mode surveillance temps réel (ZEEK_FOLLOW=true)",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if not args.conn_log and not args.dns_log:
        parser.error("Au moins un de --conn-log ou --dns-log est requis.")

    try:
        config = ZeekConfig.from_env_and_args(
            soc_url=args.soc_url,
            agent_id=args.agent_id,
            batch_size=args.batch_size,
            follow=args.follow,
        )
    except SystemExit:
        raise

    log(
        logging.INFO,
        "Demarrage capteur Zeek",
        agent_id=config.agent_id,
        soc_api_url=config.soc_api_url,
        batch_size=config.batch_size,
        follow=config.follow,
    )

    raise SystemExit(
        run(config, args.conn_log, args.dns_log),
    )


if __name__ == "__main__":
    main()
