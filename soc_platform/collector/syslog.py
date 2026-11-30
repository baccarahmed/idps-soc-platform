"""Collecte syslog (BF01) : flux UDP/TCP 514 -> normalisation -> file durable.

Le ``SyslogParser`` est pur et unit-testable : il normalise une ligne (V3),
l'enrichit avec les attributs d'actif (BF02) et retourne None si la ligne est
inexploitable (robustesse, pas de crash sur une ligne malformee).

Les serveurs asyncio (``serve_udp`` / ``serve_tcp``) sont demarres par le
lifespan de l'API (``soc_platform.api.server``) et poussent chaque evenement
dans la file Redis Streams.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from datetime import datetime

from soc_platform.collector.queue import EventQueue
from soc_platform.config.settings import Settings, get_settings
from soc_platform.normalizer.assets import AssetResolver
from soc_platform.normalizer.normalizer import from_syslog

logger = logging.getLogger(__name__)

# SECURITE (P2-5) : lie par defaut l'interface loopback uniquement.
# Surcharge possible via l'hote passe a serve_udp/serve_tcp.
DEFAULT_HOST = "127.0.0.1"
SYSLOG_PORT = 514


def _parse_trusted_hosts(raw: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse une liste d'IP/CIDR separes par des virgules en reseaux IP.

    Retourne une liste vide si la chaine est vide ou ne contient que des
    espaces. Les valeurs invalides sont ignorees avec un log WARNING.
    """
    if not raw or not raw.strip():
        return []
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            logger.warning("SYSLOG_TRUSTED_HOSTS : entree invalide ignoree : %s", entry)
    return networks


def _is_trusted_host(
    ip_str: str | None, trusted_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]
) -> bool:
    """Retourne True si l'IP source est autorisee (ou si aucune ACL n'est configuree)."""
    if not trusted_networks:
        # Aucune ACL configuree : accepter tout (mode developpement).
        return True
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip in net for net in trusted_networks)


class SyslogParser:
    """Normalise des lignes syslog brutes en evenements canoniques."""

    def __init__(
        self,
        probe: str = "syslog-probe",
        resolver: AssetResolver | None = None,
    ) -> None:
        self._probe = probe
        self._resolver = resolver or AssetResolver()

    def parse(self, line: str, cutoff: datetime | None = None) -> dict | None:
        """Retourne l'evenement normalise enrichi (dict JSON) ou None."""
        event = from_syslog(line, probe=self._probe, cutoff=cutoff)
        if event is None:
            return None
        return self._resolver.enrich(event.as_dict())


async def serve_udp(
    queue: EventQueue,
    parser: SyslogParser,
    host: str = DEFAULT_HOST,
    port: int = SYSLOG_PORT,
    settings: Settings | None = None,
) -> None:
    """Serveur syslog UDP : chaque datagramme est souvent une ligne complete."""
    settings = settings or get_settings()

    class _DatagramProtocol(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr) -> None:
            source_ip = addr[0] if addr else None
            for line in data.decode("utf-8", errors="replace").splitlines():
                _handle(queue, parser, line, source_ip=source_ip, settings=settings)

        def error_received(self, exc) -> None:
            logger.warning("erreur UDP syslog: %s", exc)

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        _DatagramProtocol, local_addr=(host, port)
    )
    logger.info("collecteur syslog UDP sur %s:%s", host, port)
    await asyncio.Event().wait()


async def serve_tcp(
    queue: EventQueue,
    parser: SyslogParser,
    host: str = DEFAULT_HOST,
    port: int = SYSLOG_PORT,
    settings: Settings | None = None,
) -> None:
    """Serveur syslog TCP : un evenement par ligne, terminee par LF."""
    settings = settings or get_settings()

    async def _client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        source_ip = None
        try:
            peername = writer.get_extra_info("peername")
            source_ip = peername[0] if peername else None
        except Exception:  # noqa: BLE001
            pass
        try:
            while line := await reader.readline():
                _handle(
                    queue,
                    parser,
                    line.decode("utf-8", errors="replace"),
                    source_ip=source_ip,
                    settings=settings,
                )
        except (ConnectionResetError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(_client, host, port)
    logger.info("collecteur syslog TCP sur %s:%s", host, port)
    while server.is_serving():
        await asyncio.sleep(60)


def _handle(
    queue: EventQueue,
    parser: SyslogParser,
    line: str,
    source_ip: str | None = None,
    settings: Settings | None = None,
) -> None:
    """Normalise puis pousse une ligne ; en aucun cas ne leve d'exception.

    Si une liste d'hotes de confiance est configuree (SYSLOG_TRUSTED_HOSTS),
    les datagrammes provenant d'une IP non autorisee sont rejetes silencieusement
    avec un log WARNING (P0-1).
    """
    settings = settings or get_settings()
    trusted_networks = _parse_trusted_hosts(settings.syslog_trusted_hosts)

    if not _is_trusted_host(source_ip, trusted_networks):
        logger.warning(
            "syslog rejet : IP source non autorisee : %s", source_ip or "inconnue"
        )
        return

    try:
        event = parser.parse(line)
    except Exception:  # noqa: BLE001 - un message ne doit jamais tuer le collecteur
        logger.exception("syslog inexploitable: %r", line[:200])
        return
    if event is None:
        return

    async def _push() -> None:
        try:
            await queue.push([event])
        except Exception:  # noqa: BLE001
            logger.exception("echec de mise en file syslog")

    asyncio.create_task(_push())
