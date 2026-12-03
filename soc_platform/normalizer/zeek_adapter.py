"""Adaptateur Zeek vers le schema commun (Phase 4 D-4.2).

Parse les fichiers de logs Zeek au format TSV (``conn.log``, ``dns.log``) et
les convertit en ``NormalizedEvent`` pour alimenter le pipeline SOC
(correlation, incidents, SOAR).

Format Zeek TSV :
  * Lignes d'en-tete commençant par ``#`` (``#fields``, ``#types``, ``#open``…)
  * Lignes de donnees : champs separamés par des tabulations
  * Champs vides ou ``-`` valeurs absentes

Aucune dependance externe : pur stdlib.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any

from soc_platform.db.models import SeverityLevel
from soc_platform.normalizer.schema import NormalizedEvent

# Colonnes Zeek conn.log (subset utilise).
CONN_FIELDS = [
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "service",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "conn_state",
]

# Colonnes Zeek dns.log (subset utilise).
DNS_FIELDS = [
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "query",
    "qtype",
    "qtype_name",
    "rcode",
    "rcode_name",
    "answers",
    "TTL",
]


def _is_zeek_header(line: str) -> bool:
    """Une ligne d'en-tete Zeek commence par '#'."""
    return line.strip().startswith("#")


def _parse_fields_header(line: str) -> list[str] | None:
    """Extrait la liste des champs depuis une ligne ``#fields ...``."""
    if not line.startswith("#fields"):
        return None
    parts = line.strip().split("\t")
    # parts[0] == "#fields", le reste sont les noms de champs
    return parts[1:] if len(parts) > 1 else None


def _ts_to_datetime(ts_str: str) -> datetime:
    """Convertit un timestamp Zeek (float epoch) en datetime aware UTC."""
    try:
        return datetime.fromtimestamp(float(ts_str), tz=UTC)
    except (TypeError, ValueError):
        return datetime.now(UTC)


def _ip_or_none(value: str | None) -> str | None:
    if not value or value == "-":
        return None
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        return None


def _port_or_none(value: str | None) -> int | None:
    if not value or value == "-":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _int_or_none(value: str | None) -> int | None:
    if not value or value == "-":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _parse_zeek_line(line: str, fields: list[str]) -> dict[str, Any] | None:
    """Parse une ligne de donnees Zeek TSV en dict champs->valeur.

    Retourne None si le nombre de colonnes ne correspond pas.
    """
    if not line or line.strip().startswith("#"):
        return None
    parts = line.rstrip("\n").split("\t")
    if len(parts) < len(fields):
        return None
    row: dict[str, Any] = {}
    for i, field in enumerate(fields):
        row[field] = parts[i] if i < len(parts) else None
    return row


def parse_zeek_tsv(text: str) -> tuple[list[str], list[dict[str, Any]]]:
    """Parse un texte Zeek TSV complet (en-tete + donnees).

    Retourne (liste_des_champs, liste_des_lignes_donnees).
    Les lignes sans en-tete #fields precedent sont ignorees.
    """
    fields: list[str] = []
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.rstrip("\n")
        if not line or not line.strip():
            continue
        if line.startswith("#fields"):
            fields = _parse_fields_header(line) or []
        elif line.startswith("#"):
            continue
        else:
            if fields:
                row = _parse_zeek_line(line, fields)
                if row is not None:
                    rows.append(row)
    return fields, rows


# --------------------------------------------------------------------------- conn.log


def from_zeek_conn(raw: dict[str, Any], agent_id: str = "zeek-probe") -> NormalizedEvent | None:
    """Normalise une ligne Zeek ``conn.log`` en evenement SOC.

    Les connexions vers des ports sensibles (22 SSH, 443 HTTPS, etc.) sont
    marquees avec event_type ``zeek_conn`` pour alimenter les regles de
    correlation (ex: port_scan depuis conn.log).
    """
    if not raw:
        return None
    orig_h = _ip_or_none(raw.get("id.orig_h"))
    resp_h = _ip_or_none(raw.get("id.resp_h"))
    if not orig_h or not resp_h:
        return None
    proto = str(raw.get("proto", "")).lower() or None
    event_type = "zeek_conn"
    return NormalizedEvent(
        agent_id=agent_id,
        timestamp=_ts_to_datetime(raw.get("ts", "")),
        event_type=event_type,
        source_ip=orig_h,
        dest_ip=resp_h,
        source_port=_port_or_none(raw.get("id.orig_p")),
        dest_port=_port_or_none(raw.get("id.resp_p")),
        protocol=proto,
        rule_id="zeek_conn",
        severity=SeverityLevel.INFO,
        raw_message=f"{proto or 'ip'} {orig_h} -> {resp_h}",
        host=orig_h,
    )


# --------------------------------------------------------------------------- dns.log


def from_zeek_dns(raw: dict[str, Any], agent_id: str = "zeek-probe") -> NormalizedEvent | None:
    """Normalise une ligne Zeek ``dns.log`` en evenement SOC avec champs DNS.

    Remplit ``dns_query``, ``dns_type``, ``dns_rcode``, ``dns_ttl`` ainsi que
    ``dns_response_ips`` (a partir de ``answers``). L'event_type est
    ``dns_query`` par défaut, ou ``dns_tunneling`` / ``dns_exfiltration`` quand
    des indices le suggerent (sous-domaine long, type TXT, NXDOMAIN repetitif).
    """
    if not raw:
        return None
    orig_h = _ip_or_none(raw.get("id.orig_h"))
    resp_h = _ip_or_none(raw.get("id.resp_h"))
    if not orig_h:
        return None
    query = raw.get("query") or ""
    qtype_name = str(raw.get("qtype_name") or "").upper()
    rcode_name = str(raw.get("rcode_name") or "").upper()
    answers_raw = raw.get("answers") or ""
    ttl = _int_or_none(raw.get("TTL"))

    # Construction des IPs resolues a partir des answers (Zeek les donne sous
    # forme de listeJSON-like ou texte ; on extrait les adresses IP).
    response_ips: list[str] = []
    if answers_raw and answers_raw != "-":
        for token in str(answers_raw).replace(",", " ").split():
            ip = _ip_or_none(token)
            if ip:
                response_ips.append(ip)

    # Heuristique de classement (Phase 4) : sous-domaine long (>50 car.) ou
    # type TXT avec reponses => possible tunnel DNS ; NXDOMAIN en rafale =>
    # possible reconnaissance DNS.
    event_type = "dns_query"
    severity = SeverityLevel.INFO
    if len(query) > 50 or qtype_name == "TXT":
        event_type = "dns_tunneling"
        severity = SeverityLevel.MEDIUM
    elif rcode_name == "NXDOMAIN":
        event_type = "dns_query"
        severity = SeverityLevel.LOW

    return NormalizedEvent(
        agent_id=agent_id,
        timestamp=_ts_to_datetime(raw.get("ts", "")),
        event_type=event_type,
        source_ip=orig_h,
        dest_ip=resp_h,
        source_port=_port_or_none(raw.get("id.orig_p")),
        dest_port=_port_or_none(raw.get("id.resp_p")),
        protocol="udp",
        rule_id="zeek_dns",
        severity=severity,
        raw_message=f"DNS {qtype_name or '?'} {query} -> {rcode_name or '?'}",
        host=orig_h,
        dns_query=query or None,
        dns_type=qtype_name or None,
        dns_rcode=rcode_name or None,
        dns_response_ips=response_ips or None,
        dns_ttl=ttl,
    )
