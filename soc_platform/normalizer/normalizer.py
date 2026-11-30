"""Normalisation des sources vers le schema commun (BF02).

Trois adaptateurs, un par famille de source :
  * from_idps_alert   : alertes JSON du capteur IDPS (entree REST, V9) ;
  * from_syslog       : lignes syslog RFC3164 (UDP/TCP 514, BF01), focus SSH ;
  * from_suricata     : JSON line-delimited type Suricata `eve.json` (W5).

Toute source inexploitable retourne None : le collecteur jette la ligne et
continue (robustesse, pas de crash sur une ligne malformee).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from soc_platform.db.models import SeverityLevel
from soc_platform.normalizer.idps_adapter import (
    extract_dns_fields,
    extract_host_fields,
    extract_http_fields,
    normalize_event_type,
)
from soc_platform.normalizer.schema import NormalizedEvent

# Message type endpoints SSH (scenario de demonstration 1, §6.1).
_SSH_FAIL_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>[^\s]+) from "
    r"(?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)\s*(?:ssh2)?",
    re.IGNORECASE,
)
_SSH_OK_RE = re.compile(
    r"Accepted (?:publickey|password) for (?P<user>[^\s]+) from "
    r"(?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)",
    re.IGNORECASE,
)

# RFC3164 : <PRI>Mmm dd hh:mm:ss hostname message
_SYSLOG_3164_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>"
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<msg>.*)$"
)

# RFC5424 minimal : <PRI>1 TIMESTAMP HOSTNAME APP ... RESTE
_SYSLOG_5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>1\s+"
    r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:?\d{2}|Z)?)\s+"
    r"(?P<host>\S+)\s+(?P<app>\S+)[^\n]*?\s+(?P<msg>.*)$"
)

_SEVERITY_FROM_PRI = {
    0: SeverityLevel.CRITICAL,
    1: SeverityLevel.CRITICAL,
    2: SeverityLevel.HIGH,
    3: SeverityLevel.MEDIUM,
    4: SeverityLevel.MEDIUM,
    5: SeverityLevel.LOW,
    6: SeverityLevel.INFO,
    7: SeverityLevel.INFO,
}


def _utc() -> datetime:
    return datetime.now(UTC)


def from_idps_alert(raw: dict, agent_id: str | None = None) -> NormalizedEvent | None:
    """Normalise une alerte du capteur IDPS (entree REST, BF01/BF02).

    Le contrat attendu vient de l'integration V9 : ``attack_type``, ``severity``,
    ``src_ip``, ``dst_ip``, ``rule_id``, ``message``, ``ts``, ``phase``.
    """
    if not isinstance(raw, dict) or "attack_type" not in raw:
        return None
    severity = _parse_severity(raw.get("severity"))
    # Normaliser le type d'evenement via l'adaptateur IDPS : mappe les libelles
    # bruts du capteur (ex: "Tunnel DNS suspect") vers les codes courts attendus
    # par les regles de correlation (ex: dns_tunneling).
    attack_type = raw.get("attack_type") or ""
    event_type = normalize_event_type(attack_type)
    # Deduire rule_id depuis event_type quand non fourni par le capteur, afin
    # que le moteur de correlation puisse associer l'evenement a une regle YAML.
    rule_id = raw.get("rule_id") or (event_type if event_type != "unknown" else None)
    try:
        return NormalizedEvent(
            agent_id=agent_id or raw.get("agent_id") or "idps-agent",
            timestamp=raw.get("ts") or _utc(),
            event_type=event_type,
            source_ip=_ip_or_none(raw.get("src_ip", raw.get("source_ip"))),
            dest_ip=_ip_or_none(raw.get("dst_ip", raw.get("dest_ip"))),
            source_port=_int_or_none(raw.get("src_port")),
            dest_port=_int_or_none(raw.get("dst_port")),
            protocol=str(raw["protocol"]).lower() if raw.get("protocol") else None,
            rule_id=rule_id,
            severity=severity,
            raw_message=raw.get("message"),
            mitre_technique=raw.get("mitre_technique"),
            ml_score=_float_or_none(raw.get("ml_score")),
            user_name=raw.get("user_name") or raw.get("username"),
            host=raw.get("host") or raw.get("hostname"),
            **extract_dns_fields(raw),
            **extract_http_fields(raw),
            **extract_host_fields(raw),
        )
    except (TypeError, ValueError):
        return None


def from_syslog(
    line: str,
    probe: str = "syslog",
    cutoff: datetime | None = None,
) -> NormalizedEvent | None:
    """Parse une ligne syslog et en deduit un evenement normalise (BF01/BF02)."""
    if not line or not line.strip():
        return None
    line = line.rstrip("\n")
    for regex in (_SYSLOG_3164_RE, _SYSLOG_5424_RE):
        match = regex.match(line)
        if not match:
            continue
        pri = int(match.group("pri"))
        message = match.group("msg")
        event = _ssh_event(match, probe)
        if event is None:
            event = NormalizedEvent(
                agent_id=probe,
                timestamp=_parse_syslog_ts(match.group("ts"), cutoff),
                event_type="syslog",
                host=match.group("host"),
                severity=_SEVERITY_FROM_PRI.get(pri % 8, SeverityLevel.INFO),
                raw_message=message,
                protocol="syslog",
            )
        return event
    return None


def _ssh_event(match: re.Match, probe: str) -> NormalizedEvent | None:
    """Detecte un evenement d'authentification SSH dans la ligne syslog."""
    message = match.group("msg")
    host = match.group("host")
    fail = _SSH_FAIL_RE.search(message)
    if fail:
        return NormalizedEvent(
            agent_id=probe,
            timestamp=_parse_syslog_ts(match.group("ts")),
            event_type="ssh_auth_failure",
            source_ip=fail.group("ip"),
            source_port=int(fail.group("port")),
            dest_port=22,
            user_name=fail.group("user"),
            host=host,
            rule_id="ssh_failed_password",
            severity=SeverityLevel.LOW,
            raw_message=message,
            mitre_technique="T1110",
            protocol="ssh",
        )
    ok = _SSH_OK_RE.search(message)
    if ok:
        return NormalizedEvent(
            agent_id=probe,
            timestamp=_parse_syslog_ts(match.group("ts")),
            event_type="ssh_auth_success",
            source_ip=ok.group("ip"),
            source_port=int(ok.group("port")),
            dest_port=22,
            user_name=ok.group("user"),
            host=host,
            severity=SeverityLevel.INFO,
            raw_message=message,
            protocol="ssh",
        )
    return None


def from_suricata(raw: dict, agent_id: str = "suricata-probe") -> NormalizedEvent | None:
    """Normalise une ligne `eve.json` de Suricata (W5, BF01/BF02)."""
    if not isinstance(raw, dict) or "event_type" not in raw:
        return None
    alert = raw.get("alert") or {}
    rule_id = alert.get("signature_id") or raw.get("rule_id")
    return NormalizedEvent(
        agent_id=agent_id,
        timestamp=raw.get("timestamp") or _utc(),
        event_type=str(raw["event_type"]).lower(),
        source_ip=_ip_or_none(raw.get("src_ip")),
        dest_ip=_ip_or_none(raw.get("dest_ip")),
        source_port=_int_or_none(raw.get("src_port")),
        dest_port=_int_or_none(raw.get("dest_port")),
        protocol=str(raw["proto"]).lower() if raw.get("proto") else None,
        rule_id=str(rule_id) if rule_id is not None else None,
        severity=_parse_severity(alert.get("severity")),
        raw_message=alert.get("signature") or alert.get("info"),
        mitre_technique=None,
    )


def _parse_syslog_ts(value: str, cutoff: datetime | None = None) -> datetime:
    """Parse l'horodatage syslog ; RFC3164 sans annee -> annee de `cutoff`."""
    try:
        parsed = datetime.strptime(value, "%b %d %H:%M:%S")
    except ValueError:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return _utc()
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed
    base = cutoff or _utc()
    parsed = parsed.replace(year=base.year, tzinfo=UTC)
    return parsed


def _parse_severity(value) -> SeverityLevel | None:
    if value is None:
        return None
    for level in SeverityLevel:
        if value == level.value or str(value) == str(level.value).lower():
            return level
    try:
        return SeverityLevel(str(value).title())
    except ValueError:
        return SeverityLevel.MEDIUM


def _ip_or_none(value) -> str | None:
    return str(value) if value else None


def _int_or_none(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _float_or_none(value) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
