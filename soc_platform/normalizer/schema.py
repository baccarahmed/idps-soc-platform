"""Schema d'evenement normalise commun (BF02).

Toute source (IDPS, syslog, Suricata, generateur) est transformee en cette
structure avant stockage dans la table `events`. C'est le contrat partage entre
normaliseur, moteur de correlation, SOAR et dashboard.
"""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from soc_platform.db.models import SeverityLevel


class NormalizedEvent(BaseModel):
    """Evenement canonique (champs du schema commun du cahier, BF02)."""

    model_config = ConfigDict(extra="ignore")

    agent_id: str = Field(min_length=1)
    timestamp: datetime
    event_type: str = "unknown"

    source_ip: str | None = None
    dest_ip: str | None = None
    source_port: int | None = None
    dest_port: int | None = None
    protocol: str | None = None

    user_name: str | None = None
    host: str | None = None

    rule_id: str | None = None
    severity: SeverityLevel | None = None

    @field_validator("severity", mode="before")
    @classmethod
    def _coerce_severity(cls, value):
        if value is None:
            return None
        if isinstance(value, SeverityLevel):
            return value
        # Accepte les libelles minuscules/majuscules (ex: "high" -> High)
        # pour les sources qui remontent des niveaux en minuscules
        # (Suricata SEVERITY_MAP, etc.).
        text = str(value).strip()
        for level in SeverityLevel:
            if text.lower() == level.value.lower() or text.lower() == level.name.lower():
                return level
        try:
            return SeverityLevel(text.title())
        except ValueError:
            return SeverityLevel.MEDIUM
    raw_message: str | None = None
    mitre_technique: str | None = None

    # --- Champs DNS (Phase 4, détection exfiltration / tunneling) ---
    dns_query: str | None = None          # nom de domaine demande (ex: x1a2b3.evil.com)
    dns_type: str | None = None           # A, AAAA, TXT, CNAME, …
    dns_rcode: str | None = None          # NOERROR, NXDOMAIN, SERVFAIL, …
    dns_response_ips: list[str] | None = None  # adresses IP resolues
    dns_ttl: int | None = None            # TTL de la reponse DNS

    # --- Champs HTTP (Option B, detections NIDS type Suricata) ---
    http_method: str | None = None         # GET, POST, ...
    http_uri: str | None = None            # URI demandee (peut contenir la payload)
    http_user_agent: str | None = None     # User-Agent (Nikto, sqlmap, ...)

    # --- Champs hote (Option B, equivalent HIDS type Wazuh) ---
    file_path: str | None = None           # fichier surveille par le FIM
    auth_result: str | None = None         # success | failure
    process_name: str | None = None        # processus a l'origine (sshd, useradd, ...)

    # Score d'anomalie ML de l'IDPS (0-1) : source de correlation legitime (BF03).
    ml_score: float | None = Field(default=None, ge=0.0, le=1.0)

    @field_validator("timestamp", mode="before")
    @classmethod
    def _ensure_aware(cls, value: datetime) -> datetime:
        if isinstance(value, datetime) and value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value

    def as_dict(self) -> dict:
        """Representation JSON du haut (None exclus) pour Redis / le stockage."""
        return self.model_dump(mode="json", exclude_none=True)
