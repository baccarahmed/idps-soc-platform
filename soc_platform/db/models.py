"""Modele de donnees de la plateforme SOC (cahier §5.5).

Dix tables structurantes, plus trois tables de support :

  structurantes : events, alerts, incidents, incident_transitions,
                  observables, enrichments, playbooks, playbook_runs,
                  assets, rules
  support       : agents (sources), blocked_ips (SOAR/BF06), actions (audit/BF04)

`events` est destinee a devenir une hypertable TimescaleDB (migration initiale).
Le modele est ecrit en dialecte PostgreSQL (INET, JSONB, ARRAY, enums natifs).
"""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Any

from sqlalchemy import (
    ARRAY,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    PrimaryKeyConstraint,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy import Enum as SAEnum
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from soc_platform.db.base import Base


# --------------------------------------------------------------------------- types enumeres
class IncidentStatus(enum.StrEnum):
    """Cycle de vie d'un incident (BF04) : New -> ... -> Closed / False Positive."""

    NEW = "NEW"
    TRIAGED = "TRIAGED"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class SeverityLevel(enum.StrEnum):
    """Niveaux de severite (BF02/BF03)."""

    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class AttackPhase(enum.StrEnum):
    """Phases MITRE ATT&CK simplifiees (BF03, couverture BF07)."""

    RECONNAISSANCE = "RECONNAISSANCE"
    WEAPONIZATION = "WEAPONIZATION"
    DELIVERY = "DELIVERY"
    EXPLOITATION = "EXPLOITATION"
    INSTALLATION = "INSTALLATION"
    COMMAND_CONTROL = "COMMAND_CONTROL"
    ACTIONS_ON_OBJECTIVES = "ACTIONS_ON_OBJECTIVES"
    UNKNOWN = "UNKNOWN"


def _pg_enum(enum_cls: type[enum.Enum], name: str) -> SAEnum:
    """Enum natif PostgreSQL stockant les *valeurs* (ex: 'Info', pas 'INFO')."""
    return SAEnum(enum_cls, name=name, values_callable=lambda c: [e.value for e in c])


def _now() -> Any:
    return func.now()


# --------------------------------------------------------------------------- support : sources
class Agent(Base):
    """Capteur emetteur d'evenements (BF01)."""

    __tablename__ = "agents"

    agent_id: Mapped[str] = mapped_column(Text, primary_key=True)
    hostname: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(Text, nullable=False, server_default="sensor")
    version: Mapped[str | None] = mapped_column(Text)
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )
    api_key_hash: Mapped[str | None] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )


# --------------------------------------------------------------------------- events (hypertable)
class Event(Base):
    """Evenement normalise (BF02). Volumetrie brute, retention courte.

    `fingerprint` = sha256(agent_id+ts+ip+ports+taille), calcule cote agent :
    un rejeu est idempotent meme si le lot est renvoye deux fois.
    """

    __tablename__ = "events"
    # TimescaleDB exige que la colonne de partitionnement (timestamp) figure dans
    # toute cle primaire et tout index unique -> PK composite et unique etendue.
    __table_args__ = (
        PrimaryKeyConstraint("event_id", "timestamp", name="pk_events"),
        UniqueConstraint(
            "agent_id", "fingerprint", "timestamp", name="uq_events_agent_fingerprint"
        ),
        Index("ix_events_timestamp", "timestamp"),
        Index("ix_events_source_ip", "source_ip"),
    )

    event_id: Mapped[int] = mapped_column(BigInteger, autoincrement=True, nullable=False)
    fingerprint: Mapped[str] = mapped_column(Text, nullable=False)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.agent_id", ondelete="CASCADE"), nullable=False
    )

    # Horodatage de l'evenement (pas de la reception) : socle de la correlation.
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )

    # --- Schema commun (BF02) ---
    source_ip: Mapped[str | None] = mapped_column(INET)
    dest_ip: Mapped[str | None] = mapped_column(INET)
    user_name: Mapped[str | None] = mapped_column(Text)
    host: Mapped[str | None] = mapped_column(Text)
    rule_id: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[SeverityLevel | None] = mapped_column(_pg_enum(SeverityLevel, "severity_level"))
    raw_message: Mapped[str | None] = mapped_column(Text)
    mitre_technique: Mapped[str | None] = mapped_column(Text)

    # --- Champs techniques complementaires ---
    source_port: Mapped[int | None] = mapped_column(Integer)
    dest_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str | None] = mapped_column(Text)
    event_type: Mapped[str | None] = mapped_column(Text)
    ml_score: Mapped[float | None] = mapped_column(Float)

    # --- Option B : champs HTTP (NIDS) et hote (HIDS), tous nullables ---
    http_method: Mapped[str | None] = mapped_column(Text)
    http_uri: Mapped[str | None] = mapped_column(Text)
    http_user_agent: Mapped[str | None] = mapped_column(Text)
    file_path: Mapped[str | None] = mapped_column(Text)
    auth_result: Mapped[str | None] = mapped_column(Text)
    process_name: Mapped[str | None] = mapped_column(Text)


# --------------------------------------------------------------------------- alerts
class Alert(Base):
    """Verdict d'une regle ou du ML. `incident_id` remplace l'ancienne table N-N."""

    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(
            "decision IN ('monitor', 'block', 'drop', 'allow')", name="alert_decision"
        ),
    )

    alert_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.agent_id", ondelete="CASCADE"), nullable=False
    )
    event_id: Mapped[int | None] = mapped_column(
        BigInteger,
        comment="Lien logique vers events : pas de FK, TimescaleDB interdit de "
        "referencer une hypertable (unicite de event_id seul non garantie).",
    )
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="SET NULL")
    )

    attack_type: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[SeverityLevel] = mapped_column(
        _pg_enum(SeverityLevel, "severity_level"), nullable=False
    )
    source_ip: Mapped[str | None] = mapped_column(INET)
    dest_ip: Mapped[str | None] = mapped_column(INET)
    rule_id: Mapped[str | None] = mapped_column(Text)
    message: Mapped[str | None] = mapped_column(Text)
    mitre_technique: Mapped[str | None] = mapped_column(Text)
    # Liste complete des techniques (migration 0007). L'ancienne colonne reste
    # la source des agrégats historiques ; celle-ci porte les techniques 2..n.
    mitre_techniques: Mapped[list[str] | None] = mapped_column(JSONB)
    phase: Mapped[AttackPhase | None] = mapped_column(_pg_enum(AttackPhase, "attack_phase"))
    decision: Mapped[str] = mapped_column(Text, nullable=False, server_default="monitor")
    blocked: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    false_positive: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True, server_default="false"
    )
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )
    ml_score: Mapped[float | None] = mapped_column(Float, nullable=True)


# --------------------------------------------------------------------------- incidents
class Incident(Base):
    """Unite de travail d'un analyste (BF04)."""

    __tablename__ = "incidents"

    incident_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    reference: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    status: Mapped[IncidentStatus] = mapped_column(
        _pg_enum(IncidentStatus, "incident_status"),
        nullable=False,
        server_default=IncidentStatus.NEW.value,
    )
    severity: Mapped[SeverityLevel] = mapped_column(
        _pg_enum(SeverityLevel, "severity_level"), nullable=False
    )
    created_by: Mapped[str] = mapped_column(Text, nullable=False, server_default="rule")
    phase: Mapped[AttackPhase | None] = mapped_column(_pg_enum(AttackPhase, "attack_phase"))
    opened_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    alert_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")


# --------------------------------------------------------------------------- transitions (audit)
class IncidentTransition(Base):
    """Historique des transitions d'etat : qui, quand, pourquoi (BF04/BNF04)."""

    __tablename__ = "incident_transitions"

    transition_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="CASCADE"), nullable=False
    )
    from_status: Mapped[IncidentStatus | None] = mapped_column(
        _pg_enum(IncidentStatus, "incident_status")
    )
    to_status: Mapped[IncidentStatus] = mapped_column(
        _pg_enum(IncidentStatus, "incident_status"), nullable=False
    )
    actor_type: Mapped[str] = mapped_column(Text, nullable=False)  # analyst/rule/gemini/system
    actor_id: Mapped[str | None] = mapped_column(Text)
    comment: Mapped[str | None] = mapped_column(Text)
    playbook_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("playbook_runs.run_id", ondelete="SET NULL")
    )
    ts: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )


# --------------------------------------------------------------------------- observables / enrichments
class Observable(Base):
    """Indicateur rattache a un incident : ip, domaine, sha256, url (BF02/BF05)."""

    __tablename__ = "observables"
    __table_args__ = (
        UniqueConstraint("incident_id", "type", "value", name="uq_observables_incident_type_value"),
    )

    observable_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="CASCADE"), nullable=False
    )
    type: Mapped[str] = mapped_column(Text, nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )


class Enrichment(Base):
    """Resultat d'enrichissement (BF05). `source` inclut les sorties du bonus LLM."""

    __tablename__ = "enrichments"

    enrichment_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    observable_id: Mapped[int | None] = mapped_column(
        ForeignKey("observables.observable_id", ondelete="SET NULL")
    )
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="SET NULL")
    )
    source: Mapped[str] = mapped_column(Text, nullable=False)  # virustotal/misp/clamav/gemini
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default="ok")
    score: Mapped[int | None] = mapped_column(Integer)
    verdict: Mapped[str | None] = mapped_column(Text)
    detail: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )


# --------------------------------------------------------------------------- SOAR
class Playbook(Base):
    """Registre des playbooks, synchronise depuis les YAML (BF06)."""

    __tablename__ = "playbooks"

    playbook_id: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    trigger: Mapped[str] = mapped_column(Text, nullable=False, server_default="manual")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    requires_approval: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false"
    )
    definition: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )


class PlaybookRun(Base):
    """Execution d'un playbook (BF06) : trace complete, idempotence et erreurs."""

    __tablename__ = "playbook_runs"

    run_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    playbook_id: Mapped[str] = mapped_column(
        ForeignKey("playbooks.playbook_id", ondelete="CASCADE"), nullable=False
    )
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="SET NULL")
    )
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default="pending")
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    actor_type: Mapped[str] = mapped_column(Text, nullable=False, server_default="system")
    actor_id: Mapped[str | None] = mapped_column(Text)
    log: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


# --------------------------------------------------------------------------- assets / rules
class Asset(Base):
    """Inventaire d'actifs pour le lookup de normalisation (BF02)."""

    __tablename__ = "assets"

    asset_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ip: Mapped[str | None] = mapped_column(INET, unique=True)
    hostname: Mapped[str | None] = mapped_column(Text)
    owner: Mapped[str | None] = mapped_column(Text)
    criticality: Mapped[str] = mapped_column(Text, nullable=False, server_default="medium")
    tags: Mapped[list[str] | None] = mapped_column(ARRAY(Text))
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )


class Rule(Base):
    """Registre des regles de correlation, synchronise depuis les YAML (BF03)."""

    __tablename__ = "rules"

    rule_id: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[SeverityLevel | None] = mapped_column(_pg_enum(SeverityLevel, "severity_level"))
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    type: Mapped[str] = mapped_column(Text, nullable=False, server_default="frequency")
    definition: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )


# --------------------------------------------------------------------------- support : blocages / audit
class BlockedIP(Base):
    """Journal des blocages, avec TTL obligatoire (BF06/BNF05)."""

    __tablename__ = "blocked_ips"
    __table_args__ = (
        CheckConstraint("expires_at IS NULL OR expires_at > blocked_at", name="block_expiry"),
    )

    blocked_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.agent_id", ondelete="CASCADE"), nullable=False
    )
    ip: Mapped[str] = mapped_column(INET, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("alerts.alert_id", ondelete="SET NULL"))
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="SET NULL")
    )
    blocked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # SECURITE (P4-1) : statut du blocage pour le workflow d'approbation
    # four-eyes. pending = en attente d'approbation humaine,
    # approved = approuve et applique, rejected = refuse par un analyste.
    status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default="pending", index=True
    )
    unblocked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    unblocked_by: Mapped[str | None] = mapped_column(Text)


class Action(Base):
    """Audit append-only des decisions et actions de reponse (BNF04)."""

    __tablename__ = "actions"

    action_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=_now()
    )
    actor_type: Mapped[str] = mapped_column(Text, nullable=False)
    actor_id: Mapped[str | None] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    target_type: Mapped[str] = mapped_column(Text, nullable=False)
    target_ref: Mapped[str] = mapped_column(Text, nullable=False)
    human_approved: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    justification: Mapped[str | None] = mapped_column(Text)
    # `metadata` est reserve par Declarative : attribut `meta`, colonne "metadata".
    meta: Mapped[dict[str, Any] | None] = mapped_column("metadata", JSONB)
