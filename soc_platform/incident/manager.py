"""Gestion des incidents (BF04) : references, creation, transitions.

La couche veut rester mince : ``make_reference`` et ``incident_title`` sont
pures et testees ; ``IncidentService`` construit les lignes ``incidents`` /
``incident_transitions`` via SQLAlchemy async (exercies lors de D).

Cycle de vie (BF04) : New -> Triaged -> Investigating -> Contained ->
Resolved -> Closed, avec False Positive accessible a tout moment. Toute
transition est historique (append-only, BNF04).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select

from soc_platform.correlation.engine import FiredAlert
from soc_platform.db.models import Incident, IncidentStatus, IncidentTransition


class IncidentNotFoundError(LookupError):
    """Incident absent de la base."""


class InvalidTransitionError(ValueError):
    """Transition d'etat interdite par le graphe BF04."""

    def __init__(self, from_status: IncidentStatus, to_status: IncidentStatus) -> None:
        self.from_status = from_status
        self.to_status = to_status
        super().__init__(
            f"Transition invalide: {from_status.value} -> {to_status.value}"
        )


# Graphe BF04. Toute transition vers FALSE_POSITIVE est autorisee depuis un
# etat non terminal (sauf FALSE_POSITIVE lui-meme), conformement au cahier.
ALLOWED_TRANSITIONS: dict[IncidentStatus, set[IncidentStatus]] = {
    IncidentStatus.NEW: {IncidentStatus.TRIAGED, IncidentStatus.FALSE_POSITIVE},
    IncidentStatus.TRIAGED: {IncidentStatus.INVESTIGATING, IncidentStatus.FALSE_POSITIVE},
    IncidentStatus.INVESTIGATING: {IncidentStatus.CONTAINED, IncidentStatus.FALSE_POSITIVE},
    IncidentStatus.CONTAINED: {IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE},
    IncidentStatus.RESOLVED: {IncidentStatus.CLOSED, IncidentStatus.FALSE_POSITIVE},
    IncidentStatus.CLOSED: {IncidentStatus.FALSE_POSITIVE},
    IncidentStatus.FALSE_POSITIVE: set(),
}


def is_transition_allowed(from_status: IncidentStatus, to_status: IncidentStatus) -> bool:
    if from_status == to_status:
        return False
    return to_status in ALLOWED_TRANSITIONS.get(from_status, set())


def make_reference(now: datetime | None = None, seed: str | None = None) -> str:
    """Reference unique d'incident : SOC-YYYYMMDD-HHMMSS-XXXX."""
    ts = now or datetime.now(UTC)
    suffix = (seed or uuid.uuid4().hex)[:4]
    return f"SOC-{ts:%Y%m%d}-{ts:%H%M%S}-{suffix.upper()}"


def incident_title(alert: FiredAlert) -> str:
    """Titre lisible cote analyste (dashboard, BF07)."""
    return f"[{alert.severity}] {alert.rule_name} - {alert.source_ip or 'source inconnue'}"


def incident_key(alert: FiredAlert) -> str:
    """Cle logique de rapprochement (regroupe les salves d'une meme source)."""
    return f"{alert.rule_id}|{alert.source_ip}"


class IncidentService:
    """Lecture et ecriture des incidents (couche async, DB Timescale)."""

    def __init__(self, session_factory) -> None:
        self._factory = session_factory  # async_sessionmaker[AsyncSession]

    async def open_incident(self, alert: FiredAlert) -> int:
        """Cree un incident NEW a partir d'une alerte, sans transition initiale.

        Idempotent : si un incident avec la meme reference existe deja (rejeu
        d'un pcap identique dans la meme seconde), retourne l'identifiant
        existant au lieu de lever une contrainte d'unicite (BF04).
        """
        reference = make_reference(seed=alert.rule_id)
        async with self._factory() as session:
            existing = await session.execute(
                select(Incident).where(Incident.reference == reference)
            )
            row = existing.scalars().first()
            if row is not None:
                return int(row.incident_id)
            incident = Incident(
                reference=reference,
                title=incident_title(alert),
                description=alert.message,
                status=IncidentStatus.NEW,
                severity=alert.severity,
                created_by="rule",
                phase=alert.phase,
                alert_count=1,
            )
            session.add(incident)
            await session.commit()
            await session.refresh(incident)
            return int(incident.incident_id)

    async def transition(
        self,
        incident_id: int,
        to_status: IncidentStatus,
        actor_type: str = "system",
        actor_id: str = "playbook",
        comment: str | None = None,
    ) -> IncidentTransition:
        """Enregistre une transition d'etat (append-only, BNF04).

        Le graphe BF04 est impose : toute transition hors graphe leve
        ``InvalidTransitionError``. Incident absent -> ``IncidentNotFoundError``.
        """
        async with self._factory() as session:
            incident = await session.get(Incident, incident_id)
            if incident is None:
                raise IncidentNotFoundError(f"Incident {incident_id} introuvable")
            from_status = IncidentStatus(incident.status)
            to_status = IncidentStatus(to_status)
            if not is_transition_allowed(from_status, to_status):
                raise InvalidTransitionError(from_status, to_status)
            incident.status = to_status
            if to_status in (IncidentStatus.CLOSED, IncidentStatus.RESOLVED):
                incident.closed_at = datetime.now(UTC)
            if to_status == IncidentStatus.FALSE_POSITIVE and incident.closed_at is None:
                incident.closed_at = datetime.now(UTC)
            transition = IncidentTransition(
                incident_id=incident_id,
                from_status=from_status,
                to_status=to_status,
                actor_type=actor_type,
                actor_id=actor_id,
                comment=comment,
            )
            session.add(transition)
            await session.commit()
            await session.refresh(transition)
            return transition
