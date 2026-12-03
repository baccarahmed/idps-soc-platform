"""Persistance des evenements normalises (BF02/BNF02).

``AsyncEventStore`` insere les evenements dans la table ``events`` (hypertable
TimescaleDB) avec ``INSERT ... ON CONFLICT DO NOTHING`` sur l'unicite
(agent_id, fingerprint, timestamp) : la file Redis garantit l'au-moins-une fois
et le stockage deduplique les rejeux (idempotence, BNF02).

Le ``fingerprint`` est normalement calcule cote capteur (V9) ; un fallback SOC
est applique ici pour que tout client soit idempotent, meme sans fingerprint.

Les ``agents`` sources sont upsertes en amont pour satisfaire la FK (BF01).
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import wraps
from hashlib import sha256
from typing import Any, TypeVar

from sqlalchemy import String, cast, delete, desc, distinct, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from soc_platform.db.models import (
    Action,
    Agent,
    Alert,
    Asset,
    AttackPhase,
    BlockedIP,
    Enrichment,
    Event,
    Incident,
    IncidentStatus,
    IncidentTransition,
    Observable,
    SeverityLevel,
)
from soc_platform.normalizer.idps_adapter import normalize_event_type

logger = logging.getLogger(__name__)

T = TypeVar("T")


def async_retry(
    max_attempts: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 30.0,
    exceptions: tuple[type[BaseException], ...] = (Exception,),
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorateur de retry asynchrone avec backoff exponentiel.

    Utilise sur les operations de base de données pour absorber les
    deconnexions transitoires (ex: Docker Desktop Windows, redemarrage
    de PostgreSQL) sans lever d'erreur brutale.
    """

    def decorator(
        func: Callable[..., Any],
    ) -> Callable[..., Any]:
        @wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            delay = base_delay
            last_exc: BaseException | None = None
            for attempt in range(1, max_attempts + 1):
                try:
                    return await func(*args, **kwargs)
                except exceptions as exc:
                    last_exc = exc
                    logger.warning(
                        "Tentative %d/%d echec pour %s : %s",
                        attempt,
                        max_attempts,
                        func.__name__,
                        exc,
                    )
                    if attempt < max_attempts:
                        await asyncio.sleep(min(delay, max_delay))
                        delay *= 2
            assert last_exc is not None
            raise last_exc

        return wrapper

    return decorator


_FINGERPRINT_FIELDS = (
    "agent_id",
    "timestamp",
    "source_ip",
    "dest_ip",
    "source_port",
    "dest_port",
    "user_name",
    "rule_id",
)

# Option B (TP2) : familles d'evenements utilisees par les vues HIDS / SOC unifie.
# Le catalogue est explicite pour que les agregats restent stables meme si de
# nouveaux event_type reseau apparaissent.
HIDS_EVENT_TYPES: tuple[str, ...] = (
    "ssh_auth_failure",
    "ssh_auth_success",
    "user_account_created",
    "sudoers_tampering",
    "webshell_php",
    "file_integrity",
    "apache_error",
)
NIDS_EVENT_TYPES: tuple[str, ...] = (
    "syn_flood",
    "udp_flood",
    "port_scan",
    "arp_spoofing",
    "dns_exfiltration",
    "dns_tunneling",
    "c2_beaconing",
    "ml_anomaly",
    "suricata_alert",
)
# event_type HIDS -> categorie lisible exposee par /stats/hids/overview.
_HIDS_CATEGORY_BY_EVENT: dict[str, str] = {
    "ssh_auth_failure": "auth_failures",
    "ssh_auth_success": "auth_successes",
    "user_account_created": "accounts_created",
    "sudoers_tampering": "sudoers_changes",
    "webshell_php": "webshells",
    "file_integrity": "file_changes",
    "apache_error": "apache_errors",
}


def make_fingerprint(event: dict) -> str:
    """Empreinte deterministe de l'evenement (BF02, fallback cote SOC)."""
    parts = [str(event.get(key) or "") for key in _FINGERPRINT_FIELDS]
    return sha256("|".join(parts).encode("utf-8")).hexdigest()


def _severity(value) -> SeverityLevel | None:
    if value is None:
        return None
    if isinstance(value, SeverityLevel):
        return value
    return SeverityLevel(str(value).title())


class AsyncEventStore:
    """Entrepot async des evenements vers TimescaleDB."""

    def __init__(self, engine) -> None:
        self._engine = engine

    async def upsert_agents(self, agent_ids: list[str], role: str = "sensor") -> None:
        """Declare les sources inconnues dans ``agents`` avant insertion (BF01)."""
        rows = [
            {"agent_id": agent_id, "hostname": agent_id, "role": role, "is_active": True}
            for agent_id in sorted({a for a in agent_ids if a})
        ]
        if not rows:
            return
        statement = (
            pg_insert(Agent).values(rows).on_conflict_do_nothing(index_elements=["agent_id"])
        )
        async with self._engine.begin() as conn:
            await conn.execute(statement)

    @async_retry(max_attempts=3, base_delay=1.0, max_delay=10.0)
    async def insert_many(self, events: list[dict]) -> int:
        """Insere les evenements non encore vus ; retourne la quantite ajoutee.

        Les events bruts peuvent contenir des champs supplementaires qui ne
        figurent pas dans le modele ``Event`` (ex: ``explication``); seuls les
        colonnes du modele sont conservees pour l'insertion.

        Les lignes sont inservees une par une (plutot qu'en multipart) pour
        eviter une limitation de SQLAlchemy avec ``on_conflict_do_nothing``
        sur certaines colonnes (ex: ``source_port`` CompileError).
        """
        if not events:
            return 0

        event_columns = set(Event.__table__.columns.keys())
        inserted = 0

        # --- Declarer les agents en AVANT pour satisfaire la FK (agent_id -> agents) ---
        # L'insertion des events echouerait sinon (ForeignKeyViolationError).
        agent_ids: list[str] = sorted(
            {event.get("agent_id") for event in events if event.get("agent_id")}
        )
        if agent_ids:
            await self.upsert_agents(agent_ids)

        for event in events:
            row = {
                key: value
                for key, value in event.items()
                if value is not None and key in event_columns
            }
            # Redis stocke toutes les valeurs en chaine ; caster les colonnes
            # numeriques vers leur type cible pour éviter l'erreur asyncpg
            # "invalid input for query argument $N: '64863' (str object ... integer)".
            for int_field in ("source_port", "dest_port"):
                if row.get(int_field) is not None:
                    try:
                        row[int_field] = int(row[int_field])
                    except (ValueError, TypeError):
                        row[int_field] = None
            if row.get("ml_score") is not None:
                try:
                    row["ml_score"] = float(row["ml_score"])
                except (ValueError, TypeError):
                    row["ml_score"] = None
            row.setdefault("fingerprint", make_fingerprint(event))
            row["event_type"] = normalize_event_type(event.get("event_type"))
            row["severity"] = _severity(row.get("severity"))
            # Convertir timestamp (string ISO) en datetime si necessaire
            ts = row.get("timestamp")
            if isinstance(ts, str):
                row["timestamp"] = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            statement = (
                pg_insert(Event)
                .values(row)
                .on_conflict_do_nothing(index_elements=["agent_id", "fingerprint", "timestamp"])
            )
            async with self._engine.begin() as conn:
                result = await conn.execute(statement)
            inserted += result.rowcount or 0

        return inserted

    async def insert_blocked(self, row: dict) -> int:
        """Journalise un blocage (BF06/BNF05) : expiration obligatoire incluse.

        L'agent source est declare en amont pour satisfaire la FK
        (agent_id -> agents). On ne bloque jamais sur une absence d'agent.
        """
        agent_id = row.get("agent_id")
        if agent_id:
            await self.upsert_agents([agent_id])
        statement = pg_insert(BlockedIP).values(row)
        async with self._engine.begin() as conn:
            result = await conn.execute(statement)
        return result.rowcount

    async def insert_alert(self, row: dict) -> int:
        """Persiste une alerte de correlation dans la table ``alerts``.

        Le pipeline SOC genere des ``FiredAlert`` mais ne les stockait pas
        auparavant : la table ``alerts`` restait vide et GET /alerts
        retournait toujours une liste vide. Cette methode corrige le defaut.
        """
        statement = pg_insert(Alert).values(row)
        async with self._engine.begin() as conn:
            result = await conn.execute(statement)
        return result.rowcount

    async def insert_idps_event(self, row: dict) -> int:
        """Persiste un evenement IDPS provenant d'un agent live dans ``events``.

        Les champs attendus (issues de ``agent.soc_reporter.alert_payload``) :
        agent_id, ts, attack_type, severity, src_ip, dst_ip, src_port,
        dst_port, protocol, rule_id, message, ml_score.

        SECURITE : pas de CSRF (lecture/ecriture par agent authentifie via
        X-API-Key). Les champs NULL sont autorises sauf fingerprint (NOT NULL).

        Utilise une requete SQL brute pour contourner les problemes de
        mapping SQLAlchemy entre les noms de champ de l'agent et les colonnes
        de la table events.
        """
        from hashlib import sha256

        from sqlalchemy import text

        # Declarer l'agent en amont pour satisfaire la FK (agent_id -> agents)
        agent_id = row.get("agent_id")
        if agent_id:
            await self.upsert_agents([agent_id])

        # Generer un fingerprint deterministe si non fourni (colonne NOT NULL)
        fingerprint = row.get("fingerprint")
        if not fingerprint:
            parts = [
                str(agent_id or ""),
                str(row.get("ts") or ""),
                str(row.get("src_ip") or ""),
                str(row.get("dst_ip") or ""),
                str(row.get("src_port") or ""),
                str(row.get("dst_port") or ""),
                str(row.get("protocol") or ""),
                str(row.get("attack_type") or ""),
                str(row.get("file_path") or ""),
                str(row.get("http_uri") or ""),
            ]
            fingerprint = sha256("|".join(parts).encode("utf-8")).hexdigest()

        # Normaliser le type d'evenement via l'adaptateur IDPS : mappe les libelles
        # bruts du capteur (ex: "Tunnel DNS suspect") vers les codes courts attendus
        # par les regles de correlation (ex: dns_tunneling).
        raw_attack_type = row.get("attack_type") or ""
        event_type = normalize_event_type(raw_attack_type) or "alert"
        # Deduire rule_id depuis event_type quand non fourni par le capteur,
        # afin que le moteur de correlation puisse associer l'evenement a une regle YAML.
        rule_id = row.get("rule_id") or (event_type if event_type != "unknown" else None)

        # Requete SQL brute pour inserer directement
        stmt = text("""
            INSERT INTO events (
                agent_id, fingerprint, timestamp, source_ip, dest_ip,
                source_port, dest_port, protocol, event_type, severity,
                rule_id, raw_message, ml_score, received_at,
                http_method, http_uri, http_user_agent,
                file_path, auth_result, process_name
            ) VALUES (
                :agent_id, :fingerprint, :timestamp, :source_ip, :dest_ip,
                :source_port, :dest_port, :protocol, :event_type, :severity,
                :rule_id, :raw_message, :ml_score, :received_at,
                :http_method, :http_uri, :http_user_agent,
                :file_path, :auth_result, :process_name
            )
        """)
        params = {
            "agent_id": agent_id,
            "fingerprint": fingerprint,
            "timestamp": row.get("ts"),
            "source_ip": row.get("src_ip") or row.get("source_ip"),
            "dest_ip": row.get("dst_ip") or row.get("dest_ip"),
            "source_port": row.get("src_port") or row.get("source_port"),
            "dest_port": row.get("dst_port") or row.get("dest_port"),
            "protocol": row.get("protocol"),
            "event_type": event_type,
            "severity": row.get("severity"),
            "rule_id": rule_id,
            "raw_message": row.get("message"),
            "ml_score": row.get("ml_score"),
            "received_at": row.get("received_at"),
            "http_method": row.get("http_method"),
            "http_uri": row.get("http_uri"),
            "http_user_agent": row.get("http_user_agent"),
            "file_path": row.get("file_path"),
            "auth_result": row.get("auth_result"),
            "process_name": row.get("process_name"),
        }
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt, params)
        return result.rowcount

    async def insert_action(self, row: dict) -> int:
        """Audit append-only d'une action de reponse (BNF04)."""
        statement = pg_insert(Action).values(row)
        async with self._engine.begin() as conn:
            result = await conn.execute(statement)
        return result.rowcount

    async def get_or_create_observable(self, incident_id: int, obs_type: str, value: str) -> int:
        """Cree ou recupere un observable lie a un incident (BF02/BF05)."""
        now = datetime.now(UTC)
        stmt = (
            pg_insert(Observable)
            .values(
                incident_id=incident_id,
                type=obs_type,
                value=value,
                first_seen=now,
                last_seen=now,
            )
            .on_conflict_do_update(
                index_elements=["incident_id", "type", "value"],
                set_={"last_seen": now},
            )
            .returning(Observable.observable_id)
        )
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
            row = result.first()
        return int(row[0]) if row else 0

    async def has_enrichment(
        self, incident_id: int, source: str, observable_value: str | None = None
    ) -> bool:
        """Idempotence best-effort: evite de dupliquer un enrichissement identique."""
        stmt = select(Enrichment.enrichment_id).where(
            Enrichment.incident_id == incident_id,
            Enrichment.source == source,
        )
        if observable_value is not None:
            stmt = stmt.where(Enrichment.detail["observable"].astext == str(observable_value))
        stmt = stmt.limit(1)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
            return result.first() is not None

    async def insert_enrichment(self, row: dict) -> int:
        """Persiste un resultat d'enrichissement TI (BF05)."""
        statement = pg_insert(Enrichment).values(row)
        async with self._engine.begin() as conn:
            result = await conn.execute(statement)
        return result.rowcount

    # ------------------------------------------------------------------ lecture

    async def get_events(
        self,
        limit: int = 50,
        offset: int = 0,
        source_ip: str | None = None,
        event_type: str | None = None,
        severity: str | None = None,
        agent_id: str | None = None,
        q: str | None = None,
    ) -> list[dict]:
        """Liste des evenements avec filtres optionnels (recherche ad-hoc).

        ``q`` effectue une recherche textuelle partielle insensible à la casse sur
        les champs utiles à l'analyste (IP, type, règle, hôte, utilisateur, message,
        technique MITRE). Les jokers sont échappés : la saisie reste littérale.
        """
        stmt = select(Event).order_by(desc(Event.timestamp)).limit(min(limit, 500)).offset(offset)
        if source_ip:
            stmt = stmt.where(Event.source_ip == source_ip)
        if event_type:
            stmt = stmt.where(Event.event_type == event_type)
        if severity:
            stmt = stmt.where(Event.severity == severity)
        if agent_id:
            stmt = stmt.where(Event.agent_id == agent_id)
        if q and q.strip():
            needle = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            pattern = f"%{needle}%"
            searchable = (
                Event.raw_message,
                Event.host,
                Event.user_name,
                Event.rule_id,
                Event.event_type,
                Event.mitre_technique,
                cast(Event.source_ip, String),
                cast(Event.dest_ip, String),
            )
            stmt = stmt.where(or_(*(col.ilike(pattern, escape="\\") for col in searchable)))
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [self._event_to_dict(row) for row in result.mappings().all()]

    async def get_incidents(
        self,
        limit: int = 50,
        offset: int = 0,
        status: str | None = None,
        severity: str | None = None,
    ) -> list[dict]:
        """Liste des incidents avec filtres optionnels."""
        stmt = (
            select(Incident)
            .order_by(desc(Incident.opened_at))
            .limit(min(limit, 500))
            .offset(offset)
        )
        if status:
            stmt = stmt.where(Incident.status == status)
        if severity:
            stmt = stmt.where(Incident.severity == severity)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [self._incident_to_dict(row) for row in result.mappings().all()]

    async def get_alerts(
        self,
        limit: int = 50,
        offset: int = 0,
        source_ip: str | None = None,
        rule_id: str | None = None,
        agent_id: str | None = None,
    ) -> list[dict]:
        """Liste des alertes de correlation avec filtres optionnels."""
        stmt = select(Alert).order_by(desc(Alert.ts)).limit(min(limit, 500)).offset(offset)
        if source_ip:
            stmt = stmt.where(Alert.source_ip == source_ip)
        if rule_id:
            stmt = stmt.where(Alert.rule_id == rule_id)
        if agent_id:
            stmt = stmt.where(Alert.agent_id == agent_id)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [self._alert_to_dict(row) for row in result.mappings().all()]

    async def get_incident(self, incident_id: int) -> dict | None:
        """Recupere un incident par identifiant."""
        async with self._engine.begin() as conn:
            result = await conn.execute(select(Incident).where(Incident.incident_id == incident_id))
            row = result.scalars().first()
        if row is None:
            return None
        data = self._incident_to_dict(row)
        data["transitions"] = await self.get_incident_transitions(incident_id)
        return data

    async def create_incident(self, payload: dict) -> dict:
        """Cree un incident (BF08)."""
        from sqlalchemy.ext.asyncio import AsyncSession

        from soc_platform.incident.manager import make_reference

        now = datetime.now(UTC)
        reference = payload.get("reference") or make_reference(now=now)
        status = IncidentStatus(str(payload.get("status", IncidentStatus.NEW.value)))
        severity = SeverityLevel(str(payload.get("severity", SeverityLevel.MEDIUM.value)))
        phase_raw = payload.get("phase")
        phase = AttackPhase(str(phase_raw)) if phase_raw else None
        incident = Incident(
            reference=reference,
            title=str(payload.get("title") or "Incident manuel"),
            description=payload.get("description"),
            status=status,
            severity=severity,
            created_by=str(payload.get("created_by", "api")),
            phase=phase,
            alert_count=int(payload.get("alert_count", 0)),
        )
        async with AsyncSession(self._engine) as session:
            session.add(incident)
            await session.commit()
            await session.refresh(incident)
            return self._incident_to_dict(incident)

    async def update_incident(self, incident_id: int, payload: dict) -> dict | None:
        """Met a jour les champs modifiables d'un incident (BF08)."""
        values: dict[str, Any] = {}
        if "title" in payload and payload["title"] is not None:
            values["title"] = str(payload["title"])
        if "description" in payload:
            values["description"] = payload["description"]
        if "severity" in payload and payload["severity"] is not None:
            values["severity"] = SeverityLevel(str(payload["severity"]))
        if "phase" in payload:
            phase_raw = payload["phase"]
            values["phase"] = AttackPhase(str(phase_raw)) if phase_raw else None
        if "status" in payload and payload["status"] is not None:
            # Les changements de statut doivent passer par /transition.
            values.pop("status", None)
        if not values:
            return await self.get_incident(incident_id)
        async with self._engine.begin() as conn:
            result = await conn.execute(
                update(Incident)
                .where(Incident.incident_id == incident_id)
                .values(**values)
                .returning(Incident.incident_id)
            )
            row = result.first()
        if row is None:
            return None
        return await self.get_incident(incident_id)

    async def delete_incident(self, incident_id: int) -> bool:
        """Supprime un incident (BF08)."""
        async with self._engine.begin() as conn:
            result = await conn.execute(delete(Incident).where(Incident.incident_id == incident_id))
        return (result.rowcount or 0) > 0

    async def get_incident_transitions(self, incident_id: int) -> list[dict]:
        """Historique append-only des transitions (BF04/BNF04)."""
        stmt = (
            select(IncidentTransition)
            .where(IncidentTransition.incident_id == incident_id)
            .order_by(IncidentTransition.ts.asc(), IncidentTransition.transition_id.asc())
        )
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
            rows = result.scalars().all()
        return [
            {
                "transition_id": r.transition_id,
                "incident_id": r.incident_id,
                "from_status": r.from_status.value if r.from_status else None,
                "to_status": r.to_status.value if r.to_status else None,
                "actor_type": r.actor_type,
                "actor_id": r.actor_id,
                "comment": r.comment,
                "ts": r.ts.isoformat() if r.ts else None,
            }
            for r in rows
        ]

    async def get_alert(self, alert_id: int) -> dict | None:
        """Recupere une alerte par identifiant."""
        async with self._engine.begin() as conn:
            result = await conn.execute(select(Alert).where(Alert.alert_id == alert_id))
            row = result.scalars().first()
        return self._alert_to_dict(row) if row else None

    async def update_alert(self, alert_id: int, payload: dict) -> dict | None:
        """Met a jour une alerte (BF08)."""
        values: dict[str, Any] = {}
        if "severity" in payload and payload["severity"] is not None:
            values["severity"] = SeverityLevel(str(payload["severity"]))
        if "decision" in payload and payload["decision"] is not None:
            values["decision"] = str(payload["decision"])
        if "blocked" in payload:
            values["blocked"] = bool(payload["blocked"])
        if "false_positive" in payload:
            values["false_positive"] = bool(payload["false_positive"])
        if "message" in payload:
            values["message"] = payload["message"]
        if "incident_id" in payload:
            values["incident_id"] = payload["incident_id"]
        if not values:
            return await self.get_alert(alert_id)
        async with self._engine.begin() as conn:
            result = await conn.execute(
                update(Alert)
                .where(Alert.alert_id == alert_id)
                .values(**values)
                .returning(Alert.alert_id)
            )
            row = result.first()
        if row is None:
            return None
        return await self.get_alert(alert_id)

    async def get_blocked_ips(self, limit: int = 50, offset: int = 0) -> list[dict]:
        """Liste des IP actuellement bloquees."""
        stmt = (
            select(BlockedIP)
            .where(BlockedIP.expires_at.is_not(None))
            .order_by(desc(BlockedIP.blocked_at))
            .limit(min(limit, 500))
            .offset(offset)
        )
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [self._blocked_to_dict(row) for row in result.mappings().all()]

    async def get_pending_blocks(self, limit: int = 50, offset: int = 0) -> list[dict]:
        """Liste les blocages en attente d'approbation (statut 'pending')."""
        stmt = (
            select(BlockedIP)
            .where(BlockedIP.status == "pending")
            .order_by(desc(BlockedIP.blocked_at))
            .limit(min(limit, 500))
            .offset(offset)
        )
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [self._blocked_to_dict(row) for row in result.mappings().all()]

    async def get_blocked_by_id(self, blocked_id: int) -> dict | None:
        """Recupere un blocage par identifiant (workflow d'approbation F-03)."""
        async with self._engine.begin() as conn:
            row = (
                (await conn.execute(select(BlockedIP).where(BlockedIP.blocked_id == blocked_id)))
                .mappings()
                .first()
            )
        if row is None:
            return None
        # select(BlockedIP).mappings() expose les colonnes directement :
        # RowMapping supporte l'acces par attribut attendu par _blocked_to_dict.
        return self._blocked_to_dict(row)

    async def get_blocked_by_ip(self, agent_id: str, ip: str) -> dict | None:
        """Recupere un blocage par agent et IP (pour retrouver le blocked_id
        apres une insertion)."""
        stmt = (
            select(BlockedIP)
            .where(BlockedIP.agent_id == agent_id, BlockedIP.ip == ip)
            .order_by(desc(BlockedIP.blocked_at))
            .limit(1)
        )
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
            row = result.mappings().first()
        if row is None:
            return None
        return self._blocked_to_dict(row)

    async def update_block_status(self, blocked_id: int, new_status: str) -> dict | None:
        """Met a jour le statut d'un blocage (pending -> approved/rejected).

        Retourne le dictionnaire mis a jour, ou None si le blocage n'existe pas.
        """
        async with self._engine.begin() as conn:
            result = await conn.execute(
                update(BlockedIP)
                .where(BlockedIP.blocked_id == blocked_id)
                .values(status=new_status)
            )
            if result.rowcount == 0:
                return None
            # F-03 : relire la ligne complete pour que l'approbation connaisse
            # l'agent, l'IP et la raison du blocage a appliquer. mappings()
            # evite le probleme asyncpg sur row[0] retournant un int.
            row = (
                (await conn.execute(select(BlockedIP).where(BlockedIP.blocked_id == blocked_id)))
                .mappings()
                .first()
            )
        if row is None:
            return {"blocked_id": blocked_id, "status": new_status}
        return self._blocked_to_dict(row)

    # --- assets ---

    async def upsert_assets(self, assets: list[dict]) -> None:
        """Declare ou met a jour des actifs dans l'inventaire (BF02)."""
        if not assets:
            return
        statement = (
            pg_insert(Asset)
            .values(assets)
            .on_conflict_do_update(
                index_elements=["ip"],
                set_={
                    "hostname": pg_insert(Asset).excluded.hostname,
                    "owner": pg_insert(Asset).excluded.owner,
                    "criticality": pg_insert(Asset).excluded.criticality,
                    "tags": pg_insert(Asset).excluded.tags,
                    "last_seen": pg_insert(Asset).excluded.last_seen,
                },
            )
        )
        async with self._engine.begin() as conn:
            await conn.execute(statement)

    async def get_asset_by_ip(self, ip: str) -> dict | None:
        """Recupere un actif par son IP."""
        stmt = select(Asset).where(Asset.ip == ip)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        row = result.scalars().first()
        if row is None:
            return None
        return {
            "asset_id": row.asset_id,
            "ip": str(row.ip) if row.ip else None,
            "hostname": row.hostname,
            "owner": row.owner,
            "criticality": row.criticality,
            "tags": row.tags or [],
        }

    # ------------------------------------------------------------------ statistiques pour graphes

    @async_retry(max_attempts=3, base_delay=1.0, max_delay=10.0)
    async def _scalar(self, stmt) -> int | None:
        """Execute une requete de comptage et retourne le premier scalaire."""
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return result.scalar()

    async def get_stats_overview(self, agent_id: str | None = None) -> dict:
        """Indicateurs cles pour le tableau de bord sante reseau (aggregation SQL)."""
        total_events = await self._scalar(
            select(func.count(Event.event_id)).where(Event.agent_id == agent_id)
            if agent_id
            else select(func.count(Event.event_id))
        )

        def _incident_stmt():
            """Incidents liés à un agent via la table alerts (pas de colonne directe)."""
            stmt = select(func.count(distinct(Incident.incident_id)))
            if agent_id:
                stmt = stmt.join(Alert, Alert.incident_id == Incident.incident_id).where(
                    Alert.agent_id == agent_id
                )
            return stmt

        total_incidents = await self._scalar(_incident_stmt())
        total_alerts = await self._scalar(
            select(func.count(Alert.alert_id)).where(Alert.agent_id == agent_id)
            if agent_id
            else select(func.count(Alert.alert_id))
        )
        total_blocked = await self._scalar(
            select(func.count(BlockedIP.blocked_id)).where(BlockedIP.agent_id == agent_id)
            if agent_id
            else select(func.count(BlockedIP.blocked_id))
        )
        critical_incidents = await self._scalar(
            _incident_stmt().where(Incident.severity == SeverityLevel.CRITICAL)
        )
        high_incidents = await self._scalar(
            _incident_stmt().where(Incident.severity == SeverityLevel.HIGH)
        )
        return {
            "total_events": int(total_events or 0),
            "total_incidents": int(total_incidents or 0),
            "total_alerts": int(total_alerts or 0),
            "total_blocked": int(total_blocked or 0),
            "critical_incidents": int(critical_incidents or 0),
            "high_incidents": int(high_incidents or 0),
        }

    async def get_stats_by_segment(self, agent_id: str | None = None) -> list[dict]:
        """Repartition des evenements par segment (groupe par agent_id)."""
        stmt = select(
            Event.agent_id,
            func.count(Event.event_id).label("event_count"),
            func.max(Event.timestamp).label("last_seen"),
        )
        if agent_id:
            stmt = stmt.where(Event.agent_id == agent_id)
        stmt = stmt.group_by(Event.agent_id).order_by(func.count(Event.event_id).desc())
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        rows = []
        for agent_id, count, last_seen in result.all():
            rows.append(
                {
                    "agent_id": agent_id,
                    "segment": agent_id,  # sera remplace par segment_for_agent cote API
                    "event_count": int(count),
                    "last_seen": last_seen.isoformat() if last_seen else None,
                }
            )
        return rows

    async def get_stats_alerts_by_severity(self, agent_id: str | None = None) -> list[dict]:
        """Repartition des alertes par severite (aggregation SQL, graphe donut)."""
        stmt = select(Alert.severity, func.count(Alert.alert_id).label("count"))
        if agent_id:
            stmt = stmt.where(Alert.agent_id == agent_id)
        stmt = stmt.group_by(Alert.severity)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [
            {"severity": str(severity) if severity else "Info", "count": int(count)}
            for severity, count in result.all()
        ]

    async def get_stats_events_by_type(self, agent_id: str | None = None) -> list[dict]:
        """Repartition des evenements par type (aggregation SQL, graphe barres)."""
        stmt = select(Event.event_type, func.count(Event.event_id).label("count"))
        if agent_id:
            stmt = stmt.where(Event.agent_id == agent_id)
        stmt = stmt.group_by(Event.event_type).order_by(func.count(Event.event_id).desc()).limit(10)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [
            {"event_type": event_type or "unknown", "count": int(count)}
            for event_type, count in result.all()
        ]

    async def get_stats_top_source_ips(
        self, limit: int = 10, agent_id: str | None = None
    ) -> list[dict]:
        """Top des IP sources d'alertes (aggregation SQL, graphe barres horizontales)."""
        stmt = select(Alert.source_ip, func.count(Alert.alert_id).label("count")).where(
            Alert.source_ip.is_not(None)
        )
        if agent_id:
            stmt = stmt.where(Alert.agent_id == agent_id)
        stmt = (
            stmt.group_by(Alert.source_ip)
            .order_by(func.count(Alert.alert_id).desc())
            .limit(min(limit, 50))
        )
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [{"ip": str(ip), "count": int(count)} for ip, count in result.all()]

    async def get_stats_timeline(self, hours: int = 24, agent_id: str | None = None) -> list[dict]:
        """Evenements par tranche horaire (aggregation SQL, graphe ligne)."""
        since = datetime.now(UTC) - timedelta(hours=hours)
        bucket = func.date_trunc("hour", Event.timestamp).label("hour")
        stmt = select(bucket, func.count(Event.event_id).label("count"))
        if agent_id:
            stmt = stmt.where(Event.agent_id == agent_id)
        stmt = stmt.where(Event.timestamp >= since).group_by(bucket).order_by(bucket)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [
            {"hour": hour.strftime("%Y-%m-%d %H:00"), "count": int(count)}
            for hour, count in result.all()
        ]

    async def get_stats_hids_overview(self, hours: int = 24, agent_id: str | None = None) -> dict:
        """Agregat HIDS (TP2) : auth.log, FIM, webshell, comptes, Apache.

        Une seule requete groupee par ``event_type`` plus une par hote evite de
        charger les evenements bruts cote navigateur. Les categories absentes
        sont retournees a zero pour que la vue affiche toujours le meme contrat.
        """
        since = datetime.now(UTC) - timedelta(hours=hours)
        type_stmt = select(Event.event_type, func.count(Event.event_id).label("count")).where(
            Event.timestamp >= since,
            Event.event_type.in_(HIDS_EVENT_TYPES),
        )
        host_stmt = select(Event.host, func.count(Event.event_id).label("count")).where(
            Event.timestamp >= since,
            Event.event_type.in_(HIDS_EVENT_TYPES),
            Event.host.is_not(None),
        )
        if agent_id:
            type_stmt = type_stmt.where(Event.agent_id == agent_id)
            host_stmt = host_stmt.where(Event.agent_id == agent_id)
        type_stmt = type_stmt.group_by(Event.event_type).order_by(func.count(Event.event_id).desc())
        host_stmt = (
            host_stmt.group_by(Event.host).order_by(func.count(Event.event_id).desc()).limit(20)
        )
        async with self._engine.begin() as conn:
            type_result = await conn.execute(type_stmt)
            host_result = await conn.execute(host_stmt)

        counts = {
            str(event_type or "unknown"): int(count) for event_type, count in type_result.all()
        }
        categories = {
            category: counts.get(event_type, 0)
            for event_type, category in _HIDS_CATEGORY_BY_EVENT.items()
        }
        hosts = [{"host": str(host), "count": int(count)} for host, count in host_result.all()]
        return {
            "window_hours": hours,
            "total": sum(counts.values()),
            "counts": counts,
            "categories": categories,
            "hosts": hosts,
        }

    async def get_stats_soc_unified(self, hours: int = 24, agent_id: str | None = None) -> dict:
        """Vue unifiee NIDS + HIDS (TP2) : volumes par famille et alertes hybrides.

        Les alertes ``hybrid_nids_hids`` proviennent de la correlation entre les
        deux capteurs : c'est l'indicateur qui materialise le SOC unifie.
        """
        since = datetime.now(UTC) - timedelta(hours=hours)
        all_types = NIDS_EVENT_TYPES + HIDS_EVENT_TYPES
        type_stmt = select(Event.event_type, func.count(Event.event_id).label("count")).where(
            Event.timestamp >= since,
            Event.event_type.in_(all_types),
        )
        if agent_id:
            type_stmt = type_stmt.where(Event.agent_id == agent_id)
        type_stmt = type_stmt.group_by(Event.event_type).order_by(func.count(Event.event_id).desc())

        hybrid_stmt = select(func.count(Alert.alert_id)).where(
            Alert.rule_id == "hybrid_nids_hids", Alert.ts >= since
        )
        ip_stmt = select(Alert.source_ip, func.count(Alert.alert_id).label("count")).where(
            Alert.rule_id == "hybrid_nids_hids",
            Alert.ts >= since,
            Alert.source_ip.is_not(None),
        )
        if agent_id:
            hybrid_stmt = hybrid_stmt.where(Alert.agent_id == agent_id)
            ip_stmt = ip_stmt.where(Alert.agent_id == agent_id)
        ip_stmt = (
            ip_stmt.group_by(Alert.source_ip).order_by(func.count(Alert.alert_id).desc()).limit(20)
        )

        async with self._engine.begin() as conn:
            type_result = await conn.execute(type_stmt)
            hybrid_result = await conn.execute(hybrid_stmt)
            ip_result = await conn.execute(ip_stmt)

        counts = {
            str(event_type or "unknown"): int(count) for event_type, count in type_result.all()
        }
        nids_by_type = {
            event_type: counts[event_type]
            for event_type in NIDS_EVENT_TYPES
            if event_type in counts
        }
        hids_by_type = {
            event_type: counts[event_type]
            for event_type in HIDS_EVENT_TYPES
            if event_type in counts
        }
        hybrid_alerts = int(hybrid_result.scalar() or 0)
        return {
            "window_hours": hours,
            "nids": {"total": sum(nids_by_type.values()), "by_type": nids_by_type},
            "hids": {"total": sum(hids_by_type.values()), "by_type": hids_by_type},
            "hybrid": {
                "alerts": hybrid_alerts,
                "source_ips": [str(ip) for ip, _ in ip_result.all()],
            },
            "totals": {
                "events": sum(nids_by_type.values()) + sum(hids_by_type.values()),
                "alerts": hybrid_alerts,
            },
        }

    async def get_stats_protocols(self, agent_id: str | None = None) -> list[dict]:
        """Répartition des événements par protocole (graphe donut)."""
        stmt = select(
            Event.protocol,
            func.count(Event.event_id).label("count"),
        )
        if agent_id:
            stmt = stmt.where(Event.agent_id == agent_id)
        stmt = (
            stmt.where(Event.protocol.is_not(None))
            .group_by(Event.protocol)
            .order_by(func.count(Event.event_id).desc())
        )
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [
            {"protocol": str(protocol), "count": int(count)} for protocol, count in result.all()
        ]

    async def get_stats_top_dest_ports(
        self, limit: int = 20, agent_id: str | None = None
    ) -> list[dict]:
        """Ports destination les plus ciblés (graphe barres horizontales)."""
        stmt = select(
            Event.dest_port,
            func.count(Event.event_id).label("count"),
        )
        if agent_id:
            stmt = stmt.where(Event.agent_id == agent_id)
        stmt = (
            stmt.where(Event.dest_port.is_not(None))
            .group_by(Event.dest_port)
            .order_by(func.count(Event.event_id).desc())
            .limit(min(limit, 100))
        )
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [{"port": int(port), "count": int(count)} for port, count in result.all()]

    async def get_stats_top_source_ips_events(
        self, limit: int = 20, agent_id: str | None = None
    ) -> list[dict]:
        """IP sources les plus émettrices d'événements (graphe barres horizontales)."""
        stmt = select(
            Event.source_ip,
            func.count(Event.event_id).label("count"),
        )
        if agent_id:
            stmt = stmt.where(Event.agent_id == agent_id)
        stmt = (
            stmt.where(Event.source_ip.is_not(None))
            .group_by(Event.source_ip)
            .order_by(func.count(Event.event_id).desc())
            .limit(min(limit, 100))
        )
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [{"ip": str(ip), "count": int(count)} for ip, count in result.all()]

    async def get_stats_alerts_by_attack_type(self, agent_id: str | None = None) -> list[dict]:
        """Répartition des alertes par type d'attaque (graphe barres verticales)."""
        stmt = select(
            Alert.attack_type,
            func.count(Alert.alert_id).label("count"),
        )
        if agent_id:
            stmt = stmt.where(Alert.agent_id == agent_id)
        stmt = stmt.group_by(Alert.attack_type).order_by(func.count(Alert.alert_id).desc())
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [
            {"attack_type": attack_type, "count": int(count)} for attack_type, count in result.all()
        ]

    async def get_stats_top_attackers(
        self, limit: int = 20, agent_id: str | None = None
    ) -> list[dict]:
        """Top attaquants : nombre d'alertes + sévérité max par IP source."""
        stmt = select(
            Alert.source_ip,
            func.count(Alert.alert_id).label("count"),
            func.max(Alert.severity).label("max_severity"),
        ).where(Alert.source_ip.is_not(None))
        if agent_id:
            stmt = stmt.where(Alert.agent_id == agent_id)
        stmt = (
            stmt.group_by(Alert.source_ip)
            .order_by(func.count(Alert.alert_id).desc())
            .limit(min(limit, 100))
        )
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        rows = []
        for ip, count, max_severity in result.all():
            rows.append(
                {
                    "ip": str(ip),
                    "alert_count": int(count),
                    "max_severity": str(max_severity.value) if max_severity else "Info",
                }
            )
        return rows

    async def get_stats_enrichments(self, agent_id: str | None = None) -> list[dict]:
        """Répartition des verdicts Threat Intelligence (graphe donut)."""
        stmt = select(
            Enrichment.verdict,
            func.count(distinct(Enrichment.enrichment_id)).label("count"),
        ).group_by(Enrichment.verdict)
        if agent_id:
            # Les enrichissements sont rattaches aux incidents, eux-memes lies
            # aux alertes : on rejoint alerts pour respecter le filtre d'agent.
            stmt = stmt.join(Alert, Alert.incident_id == Enrichment.incident_id).where(
                Alert.agent_id == agent_id
            )
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [
            {"verdict": verdict if verdict else "non_renseigne", "count": int(count)}
            for verdict, count in result.all()
        ]

    # ------------------------------------------------------------------ P1 : Indicateurs SOC critiques

    async def get_stats_mttd(self, hours: int = 24, agent_id: str | None = None) -> dict:
        """Mean Time To Detect : délai moyen entre le premier événement et
        l'alerte correspondante, pour les 24 dernières heures.

        Pour chaque alerte, on cherche le premier événement avec la même
        source_ip survenu dans les 60 minutes précédant l'alerte.
        """
        since = datetime.now(UTC) - timedelta(hours=hours)
        params = {"since": since}
        agent_filter = " AND a.agent_id = :agent_id" if agent_id else ""
        if agent_id:
            params["agent_id"] = agent_id
        stmt = text(f"""
            WITH alert_events AS (
                SELECT
                    a.alert_id,
                    a.ts AS alert_ts,
                    (
                        SELECT e.timestamp
                        FROM events e
                        WHERE e.source_ip = a.source_ip
                          AND e.timestamp <= a.ts
                          AND e.timestamp >= a.ts - INTERVAL '60 minutes'
                        ORDER BY e.timestamp DESC
                        LIMIT 1
                    ) AS first_event_ts
                FROM alerts a
                WHERE a.ts >= :since
                  AND a.source_ip IS NOT NULL{agent_filter}
            )
            SELECT
                COUNT(*) AS total_alerts,
                COUNT(first_event_ts) AS matched_alerts,
                AVG(EXTRACT(EPOCH FROM (alert_ts - first_event_ts))) AS avg_delay_seconds
            FROM alert_events
            WHERE first_event_ts IS NOT NULL
        """)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt, params)
            row = result.mappings().first()
        if not row or row["matched_alerts"] == 0:
            return {
                "mttd_minutes": None,
                "total_alerts": 0,
                "matched_alerts": 0,
            }
        return {
            "mttd_minutes": round(float(row["avg_delay_seconds"]) / 60.0, 2),
            "total_alerts": int(row["total_alerts"]),
            "matched_alerts": int(row["matched_alerts"]),
        }

    async def get_stats_mttr(self, hours: int = 24, agent_id: str | None = None) -> dict:
        """Mean Time To Respond : délai moyen entre l'alerte et le blocage
        effectif de l'IP source, pour les 24 dernières heures."""
        since = datetime.now(UTC) - timedelta(hours=hours)
        params = {"since": since}
        agent_filter = " AND a.agent_id = :agent_id" if agent_id else ""
        if agent_id:
            params["agent_id"] = agent_id
        stmt = text(f"""
            SELECT
                COUNT(a.alert_id) AS total_alerts,
                COUNT(b.blocked_id) AS blocked_alerts,
                AVG(EXTRACT(EPOCH FROM (b.blocked_at - a.ts))) AS avg_delay_seconds
            FROM alerts a
            LEFT JOIN blocked_ips b
              ON b.ip = a.source_ip
             AND b.blocked_at >= a.ts
             AND b.blocked_at <= a.ts + INTERVAL '24 hours'
            WHERE a.ts >= :since
              AND a.source_ip IS NOT NULL
              AND a.decision = 'block'{agent_filter}
        """)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt, params)
            row = result.mappings().first()
        if not row or row["blocked_alerts"] == 0:
            return {
                "mttr_minutes": None,
                "total_block_alerts": int(row["total_alerts"]) if row else 0,
                "blocked_alerts": 0,
            }
        return {
            "mttr_minutes": round(float(row["avg_delay_seconds"]) / 60.0, 2),
            "total_block_alerts": int(row["total_alerts"]),
            "blocked_alerts": int(row["blocked_alerts"]),
        }

    async def get_stats_false_positive_rate(
        self, hours: int = 24, agent_id: str | None = None
    ) -> dict:
        """Taux de faux positifs : proportion d'alertes marquées comme
        faux positif par un analyste."""
        since = datetime.now(UTC) - timedelta(hours=hours)
        params = {"since": since}
        agent_filter = " AND agent_id = :agent_id" if agent_id else ""
        if agent_id:
            params["agent_id"] = agent_id
        stmt = text(f"""
            SELECT
                COUNT(*) AS total_alerts,
                COUNT(*) FILTER (WHERE false_positive IS TRUE) AS false_positives
            FROM alerts
            WHERE ts >= :since{agent_filter}
        """)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt, params)
            row = result.mappings().first()
        total = int(row["total_alerts"]) if row else 0
        fps = int(row["false_positives"]) if row else 0
        rate = round(fps / total * 100.0, 2) if total > 0 else 0.0
        return {
            "false_positive_rate_percent": rate,
            "total_alerts": total,
            "false_positives": fps,
        }

    async def get_stats_mitre_coverage(self, agent_id: str | None = None) -> dict:
        """Couverture MITRE ATT&CK : techniques uniques détectées dans les
        alertes vs techniques de référence connues."""
        params: dict = {}
        agent_filter = " AND agent_id = :agent_id" if agent_id else ""
        if agent_id:
            params["agent_id"] = agent_id
        if agent_filter:
            stmt = text(f"""
                SELECT
                    COUNT(DISTINCT mitre_technique) AS detected_techniques
                FROM alerts
                WHERE mitre_technique IS NOT NULL{agent_filter}
            """)
        else:
            stmt = text("""
                SELECT
                    COUNT(DISTINCT mitre_technique) AS detected_techniques
                FROM alerts
                WHERE mitre_technique IS NOT NULL
            """)
        # Techniques MITRE ATT&CK de référence couramment ciblées par un IDPS/SOC.
        reference_techniques = [
            "T1048.003",
            "T1071.004",
            "T1110",
            "T1190",
            "T1021",
            "T1071",
            "T1059",
            "T1486",
            "T1490",
            "T1078",
            "T1003",
            "T1027",
            "T1055",
            "T1053",
            "T1070",
            "T1136",
            "T1194",
            "T1203",
            "T1204",
            "T1210",
        ]
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt, params)
            row = result.mappings().first()
        detected = int(row["detected_techniques"]) if row else 0
        total_ref = len(reference_techniques)
        rate = round(detected / total_ref * 100.0, 2) if total_ref > 0 else 0.0
        return {
            "mitre_coverage_percent": rate,
            "detected_techniques": detected,
            "reference_techniques": total_ref,
        }

    async def get_stats_critical_assets_attacks(
        self, limit: int = 10, agent_id: str | None = None
    ) -> list[dict]:
        """Top des actifs critiques (criticality='critical') ayant généré
        des alertes, avec le nombre d'alertes et la sévérité max."""
        params: dict = {"limit": limit}
        agent_filter = " AND al.agent_id = :agent_id" if agent_id else ""
        if agent_id:
            params["agent_id"] = agent_id
        stmt = text(f"""
            SELECT
                a.ip::text AS ip,
                a.hostname AS hostname,
                a.criticality AS criticality,
                COUNT(DISTINCT al.alert_id) AS alert_count,
                MAX(al.severity) AS max_severity
            FROM assets a
            INNER JOIN alerts al ON al.source_ip = a.ip OR al.dest_ip = a.ip
            WHERE a.criticality = 'critical'{agent_filter}
            GROUP BY a.ip, a.hostname, a.criticality
            ORDER BY alert_count DESC
            LIMIT :limit
        """)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt, params)
        rows = []
        for row in result.mappings().all():
            rows.append(
                {
                    "ip": row["ip"],
                    "hostname": row["hostname"],
                    "criticality": row["criticality"],
                    "alert_count": int(row["alert_count"]),
                    "max_severity": str(row["max_severity"]) if row["max_severity"] else "Info",
                }
            )
        return rows

    # ------------------------------------------------------------------ Feedback faux positif

    async def update_alert_false_positive(
        self, alert_id: int, is_false_positive: bool
    ) -> dict | None:
        """Marque une alerte comme faux positif (ou non)."""
        stmt = text("""
            UPDATE alerts
            SET false_positive = :is_fp
            WHERE alert_id = :alert_id
            RETURNING alert_id, false_positive
        """)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt, {"alert_id": alert_id, "is_fp": is_false_positive})
            row = result.mappings().first()
        if not row:
            return None
        return {
            "alert_id": int(row["alert_id"]),
            "false_positive": bool(row["false_positive"]),
        }

    async def get_stats_attacks_timeline(
        self, hours: int = 24, agent_id: str | None = None
    ) -> list[dict]:
        """Alertes par tranche horaire (graphe ligne, 24h par défaut)."""
        since = datetime.now(UTC) - timedelta(hours=hours)
        bucket = func.date_trunc("hour", Event.timestamp).label("hour")
        stmt = select(bucket, func.count(Event.event_id).label("count"))
        if agent_id:
            stmt = stmt.where(Event.agent_id == agent_id)
        stmt = stmt.where(Event.timestamp >= since).group_by(bucket).order_by(bucket)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [
            {"hour": hour.strftime("%Y-%m-%d %H:00"), "count": int(count)}
            for hour, count in result.all()
        ]

    async def get_stats_top_dest_ips(
        self, limit: int = 20, agent_id: str | None = None
    ) -> list[dict]:
        """IP cibles les plus visées (graphe barres horizontales)."""
        stmt = select(
            Event.dest_ip,
            func.count(Event.event_id).label("count"),
        )
        if agent_id:
            stmt = stmt.where(Event.agent_id == agent_id)
        stmt = (
            stmt.where(Event.dest_ip.is_not(None))
            .group_by(Event.dest_ip)
            .order_by(func.count(Event.event_id).desc())
            .limit(min(limit, 100))
        )
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
        return [{"ip": str(ip), "count": int(count)} for ip, count in result.all()]

    # ------------------------------------------------------------------ P2 : Topologie réseau et contexte

    async def get_stats_network_flows(
        self, hours: int = 24, limit: int = 50, agent_id: str | None = None
    ) -> list[dict]:
        """Flux réseau source → destination avec volume et sévérité max.

        Retourne les paires (source_ip, dest_ip) les plus actives avec le
        nombre d'événements et la sévérité maximale associée.
        """
        since = datetime.now(UTC) - timedelta(hours=hours)
        params: dict = {"since": since, "limit": limit}
        agent_filter = " AND e.agent_id = :agent_id" if agent_id else ""
        if agent_id:
            params["agent_id"] = agent_id
        stmt = text(f"""
            SELECT
                e.source_ip::text AS source_ip,
                e.dest_ip::text AS dest_ip,
                COUNT(*) AS event_count,
                MAX(e.severity) AS max_severity
            FROM events e
            WHERE e.timestamp >= :since
              AND e.source_ip IS NOT NULL
              AND e.dest_ip IS NOT NULL{agent_filter}
            GROUP BY e.source_ip, e.dest_ip
            ORDER BY event_count DESC
            LIMIT :limit
        """)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt, params)
        rows = []
        for row in result.mappings().all():
            rows.append(
                {
                    "source_ip": str(row["source_ip"]),
                    "dest_ip": str(row["dest_ip"]),
                    "event_count": int(row["event_count"]),
                    "max_severity": str(row["max_severity"]) if row["max_severity"] else "Info",
                }
            )
        return rows

    async def get_stats_traffic_direction(
        self, hours: int = 24, agent_id: str | None = None
    ) -> dict:
        """Répartition du trafic Est-Ouest (interne) vs Nord-Sud (externe).

        Une IP est considérée comme interne si elle appartient aux plages
        RFC 1918 : 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.
        """
        since = datetime.now(UTC) - timedelta(hours=hours)
        params: dict = {"since": since}
        agent_filter = " AND e.agent_id = :agent_id" if agent_id else ""
        if agent_id:
            params["agent_id"] = agent_id
        stmt = text(f"""
            WITH classified AS (
                SELECT
                    CASE
                        WHEN e.source_ip <<= '10.0.0.0/8'::inet
                          OR e.source_ip <<= '172.16.0.0/12'::inet
                          OR e.source_ip <<= '192.168.0.0/16'::inet
                        THEN 'internal' ELSE 'external' END AS src_type,
                    CASE
                        WHEN e.dest_ip <<= '10.0.0.0/8'::inet
                          OR e.dest_ip <<= '172.16.0.0/12'::inet
                          OR e.dest_ip <<= '192.168.0.0/16'::inet
                        THEN 'internal' ELSE 'external' END AS dst_type
                FROM events e
                WHERE e.timestamp >= :since
                  AND e.source_ip IS NOT NULL
                  AND e.dest_ip IS NOT NULL{agent_filter}
            )
            SELECT
                src_type, dst_type, COUNT(*) AS event_count
            FROM classified
            GROUP BY src_type, dst_type
        """)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt, params)
        rows = result.mappings().all()
        # Agrégation Est-Ouest (interne→interne) vs Nord-Sud (interne↔externe)
        east_west = 0
        north_south = 0
        total = 0
        for row in rows:
            cnt = int(row["event_count"])
            total += cnt
            if row["src_type"] == "internal" and row["dst_type"] == "internal":
                east_west += cnt
            else:
                north_south += cnt
        east_west_pct = round(east_west / total * 100.0, 2) if total > 0 else 0.0
        north_south_pct = round(north_south / total * 100.0, 2) if total > 0 else 0.0
        return {
            "east_west_percent": east_west_pct,
            "north_south_percent": north_south_pct,
            "east_west_events": east_west,
            "north_south_events": north_south,
            "total_events": total,
        }

    async def get_stats_lateral_movement(
        self, hours: int = 24, limit: int = 20, agent_id: str | None = None
    ) -> list[dict]:
        """Détection de mouvement latéral : même IP source ciblant plusieurs
        destinations internes distinctes dans un délai court.

        Retourne les IP sources avec le plus de destinations internes uniques
        ciblées, indicateur de mouvement latéral potentiel.
        """
        since = datetime.now(UTC) - timedelta(hours=hours)
        params: dict = {"since": since, "limit": limit}
        agent_filter = " AND e.agent_id = :agent_id" if agent_id else ""
        if agent_id:
            params["agent_id"] = agent_id
        stmt = text(f"""
            SELECT
                e.source_ip::text AS source_ip,
                COUNT(DISTINCT e.dest_ip) AS unique_destinations,
                COUNT(*) AS event_count,
                MAX(e.severity) AS max_severity
            FROM events e
            WHERE e.timestamp >= :since
              AND e.source_ip IS NOT NULL
              AND e.dest_ip IS NOT NULL
              AND (
                e.dest_ip <<= '10.0.0.0/8'::inet
                OR e.dest_ip <<= '172.16.0.0/12'::inet
                OR e.dest_ip <<= '192.168.0.0/16'::inet
              ){agent_filter}
            GROUP BY e.source_ip
            HAVING COUNT(DISTINCT e.dest_ip) >= 2
            ORDER BY unique_destinations DESC, event_count DESC
            LIMIT :limit
        """)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt, params)
        rows = []
        for row in result.mappings().all():
            rows.append(
                {
                    "source_ip": str(row["source_ip"]),
                    "unique_destinations": int(row["unique_destinations"]),
                    "event_count": int(row["event_count"]),
                    "max_severity": str(row["max_severity"]) if row["max_severity"] else "Info",
                    "risk_level": (
                        "critical"
                        if int(row["unique_destinations"]) >= 10
                        else "high" if int(row["unique_destinations"]) >= 5 else "medium"
                    ),
                }
            )
        return rows

    async def get_stats_risk_score(
        self, hours: int = 24, limit: int = 20, agent_id: str | None = None
    ) -> list[dict]:
        """Score de risque par IP source.

        Score = fréquence_alertes × sévérité_max × facteur_criticité_cible.
        Facteur de criticité : 1.5 si cible critique, 1.2 si haute, 1.0 sinon.
        """
        since = datetime.now(UTC) - timedelta(hours=hours)
        params: dict = {"since": since, "limit": limit}
        agent_filter_events = " AND e.agent_id = :agent_id" if agent_id else ""
        agent_filter_alerts = " AND a.agent_id = :agent_id" if agent_id else ""
        if agent_id:
            params["agent_id"] = agent_id
        stmt = text(f"""
            WITH alert_stats AS (
                SELECT
                    e.source_ip::text AS source_ip,
                    COUNT(*) AS alert_count,
                    MAX(e.severity) AS max_severity
                FROM events e
                WHERE e.timestamp >= :since
                  AND e.source_ip IS NOT NULL{agent_filter_events}
                GROUP BY e.source_ip
            ),
            target_criticality AS (
                SELECT
                    a.source_ip::text AS source_ip,
                    MAX(CASE
                        WHEN t.criticality = 'critical' THEN 1.5
                        WHEN t.criticality = 'high' THEN 1.2
                        ELSE 1.0
                    END) AS criticality_factor
                FROM alerts a
                LEFT JOIN assets t ON t.ip = a.dest_ip OR t.ip = a.source_ip
                WHERE a.ts >= :since
                  AND a.source_ip IS NOT NULL{agent_filter_alerts}
                GROUP BY a.source_ip::text
            )
            SELECT
                s.source_ip,
                s.alert_count,
                s.max_severity,
                COALESCE(c.criticality_factor, 1.0) AS criticality_factor,
                ROUND(s.alert_count *
                      CASE s.max_severity
                        WHEN 'Critical' THEN 4.0
                        WHEN 'High' THEN 3.0
                        WHEN 'Medium' THEN 2.0
                        WHEN 'Low' THEN 1.0
                        ELSE 0.5
                      END *
                      COALESCE(c.criticality_factor, 1.0), 2) AS risk_score
            FROM alert_stats s
            LEFT JOIN target_criticality c ON c.source_ip = s.source_ip
            ORDER BY risk_score DESC
            LIMIT :limit
        """)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt, params)
        rows = []
        for row in result.mappings().all():
            rows.append(
                {
                    "source_ip": str(row["source_ip"]),
                    "alert_count": int(row["alert_count"]),
                    "max_severity": str(row["max_severity"]) if row["max_severity"] else "Info",
                    "criticality_factor": float(row["criticality_factor"]),
                    "risk_score": float(row["risk_score"]),
                    "risk_level": (
                        "critical"
                        if float(row["risk_score"]) >= 10.0
                        else (
                            "high"
                            if float(row["risk_score"]) >= 5.0
                            else "medium" if float(row["risk_score"]) >= 2.0 else "low"
                        )
                    ),
                }
            )
        return rows

    async def get_threat_signals(
        self, hours: int = 24, agent_id: str | None = None
    ) -> dict[str, Any]:
        """Signaux bruts de l'indicateur de menace, sur deux fenetres consecutives.

        Les signaux sont normalises dans [0, 1] cote SQL ; ``None`` signifie
        « aucune donnée », jamais « aucun risque ». La cle ``previous`` porte les
        memes signaux sur la fenetre precedente, pour le calcul de la tendance.
        Aucune migration n'est necessaire : toutes les colonnes existent deja.
        """
        now = datetime.now(UTC)
        current_start = now - timedelta(hours=hours)
        previous_start = current_start - timedelta(hours=hours)

        async def _window(start: datetime, end: datetime) -> dict[str, Any]:
            params: dict[str, Any] = {"start": start, "end": end}
            agent_alerts = " AND a.agent_id = :agent_id" if agent_id else ""
            agent_events = " AND e.agent_id = :agent_id" if agent_id else ""
            agent_ti = (
                " AND EXISTS (SELECT 1 FROM alerts a2 "
                "WHERE a2.incident_id = en.incident_id AND a2.agent_id = :agent_id)"
                if agent_id
                else ""
            )
            if agent_id:
                params["agent_id"] = agent_id

            # Seuils de normalisation v1 : 20 points de severite, 10 sources en
            # mouvement lateral, 20 techniques MITRE de reference.
            stmt = text(f"""
                WITH alert_window AS (
                    SELECT
                        COUNT(*) AS alert_count,
                        SUM(CASE a.severity::text
                            WHEN 'Critical' THEN 4.0
                            WHEN 'High' THEN 3.0
                            WHEN 'Medium' THEN 2.0
                            WHEN 'Low' THEN 1.0
                            WHEN 'Info' THEN 0.3
                            ELSE 0.0 END) AS severity_points,
                        AVG(a.ml_score) AS ml_score,
                        COUNT(a.ml_score) AS ml_count,
                        COUNT(DISTINCT a.mitre_technique) AS mitre_count,
                        COUNT(*) FILTER (
                            WHERE t.criticality IN ('critical', 'high')
                        ) AS critical_count
                    FROM alerts a
                    LEFT JOIN assets t ON t.ip = a.dest_ip
                    WHERE a.ts >= :start AND a.ts < :end{agent_alerts}
                ),
                event_window AS (
                    SELECT COUNT(*) AS event_count
                    FROM events e
                    WHERE e.timestamp >= :start AND e.timestamp < :end{agent_events}
                ),
                lateral_window AS (
                    SELECT COUNT(*) AS lateral_sources FROM (
                        SELECT e.source_ip
                        FROM events e
                        WHERE e.timestamp >= :start AND e.timestamp < :end
                          AND e.source_ip IS NOT NULL AND e.dest_ip IS NOT NULL
                          AND (e.dest_ip <<= '10.0.0.0/8'::inet
                               OR e.dest_ip <<= '172.16.0.0/12'::inet
                               OR e.dest_ip <<= '192.168.0.0/16'::inet)
                          {agent_events}
                        GROUP BY e.source_ip
                        HAVING COUNT(DISTINCT e.dest_ip) >= 2
                    ) AS sources
                ),
                ti_window AS (
                    SELECT en.verdict AS verdict,
                           COUNT(DISTINCT en.enrichment_id) AS count
                    FROM enrichments en
                    WHERE en.fetched_at >= :start AND en.fetched_at < :end
                      AND en.verdict IS NOT NULL{agent_ti}
                    GROUP BY en.verdict
                ),
                ti_stats AS (
                    SELECT
                        SUM(count) AS total,
                        SUM(count * CASE verdict
                            WHEN 'malicious' THEN 1.0
                            WHEN 'suspicious' THEN 0.5
                            WHEN 'info' THEN 0.25
                            WHEN 'clean' THEN 0.0
                            ELSE NULL END) AS weighted
                    FROM ti_window
                    WHERE verdict <> 'no_keys_configured'
                )
                SELECT
                    aw.alert_count,
                    ew.event_count,
                    lw.lateral_sources,
                    COALESCE(tis.total, 0) AS enrichment_count,
                    CASE WHEN aw.alert_count > 0
                        THEN LEAST(1.0, COALESCE(aw.severity_points, 0.0) / 20.0)
                        ELSE NULL END AS severity,
                    CASE WHEN aw.ml_count > 0
                        THEN LEAST(1.0, GREATEST(0.0, aw.ml_score))
                        ELSE NULL END AS ml,
                    CASE WHEN aw.alert_count > 0
                        THEN LEAST(1.0, COALESCE(aw.critical_count, 0)::float / aw.alert_count)
                        ELSE NULL END AS critical_assets,
                    CASE WHEN lw.lateral_sources > 0
                        THEN LEAST(1.0, lw.lateral_sources::float / 10.0)
                        ELSE NULL END AS lateral_movement,
                    CASE WHEN aw.alert_count > 0
                        THEN LEAST(1.0, COALESCE(aw.mitre_count, 0)::float / 20.0)
                        ELSE NULL END AS mitre_breadth,
                    CASE WHEN tis.total > 0
                        THEN LEAST(1.0, GREATEST(0.0, tis.weighted / tis.total))
                        ELSE NULL END AS threat_intelligence
                FROM alert_window aw
                CROSS JOIN event_window ew
                CROSS JOIN lateral_window lw
                CROSS JOIN ti_stats tis
            """)
            async with self._engine.begin() as conn:
                result = await conn.execute(stmt, params)
            row = result.mappings().first()
            if row is None:  # defensif : les CTE retournent toujours une ligne
                return {
                    "severity": None,
                    "threat_intelligence": None,
                    "ml": None,
                    "critical_assets": None,
                    "lateral_movement": None,
                    "mitre_breadth": None,
                    "alert_count": 0,
                    "event_count": 0,
                    "enrichment_count": 0,
                }

            def _unit(key: str) -> float | None:
                value = row[key]
                return float(value) if value is not None else None

            return {
                "severity": _unit("severity"),
                "threat_intelligence": _unit("threat_intelligence"),
                "ml": _unit("ml"),
                "critical_assets": _unit("critical_assets"),
                "lateral_movement": _unit("lateral_movement"),
                "mitre_breadth": _unit("mitre_breadth"),
                "alert_count": int(row["alert_count"] or 0),
                "event_count": int(row["event_count"] or 0),
                "enrichment_count": int(row["enrichment_count"] or 0),
            }

        current = await _window(current_start, now)
        previous = await _window(previous_start, current_start)
        current["previous"] = previous
        return current

    async def get_threat_vectors(
        self, hours: int = 24, agent_id: str | None = None
    ) -> list[dict[str, Any]]:
        """Agrégats bruts par type d'attaque pour ``GET /threat/vectors``.

        La normalisation de casse et le mapping catalogue sont faits cote Python
        (``threat.vectors.aggregate_vectors``) : la SQL reste groupée par valeur
        exacte afin de ne pas écraser d'éventuels alias inattendus.
        """
        now = datetime.now(UTC)
        since = now - timedelta(hours=hours)
        previous_since = since - timedelta(hours=hours)
        params: dict[str, Any] = {"since": since, "previous_since": previous_since}
        agent_filter = " AND a.agent_id = :agent_id" if agent_id else ""
        if agent_id:
            params["agent_id"] = agent_id

        stmt = text(f"""
            WITH current_window AS (
                SELECT a.attack_type,
                       COUNT(*) AS alert_count,
                       COUNT(*) FILTER (WHERE a.false_positive IS TRUE) AS false_positives,
                       MAX(CASE a.severity::text
                           WHEN 'Critical' THEN 4 WHEN 'High' THEN 3
                           WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END
                       ) AS max_severity_rank,
                       COUNT(DISTINCT a.source_ip) AS source_count
                FROM alerts a
                WHERE a.ts >= :since{agent_filter}
                GROUP BY a.attack_type
            ),
            previous_window AS (
                SELECT a.attack_type, COUNT(*) AS alert_count
                FROM alerts a
                WHERE a.ts >= :previous_since AND a.ts < :since{agent_filter}
                GROUP BY a.attack_type
            ),
            techniques AS (
                SELECT attack_type, jsonb_agg(DISTINCT technique) AS techniques
                FROM (
                    SELECT a.attack_type,
                           COALESCE(t.technique, a.mitre_technique) AS technique
                    FROM alerts a
                    LEFT JOIN LATERAL jsonb_array_elements_text(
                        CASE WHEN jsonb_typeof(a.mitre_techniques) = 'array'
                             THEN a.mitre_techniques ELSE '[]'::jsonb END
                    ) AS t(technique) ON TRUE
                    WHERE a.ts >= :since{agent_filter}
                ) AS expanded
                WHERE technique IS NOT NULL
                GROUP BY attack_type
            )
            SELECT c.attack_type,
                   c.alert_count,
                   COALESCE(p.alert_count, 0) AS previous_count,
                   c.false_positives,
                   COALESCE(c.max_severity_rank, 0) AS max_severity_rank,
                   c.source_count,
                   COALESCE(t.techniques, '[]'::jsonb) AS techniques
            FROM current_window c
            LEFT JOIN previous_window p ON p.attack_type = c.attack_type
            LEFT JOIN techniques t ON t.attack_type = c.attack_type
            ORDER BY c.alert_count DESC, c.attack_type
            LIMIT 500
        """)
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt, params)
        rows: list[dict[str, Any]] = []
        for row in result.mappings().all():
            techniques = row["techniques"]
            if isinstance(techniques, str):
                techniques = json.loads(techniques)
            rows.append(
                {
                    "attack_type": row["attack_type"],
                    "alert_count": int(row["alert_count"] or 0),
                    "previous_count": int(row["previous_count"] or 0),
                    "false_positives": int(row["false_positives"] or 0),
                    "max_severity_rank": int(row["max_severity_rank"] or 0),
                    "source_count": int(row["source_count"] or 0),
                    "techniques": list(techniques or []),
                }
            )
        return rows

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _event_to_dict(event: Event) -> dict:
        return {
            "event_id": event.event_id,
            "fingerprint": event.fingerprint,
            "agent_id": event.agent_id,
            "timestamp": event.timestamp.isoformat() if event.timestamp else None,
            "received_at": event.received_at.isoformat() if event.received_at else None,
            "source_ip": str(event.source_ip) if event.source_ip else None,
            "dest_ip": str(event.dest_ip) if event.dest_ip else None,
            "source_port": event.source_port,
            "dest_port": event.dest_port,
            "protocol": event.protocol,
            "event_type": event.event_type,
            "severity": event.severity.value if event.severity else None,
            "rule_id": event.rule_id,
            "raw_message": event.raw_message,
            "ml_score": event.ml_score,
            "http_method": event.http_method,
            "http_uri": event.http_uri,
            "http_user_agent": event.http_user_agent,
            "file_path": event.file_path,
            "auth_result": event.auth_result,
            "process_name": event.process_name,
        }

    @staticmethod
    def _incident_to_dict(incident: Incident) -> dict:
        return {
            "incident_id": incident.incident_id,
            "reference": incident.reference,
            "title": incident.title,
            "description": incident.description,
            "status": incident.status.value if incident.status else None,
            "severity": incident.severity.value if incident.severity else None,
            "phase": incident.phase.value if incident.phase else None,
            "opened_at": incident.opened_at.isoformat() if incident.opened_at else None,
            "closed_at": incident.closed_at.isoformat() if incident.closed_at else None,
            "alert_count": incident.alert_count,
        }

    @staticmethod
    def _alert_to_dict(alert: Alert) -> dict:
        return {
            "alert_id": alert.alert_id,
            "agent_id": alert.agent_id,
            "attack_type": alert.attack_type,
            "severity": alert.severity.value if alert.severity else None,
            "source_ip": str(alert.source_ip) if alert.source_ip else None,
            "dest_ip": str(alert.dest_ip) if alert.dest_ip else None,
            "rule_id": alert.rule_id,
            "message": alert.message,
            "decision": alert.decision,
            "blocked": alert.blocked,
            "ts": alert.ts.isoformat() if alert.ts else None,
            "ml_score": alert.ml_score,
            "false_positive": bool(alert.false_positive),
            "mitre_technique": alert.mitre_technique,
            "mitre_techniques": list(alert.mitre_techniques or []),
        }

    @staticmethod
    def _blocked_to_dict(blocked: BlockedIP) -> dict:
        return {
            "blocked_id": blocked.blocked_id,
            "agent_id": blocked.agent_id,
            "ip": str(blocked.ip) if blocked.ip else None,
            "reason": blocked.reason,
            "blocked_at": blocked.blocked_at.isoformat() if blocked.blocked_at else None,
            "expires_at": blocked.expires_at.isoformat() if blocked.expires_at else None,
            "status": blocked.status,
        }

    async def close(self) -> None:
        await self._engine.dispose()
