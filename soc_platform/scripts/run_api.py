"""Point d'entree de l'API en mode compose (pipeline complet + syslog reels).

Usage: python -m soc_platform.scripts.run_api

Au demarrage :
  1. la migration Alembic est jouee (``upgrade head``), idempotente ;
  2. le pipeline est assemble : persistance (store async), correlation
     (regles YAML), incidents (service), SOAR (playbooks + effecteurs) ;
  3. uvicorn ecoute :8001 avec collecteurs syslog et worker actifs.

Les tests unitaires montent ``create_app`` avec des injections : le moteur
async vers TimescaleDB n'est construit seulement ici.
"""

from __future__ import annotations

import logging
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import redis.asyncio as aioredis
import uvicorn
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from soc_platform.api import server as api_server
from soc_platform.collector.queue import RedisStreamQueue
from soc_platform.config.logging import configure_logging
from soc_platform.config.settings import Settings, get_settings
from soc_platform.correlation.engine import CorrelationEngine, FiredAlert
from soc_platform.correlation.pipeline import Pipeline
from soc_platform.correlation.state import RedisStateBackend
from soc_platform.config.loader import load_playbooks, load_rules
from soc_platform.db.models import AttackPhase, IncidentStatus
from soc_platform.db.store import AsyncEventStore
from soc_platform.enrichment.manager import EnrichmentManager
from soc_platform.incident.manager import IncidentService
from soc_platform.soar.actions import BlockManager
from soc_platform.soar.agent_client import resolve_agent_clients
from soc_platform.soar.runner import SoarRunner
from soc_platform.security.webhook import WebhookValidationError, validate_webhook_url

logger = logging.getLogger(__name__)

HOST = "0.0.0.0"
PORT = 8001

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def run_alembic_upgrade() -> subprocess.CompletedProcess:
    """Applique les migrations (idempotent) avant l'ecoute de l'API."""
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        logger.error("migration Alembic echouee:\n%s", result.stdout + result.stderr)
    else:
        logger.info("base a jour (alembic upgrade head)")
    return result


def _block_effector(store: AsyncEventStore, agent_clients: dict):
    manager = BlockManager(block_store=store, agent_clients=agent_clients)

    async def _block(alert, incident_id, params: dict) -> dict:
        del incident_id
        ttl = int(params.get("ttl_seconds", 3600))
        # SECURITE (F-03) : le gate est porte par SoarRunner/plan(). Quand le
        # playbook exige une approbation, human_approved=False : BlockManager
        # inscrit un blocage 'pending' sans appeler le capteur.
        approved = bool(params.get("human_approved", True))
        outcome = await manager.block(
            alert, ttl, str(params.get("reason", "")), human_approved=approved
        )
        agent = outcome.get("agent") or {}
        return {
            "ip": outcome["row"]["ip"],
            "ttl": ttl,
            "expires_at": outcome["row"]["expires_at"].isoformat(),
            "inserted": outcome["inserted"],
            "human_approved": approved,
            "status": agent.get("status", "approved" if approved else "pending_approval"),
        }

    return _block


def _status_effector(incidents: IncidentService):
    async def _status(alert, incident_id, params: dict) -> dict:
        if incident_id is None:
            return {"applied": False, "reason": "pas d'incident"}
        await incidents.transition(
            incident_id,
            IncidentStatus(str(params["status"])),
            actor_type="system",
            actor_id="playbook",
        )
        return {"applied": True, "status": params["status"]}

    return _status


def _notify_effector(settings: Settings | None = None):
    async def _notify(alert, incident_id, params: dict) -> dict:
        channel = str(params.get("channel", "dashboard"))
        message = str(params.get("message", alert.message))
        logger.warning("[SOAR] %s : %s (canal=%s)", alert.rule_id, message, channel)
        webhook_url = params.get("webhook_url") or (getattr(settings, "soc_alert_webhook_url", "") if settings else "")
        sent_webhook = False
        if webhook_url and channel in {"webhook", "dashboard"}:
            try:
                # F-18 : validation SSRF avant toute requete sortante.
                webhook_url = validate_webhook_url(webhook_url, settings)
                import httpx

                async with httpx.AsyncClient(timeout=5.0) as client:
                    resp = await client.post(
                        webhook_url,
                        json={
                            "incident_id": incident_id,
                            "rule_id": alert.rule_id,
                            "severity": alert.severity,
                            "message": message,
                            "source_ip": alert.source_ip,
                            "dest_ip": alert.dest_ip,
                        },
                    )
                    sent_webhook = resp.status_code < 400
            except Exception:  # noqa: BLE001
                logger.exception("notification webhook echouee")
        return {"notified": True, "channel": channel, "webhook_sent": sent_webhook}

    return _notify


def _webhook_effector(settings: Settings | None = None):
    async def _webhook(alert, incident_id, params: dict) -> dict:
        import httpx

        url = params.get("url")
        if not url:
            return {"ok": False, "reason": "url manquante"}
        try:
            # F-18 : interdit les URL internes/non declarees (SSRF).
            url = validate_webhook_url(url, settings)
        except WebhookValidationError as exc:
            logger.warning("webhook SOAR refuse : %s", exc)
            return {"ok": False, "reason": "url refusee"}
        payload = params.get("payload") or {
            "incident_id": incident_id,
            "rule_id": alert.rule_id,
            "severity": alert.severity,
            "source_ip": alert.source_ip,
            "dest_ip": alert.dest_ip,
            "message": alert.message,
        }
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.request(
                    str(params.get("method", "POST")).upper(),
                    url,
                    json=payload,
                    headers=params.get("headers") or {},
                )
            return {"ok": resp.status_code < 400, "status_code": resp.status_code}
        except Exception:  # noqa: BLE001 - F-30 : pas de str(exc) au client
            logger.warning("appel webhook SOAR echoue", exc_info=True)
            return {"ok": False, "error": "webhook_call_failed"}

    return _webhook


def _misp_push_effector(enrichment: EnrichmentManager | None):
    async def _misp_push(alert, incident_id, params: dict) -> dict:
        del incident_id
        if enrichment is None:
            return {"ok": False, "reason": "enrichment indisponible"}
        value = params.get("value") or alert.source_ip
        if not value:
            return {"ok": False, "reason": "aucun indicateur"}
        result = await enrichment.push_misp_indicator(
            str(value),
            indicator_type=str(params.get("type", "ip-src")),
            comment=str(params.get("comment", alert.message)),
        )
        return {"ok": result.get("status") == "ok", **result}

    return _misp_push


def build_app(settings: Settings | None = None):
    """Assemble le pipeline compose : queue Redis + store + correlation + SOAR."""
    settings = settings or get_settings()
    engine = create_async_engine(
        settings.database_url,
        echo=False,
        pool_pre_ping=True,  # Verifie la connexion avant utilisation (evite les erreurs de connexion fermee)
        pool_recycle=1800,  # Recycle les connexions apres 30 min
        pool_size=5,
        max_overflow=10,
        connect_args={"statement_cache_size": 0},  # Evite les erreurs de cache prepare avec asyncpg
    )
    store = AsyncEventStore(engine)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    incidents = IncidentService(session_factory)
    agent_clients = resolve_agent_clients(settings)
    if agent_clients:
        logger.info("effecteurs de blocage distants : %s", ", ".join(sorted(agent_clients)))
    enrichment = EnrichmentManager(settings, store)
    soar = SoarRunner(
        playbooks=load_playbooks(settings.playbooks_dir),
        effectors={
            "block_ip": _block_effector(store, agent_clients),
            "set_status": _status_effector(incidents),
            "notify": _notify_effector(settings),
            "webhook": _webhook_effector(settings),
            "misp_push": _misp_push_effector(enrichment),
        },
        audit_sink=store,
    )
    # Etat de corrélation partagé dans Redis : tous les workers du cluster
    # voient le même état de fenêtre glissante / séquence (Phase 1, P1).
    redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
    engine = CorrelationEngine(
        load_rules(settings.rules_dir),
        backend=RedisStateBackend(redis_client),
    )
    pipeline = Pipeline(
        engine=engine,
        persist=store.insert_many,
        alert_persist=store.insert_alert,
        incident_sink=incidents.open_incident,
        soar=soar,
        enrichment=enrichment.enrich_incident,
        min_incident_severity=settings.incident_min_severity,
    )

    # Fonction de blocage simplifiée pour l'endpoint HTTP /block
    block_manager = BlockManager(
        block_store=store, agent_clients=agent_clients, agent_id="soc-dashboard"
    )

    async def block_fn(ip: str, ttl_seconds: int, reason: str) -> dict:
        fake_alert = FiredAlert(
            rule_id="manual_block",
            rule_name="Blocage manuel",
            severity="High",
            attack_type="manual_block",
            source_ip=ip,
            dest_ip=None,
            dest_port=None,
            protocol=None,
            count=1,
            first_seen=datetime.now(UTC),
            last_seen=datetime.now(UTC),
            message=reason,
            mitre=[],
            phase=AttackPhase.UNKNOWN,
            playbook_id=None,
            agent_id="soc-dashboard",
        )
        # SECURITE (P3-2) : blocage manuel depuis le dashboard = approbation humaine explicite.
        return await block_manager.block(
            fake_alert, ttl_seconds, reason, human_approved=True
        )

    app = api_server.create_app(
        settings=settings,
        queue=RedisStreamQueue(settings),
        pipeline=pipeline,
        syslog_enabled=True,
        enrichment=enrichment,
        store=store,
        block_fn=block_fn,
        incident_sink=incidents.open_incident,
    )
    # Exposer les clients de blocage aux endpoints d'approbation (P4-1).
    app.state.agent_clients = agent_clients
    return app


if __name__ == "__main__":
    settings = get_settings()
    configure_logging(
        level=logging.INFO,
        json_format=(settings.log_format == "json"),
    )
    run_alembic_upgrade()
    uvicorn.run(build_app(), host=HOST, port=PORT)
