"""API SOC (BF01/BF08) - point d'entree du backend.

Montage en Phase V : ingestion REST des evenements + collecteurs syslog +
pipeline de correlation (BF03/SOAR BF06).
Etendu en Phase V (blocage V6, incidents V10) et au-delà.

SECURITE (P0-3) : authentification par header X-API-Key ET par cookie
HttpOnly (soc_api_key) via POST /auth/login. Le cookie est inaccessible au
JS (HttpOnly, SameSite=lax) et envoye automatiquement par le navigateur.
Le header X-API-Key reste supporte pour curl/agents (retro-compatibilite).

SECURITE (P1-1) : rate limiting par IP avec parsing de X-Forwarded-For
(anti-spoofing), nettoyage LRU/TTL du dictionnaire _hits et plafond
_MAX_TRACKED_IPS pour eviter la croissance memoire illimitee. Le commentaire
et le code sont alignes (POST : 5000 req/min).

Le lifespan demarre en tache de fond :
  * les serveurs syslog UDP/TCP 514 (BF01) si ``syslog_enabled`` ;
  * le worker de la file durable (BNF02) qui traite chaque lot via le
    ``pipeline`` (persistance + correlation + incident + SOAR) si un pipeline
    est fourni (integrations compose seulement - jamais en tests unitaires).

Le demarrage reel (pipeline + syslog) se fait via
``python -m soc_platform.scripts.run_api`` ; ``create_app`` reste injectable
pour les tests (file en memoire, pas de base ni de socket).
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import secrets
import tempfile
import time
from collections import defaultdict
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from typing import Any

import httpx
import redis.asyncio as aioredis
from fastapi import (
    APIRouter,
    Depends,
    FastAPI,
    File,
    HTTPException,
    Query,
    Request,
    Security,
    UploadFile,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select

from soc_platform.api.playbooks_api import router as playbooks_router
from soc_platform.api.rules_api import router as rules_router
from soc_platform.api.security import (
    ALLOWED_ROLES,
    WRITE_ROLES,
    credential_from_any,
    require_role,
    role_for_credential,
    verify_api_key,
    verify_csrf,
)
from soc_platform.api.threat_api import router as threat_router
from soc_platform.collector.ingestion import router as ingestion_router
from soc_platform.collector.queue import EventQueue, RedisStreamQueue
from soc_platform.collector.syslog import SyslogParser, serve_tcp, serve_udp
from soc_platform.collector.worker import run_worker, stop_worker
from soc_platform.config.loader import load_rules
from soc_platform.config.settings import Settings, get_settings
from soc_platform.correlation.engine import CorrelationEngine, FiredAlert
from soc_platform.correlation.pipeline import Pipeline
from soc_platform.correlation.state import RedisStateBackend
from soc_platform.db.models import AttackPhase, IncidentStatus
from soc_platform.db.store import AsyncEventStore
from soc_platform.enrichment.manager import EnrichmentManager
from soc_platform.monitoring import metrics as soc_metrics
from soc_platform.monitoring.health_monitor import HealthMonitor
from soc_platform.monitoring.tracing import (
    TRACE_ID_HEADER,
    generate_trace_id,
    reset_trace_id,
    set_trace_id,
)
from soc_platform.security.webhook import WebhookValidationError, validate_webhook_url

# Cle API pour les endpoints (BNF03). La dependance partagee est definie dans
# soc_platform.api.security ; aucun secret n'estcode en dur ici.

# ------------------------------------------------------------------ rate limiting (memoire)
# Fenetre glissante de 60 secondes par IP. Limites :
#   * GET  (lecture)    : 100 requetes / min par IP
#   * POST (ingestion)  : 5000 requetes / min par IP
# Au-delà : HTTP 429 avec header Retry-After (BNF10).
# _hits est nettoye a chaque requete (entries videes supprimees) et limite a
# MAX_TRACKED_IPS pour eviter une croissance memoire illimitee (LRU simple).
_RATE_LIMIT_BY_METHOD: dict[str, int] = {"GET": 100, "POST": 5000}
_RATE_WINDOW_SECONDS: float = 60.0
_MAX_TRACKED_IPS: int = 10_000
_hits: dict[str, list[float]] = defaultdict(list)

# ------------------------------------------------------------------ H1 : X-Forwarded-For (anti-usurpation)
# L'en-tête X-Forwarded-For NE doit etre fait confiance QUE si la requete
# provient d'un reverse-proxy de confiance (TRUSTED_PROXIES). Sinon,
# request.client.host est utilise directement. Un attaquant pourrait
# sinon usurper n'importe quelle IP et contourner le rate limiting.
_TRUSTED_PROXIES_ENV = os.environ.get("TRUSTED_PROXIES", "127.0.0.1,::1")
TRUSTED_PROXIES: set[str] = {
    entry.strip() for entry in _TRUSTED_PROXIES_ENV.split(",") if entry.strip()
}


def _is_trusted_proxy(host: str | None) -> bool:
    """Retourne True si l'IP source directe fait partie des proxies de confiance."""
    if not host:
        return False
    try:
        ipaddress.ip_address(host)  # validation uniquement ; le resultat n'est pas necessaire
    except ValueError:
        return False
    # Comparaison directe sur les IPs configurees (127.0.0.1, ::1 par defaut).
    return host in TRUSTED_PROXIES


def _client_ip(request: Request) -> str:
    """Recupere l'IP cliente, en tenant compte de X-Forwarded-For (P1-1 / H1).

    Derriere un reverse proxy de confiance, l'IP réelle est dans l'en-tête
    X-Forwarded-For (premiere IP de la chaine). Sinon (acces direct ou proxy
    non fiable), on utilise request.client.host pour eviter l'usurpation
    d'X-Forwarded-For qui permettrait de contourner le rate limiting.
    """
    # 1. X-Forwarded-For uniquement si le client direct est un proxy de confiance.
    if request.client and _is_trusted_proxy(request.client.host):
        xff = request.headers.get("x-forwarded-for")
        if xff:
            # Prenons le premier element (client origine), on ignore le reste
            # (anti-spoofing : une IP distante ne peut pas ajouter une fausse
            # entree en debut de chaine sans etre le proxy de confiance).
            return xff.split(",")[0].strip()
    # 2. Accès direct : utiliser l'IP de la connexion TCP.
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


async def check_postgres(store: AsyncEventStore | None) -> str:
    """Verifie la connectivite a TimescaleDB via une requete ``SELECT 1``.

    Retourne ``"ok"`` si la base repond, ``"indisponible"`` sinon (jamais
    d'exception levee vers l'appelant).
    """
    if store is None:
        return "indisponible"
    try:
        await store._scalar(select(1))
        return "ok"
    except Exception:  # noqa: BLE001 - le health check ne doit jamais echouer
        logger_block.exception("postgres indisponible")
        return "indisponible"


async def check_redis(queue: EventQueue | None) -> str:
    """Verifie la connectivite a Redis via ``PING``.

    Retourne ``"ok"`` si Redis repond, ``"indisponible"`` sinon.
    """
    if queue is None:
        return "indisponible"
    try:
        client = queue._lazy_client()
        await client.ping()
        return "ok"
    except Exception:  # noqa: BLE001 - le health check ne doit jamais echouer
        logger_block.exception("redis indisponible")
        return "indisponible"


logger_block = logging.getLogger("soc.api.block")
logger = logging.getLogger("soc.api.server")

# ------------------------------------------------------------------ métriques Prometheus (S-0.2)
# Compteurs simples sans dépendance externe (prometheus_client non utilisé).
# Clés : (méthode, chemin, statut HTTP) -> nombre de requêtes.
_HTTP_REQUESTS_TOTAL: dict[tuple[str, str, int], int] = defaultdict(int)
_HTTP_REQUESTS_LOCK = Lock()

# Typage pour l'effet de blocage (injecté depuis run_api)
BlockFn = Any  # async (ip, ttl, reason) -> dict

# Référence à l'instance FastAPI courante pour le rechargement à chaud des règles.
_current_app: FastAPI | None = None


async def reload_correlation_engine() -> None:
    """Recharge le moteur de corrélation depuis les règles YAML (rechargement à chaud).

    Relit les fichiers YAML de ``settings.rules_dir``, reconstruit un
    ``CorrelationEngine`` avec un backend Redis partagé et le remplace dans le
    pipeline courant. Appelé par l'API de gestion des règles
    (``soc_platform.api.rules_api``) après toute modification de règle.
    """
    if _current_app is None:
        return
    app = _current_app
    pipeline: Pipeline = app.state.pipeline  # type: ignore[attr-defined]
    settings: Settings = app.state.settings  # type: ignore[attr-defined]

    rules = load_rules(settings.rules_dir)
    redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
    engine = CorrelationEngine(rules, backend=RedisStateBackend(redis_client))
    pipeline._engine = engine  # type: ignore[attr-defined]
    app.state.engine = engine  # type: ignore[attr-defined]


# ------------------------------------------------------------------ rapport d'entraînement ML
# Petit rapport d'efficacité renvoyé par GET /ml/status dès la fin d'un
# entraînement. Les métriques sont calculées par les modèles (accuracy,
# precision, recall, f1) ; cette fonction ne fait que les normaliser et
# ajouter le volume de données, la durée et une appréciation qualitative.


def _ml_float(value: Any) -> float | None:
    """Convertit une métrique sklearn/numpy en float JSON-sérialisable."""
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if number == number and number not in (float("inf"), float("-inf")) else None


def ml_quality_rating(accuracy: Any) -> str:
    """Appréciation qualitative compacte de l'efficacité (interface française)."""
    value = _ml_float(accuracy)
    if value is None:
        return "indéterminée"
    if value >= 0.90:
        return "excellente"
    if value >= 0.80:
        return "bonne"
    if value >= 0.70:
        return "moyenne"
    return "faible"


def build_ml_training_report(
    *,
    model_type: str,
    result: dict,
    started_at: float | None,
    completed_at: float,
    requested_samples: int,
    fallback_meta: dict | None = None,
) -> dict:
    """Construit le rapport compact affiché après un entraînement IA.

    ``result`` est le dictionnaire retourné par ``MLEnsemble.train_*`` ou
    ``MLModel.train_*``. ``fallback_meta`` contient les informations du dataset
    uploadé (utilisées quand le modèle ne renvoie pas lui-même le volume).
    """
    meta = fallback_meta or {}
    accuracy = _ml_float(result.get("accuracy"))
    duration = 0.0
    if started_at is not None:
        duration = max(0.0, float(completed_at) - float(started_at))

    n_samples = result.get("n_samples")
    if n_samples is None:
        n_samples = meta.get("n_rows", requested_samples)

    return {
        "model": (
            "Ensemble (RF + Isolation Forest)" if model_type == "ensemble" else "RandomForest"
        ),
        "accuracy": accuracy,
        "precision": _ml_float(result.get("precision")),
        "recall": _ml_float(result.get("recall")),
        "f1": _ml_float(result.get("f1")),
        "n_samples": n_samples,
        "n_normal": result.get("n_normal", meta.get("n_normal")),
        "n_attack": result.get("n_attack", meta.get("n_attack")),
        "dataset_format": result.get("dataset_format", meta.get("format")),
        "duration_seconds": round(duration, 2),
        "rating": ml_quality_rating(accuracy),
    }


__version__ = "0.1.0"

# Dossier des fichiers statiques du dashboard (HTML/CSS/JS)
DASHBOARD_STATIC_DIR = Path(__file__).resolve().parent.parent / "dashboard" / "static"


def create_app(
    settings: Settings | None = None,
    queue: EventQueue | None = None,
    pipeline: Pipeline | None = None,
    syslog_enabled: bool = True,
    enrichment: EnrichmentManager | None = None,
    store: AsyncEventStore | None = None,
    block_fn: BlockFn | None = None,
    incident_sink: Callable[[FiredAlert], Any] | None = None,
) -> FastAPI:
    """Fabrique l'application FastAPI (injectable pour les tests).

    Si ``store`` est fourni (mode compose), les endpoints de lecture et de
    statistiques sont exposes. Les fichiers statiques du dashboard sont
    servis sous ``/dashboard/``.
    """
    settings = settings or get_settings()
    queue = queue or RedisStreamQueue(settings)

    # Authentification (header X-API-Key ou cookie HttpOnly) : dependance
    # partagee, voir soc_platform.api.security.

    # ------------------------------------------------------------------ RBAC (F-05)
    # Le role n'est plus lu dans X-User-Role : il est derive cote serveur de la
    # credential authentifiee (SOC_ROLE_KEYS / SOC_DEFAULT_ROLE).
    _ALLOWED_ROLES = ALLOWED_ROLES
    _WRITE_ROLES = WRITE_ROLES

    # ------------------------------------------------------------------ H2 : CSRF
    # Dependance partagee : double-submit obligatoire pour les sessions par
    # cookie, exemption pour les clients authentifies par X-API-Key.

    @asynccontextmanager
    async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
        tasks: list[asyncio.Task] = []
        try:
            if syslog_enabled:
                parser = SyslogParser()
                tasks.append(asyncio.create_task(serve_udp(queue, parser, settings=settings)))
                tasks.append(asyncio.create_task(serve_tcp(queue, parser, settings=settings)))
            if pipeline is not None:
                tasks.append(
                    asyncio.create_task(
                        run_worker(
                            queue,
                            pipeline.run,
                            consumer=settings.soc_worker_consumer_id,
                            max_retries=settings.redis_max_retries,
                        )
                    )
                )
            # ------------------------------------------------------------------ auto-surveillance SIEM (Phase 3 P3)
            health_monitor: HealthMonitor | None = None
            if incident_sink is not None and store is not None and queue is not None:

                async def _check_health() -> None:
                    db = await check_postgres(store)
                    redis = await check_redis(queue)
                    if db != "ok" or redis != "ok":
                        raise RuntimeError(f"postgres={db} redis={redis}")

                async def _check_worker_health() -> dict:
                    """Vérifie la santé du worker via Redis (DLQ, pending)."""
                    client = queue._lazy_client()
                    dlq_size = await client.xlen(settings.redis_dlq_stream)
                    pending = 0
                    try:
                        info = await client.xinfo_stream(settings.redis_stream)
                        first_entry = info.get("first-entry", [])
                        if first_entry and len(first_entry) > 1:
                            pending = int(first_entry[1])
                    except Exception:
                        pending = 0
                    status = "ok" if dlq_size == 0 else "degraded"
                    return {
                        "status": status,
                        "dlq_size": int(dlq_size),
                        "pending_messages": int(pending),
                    }

                async def _soar_sink(alert: FiredAlert) -> None:
                    """Envoie une notification SOAR via webhook si configuré."""
                    webhook_url = settings.soc_alert_webhook_url
                    if not webhook_url:
                        return
                    try:
                        validate_webhook_url(webhook_url, settings)
                    except WebhookValidationError:
                        logger.warning("webhook SOAR configure refuse (SSRF)")
                        return
                    payload = {
                        "rule_id": alert.rule_id,
                        "rule_name": alert.rule_name,
                        "severity": alert.severity,
                        "attack_type": alert.attack_type,
                        "message": alert.message,
                        "source_ip": alert.source_ip,
                        "agent_id": alert.agent_id,
                        "first_seen": alert.first_seen.isoformat(),
                    }
                    try:
                        async with httpx.AsyncClient(timeout=5.0) as client:
                            await client.post(webhook_url, json=payload)
                    except Exception:  # noqa: BLE001 - le webhook ne doit pas bloquer
                        # F-30 : ne pas journaliser l'URL (elle peut porter un secret).
                        logger.exception("Échec de l'envoi webhook SOAR")

                health_monitor = HealthMonitor(
                    check_fn=_check_health,
                    worker_check_fn=_check_worker_health,
                    soar_sink=_soar_sink,
                    interval_seconds=settings.soc_health_check_interval,
                    max_failures=settings.soc_health_max_failures,
                    incident_sink=incident_sink,
                )
                await health_monitor.start()
            yield
        finally:
            if health_monitor is not None:
                await health_monitor.stop()
            for task in tasks:
                await stop_worker(task)

    is_production = settings.app_env == "production"
    app = FastAPI(
        title="SOC API",
        version=__version__,
        description="Backend IDPS-SOC : collecte (BF01), correlation (BF03), SOAR (BF06).",
        lifespan=_lifespan,
        # En production, l'UI OpenAPI (docs/redoc) et le schema ouvert sont
        # desactivees pour ne pas exposer la surface d'attaque (P0-3).
        docs_url=None if is_production else "/docs",
        redoc_url=None if is_production else "/redoc",
        openapi_url=None if is_production else "/openapi.json",
    )

    # CORS : autorise le frontend React (Vite dev sur :5173) et le dashboard
    # Streamlit sur :8501. Jamais d'origine "*" en production.
    # allow_headers doit etre explicite (pas "*") quand allow_credentials=True,
    # sinon les headers x-api-key et x-user-role sont rejettes en preflight.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://localhost:5174", "http://localhost:8501"],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=[
            "accept",
            "accept-encoding",
            "content-type",
            "origin",
            "x-api-key",
            "x-csrf-token",
            "x-user-role",
        ],
        expose_headers=["X-Trace-ID", "Retry-After"],
    )

    # TrustedHost : rejette les requetes dont l'en-tete Host n'est pas declare
    # (attaques par rebond / cache-poisoning). Active en production uniquement
    # (controle de perimetre reseau); le developpement conserve ses host
    # locaux (localhost/127.0.0.1) sans contrainte d'en-tete.
    if is_production:
        app.add_middleware(
            TrustedHostMiddleware,
            allowed_hosts=[h.strip() for h in settings.trusted_hosts.split(",") if h.strip()],
        )

    # ------------------------------------------------------------------ en-têtes de sécurité HTTP (P1-5)
    # frame-ancestors et X-Frame-Options doivent être envoyés par en-tête HTTP
    # (ignorés dans une balise <meta>). style-src 'self' 'unsafe-inline' car
    # le dashboard React utilise des styles inline (à refactoriser en CSS
    # classes en production pour supprimer 'unsafe-inline').
    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        # CORS headers sur TOUTES les reponses, y compris les erreurs 500
        # (try/finally pour ne jamais oublier les headers CORS en cas d'exception).
        origin = request.headers.get("origin")
        cors_origin = None
        if origin in ("http://localhost:5173", "http://localhost:5174", "http://localhost:8501"):
            cors_origin = origin
        try:
            response = await call_next(request)
        except Exception:
            logger_block.exception("Erreur 500 sur %s %s", request.method, request.url.path)
            from fastapi.responses import JSONResponse

            response = JSONResponse(
                status_code=500,
                content={"detail": "Erreur interne du serveur"},
            )
        if cors_origin:
            response.headers["Access-Control-Allow-Origin"] = cors_origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
            response.headers["Access-Control-Allow-Headers"] = (
                "accept, accept-encoding, content-type, origin, "
                "x-api-key, x-csrf-token, x-user-role"
            )
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self' http://localhost:8001; "
            "base-uri 'self'; "
            "frame-ancestors 'none';"
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    app.state.settings = settings
    app.state.queue = queue
    app.state.store = store
    app.state.enrichment = enrichment
    app.state.block_fn = block_fn
    app.state.pipeline = pipeline
    app.state.engine = pipeline._engine if pipeline is not None else None  # type: ignore[attr-defined]
    app.state.soar = getattr(pipeline, "_soar", None) if pipeline is not None else None

    # Référence à l'instance pour le rechargement à chaud des règles.
    global _current_app
    _current_app = app

    # Inclusion du router de gestion des règles (Phase 4 D-4.1 / D-4.4).
    app.include_router(rules_router)
    app.include_router(playbooks_router)

    # ------------------------------------------------------------------ tracing distribué (Phase 3 P3)
    @app.middleware("http")
    async def tracing_middleware(request: Request, call_next):
        """Propage un trace_id via l'en-tête X-Trace-ID à travers le pipeline SOC."""
        trace_id = request.headers.get(TRACE_ID_HEADER) or generate_trace_id()
        token = set_trace_id(trace_id)
        request.state.trace_id = trace_id  # type: ignore[attr-defined]
        try:
            response = await call_next(request)
            response.headers[TRACE_ID_HEADER] = trace_id
            return response
        finally:
            reset_trace_id(token)

    @app.middleware("http")
    async def rate_limiting_middleware(request: Request, call_next):
        """Limite le nombre de requetes par IP et par minute (fenetre glissante).

        GET  (lecture)    : 100 req/min par IP
        POST (ingestion)  : 1000 req/min par IP
        Au-delà : HTTP 429 avec header Retry-After (BNF10).
        """
        ip = _client_ip(request)
        now = time.monotonic()
        limit = _RATE_LIMIT_BY_METHOD.get(request.method, 100)
        window_start = now - _RATE_WINDOW_SECONDS

        hits = _hits[ip]
        hits[:] = [t for t in hits if t > window_start]
        # Nettoyage LRU : supprime les entrees vides pour eviter la croissance
        # illimitee du dictionnaire (P1-1).
        if not hits:
            _hits.pop(ip, None)
        # Limite le nombre d'IPs suivies (LRU simple : eviction des plus
        # anciennes quand le plafond est atteint).
        if len(_hits) > _MAX_TRACKED_IPS:
            oldest_ip = min(_hits, key=lambda k: _hits[k][0] if _hits[k] else now)
            _hits.pop(oldest_ip, None)

        if len(hits) >= limit:
            retry_after = int(_RATE_WINDOW_SECONDS - (now - hits[0])) + 1
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Trop de requetes. Veuillez reessayer plus tard."},
                headers={"Retry-After": str(max(retry_after, 1))},
            )
        hits.append(now)
        return await call_next(request)

    @app.middleware("http")
    async def metrics_middleware(request: Request, call_next):
        """Compte les requêtes HTTP pour Prometheus (S-0.2).

        Exposé sous /metrics au format texte Prometheus natif.
        """
        method = request.method
        path = request.url.path
        start = time.monotonic()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        except Exception:
            raise
        finally:
            duration_ms = (time.monotonic() - start) * 1000
            with _HTTP_REQUESTS_LOCK:
                _HTTP_REQUESTS_TOTAL[(method, path, status)] += 1
            soc_metrics.METRICS.inc(
                soc_metrics.HTTP_REQUESTS_TOTAL,
                {"method": method, "path": path, "status": str(status)},
            )
            request.state.duration_ms = round(duration_ms, 2)

    # Inclusion du router d'ingestion (ecriture)
    app.include_router(ingestion_router)

    # ------------------------------------------------------------------ router de lecture
    if store is not None:
        read_router = APIRouter(tags=["lecture"])

        @read_router.get(
            "/events",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def list_events(
            limit: int = Query(50, ge=1, le=500),
            offset: int = Query(0, ge=0),
            source_ip: str | None = None,
            event_type: str | None = None,
            severity: str | None = None,
            agent_id: str | None = None,
            q: str | None = Query(None, max_length=200),
        ) -> list[dict]:
            """Liste des événements ; ``q`` = recherche textuelle partielle (IP, type, règle, message)."""
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            return await store_obj.get_events(
                limit=limit,
                offset=offset,
                source_ip=source_ip,
                event_type=event_type,
                severity=severity,
                agent_id=agent_id,
                q=q,
            )

        @read_router.get(
            "/incidents",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def list_incidents(
            limit: int = Query(50, ge=1, le=500),
            offset: int = Query(0, ge=0),
            status: str | None = None,
            severity: str | None = None,
        ) -> list[dict]:
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            return await store_obj.get_incidents(
                limit=limit,
                offset=offset,
                status=status,
                severity=severity,
            )

        @read_router.post(
            "/incidents",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def create_incident(
            payload: dict,
            _role: str = Depends(require_role(_WRITE_ROLES)),
            _csrf: bool = Depends(verify_csrf),
        ) -> dict:
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            try:
                return await store_obj.create_incident(payload)
            except Exception as exc:
                # F-30 : le message d'exception peut contenir des requêtes SQL
                # ou des données internes ; il reste dans les journaux serveur.
                logger.warning("Creation d'incident refusee : %s", exc)
                raise HTTPException(status_code=422, detail="Incident invalide") from exc

        @read_router.get(
            "/incidents/{incident_id}",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def get_incident(incident_id: int) -> dict:
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            incident = await store_obj.get_incident(incident_id)
            if incident is None:
                raise HTTPException(status_code=404, detail="Incident introuvable")
            return incident

        @read_router.patch(
            "/incidents/{incident_id}",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def patch_incident(
            incident_id: int,
            payload: dict,
            _role: str = Depends(require_role(_WRITE_ROLES)),
            _csrf: bool = Depends(verify_csrf),
        ) -> dict:
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            try:
                incident = await store_obj.update_incident(incident_id, payload)
            except Exception as exc:
                logger.warning("Mise a jour incident %s refusee : %s", incident_id, exc)
                raise HTTPException(status_code=422, detail="Mise a jour invalide") from exc
            if incident is None:
                raise HTTPException(status_code=404, detail="Incident introuvable")
            return incident

        @read_router.delete(
            "/incidents/{incident_id}",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def delete_incident(
            incident_id: int,
            _role: str = Depends(require_role(_WRITE_ROLES)),
            _csrf: bool = Depends(verify_csrf),
        ) -> dict:
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            deleted = await store_obj.delete_incident(incident_id)
            if not deleted:
                raise HTTPException(status_code=404, detail="Incident introuvable")
            return {"deleted": incident_id}

        @read_router.post(
            "/incidents/{incident_id}/transition",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def transition_incident(
            incident_id: int,
            payload: dict,
            request: Request,
            _role: str = Depends(require_role(_WRITE_ROLES)),
            _csrf: bool = Depends(verify_csrf),
        ) -> dict:
            from sqlalchemy.ext.asyncio import async_sessionmaker

            from soc_platform.incident.manager import (
                IncidentNotFoundError,
                IncidentService,
                InvalidTransitionError,
            )

            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            to_status = payload.get("status") or payload.get("to_status")
            if not to_status:
                raise HTTPException(status_code=422, detail="status requis")
            try:
                status_enum = IncidentStatus(str(to_status))
            except Exception as exc:
                raise HTTPException(status_code=422, detail="status invalide") from exc
            service = IncidentService(async_sessionmaker(store_obj._engine, expire_on_commit=False))
            try:
                tr = await service.transition(
                    incident_id,
                    status_enum,
                    actor_type=str(payload.get("actor_type", "analyst")),
                    actor_id=str(payload.get("actor_id", "api")),
                    comment=payload.get("comment"),
                )
            except IncidentNotFoundError as exc:
                # L2 : le détail technique est journalisé, pas renvoyé au client.
                logger.info("Transition d'incident : introuvable. id=%s", incident_id)
                raise HTTPException(status_code=404, detail="Incident introuvable.") from exc
            except InvalidTransitionError as exc:
                logger.info(
                    "Transition d'incident invalide. id=%s status=%s",
                    incident_id,
                    to_status,
                )
                raise HTTPException(
                    status_code=409, detail="Transition d'incident invalide."
                ) from exc

            # P0.5 - notification / declenchement SOAR sur changement d'etat.
            soar_result = None
            webhook_sent = False
            # F-18 : une URL fournie par l'appelant est validee avant tout
            # appel sortant ; un webhook configure mais invalide est journalise.
            raw_webhook = payload.get("webhook_url")
            webhook_url = ""
            if raw_webhook:
                try:
                    webhook_url = validate_webhook_url(raw_webhook, settings)
                except WebhookValidationError as exc:
                    # L2 : le motif de refus est journalisé côté serveur, le client
                    # ne recoit qu'un message generique (pas de detail de resolution).
                    logger.warning("webhook fourni refuse lors d'une transition (SSRF) : %s", exc)
                    raise HTTPException(
                        status_code=422, detail="URL de webhook invalide ou non autorisee"
                    ) from exc
            elif settings.soc_alert_webhook_url:
                try:
                    webhook_url = validate_webhook_url(settings.soc_alert_webhook_url, settings)
                except WebhookValidationError:
                    logger.warning("webhook configure refuse lors d'une transition (SSRF)")
            if webhook_url:
                try:
                    import httpx

                    async with httpx.AsyncClient(timeout=5.0) as client:
                        resp = await client.post(
                            webhook_url,
                            json={
                                "type": "incident_transition",
                                "incident_id": incident_id,
                                "from_status": tr.from_status.value if tr.from_status else None,
                                "to_status": tr.to_status.value if tr.to_status else None,
                                "actor_id": payload.get("actor_id", "api"),
                                "comment": payload.get("comment"),
                            },
                        )
                        webhook_sent = resp.status_code < 400
                except Exception:  # noqa: BLE001
                    logger.warning("notification transition incident echouee", exc_info=True)

            playbook_id = payload.get("playbook_id") or payload.get("run_playbook")
            soar = getattr(request.app.state, "soar", None)
            if playbook_id and soar is not None and hasattr(soar, "run_playbook"):
                try:
                    now = datetime.now(UTC)
                    alert = FiredAlert(
                        rule_id="incident_transition",
                        rule_name="Incident transition",
                        severity="High",
                        attack_type="incident_transition",
                        source_ip=None,
                        dest_ip=None,
                        dest_port=None,
                        protocol=None,
                        count=1,
                        first_seen=now,
                        last_seen=now,
                        message=f"Transition incident {incident_id} -> {status_enum.value}",
                        mitre=[],
                        phase=AttackPhase.UNKNOWN,
                        playbook_id=str(playbook_id),
                        decision="monitor",
                        agent_id=str(payload.get("actor_id", "api")),
                    )
                    # Transition déclenchée par un rôle écriture : approbation
                    # explicite pour les playbooks requires_approval (F-03).
                    soar_result = await soar.run_playbook(
                        str(playbook_id), alert, incident_id, approved=True
                    )
                except Exception:  # noqa: BLE001
                    logger.warning("execution playbook sur transition echouee", exc_info=True)
                    soar_result = {"ok": False, "error": "playbook_execution_failed"}

            return {
                "incident_id": incident_id,
                "from_status": tr.from_status.value if tr.from_status else None,
                "to_status": tr.to_status.value if tr.to_status else None,
                "transition_id": tr.transition_id,
                "notification_sent": webhook_sent,
                "playbook_result": soar_result,
            }

        @read_router.get(
            "/alerts",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def list_alerts(
            limit: int = Query(50, ge=1, le=500),
            offset: int = Query(0, ge=0),
            source_ip: str | None = None,
            rule_id: str | None = None,
            agent_id: str | None = None,
        ) -> list[dict]:
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            kwargs: dict = {
                "limit": limit,
                "offset": offset,
                "source_ip": source_ip,
                "rule_id": rule_id,
            }
            if agent_id:
                kwargs["agent_id"] = agent_id
            return await store_obj.get_alerts(**kwargs)

        @read_router.get(
            "/alerts/{alert_id}",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def get_alert(alert_id: int) -> dict:
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            alert = await store_obj.get_alert(alert_id)
            if alert is None:
                raise HTTPException(status_code=404, detail="Alerte introuvable")
            return alert

        @read_router.patch(
            "/alerts/{alert_id}",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def patch_alert(
            alert_id: int,
            payload: dict,
            _role: str = Depends(require_role(_WRITE_ROLES)),
            _csrf: bool = Depends(verify_csrf),
        ) -> dict:
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            try:
                alert = await store_obj.update_alert(alert_id, payload)
            except Exception as exc:
                logger.warning("Mise a jour alerte %s refusee : %s", alert_id, exc)
                raise HTTPException(status_code=422, detail="Mise a jour invalide") from exc
            if alert is None:
                raise HTTPException(status_code=404, detail="Alerte introuvable")
            return alert

        @read_router.get(
            "/blocked",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def list_blocked(
            limit: int = Query(50, ge=1, le=500),
            offset: int = Query(0, ge=0),
        ) -> list[dict]:
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            return await store_obj.get_blocked_ips(limit=limit, offset=offset)

        @read_router.get(
            "/assets",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def list_assets() -> list[dict]:
            """Liste l'inventaire des actifs (BF02)."""
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            return []

        @read_router.get(
            "/assets/{ip}",
            response_model=dict | None,
            dependencies=[Security(verify_api_key)],
        )
        async def get_asset(ip: str) -> dict | None:
            """Recupere un actif par son IP."""
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            return await store_obj.get_asset_by_ip(ip)

        @read_router.post(
            "/assets",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def upsert_asset(
            payload: dict,
            _role: str = Depends(require_role(_WRITE_ROLES)),
            _csrf: bool = Depends(verify_csrf),
        ) -> dict:
            """Declare ou met a jour un actif dans l'inventaire (BF02).

            SECURITE : clé API/cookie, rôle en écriture et token CSRF requis.
            """
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            ip = payload.get("ip")
            if not ip:
                raise HTTPException(status_code=400, detail="ip requis")
            await store_obj.upsert_assets(
                [
                    {
                        "ip": ip,
                        "hostname": payload.get("hostname"),
                        "owner": payload.get("owner"),
                        "criticality": payload.get("criticality", "medium"),
                        "tags": payload.get("tags", []),
                        "last_seen": payload.get("last_seen"),
                    }
                ]
            )
            return await store_obj.get_asset_by_ip(ip) or {"ip": ip}

        @read_router.post(
            "/block",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def block_ip_endpoint(
            payload: dict,
            _role: str = Depends(require_role(_WRITE_ROLES)),
            _csrf: bool = Depends(verify_csrf),
        ) -> dict:
            """Demande le blocage d'une IP via l'agent concerné (BF06/V8).

            SECURITE (P3-1) : réservé aux rôles analyst_senior et admin (RBAC).
            SECURITE (H2) : protégé par un token CSRF (double-submit cookie).
            """
            block_fn_obj: BlockFn | None = block_fn
            if block_fn_obj is None:
                raise HTTPException(status_code=503, detail="fonction de blocage indisponible")
            from agent.netguard import is_blockable_ip

            ip = payload.get("ip")
            ttl = int(payload.get("ttl_seconds", 3600))
            reason = payload.get("reason", "manuel")
            if not ip:
                raise HTTPException(status_code=400, detail="ip requis")
            # F-15 : le garde-fou est applique cote SOC avant tout appel agent.
            if not is_blockable_ip(str(ip)):
                raise HTTPException(status_code=422, detail="IP non blocable")
            try:
                outcome = await block_fn_obj(ip, ttl, reason)
                return {"ip": ip, "blocked": True, "detail": outcome}
            except Exception as exc:
                logger_block.exception("blocage echoue pour %s", ip)
                raise HTTPException(status_code=500, detail="Erreur interne du serveur") from exc

        # ------------------------------------------------------------------ workflow d'approbation des blocages (P4-1)
        @read_router.get(
            "/block/pending",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def list_pending_blocks(
            request: Request,
            _role: str = Depends(require_role(_WRITE_ROLES)),
        ) -> list[dict]:
            """Liste les blocages en attente d'approbation humaine (statut pending)."""
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            return await store_obj.get_pending_blocks()

        @read_router.post(
            "/block/{blocked_id}/approve",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def approve_block(
            blocked_id: int,
            request: Request,
            _role: str = Depends(require_role(_WRITE_ROLES)),
            _csrf: bool = Depends(verify_csrf),
        ) -> dict:
            """Approve un blocage en attente et applique la decision a l'agent."""
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            existing = await store_obj.get_blocked_by_id(blocked_id)
            if existing is None:
                raise HTTPException(status_code=404, detail="Blocage introuvable")
            if existing.get("status") != "pending":
                raise HTTPException(
                    status_code=409, detail="Seul un blocage en attente peut etre approuve"
                )
            from agent.netguard import is_blockable_ip

            if not is_blockable_ip(str(existing.get("ip") or "")):
                raise HTTPException(status_code=422, detail="IP non blocable")
            updated = await store_obj.update_block_status(blocked_id, "approved")
            if updated is None:
                raise HTTPException(status_code=404, detail="Blocage introuvable")
            # F-03 : le blocked porte l'agent d'origine de l'alerte (SOAR ne
            # s'auto-designne plus comme 'soc'), ce qui rend l'approbation
            # reellement applicable cote capteur.
            agent_clients = getattr(request.app.state, "agent_clients", {}) or {}
            agent_id = updated.get("agent_id")
            client = agent_clients.get(agent_id) if agent_id else None
            applied = False
            if client is not None and updated.get("ip"):
                try:
                    ttl = 3600
                    expires_at = updated.get("expires_at")
                    if expires_at:
                        try:
                            remaining = (
                                datetime.fromisoformat(str(expires_at)) - datetime.now(UTC)
                            ).total_seconds()
                            ttl = max(1, int(remaining))
                        except (TypeError, ValueError):
                            pass
                    await client.block(updated["ip"], ttl, updated.get("reason", "approve"))
                    applied = True
                except Exception:  # noqa: BLE001 - l'approbation reste tracee
                    logger_block.warning(
                        "impossible d'appliquer le blocage %s sur l'agent %s",
                        blocked_id,
                        agent_id,
                    )
            else:
                logger_block.warning(
                    "aucun client d'agent pour approuver le blocage %s (agent=%s)",
                    blocked_id,
                    agent_id,
                )
            return {
                "blocked_id": blocked_id,
                "status": "approved",
                "ip": updated.get("ip"),
                "agent_id": agent_id,
                "applied_to_agent": applied,
            }

        @read_router.post(
            "/block/{blocked_id}/reject",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def reject_block(
            blocked_id: int,
            request: Request,
            _role: str = Depends(require_role(_WRITE_ROLES)),
            _csrf: bool = Depends(verify_csrf),
        ) -> dict:
            """Rejette un blocage en attente : passe le statut a 'rejected'."""
            store_obj: AsyncEventStore = store
            if store_obj is None:
                raise HTTPException(status_code=503, detail="store indisponible")
            existing = await store_obj.get_blocked_by_id(blocked_id)
            if existing is None:
                raise HTTPException(status_code=404, detail="Blocage introuvable")
            if existing.get("status") != "pending":
                raise HTTPException(
                    status_code=409, detail="Seul un blocage en attente peut etre rejete"
                )
            updated = await store_obj.update_block_status(blocked_id, "rejected")
            if updated is None:
                raise HTTPException(status_code=404, detail="Blocage introuvable")
            return {"blocked_id": blocked_id, "status": "rejected"}

        # NOTE : l'ancienne route v2 `POST /events/idps` a été supprimée.
        # Elle était enregistrée après `ingestion_router` (qui expose déjà
        # `POST /events/idps`) et donc systématiquement shadowée : la variante
        # active est `soc_platform/collector/ingestion.py::ingest_idps`, qui
        # normalise et met en file les alertes. Conserver le doublon laissait
        # croire à un second contrat d'ingestion (`debug_endpoint: v2_idps_post`).

        # ------------------------------------------------------------------ statistiques (graphes)
        @read_router.get(
            "/stats/overview",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def stats_overview(agent_id: str | None = None) -> dict:
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_overview(agent_id=agent_id)

        @read_router.get(
            "/stats/segments",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_segments(request: Request, agent_id: str | None = None) -> list[dict]:
            """Statistiques par segment reseau (groupe par agent_id)."""
            store_obj: AsyncEventStore = store
            segments = await store_obj.get_stats_by_segment(agent_id=agent_id)
            settings = request.app.state.settings
            for seg in segments:
                seg["segment_name"] = settings.segment_for_agent(seg.get("agent_id", ""))
            return segments

        @read_router.get(
            "/stats/sensors",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_sensors(request: Request, agent_id: str | None = None) -> list[dict]:
            """Sante des capteurs : agregation SQL par agent (count + last_seen).

            Contrat frontend (Sensors.jsx) : [{id, events, lastSeen, segment}].
            PERFORMANCE : une seule requete SQL GROUP BY au lieu de recuperer
            500 evenements bruts cote navigateur pour les agreger.
            """
            store_obj: AsyncEventStore = store
            segments = await store_obj.get_stats_by_segment(agent_id=agent_id)
            settings = request.app.state.settings
            return [
                {
                    "id": seg.get("agent_id") or "agent-inconnu",
                    "events": seg.get("event_count", 0),
                    "lastSeen": seg.get("last_seen"),
                    "segment": settings.segment_for_agent(seg.get("agent_id", "")),
                }
                for seg in segments
            ]

        @read_router.get(
            "/stats/alerts-by-severity",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_alerts_by_severity(agent_id: str | None = None) -> list[dict]:
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_alerts_by_severity(agent_id=agent_id)

        @read_router.get(
            "/stats/events-by-type",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_events_by_type(agent_id: str | None = None) -> list[dict]:
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_events_by_type(agent_id=agent_id)

        # ------------------------------------------------------------------ HIDS / SOC unifie (Option B, TP2)
        @read_router.get(
            "/stats/hids/overview",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def stats_hids_overview(
            hours: int = Query(24, ge=1, le=720),
            agent_id: str | None = None,
        ) -> dict:
            """Agregat HIDS : auth.log, FIM, webshell, comptes, erreurs Apache."""
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_hids_overview(hours=hours, agent_id=agent_id)

        @read_router.get(
            "/stats/soc/unified",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def stats_soc_unified(
            hours: int = Query(24, ge=1, le=720),
            agent_id: str | None = None,
        ) -> dict:
            """Vue unifiee NIDS + HIDS et alertes de correlation hybride."""
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_soc_unified(hours=hours, agent_id=agent_id)

        @read_router.get(
            "/stats/top-source-ips",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_top_source_ips(
            limit: int = Query(10, ge=1, le=50),
            agent_id: str | None = None,
        ) -> list[dict]:
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_top_source_ips(limit=limit, agent_id=agent_id)

        @read_router.get(
            "/stats/timeline",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_timeline(
            hours: int = Query(24, ge=1, le=168),
            agent_id: str | None = None,
        ) -> list[dict]:
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_timeline(hours=hours, agent_id=agent_id)

        # ------------------------------------------------------------------ nouveaux endpoints d'agrégation trafic (Phase 1)
        @read_router.get(
            "/stats/protocols",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_protocols(agent_id: str | None = None) -> list[dict]:
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_protocols(agent_id=agent_id)

        @read_router.get(
            "/stats/top-dest-ports",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_top_dest_ports(
            limit: int = Query(20, ge=1, le=100),
            agent_id: str | None = None,
        ) -> list[dict]:
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_top_dest_ports(limit=limit, agent_id=agent_id)

        @read_router.get(
            "/stats/top-source-ips-events",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_top_source_ips_events(
            limit: int = Query(20, ge=1, le=100),
            agent_id: str | None = None,
        ) -> list[dict]:
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_top_source_ips_events(limit=limit, agent_id=agent_id)

        @read_router.get(
            "/stats/alerts-by-attack-type",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_alerts_by_attack_type(agent_id: str | None = None) -> list[dict]:
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_alerts_by_attack_type(agent_id=agent_id)

        @read_router.get(
            "/stats/top-attackers",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_top_attackers(
            limit: int = Query(20, ge=1, le=100),
            agent_id: str | None = None,
        ) -> list[dict]:
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_top_attackers(limit=limit, agent_id=agent_id)

        @read_router.get(
            "/stats/enrichments",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_enrichments(agent_id: str | None = None) -> list[dict]:
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_enrichments(agent_id=agent_id)

        # ------------------------------------------------------------------ P1 : Indicateurs SOC critiques

        @read_router.get(
            "/stats/mttd",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def stats_mttd(
            hours: int = Query(24, ge=1, le=720),
            agent_id: str | None = None,
        ) -> dict:
            """Mean Time To Detect (délai moyen détection)."""
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_mttd(hours=hours, agent_id=agent_id)

        @read_router.get(
            "/stats/mttr",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def stats_mttr(
            hours: int = Query(24, ge=1, le=720),
            agent_id: str | None = None,
        ) -> dict:
            """Mean Time To Respond (délai moyen réponse/blocage)."""
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_mttr(hours=hours, agent_id=agent_id)

        @read_router.get(
            "/stats/false-positive-rate",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def stats_false_positive_rate(
            hours: int = Query(24, ge=1, le=720),
            agent_id: str | None = None,
        ) -> dict:
            """Taux de faux positifs (% des alertes marquées FP)."""
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_false_positive_rate(hours=hours, agent_id=agent_id)

        @read_router.get(
            "/stats/mitre-coverage",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def stats_mitre_coverage(agent_id: str | None = None) -> dict:
            """Couverture MITRE ATT&CK (techniques détectées / référence)."""
            store_obj: AsyncEventStore = store
            try:
                return await store_obj.get_stats_mitre_coverage(agent_id=agent_id)
            except Exception as exc:
                logger.error("Erreur /stats/mitre-coverage : %s", exc)
                return {
                    "mitre_coverage_percent": 0.0,
                    "detected_techniques": 0,
                    "reference_techniques": 0,
                    "error": "couverture indisponible",
                }

        @read_router.get(
            "/stats/critical-assets-attacks",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_critical_assets_attacks(
            limit: int = Query(10, ge=1, le=100),
            agent_id: str | None = None,
        ) -> list[dict]:
            """Top des actifs critiques ayant généré des alertes."""
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_critical_assets_attacks(limit=limit, agent_id=agent_id)

        @read_router.post(
            "/alerts/{alert_id}/feedback",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def alert_feedback(
            alert_id: int,
            payload: dict,
        ) -> dict:
            """Marque une alerte comme faux positif (ou non).

            Corps attendu : { "is_false_positive": true/false }
            """
            store_obj: AsyncEventStore = store
            is_fp = bool(payload.get("is_false_positive", False))
            result = await store_obj.update_alert_false_positive(alert_id, is_fp)
            if result is None:
                raise HTTPException(status_code=404, detail="Alerte introuvable")
            return result

        @read_router.get(
            "/stats/attacks-over-time",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_attacks_over_time(
            hours: int = Query(24, ge=1, le=168),
            agent_id: str | None = None,
        ) -> list[dict]:
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_attacks_timeline(hours=hours, agent_id=agent_id)

        @read_router.get(
            "/stats/top-dest-ips",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_top_dest_ips(
            limit: int = Query(20, ge=1, le=100),
            agent_id: str | None = None,
        ) -> list[dict]:
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_top_dest_ips(limit=limit, agent_id=agent_id)

        # ------------------------------------------------------------------ P2 : Topologie réseau et contexte

        @read_router.get(
            "/stats/network-flows",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_network_flows(
            hours: int = Query(24, ge=1, le=720),
            limit: int = Query(50, ge=1, le=200),
            agent_id: str | None = None,
        ) -> list[dict]:
            """Flux réseau source → destination avec volume et sévérité."""
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_network_flows(
                hours=hours, limit=limit, agent_id=agent_id
            )

        @read_router.get(
            "/stats/traffic-direction",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def stats_traffic_direction(
            hours: int = Query(24, ge=1, le=720),
            agent_id: str | None = None,
        ) -> dict:
            """Répartition Est-Ouest (interne) vs Nord-Sud (externe)."""
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_traffic_direction(hours=hours, agent_id=agent_id)

        @read_router.get(
            "/stats/lateral-movement",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_lateral_movement(
            hours: int = Query(24, ge=1, le=720),
            limit: int = Query(20, ge=1, le=100),
            agent_id: str | None = None,
        ) -> list[dict]:
            """Détection de mouvement latéral (même source → plusieurs dest internes)."""
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_lateral_movement(
                hours=hours, limit=limit, agent_id=agent_id
            )

        @read_router.get(
            "/stats/risk-score",
            response_model=list[dict],
            dependencies=[Security(verify_api_key)],
        )
        async def stats_risk_score(
            hours: int = Query(24, ge=1, le=720),
            limit: int = Query(20, ge=1, le=100),
            agent_id: str | None = None,
        ) -> list[dict]:
            """Score de risque par IP source."""
            store_obj: AsyncEventStore = store
            return await store_obj.get_stats_risk_score(hours=hours, limit=limit, agent_id=agent_id)

        # ------------------------------------------------------------------ limitation du taux de login (P0-4)
        # Cle ``login:{ip}``, 5 requêtes par minute, au-delà 429 avec Retry-After.
        # L'état est en mémoire (un seul processus API) ; suffisant pour briser
        # les attaques par force brute sur l'endpoint d'authentification.
        _login_attempts: dict[str, list[float]] = {}

        def _login_rate_limited(client_ip: str) -> tuple[bool, int | None]:
            now = time.time()
            window = _login_attempts.setdefault(client_ip, [])
            _login_attempts[client_ip] = [t for t in window if now - t < 60.0]
            attempts = _login_attempts[client_ip]
            if len(attempts) >= 5:
                oldest = attempts[0]
                retry_after = max(1, int(60.0 - (now - oldest)) + 1)
                return True, retry_after
            attempts.append(now)
            return False, None

        # ------------------------------------------------------------------ authentification cookie HttpOnly (P0-3)
        @read_router.post("/auth/login", response_model=dict, tags=["auth"])
        async def auth_login(
            payload: dict,
            request: Request,
        ):
            """Verifie la cle API et definit un cookie HttpOnly/Secure/SameSite.

            Le cookie est inaccessible au JS (HttpOnly), envoye automatiquement
            par le navigateur avec credentials: 'include'. Le header X-API-Key
            reste supporte pour curl/agents (retro-compatibilite).

            H2 : un cookie csrf_token (non HttpOnly, lisible par le frontend,
            Secure/SameSite=lax) est egalement defini pour la protection
            CSRF en double-submit cookie des endpoints mutateurs.

            P0-4 : limitation du taux de login (cle login:{ip}, 5 req/min).
            """
            client_ip = request.client.host if request.client else "unknown"
            limited, retry_after = _login_rate_limited(f"login:{client_ip}")
            if limited:
                return JSONResponse(
                    {"detail": "Trop de tentatives de login. Réessayez plus tard."},
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    headers={"Retry-After": str(retry_after)},
                )
            api_key = str(payload.get("api_key", "") or "")
            # F-05 : la cle de role est verifiee cote serveur ; le role n'est
            # jamais accepte depuis le corps de requete ou le frontend.
            credential = credential_from_any(settings, api_key)
            if not credential:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Cle API invalide",
                )
            user_role = role_for_credential(settings, credential)
            # Generation du token CSRF (double-submit cookie).
            csrf_token = secrets.token_hex(32)
            response = JSONResponse({"status": "authenticated", "role": user_role})
            # H3 : le cookie est Secure en production (HTTPS obligatoire).
            # En developpement (HTTP sur localhost), secure=False permet au
            # navigateur d'envoyer le cookie HttpOnly sur les requetes
            # cross-origin frontend (5173) -> API (8001).
            cookie_secure = settings.app_env == "production"
            response.set_cookie(
                key="soc_api_key",
                value=api_key,
                httponly=True,
                secure=cookie_secure,
                samesite="lax",
                path="/",
                max_age=3600,
            )
            # Cookie CSRF lisible par le JS (non HttpOnly) pour double-submit.
            response.set_cookie(
                key="csrf_token",
                value=csrf_token,
                httponly=False,
                secure=cookie_secure,
                samesite="lax",
                path="/",
                max_age=3600,
            )
            return response

        # ------------------------------------------------------------------ Gestion du mode dashboard (Simulation vs Temps Réel)
        _DASHBOARD_MODE: str = "realtime"  # "realtime" | "simulation"
        _ML_TRAINING_STATUS: dict = {
            "status": "idle",
            "progress": 0,
            "message": "Entraînement IA non démarré",
            "accuracy": None,
            "precision": None,
            "recall": None,
            "f1": None,
            "n_samples": None,
            "n_normal": None,
            "n_attack": None,
            "duration_seconds": None,
            "rating": None,
            "report": None,
            "model_type": None,
            "dataset_id": None,
            "dataset_format": None,
            "started_at": None,
            "completed_at": None,
        }
        # Stockage temporaire des datasets uploadés par l'analyste SOC.
        # Le registre est sauvegardé sur disque pour résister à un redémarrage
        # du conteneur API (un ancien dataset_id reste alors utilisable).
        _UPLOAD_DIR = Path(tempfile.gettempdir()) / "soc_ml_uploads"
        _UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

        def _load_dataset_registry() -> dict[str, str]:
            import json as _json

            registry: dict[str, str] = {}
            for meta_path in _UPLOAD_DIR.glob("*.json"):
                try:
                    meta = _json.loads(meta_path.read_text(encoding="utf-8"))
                    csv_path = Path(str(meta.get("path", "")))
                    if csv_path.exists():
                        registry[meta_path.stem] = str(csv_path)
                except (OSError, ValueError):
                    continue
            return registry

        _UPLOADED_DATASETS: dict[str, str] = _load_dataset_registry()

        @read_router.get(
            "/mode",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def get_mode() -> dict:
            """Retourne le mode actuel du dashboard : 'realtime' ou 'simulation'."""
            return {
                "mode": _DASHBOARD_MODE,
                "label": (
                    "Trafic Réel (Live Agent)"
                    if _DASHBOARD_MODE == "realtime"
                    else "Simulation & Entraînement IA"
                ),
            }

        @read_router.post(
            "/mode/switch",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def switch_mode(payload: dict) -> dict:
            """Bascule le mode du dashboard entre 'realtime' et 'simulation'."""
            nonlocal _DASHBOARD_MODE
            new_mode = payload.get("mode", "").strip().lower()
            if new_mode not in ("realtime", "simulation"):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Mode invalide. Utilisez 'realtime' ou 'simulation'.",
                )
            old_mode = _DASHBOARD_MODE
            _DASHBOARD_MODE = new_mode
            return {
                "previous_mode": old_mode,
                "current_mode": _DASHBOARD_MODE,
                "message": f"Mode bascule vers : {_DASHBOARD_MODE}",
            }

        @read_router.post(
            "/ml/train",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def ml_train(payload: dict) -> dict:
            """Déclenche l'entraînement du modèle ML (RandomForest / Ensemble).

            Accepte un ``dataset_id`` optionnel (obtenu via POST /ml/upload-dataset).
            Si présent et que ``model_type`` est ``ensemble``, l'entraînement se fait
            sur le dataset CSV uploadé par l'analyste SOC au lieu des données simulées.
            """
            import threading as _threading
            import time as _time

            n_samples = int(payload.get("n_samples", 3000))
            model_type = payload.get("model_type", "ensemble")
            dataset_id = payload.get("dataset_id")
            csv_path = None
            if dataset_id:
                csv_path = _UPLOADED_DATASETS.get(dataset_id)
                if not csv_path:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Dataset introuvable pour l'id : {dataset_id}",
                    )

            # Métadonnées du dataset uploadé : utilisées comme repli pour le
            # volume quand le modèle ne le renvoie pas (cas RandomForest).
            dataset_meta: dict = {}
            if dataset_id:
                try:
                    import json as _json

                    dataset_meta = _json.loads(
                        (_UPLOAD_DIR / f"{dataset_id}.json").read_text(encoding="utf-8")
                    )
                except (OSError, ValueError):
                    dataset_meta = {}

            _ML_TRAINING_STATUS.update(
                {
                    "status": "running",
                    "progress": 0,
                    "message": "Entraînement en cours...",
                    "accuracy": None,
                    "precision": None,
                    "recall": None,
                    "f1": None,
                    "n_samples": None,
                    "n_normal": None,
                    "n_attack": None,
                    "duration_seconds": None,
                    "rating": None,
                    "report": None,
                    "model_type": model_type,
                    "dataset_id": dataset_id,
                    "dataset_format": None,
                    "started_at": _time.time(),
                    "completed_at": None,
                }
            )

            def _complete(result: dict, message: str) -> None:
                """Finalise le statut et publie le rapport compact d'efficacité."""
                completed_at = _time.time()
                report = build_ml_training_report(
                    model_type=model_type,
                    result=result,
                    started_at=_ML_TRAINING_STATUS.get("started_at"),
                    completed_at=completed_at,
                    requested_samples=n_samples,
                    fallback_meta=dataset_meta,
                )
                _ML_TRAINING_STATUS.update(
                    {
                        "status": "completed",
                        "progress": 100,
                        "message": message,
                        "accuracy": report["accuracy"],
                        "precision": report["precision"],
                        "recall": report["recall"],
                        "f1": report["f1"],
                        "n_samples": report["n_samples"],
                        "n_normal": report["n_normal"],
                        "n_attack": report["n_attack"],
                        "duration_seconds": report["duration_seconds"],
                        "rating": report["rating"],
                        "report": report,
                        "dataset_format": report["dataset_format"],
                        "completed_at": completed_at,
                    }
                )

            def _train():
                try:
                    if model_type == "ensemble":
                        from agent.ml_ensemble import MLEnsemble

                        ensemble = MLEnsemble(confidence_threshold=0.75)
                        if csv_path:
                            result = ensemble.train_from_csv(csv_path, max_rows=2000)
                            fmt = result.get("dataset_format", "inconnu")
                            message = (
                                "Entraînement sur dataset uploadé terminé "
                                f"(format {fmt}, {result.get('n_samples', '?')} lignes)."
                            )
                        else:
                            result = ensemble.train_model(n_samples=n_samples)
                            message = "Entraînement terminé avec succès."
                    else:
                        from agent.ml_model import MLModel

                        ml = MLModel(model_type="RandomForest")
                        if csv_path:
                            result = ml.train_from_csv(csv_path, max_rows=2000)
                            message = "Entraînement sur dataset uploadé terminé avec succès."
                        else:
                            result = ml.train_model(n_samples=n_samples)
                            message = "Entraînement terminé avec succès."
                    _complete(result, message)
                except Exception:  # noqa: BLE001 - F-30 : detail journalisé, jamais renvoyé
                    logger.error("Echec de l'entrainement ML", exc_info=True)
                    _ML_TRAINING_STATUS.update(
                        {
                            "status": "error",
                            "progress": 0,
                            "message": "Erreur d'entraînement (consulter les journaux serveur)",
                            "accuracy": None,
                            "precision": None,
                            "recall": None,
                            "f1": None,
                            "duration_seconds": None,
                            "rating": None,
                            "report": None,
                            "completed_at": _time.time(),
                        }
                    )

            _threading.Thread(target=_train, daemon=True).start()
            return {
                "status": "started",
                "model_type": model_type,
                "n_samples": n_samples,
                "dataset_id": dataset_id,
                "report_url": "/ml/status",
                "message": "Entraînement IA démarré en arrière-plan. Le rapport sera disponible via GET /ml/status.",
            }

        @read_router.post(
            "/ml/upload-dataset",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def ml_upload_dataset(file: UploadFile = File(...)) -> dict:  # noqa: B008
            """Réception d'un fichier CSV dataset uploadé par l'analyste SOC.

            Les formats acceptés sont le CSV natif (15 features + ``label``) et
            le CSV UNSW-NB15 brut : dans ce cas les features sont dérivées
            automatiquement par ``agent.dataset_adapter``. Le fichier est
            stocké temporairement et un ``dataset_id`` est retourné pour
            POST /ml/train.
            """
            import json as _json
            import traceback as _traceback
            import uuid as _uuid

            try:
                if not file.filename or not file.filename.lower().endswith(".csv"):
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Le fichier doit être au format CSV (.csv).",
                    )

                content = await file.read()
                if not content.strip():
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Le fichier CSV est vide.",
                    )

                dataset_id = str(_uuid.uuid4())
                dest_path = _UPLOAD_DIR / f"{dataset_id}.csv"
                dest_path.write_bytes(content)

                # Validation immédiate : on renvoie un message exploitable
                # avant même que l'analyste ne lance l'entraînement.
                try:
                    from agent.dataset_adapter import load_dataset
                    from agent.ml_ensemble import ENSEMBLE_FEATURES

                    prepared = load_dataset(dest_path, ENSEMBLE_FEATURES, max_rows=2000)
                    metadata = {
                        "path": str(dest_path),
                        "filename": file.filename,
                        "format": prepared.source_format,
                        "n_rows": prepared.n_rows,
                        "n_normal": prepared.n_normal,
                        "n_attack": prepared.n_attack,
                    }
                    if min(prepared.class_counts.values()) < 3:
                        dest_path.unlink(missing_ok=True)
                        raise HTTPException(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            detail=(
                                "Chaque classe doit contenir au moins 3 exemples "
                                f"(trouvés : {prepared.class_counts})."
                            ),
                        )
                except HTTPException:
                    raise
                except ValueError as exc:
                    dest_path.unlink(missing_ok=True)
                    logger.warning("Dataset incompatible : %s", exc)
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Dataset incompatible (format ou colonnes invalides)",
                    ) from exc

                _UPLOADED_DATASETS[dataset_id] = str(dest_path)
                (_UPLOAD_DIR / f"{dataset_id}.json").write_text(
                    _json.dumps(metadata, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )

                logger.info(
                    "Dataset CSV uploadé par l'analyste SOC. dataset_id=%s filename=%s size=%d format=%s",
                    dataset_id,
                    file.filename,
                    len(content),
                    metadata["format"],
                )

                return {
                    "dataset_id": dataset_id,
                    "filename": file.filename,
                    "size": len(content),
                    "format": metadata["format"],
                    "n_rows": metadata["n_rows"],
                    "n_normal": metadata["n_normal"],
                    "n_attack": metadata["n_attack"],
                    "message": (
                        f"Dataset {metadata['format']} uploadé ({metadata['n_rows']} lignes, "
                        f"{metadata['n_normal']} normaux, {metadata['n_attack']} attaques). "
                        "Utilisez dataset_id pour lancer l'entraînement."
                    ),
                }
            except HTTPException:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "Erreur lors de l'upload du dataset : %s\n%s",
                    str(exc),
                    _traceback.format_exc(),
                )
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail="Erreur interne du serveur lors de l'upload du dataset.",
                ) from exc

        @read_router.get(
            "/ml/status",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def ml_status() -> dict:
            """État de l'entraînement ML et rapport compact d'efficacité.

            Une fois l'entraînement terminé, le champ ``report`` contient
            accuracy, précision, rappel, F1, volume de données, durée et
            appréciation qualitative.
            """
            return dict(_ML_TRAINING_STATUS)

        @read_router.post(
            "/simulation/generate",
            response_model=dict,
            dependencies=[Security(verify_api_key)],
        )
        async def simulation_generate(payload: dict, request: Request) -> dict:
            """Génère des événements de trafic simulé et les injecte dans le
            pipeline de corrélation pour créer des alertes SOC.

            Quand ``create_alerts`` est vrai, crée aussi des alertes
            directement dans la table ``alerts`` pour alimenter les
            indicateurs SOC (MTTD, MTTR, faux positifs) immédiatement.
            """

            import random as _random
            import time as _time
            from datetime import UTC, datetime

            from soc_platform.normalizer.idps_adapter import normalize_event_type

            count = int(payload.get("count", 10))
            create_alerts = bool(payload.get("create_alerts", False))
            attack_types = [
                "SYN Flood",
                "Port Scan",
                "UDP Flood",
                "ARP Spoofing",
                "DNS Tunneling",
                "Beaconing C2",
                "ML Anomaly",
                "Normal Traffic",
            ]
            severities = ["Critical", "High", "Medium", "Low", "Info"]
            decisions = ["block", "alert", "monitor"]

            pipeline = request.app.state.pipeline
            store = request.app.state.store

            events = []
            now = _time.time()
            for i in range(count):
                atk = _random.choice(attack_types)
                sev = _random.choice(severities)
                src_ip = f"192.168.1.{_random.randint(2, 254)}"
                # Mappe le libellé brut vers un event_type compréhensible par
                # le normalizer (ex: "SYN Flood" -> "syn_flood").
                event_type = normalize_event_type(atk)
                events.append(
                    {
                        "agent_id": "agent-sim-1",
                        "timestamp": datetime.fromtimestamp(
                            now - (count - i) * 2, tz=UTC
                        ).isoformat(),
                        "timestamp_unix": now - (count - i) * 2,
                        "source_ip": src_ip,
                        "ip_source": src_ip,  # rétro-compat
                        "dest_ip": f"10.0.0.{_random.randint(2, 254)}",
                        "dest_port": _random.randint(1, 65535),
                        "source_port": _random.randint(1, 65535),
                        "protocol": "TCP",
                        "event_type": event_type,
                        "attack_type": atk,
                        "severity": sev,
                        "decision": _random.choice(decisions),
                        # Score ML synthétique renseigné pour TOUS les événements
                        # simulés : les attaques ont une confiance élevée, le
                        # trafic normal une confiance faible (données non réelles).
                        "ml_score": round(
                            (
                                _random.uniform(0.55, 0.98)
                                if atk != "Normal Traffic"
                                else _random.uniform(0.02, 0.35)
                            ),
                            4,
                        ),
                        "simulated": True,
                    }
                )

            # Persiste dans events ET passe par le moteur de corrélation
            # pour créer des alertes dans la table alerts (pont events -> alerts).
            inserted = 0
            if pipeline is not None and store is not None:
                inserted = await pipeline.run(events)
            else:
                inserted = await store.insert_many(events)

            # Optionnel : créer des alertes récentes pour alimenter les
            # indicateurs SOC (MTTD, MTTR, faux positifs) immédiatement.
            alerts_created = 0
            if create_alerts and store is not None:
                for ev in events:
                    # Seules les attaques (pas le trafic normal) génèrent des alertes
                    if ev["event_type"] == "unknown":
                        continue
                    alert_row = {
                        "agent_id": ev["agent_id"],
                        "attack_type": ev["attack_type"],
                        "severity": ev["severity"],
                        "source_ip": ev["source_ip"],
                        "dest_ip": ev["dest_ip"],
                        "rule_id": ev["event_type"],
                        "message": f"Détection {ev['attack_type']} depuis {ev['source_ip']}",
                        "decision": ev["decision"],
                        "blocked": ev["decision"] == "block",
                        "ts": datetime.fromisoformat(ev["timestamp"]),
                        "incident_id": None,
                        "phase": None,
                        "mitre_technique": None,
                    }
                    try:
                        await store.insert_alert(alert_row)
                        alerts_created += 1
                    except Exception:  # noqa: BLE001
                        pass

            return {
                "generated": count,
                "inserted": inserted,
                "alerts_created": alerts_created,
                "events": events,
                "mode": "simulation",
                "message": f"{count} événements injectés dans le pipeline, {alerts_created} alertes créées.",
            }

        app.include_router(
            threat_router,
            dependencies=[Security(verify_api_key)],
        )
        app.include_router(read_router)

    # ------------------------------------------------------------------ fichiers statiques du dashboard
    @app.get("/dashboard", include_in_schema=False)
    async def dashboard_root() -> FileResponse:
        """Sert le dashboard analyste moderne (S-0.2 / Phase 4 UI)."""
        return FileResponse(str(DASHBOARD_STATIC_DIR / "dashboard.html"))

    if DASHBOARD_STATIC_DIR.is_dir():
        app.mount(
            "/dashboard",
            StaticFiles(directory=str(DASHBOARD_STATIC_DIR), html=True),
            name="dashboard",
        )

    @app.get("/health", tags=["meta"])
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "soc-api", "version": __version__}

    @app.get("/health/detailed", tags=["meta"])
    async def health_detailed(request: Request) -> dict:
        """Sante detaillee : Postgres, Redis et horodatage (P2-2)."""
        db_status = await check_postgres(request.app.state.store)
        redis_status = await check_redis(request.app.state.queue)
        overall = "ok" if all(s == "ok" for s in [db_status, redis_status]) else "degraded"
        return {
            "status": overall,
            "postgres": db_status,
            "redis": redis_status,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    @app.get("/health/worker", tags=["meta"])
    async def health_worker(request: Request) -> dict:
        """Sante du worker de traitement : DLQ, messages en attente (P2-2).

        Verifie la taille du dead-letter stream Redis et le nombre de messages
        pending dans le consumer group. Retourne 'ok' si le DLQ est vide et
        qu'il n'y a pas de messages pending excessifs.
        """
        queue = request.app.state.queue
        settings = request.app.state.settings
        if queue is None:
            return {
                "status": "indisponible",
                "dlq_size": 0,
                "pending_messages": 0,
                "lag": 0,
                "timestamp": datetime.now(UTC).isoformat(),
            }
        try:
            client = queue._lazy_client()
            dlq_size = await client.xlen(settings.redis_dlq_stream)
            pending = 0
            lag = 0
            try:
                # XINFO GROUPS donne le vrai backlog du groupe de consommateurs.
                groups = await client.xinfo_groups(settings.redis_stream)
                if groups:
                    pending = int(groups[0].get("pending", 0))
                    lag = int(groups[0].get("lag", 0))
            except Exception:
                pending = 0
                lag = 0
            status = "ok" if dlq_size == 0 and lag == 0 else "degraded"
            return {
                "status": status,
                "dlq_size": int(dlq_size),
                "pending_messages": int(pending),
                "lag": int(lag),
                "timestamp": datetime.now(UTC).isoformat(),
            }
        except Exception:  # noqa: BLE001
            return {
                "status": "indisponible",
                "dlq_size": 0,
                "pending_messages": 0,
                "lag": 0,
                "timestamp": datetime.now(UTC).isoformat(),
            }

    @app.get("/readyz", tags=["meta"])
    async def readyz(request: Request) -> dict:
        """Readiness probe : l'API est-elle prête à servir du trafic ?

        Vérifie la connectivité à Postgres et Redis (S-0.2).
        Retourne 200 si toutes les dépendances sont opérationnelles,
        503 sinon (Kubernetes/orchestrateur doit ne pas router le trafic).
        """
        db_status = await check_postgres(request.app.state.store)
        redis_status = await check_redis(request.app.state.queue)
        ready = db_status == "ok" and redis_status == "ok"
        if not ready:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={
                    "status": "not_ready",
                    "postgres": db_status,
                    "redis": redis_status,
                    "timestamp": datetime.now(UTC).isoformat(),
                },
            )
        return {
            "status": "ready",
            "service": "soc-api",
            "postgres": db_status,
            "redis": redis_status,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    @app.get("/metrics", tags=["meta"], dependencies=[Security(verify_api_key)])
    async def metrics() -> Response:
        """Métriques Prometheus au format texte natif (S-0.2 + Phase 3 P3).

        Exposition sans dépendance externe : compteurs HTTP
        http_requests_total{method,path,status} et métriques métier SOC
        (soc_events_ingested_total, soc_alerts_fired_total,
        soc_incidents_created_total, soc_persistence_failures_total,
        soc_dlq_*, soc_worker_health, etc.).
        """
        return Response(
            content=soc_metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    return app
