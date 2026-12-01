"""Configuration centrale de la plateforme SOC (pydantic-settings).

SECURITE (P1-2) : aucun secret n'est code en dur. Les champs sensibles
(db_password, soc_api_key, agent_1/2/3_key) sont rendus OBLIGATOIRES : ils
doivent etre fournis via l'environnement (.env ou variables systeme). Le
processus refuse de demarrer si l'un d'eux manque ou est vide (fail-fast en
production, avertissement en developpement).

Toute valeur provient de l'environnement (ou d'un fichier ``.env``) : aucun
secret n'est code en dur (BNF03), et le meme code tourne sur un poste, une VM
ou un conteneur (BNF08).

En production (``APP_ENV=production``), le chargement refuse toute valeur par
defaut ou toute valeur vide pour les champs sensibles (fail-fast) : mieux vaut
refuser de demarrer que de demarrer dans un etat insécurise.

Les noms de champs correspondent, en minuscules, aux variables d'environnement
documentees dans ``.env.example`` : ``DB_HOST`` -> ``db_host``.
"""

from __future__ import annotations

import hmac
import logging
import os
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote_plus, urlencode

from pydantic import AliasChoices, computed_field, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

# Repertoire des regles / playbooks declaratifs, a cote de ce module (BNF07).
CONFIG_DIR = Path(__file__).resolve().parent

# Champs secrets rendus OBLIGATOIRES (P1-2) : aucune valeur par defaut n'est
# acceptee. Ils doivent etre fournis via l'environnement (.env ou variables
# d'evolution systeme). Le processus refuse de demarrer si l'un d'eux manque.
_SECRET_REQUIRED: tuple[str, ...] = (
    "db_password",
    "soc_api_key",
    "agent_1_key",
    "agent_2_key",
    "agent_3_key",
)

# Champs dont une valeur vide desactive l'authentification : interdits en
# production (ex: agent_block_key vide => API de blocage sans cle).
_REQUIRED_NON_EMPTY: tuple[str, ...] = ("agent_block_key",)

# Longueur minimale imposee aux secrets (C1) : evite les mots de passe
# trop courts / faibles faciles a deviner ou a bruteforcer.
# Seuil impose par le cahier d'audit : >= 32 caractères pour tous les
# champs sensibles (soc_api_key, agent_*_key, agent_block_key, db_password).
_SECRET_MIN_LENGTH = 32
_SECRET_MIN_LENGTH_FIELDS: tuple[str, ...] = (
    "db_password",
    "soc_api_key",
    "agent_1_key",
    "agent_2_key",
    "agent_3_key",
    "agent_block_key",
)

# Motifs interdits dans un secret (C1) : toute valeur contenant l'un de ces
# motifs est consideree comme faible et refusee (sauf ALLOW_WEAK_SECRETS=1).
# Liste restreinte aux motifs du cahier d'audit pour ne pas falsement rejeter
# des secrets forts legitimes qui pourraient contenir les mots "key"/"secret".
_WEAK_SECRET_PATTERNS: tuple[str, ...] = (
    "change-me",
    "changeme",
    "default",
    "123456",
    "admin",
    "password",
)


class Settings(BaseSettings):
    """Reglages de la plateforme, charges depuis l'environnement."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Environnement d'execution : development | staging | production.
    # Controle le niveau d'exigence sur les secrets (fail-fast en production).
    app_env: str = Field(
        default="development",
        validation_alias=AliasChoices("APP_ENV", "ENVIRONMENT"),
    )

    # --- Authentification par cle API (BNF03) ---
    # Si AUTH_DISABLED=true, l'authentification est desactivee : aucune cle
    # n'est requise et tous les endpoints sont accessibles sans verif.
    # A n'utiliser qu'en environnement developpement/isole. Interdit en production.
    auth_disabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("AUTH_DISABLED"),
        description="Desactive l'authentification par cle API si true.",
    )

    # --- Base de donnees TimescaleDB / PostgreSQL (§5.5) ---
    db_host: str = "postgres"
    db_port: int = 5432
    db_name: str = "soc"
    db_user: str = "soc"
    # P1-2 : aucune valeur par defaut ; obligatoire via .env / environnement.
    # Le .env utilise POSTGRES_PASSWORD ; on accepte aussi DB_PASSWORD.
    db_password: str = Field(
        validation_alias=AliasChoices("POSTGRES_PASSWORD", "DB_PASSWORD"),
    )

    # --- Redis : file durable + cache (BF01/BNF02) ---
    redis_host: str = "redis"
    redis_port: int = 6379
    redis_stream: str = "soc:events"
    # F-02 : authentification Redis. Obligatoire en production ; le compose
    # demarre redis-server avec --requirepass et force cette variable.
    redis_password: str = Field(
        default="",
        validation_alias=AliasChoices("REDIS_PASSWORD", "redis_password"),
        description="Mot de passe Redis (requirepass), obligatoire en production.",
    )
    redis_group: str = "soc-workers"
    # Taille max du stream principal (XADD MAXLEN). 0 = desactive (illimite).
    redis_stream_maxlen: int = Field(
        default=100_000,
        validation_alias=AliasChoices("REDIS_STREAM_MAXLEN"),
        description="Nombre max de messages retenu dans le stream soc:events.",
    )
    # Stream de lettres mortes pour les messages en echec repetitif (S-0.3).
    redis_dlq_stream: str = Field(
        default="soc:dlq",
        validation_alias=AliasChoices("REDIS_DLQ_STREAM"),
    )
    # Nombre d'echecs de persistence tolere avant envoi au DLQ (S-0.3).
    redis_max_retries: int = Field(
        default=3,
        validation_alias=AliasChoices("REDIS_MAX_RETRIES"),
        ge=1,
    )

    # Identifiant du consommateur de la file durable (Phase 1 P1).
    # Doit etre unique par instance soc-api quand plusieurs replicas tournent
    # en parallele dans le meme groupe Redis soc-workers (XREADGROUP).
    soc_worker_consumer_id: str = Field(
        default="soc-worker-1",
        validation_alias=AliasChoices("SOC_WORKER_CONSUMER_ID"),
    )

    # --- Auto-surveillance de la santé du SIEM (Phase 3 P3) ---
    soc_health_check_interval: float = Field(
        default=30.0,
        validation_alias=AliasChoices("SOC_HEALTH_CHECK_INTERVAL"),
        gt=0,
        description="Intervalle (secondes) entre deux vérifications de santé du SIEM.",
    )
    soc_health_max_failures: int = Field(
        default=3,
        validation_alias=AliasChoices("SOC_HEALTH_MAX_FAILURES"),
        ge=1,
        description="Nombre d'échecs consécutifs avant création d'un incident interne.",
    )

    # --- Collecteur syslog : ACL / hôtes de confiance (P0-1) ---
    # Liste d'IP ou de CIDR autorisés à envoyer du syslog sur le port 514.
    # Si vide : tous les hosts sont acceptés (mode développement uniquement).
    # En production, renseigner SYSLOG_TRUSTED_HOSTS=10.0.0.0/8,192.168.1.100
    syslog_trusted_hosts: str = Field(
        default="",
        validation_alias=AliasChoices("SYSLOG_TRUSTED_HOSTS"),
        description="Liste d'IP/CIDR autorisés à envoyer du syslog (séparés par des virgules).",
    )

    # --- Exposition API : hôtes de confiance (P0-2) ---
    # En production, l'API n'accepte que les hôtes déclarés (localhost et
    # l'IP/nom du reverse-proxy). Toute requête avec un Host non déclaré est
    # rejetée 400 par TrustedHostMiddleware.
    trusted_hosts: str = Field(
        default="localhost,127.0.0.1,soc-api",
        validation_alias=AliasChoices("TRUSTED_HOSTS"),
        description="Hôtes autorisés par l'API (séparés par des virgules).",
    )

    # --- Authentification API / agents (BNF03) ---
    # P1-2 : aucune valeur par defaut ; obligatoires via .env / environnement.
    soc_api_key: str
    agent_1_key: str
    agent_2_key: str
    agent_3_key: str

    # --- Capteur Suricata IDS (TP 1.1/1.2) ---
    # Cle API du capteur Suricata (agent_id = suricata-1). Optionnelle :
    # l'IDS n'est deploye qu'en labo. Vide = Suricata non autorise a pousser.
    agent_suricata_key: str = Field(
        default="",
        validation_alias=AliasChoices("AGENT_SURICATA_KEY", "agent_suricata_key"),
    )

    # --- RBAC (F-05) : roles derives cote serveur des cles authentifiees ---
    # Format : ``SOC_ROLE_KEYS=admin=<cle>,analyst_senior=<cle>``. La cle
    # principale SOC garde le role ``SOC_DEFAULT_ROLE`` (analyst en production,
    # admin en developpement pour compatibilite ascendante). L'en-tete client
    # X-User-Role et VITE_USER_ROLE ne sont plus acceptes comme preuve de role.
    soc_role_keys: str = Field(
        default="",
        validation_alias=AliasChoices("SOC_ROLE_KEYS", "soc_role_keys"),
        description="Cles de role au format 'admin=<cle>,analyst_senior=<cle>'.",
    )
    soc_default_role: str = Field(
        default="",
        validation_alias=AliasChoices("SOC_DEFAULT_ROLE", "soc_default_role"),
        description="Role de la cle SOC principale (analyst|analyst_senior|admin).",
    )

    # --- Enrichissement (BF05) ---
    virustotal_api_key: str = ""
    misp_url: str = ""
    misp_api_key: str = ""
    misp_verify_tls: bool = True
    clamav_host: str = ""
    clamav_port: int = 3310
    # Sources TI supplémentaires (referencées par enrichment/ti.py)
    abuseipdb_api_key: str = ""
    greynoise_api_key: str = ""
    otx_api_key: str = ""
    # Cache/rate-limit TI (P0.4)
    ti_cache_ttl_seconds: int = 3600
    virustotal_rate_limit_per_min: int = 4
    misp_timeout_seconds: float = 10.0
    clamav_timeout_seconds: float = 5.0

    # --- Reponse active : API de blocage des capteurs IDPS (BF06/V8) ---
    agent_block_port: int = 9100
    agent_block_key: str = ""
    agent_block_urls: str = ""
    # --- TLS pour l'API de blocage des capteurs (P0-5 / P4-2) ---
    # En production, fournir un certificat signe par une CA de confiance.
    # Procedure : generer une cle privee + CSR, faire signer par la CA interne,
    # puis declarer les chemins ici (ou via les variables d'environnement
    # AGENT_BLOCK_CERT_FILE / AGENT_BLOCK_KEY_FILE / AGENT_BLOCK_CA_CERT).
    # En developpement, un certificat auto-signe est genere automatiquement
    # sous agent/certs/ si aucun fichier n'est declare.
    agent_block_cert_file: str = ""
    agent_block_key_file: str = ""
    agent_block_ca_cert: str = ""

    # --- BONUS hors cahier : assistance LLM (phase G) ---
    gemini_api_key: str = ""
    llm_provider: str = "gemini"

    # --- Observabilite SOC (S-0.2) ---
    log_format: str = Field(
        default="json",
        validation_alias=AliasChoices("LOG_FORMAT"),
        description='"json" pour des logs structurés sur stdout, "text" sinon.',
    )
    prometheus_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("PROMETHEUS_ENABLED"),
        description="Active l'endpoint /metrics et les compteurs HTTP.",
    )
    prometheus_port: int = Field(
        default=9090,
        validation_alias=AliasChoices("PROMETHEUS_PORT"),
        description="Port d'ecoute de l'endpoint Prometheus (interne au reseau soc-net).",
    )

    # --- Notification SOAR / webhook d'alerte (Phase 3 P3) ---
    # URL appelée par HealthMonitor quand un incident soc_unavailable est créé.
    soc_alert_webhook_url: str = Field(
        default="",
        validation_alias=AliasChoices("SOC_ALERT_WEBHOOK_URL"),
        description="URL du webhook SOAR pour les alertes de santé du SIEM (optionnel).",
    )
    # F-18 : liste blanche des hotes de webhook autorises (noms FQDN ou IP).
    # Sans declaration, seuls les appels loopback sont possibles en dev.
    webhook_allowed_hosts: str = Field(
        default="",
        validation_alias=AliasChoices("WEBHOOK_ALLOWED_HOSTS", "webhook_allowed_hosts"),
        description="Hotes de webhook autorises, separes par des virgules (SSRF).",
    )

    # --- Politique incidents (BF04/P0.2) ---
    incident_min_severity: str = Field(
        default="High",
        validation_alias=AliasChoices("INCIDENT_MIN_SEVERITY"),
        description="Severite minimale declenchant la creation d'incident (Info/Low/Medium/High/Critical).",
    )

    # --- Chemins declaratifs (BF03/BF06/BNF07) ---
    rules_dir: Path = CONFIG_DIR / "rules"
    playbooks_dir: Path = CONFIG_DIR / "playbooks"

    def _is_weak_secret(self, value: str) -> bool:
        """Retourne True si la valeur contient un motif de secret faible (C1).

        Verification en minuscules pour attraper les variantes de casse.
        """
        lowered = value.lower()
        return any(pattern in lowered for pattern in _WEAK_SECRET_PATTERNS)

    @model_validator(mode="after")
    def _reject_insecure_defaults(self) -> "Settings":
        """Refuse les secrets vides, faibles ou trop courts (P1-2, C1, fail-fast).

        Les champs de _SECRET_REQUIRED n'ont plus de valeur par defaut : s'ils
        sont absents de l'environnement, pydantic leve une erreur avant ce
        validateur. Ce validateur verifie qu'ils sont non vides, qu'ils ne
        contiennent pas de motif faible (change-me, default, 123456, admin,
        password...) et qu'ils respectent la longueur minimale
        (>= _SECRET_MIN_LENGTH caracteres) pour les champs de
        _SECRET_MIN_LENGTH_FIELDS.

        Le validateur s'execute en developpement comme en production.
        Tout secret invalide arrete le demarrage (fail-fast) dans tous les
        environnements, sauf si ALLOW_WEAK_SECRETS=1 (developpement /
        migration legacy uniquement).
        """
        is_production = self.app_env == "production"
        allow_weak = os.environ.get("ALLOW_WEAK_SECRETS", "0") == "1"

        # F-05 : la configuration des roles doit etre valide meme quand
        # l'authentification est desactivee (evite une configuration piège
        # des qu'on la reactivera).
        if self.soc_default_role and self.soc_default_role not in (
            "analyst", "analyst_senior", "admin"
        ):
            raise ValueError(
                "SOC_DEFAULT_ROLE invalide : attendu analyst, analyst_senior ou admin."
            )
        for entry in (self.soc_role_keys or "").split(","):
            entry = entry.strip()
            if not entry:
                continue
            if "=" not in entry:
                raise ValueError(
                    "SOC_ROLE_KEYS invalide : format attendu 'role=cle,role=cle'."
                )
            role, key = (part.strip() for part in entry.split("=", 1))
            if role.lower() not in ("analyst", "analyst_senior", "admin") or not key:
                raise ValueError(
                    "SOC_ROLE_KEYS invalide : role inconnu ou cle vide."
                )
            if not self.auth_disabled and not allow_weak and (
                len(key) < _SECRET_MIN_LENGTH or self._is_weak_secret(key)
            ):
                raise ValueError(
                    "Refus de demarrage : une cle de SOC_ROLE_KEYS est faible "
                    f"(< {_SECRET_MIN_LENGTH} caracteres ou motif interdit)."
                )

        # Refus ferme en production : l'authentification ne doit jamais etre
        # desactivee en production (F-05). Ce refus est verifie AVANT le
        # short-circuit ci-dessous, afin qu'une instance production avec
        # AUTH_DISABLED=true ne puisse jamais demarrer.
        if is_production and self.auth_disabled:
            raise ValueError(
                "Refus de demarrage : AUTH_DISABLED=true est interdit en production."
            )

        # Si l'authentification est desactivee, on saute la verification
        # obligatoire des secrets (AUTH_DISABLED=true).
        if self.auth_disabled:
            return self

        if is_production and not getattr(self, "redis_password", ""):
            raise ValueError(
                "Refus de demarrage : REDIS_PASSWORD est obligatoire en production (F-02)."
            )

        offending_empty: list[str] = []
        offending_weak: list[str] = []
        offending_short: list[str] = []

        for field in (*_SECRET_REQUIRED, *_REQUIRED_NON_EMPTY):
            value = getattr(self, field, "") or ""
            if not value:
                offending_empty.append(field.upper())
                continue
            if self._is_weak_secret(value):
                offending_weak.append(field.upper())
            if field in _SECRET_MIN_LENGTH_FIELDS and len(value) < _SECRET_MIN_LENGTH:
                offending_short.append(field.upper())

        # C1 : refuser le demarrage sur tout secret invalide (vide, faible,
        # ou trop court), y compris en developpement, sauf ALLOW_WEAK_SECRETS=1.
        # Fail-fast : mieux vaut refuser de demarrer que de demarrer dans un
        # etat insecure.
        if offending_empty:
            message = (
                "Refus de demarrage : secret(s) vide(s) ou manquant(s) "
                f"(P1-2) : {', '.join(sorted(offending_empty))}. "
                "Definissez ces variables d'environnement (voir .env.example)."
            )
            raise ValueError(message)

        if offending_weak and not allow_weak:
            message = (
                "Refus de demarrage : secret(s) faible(s) detecte(s) (motif "
                f"interdit : {', '.join(_WEAK_SECRET_PATTERNS)}) : "
                f"{', '.join(sorted(offending_weak))}. "
                "Remplacez par un secret fort (ex. openssl rand -hex 32). "
                "Definissez ALLOW_WEAK_SECRETS=1 uniquement en developpement "
                "pour tolerer temporairement des secrets faibles."
            )
            raise ValueError(message)

        if offending_short and not allow_weak:
            message = (
                "Refus de demarrage : secret(s) trop court(s) "
                f"(< {_SECRET_MIN_LENGTH} caracteres) : "
                f"{', '.join(sorted(offending_short))}. "
                "Utilisez un secret d'au moins 32 caracteres "
                "(ex. openssl rand -hex 32)."
            )
            raise ValueError(message)

        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def database_url(self) -> str:
        """URL SQLAlchemy asyncpg vers TimescaleDB.

        Parametres de resilience pour asyncpg sur Windows / Docker Desktop :
          * ssl=disable en developpement (evite les handshake TLS intempestifs
            avec TimescaleDB expose via Docker Desktop).
        En production, remplacer ssl=disable par ssl=require avec un certificat
        cote client (NV2).
        """
        user = quote_plus(self.db_user)
        password = quote_plus(self.db_password)
        query_params = urlencode(
            {
                "ssl": "disable",
            }
        )
        return (
            f"postgresql+asyncpg://{user}:{password}"
            f"@{self.db_host}:{self.db_port}/{self.db_name}?{query_params}"
        )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def redis_url(self) -> str:
        """URL Redis (file durable des evenements, cache d'enrichissement)."""
        password = getattr(self, "redis_password", "") or ""
        auth = f":{quote_plus(password)}@" if password else ""
        return f"redis://{auth}{self.redis_host}:{self.redis_port}/0"

    @property
    def agent_keys(self) -> list[str]:
        """Cles acceptees des capteurs (BNF03), en plus de ``soc_api_key``."""
        keys = [self.agent_1_key, self.agent_2_key, self.agent_3_key]
        if getattr(self, "agent_suricata_key", ""):
            keys.append(self.agent_suricata_key)
        return keys

    @property
    def agent_block_map(self) -> dict[str, str]:
        """Carte agent_id -> URL de son serveur de blocage (BF06/V8)."""
        mapping: dict[str, str] = {}
        for entry in self.agent_block_urls.split(","):
            entry = entry.strip()
            if not entry or "=" not in entry:
                continue
            agent_id, url = entry.split("=", 1)
            agent_id, url = agent_id.strip(), url.strip()
            if agent_id and url:
                mapping[agent_id] = url
        return mapping

    @property
    def enrichment_enabled(self) -> bool:
        """BF05 actif des qu'au moins une source est configuree."""
        return bool(self.virustotal_api_key or self.misp_url or self.clamav_host)

    @property
    def llm_enabled(self) -> bool:
        """Le bonus n'est actif que si une cle est fournie (degradation propre)."""
        return bool(self.gemini_api_key)

    # ------------------------------------------------------------------ Segments reseau
    # Mapping agent_id -> nom de segment reseau. Aligne avec docker-compose
    # (agent-1=segment-A, agent-2=segment-B, agent-3=segment-C).
    SEGMENT_MAP: dict[str, str] = {
        "agent-1": "Segment-A",
        "agent-2": "Segment-B",
        "agent-3": "Segment-C",
        "idps-agent": "Segment-Replay",
        "agent-live-1": "Segment-Live",
        "agent-realtime-1": "Segment-Live",
    }

    def segment_for_agent(self, agent_id: str) -> str:
        """Retourne le segment d'un agent, ou 'Segment-Inconnu' si non mappe."""
        return self.SEGMENT_MAP.get(agent_id, "Segment-Inconnu")


@lru_cache
def get_settings() -> Settings:
    """Retourne l'instance unique des reglages (mise en cache).

    La validation (_reject_insecure_defaults) s'execute a la premiere
    instanciation ; l'echec arrete le processus avant toute exposition.
    """
    return Settings()
