"""Tests SQL sur base temporaire pour la migration 0007 et les endpoints menace.

Opt-in : ``SOC_TEST_DB=1 python3 -m pytest tests/integration/test_threat_db.py -q``.
Nécessite un PostgreSQL/_timescaledb_ local accessible avec les réglages de
``.env`` (les identifiants ne sont jamais codés en dur ici). La base temporaire
est créée puis supprimée par le test.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import asyncpg
import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from soc_platform.config.loader import load_threat_vectors
from soc_platform.config.settings import Settings
from soc_platform.db.store import AsyncEventStore
from soc_platform.threat.vectors import aggregate_vectors

ROOT = Path(__file__).resolve().parents[2]

pytestmark = pytest.mark.skipif(
    os.getenv("SOC_TEST_DB") != "1",
    reason="Test SQL nécessite SOC_TEST_DB=1 et un PostgreSQL/timescaledb local",
)


def _settings(db_name: str | None = None) -> Settings:
    kwargs: dict = {"_env_file": ROOT / ".env", "auth_disabled": True}
    if db_name:
        kwargs["db_name"] = db_name
    return Settings(**kwargs)


def _alembic(db_name: str, target: str) -> None:
    env = os.environ.copy()
    env["DB_NAME"] = db_name
    env["AUTH_DISABLED"] = "true"
    completed = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", target],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr


async def _connect(settings: Settings, db_name: str) -> asyncpg.Connection:
    """Connexion asyncpg sans paramètre SSL (asyncpg le refuse en URL ici)."""
    return await asyncpg.connect(
        host=settings.db_host,
        port=settings.db_port,
        user=settings.db_user,
        password=settings.db_password,
        database=db_name,
    )


async def _drop_database(settings: Settings, db_name: str) -> None:
    admin = await asyncpg.connect(
        host=settings.db_host,
        port=settings.db_port,
        user=settings.db_user,
        password=settings.db_password,
        database="postgres",
    )
    try:
        await admin.execute(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)')
    finally:
        await admin.close()


def test_migration_backfill_and_vectors_sql_on_temporary_database():
    base = _settings()
    db_name = f"soc_test_{uuid.uuid4().hex[:8]}"

    async def scenario() -> None:
        admin = await asyncpg.connect(
            host=base.db_host,
            port=base.db_port,
            user=base.db_user,
            password=base.db_password,
            database="postgres",
        )
        try:
            await admin.execute(f'CREATE DATABASE "{db_name}"')
        finally:
            await admin.close()

        try:
            # 1. État avant migration : colonne TEXT historique seulement.
            _alembic(db_name, "0006_alerts_false_positive")
            conn = await _connect(base, db_name)
            try:
                await conn.execute(
                    "INSERT INTO agents (agent_id, hostname) VALUES ($1, $2)",
                    "test-agent",
                    "test-host",
                )
                await conn.execute(
                    """
                    INSERT INTO alerts (agent_id, attack_type, severity, source_ip, ts,
                                        mitre_technique, false_positive)
                    VALUES ($1, $2, 'Medium', '198.51.100.1', now(), $3, false)
                    """,
                    "test-agent",
                    "ssh_bruteforce",
                    "T1110,T1046",
                )
            finally:
                await conn.close()

            # 2. Migration 0007 : backfill sans perte de la colonne historique.
            _alembic(db_name, "head")
            conn = await _connect(base, db_name)
            try:
                row = await conn.fetchrow(
                    "SELECT mitre_technique, mitre_techniques FROM alerts LIMIT 1"
                )
            finally:
                await conn.close()
            assert row["mitre_technique"] == "T1110,T1046"
            assert json.loads(row["mitre_techniques"]) == ["T1110", "T1046"]

            # 3. Double écriture via le store + agrégation des vecteurs.
            settings = _settings(db_name)
            engine = create_async_engine(settings.database_url, pool_pre_ping=True)
            store = AsyncEventStore(engine)
            try:
                now = datetime.now(UTC)
                for attack_type, technique, fp in (
                    ("dns_tunneling", "T1071.004", False),
                    ("DNS Tunneling", "T1071.004", True),
                    ("apt_data_exfil", "T1046", False),
                ):
                    await store.insert_alert(
                        {
                            "agent_id": "test-agent",
                            "attack_type": attack_type,
                            "severity": "Critical",
                            "source_ip": "198.51.100.2",
                            "dest_ip": "10.0.0.9",
                            "ts": now - timedelta(minutes=5),
                            "mitre_technique": technique,
                            "mitre_techniques": (
                                ["T1046", "T1499", "T1557"]
                                if attack_type == "apt_data_exfil"
                                else [technique]
                            ),
                            "false_positive": fp,
                        }
                    )

                rows = await store.get_threat_vectors(hours=24)
                vectors = aggregate_vectors(rows, load_threat_vectors())
                by_id = {vector["id"]: vector for vector in vectors}

                dns = by_id["dns_tunneling"]
                assert dns["alert_count"] == 2  # les deux casses sont fusionnées
                assert dns["false_positives"] == 1
                assert dns["false_positive_rate_percent"] == 50.0

                apt = by_id["apt_data_exfil"]
                assert apt["techniques"] == ["T1046", "T1499", "T1557"]
                assert apt["tactic"] == "Multi-étapes"

                signals = await store.get_threat_signals(hours=24)
                assert signals["alert_count"] == 4
                assert signals["mitre_breadth"] is not None
            finally:
                await engine.dispose()

            # 4. Réversibilité confirmée puis retour à head.
            _alembic(db_name, "0006_alerts_false_positive")
            _alembic(db_name, "head")
        finally:
            await _drop_database(base, db_name)

    asyncio.run(scenario())


def test_block_approval_store_reads_full_row():
    """F-03 : la lecture/maj d'un blocage doit rendre un dict complet.

    ``select(BlockedIP).mappings()`` expose les colonnes (RowMapping), pas une
    cle ``BlockedIP`` : extraire ``next(iter(row.values()))`` renvoyait le
    premier entier (blocked_id) et faisait echouer l'approbation en 500.
    """
    base = _settings()
    db_name = f"soc_test_{uuid.uuid4().hex[:8]}"

    async def scenario() -> None:
        admin = await asyncpg.connect(
            host=base.db_host,
            port=base.db_port,
            user=base.db_user,
            password=base.db_password,
            database="postgres",
        )
        try:
            await admin.execute(f'CREATE DATABASE "{db_name}"')
        finally:
            await admin.close()

        try:
            _alembic(db_name, "head")
            settings = _settings(db_name)
            engine = create_async_engine(settings.database_url, pool_pre_ping=True)
            store = AsyncEventStore(engine)
            try:
                await store.upsert_agents(["test-agent"])
                await store.insert_blocked(
                    {
                        "agent_id": "test-agent",
                        "ip": "198.51.100.77",
                        "reason": "dns_exfiltration",
                        "blocked_at": datetime.now(UTC),
                        "expires_at": datetime.now(UTC) + timedelta(hours=1),
                        "status": "pending",
                    }
                )
                pending = await store.get_pending_blocks()
                blocked_id = pending[0]["blocked_id"]

                row = await store.get_blocked_by_id(blocked_id)
                assert row is not None
                assert row["blocked_id"] == blocked_id
                assert row["agent_id"] == "test-agent"
                assert row["ip"] == "198.51.100.77"
                assert row["status"] == "pending"

                updated = await store.update_block_status(blocked_id, "approved")
                assert updated is not None
                assert updated["blocked_id"] == blocked_id
                assert updated["agent_id"] == "test-agent"
                assert updated["status"] == "approved"
            finally:
                await engine.dispose()
        finally:
            await _drop_database(base, db_name)

    asyncio.run(scenario())
