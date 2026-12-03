"""Diagnostic PostgreSQL : connexion depuis le réseau interne (secrets depuis .env)."""

from __future__ import annotations

import asyncio
import os

import asyncpg

from scripts.dev_secrets import load_env, secret


async def _check() -> None:
    load_env()
    config = {
        "host": os.environ.get("DB_HOST", "postgres"),
        "port": int(os.environ.get("DB_PORT", "5432")),
        "user": secret("POSTGRES_USER"),
        "password": secret("POSTGRES_PASSWORD"),
        "database": secret("POSTGRES_DB"),
    }
    try:
        connection = await asyncpg.connect(**config)
        version = await connection.fetchval("SELECT version()")
        print("✅ PostgreSQL : CONNEXION OK (reseau interne)")
        print(f"   Version : {version[:60]}...")
        await connection.close()
    except Exception as exc:  # noqa: BLE001 - script de diagnostic
        print(f"❌ PostgreSQL : ÉCHEC -> {exc}")


def main() -> None:
    asyncio.run(_check())


if __name__ == "__main__":
    main()
