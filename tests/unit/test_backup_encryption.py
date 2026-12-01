"""Tests du chiffrement des sauvegardes (P0-5).

- backup_db.sh exige BACKUP_ENCRYPTION_KEY et refuse de demarrer sans.
- Le dump PostgreSQL est chiffre (AES-256-CBC, sel) : le texte clair
  (``CREATE TABLE``) n'apparait pas dans le fichier .enc, et l'en-tete
  OpenSSL ``Salted__`` est present.
- restore_db.sh --dry-run verifie l'integrite de l'archive.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "backup_db.sh"
RESTORE = REPO_ROOT / "scripts" / "restore_db.sh"


def _make_fake_pg_dump(bin_dir: Path) -> None:
    """Cree un faux pg_dump qui ecrit 'CREATE TABLE secret;' sur stdout."""
    pg_dump = bin_dir / "pg_dump"
    pg_dump.write_text("#!/usr/bin/env bash\necho 'CREATE TABLE secret;'\n")
    pg_dump.chmod(pg_dump.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _make_fake_redis_cli(bin_dir: Path) -> None:
    redis_cli = bin_dir / "redis-cli"
    redis_cli.write_text("#!/usr/bin/env bash\nexit 0\n")
    redis_cli.chmod(redis_cli.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def test_backup_requires_encryption_key(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    _make_fake_pg_dump(bin_dir)
    _make_fake_redis_cli(bin_dir)
    env = os.environ.copy()
    env["PATH"] = f"{tmp_path / 'bin'}:{env['PATH']}"
    env["BACKUP_DIR"] = str(tmp_path / "backups")
    env.pop("BACKUP_ENCRYPTION_KEY", None)
    result = subprocess.run(
        [str(SCRIPT)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "BACKUP_ENCRYPTION_KEY" in result.stderr or "BACKUP_ENCRYPTION_KEY" in result.stdout


def test_backup_is_encrypted(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_fake_pg_dump(bin_dir)
    _make_fake_redis_cli(bin_dir)
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["BACKUP_DIR"] = str(backup_dir)
    env["BACKUP_ENCRYPTION_KEY"] = "k" * 32
    result = subprocess.run(
        [str(SCRIPT)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    enc_files = list(backup_dir.glob("*.enc"))
    assert len(enc_files) == 1
    enc = enc_files[0]
    data = enc.read_bytes()
    assert b"CREATE TABLE" not in data
    assert data[:8] == b"Salted__"


def test_restore_dry_run(tmp_path: Path) -> None:
    # Reutilise un backup chiffre genere par le test precedent.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_fake_pg_dump(bin_dir)
    _make_fake_redis_cli(bin_dir)
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["BACKUP_DIR"] = str(backup_dir)
    env["BACKUP_ENCRYPTION_KEY"] = "k" * 32
    subprocess.run([str(SCRIPT)], env=env, capture_output=True, text=True, check=True)
    enc = next(backup_dir.glob("*.enc"))
    env2 = os.environ.copy()
    env2["BACKUP_ENCRYPTION_KEY"] = "k" * 32
    result = subprocess.run(
        [str(RESTORE), str(enc), "--dry-run"],
        env=env2,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "OK" in result.stdout or "valide" in result.stdout