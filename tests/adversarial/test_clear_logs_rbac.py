"""Tests adverses M3 : contrôle d'accès RBAC sur clear_logs() + hash chain.

Vérifie que :
1. clear_logs() avec role="admin" ou role="analyst_senior" réussit.
2. clear_logs() avec role="analyst" ou None lève PermissionError.
3. La hash chain (SHA-256) est calculée à chaque log_event et stockée dans ids.log.chain.
4. Après clear_logs() autorisé, la hash chain est réinitialisée.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from agent.logger import Logger


@pytest.fixture()
def logger_tmp(tmp_path):
    """Crée une instance Logger avec LOG_FILE et CHAIN_FILE dans tmp_path."""
    log_file = tmp_path / "ids.log"
    chain_file = tmp_path / "ids.log.chain"
    logger = Logger()
    logger.LOG_FILE = str(log_file)
    logger.CHAIN_FILE = str(chain_file)
    logger._chain_hash = logger._read_chain_hash()
    return logger, tmp_path


def _read_chain(tmp_path: Path) -> str:
    return Path(tmp_path, "ids.log.chain").read_text(encoding="utf-8").strip()


def test_clear_logs_admin_allowed(logger_tmp) -> None:
    """M3 : clear_logs(role='admin') réussit."""
    logger, tmp_path = logger_tmp
    logger.log_event("10.0.0.1", "SYN Flood", "alert")
    result = logger.clear_logs(role="admin")
    assert result is True


def test_clear_logs_analyst_senior_allowed(logger_tmp) -> None:
    """M3 : clear_logs(role='analyst_senior') réussit."""
    logger, tmp_path = logger_tmp
    logger.log_event("10.0.0.1", "SYN Flood", "alert")
    result = logger.clear_logs(role="analyst_senior")
    assert result is True


def test_clear_logs_analyst_forbidden(logger_tmp) -> None:
    """M3 : clear_logs(role='analyst') lève PermissionError."""
    logger, tmp_path = logger_tmp
    logger.log_event("10.0.0.1", "SYN Flood", "alert")
    with pytest.raises(PermissionError, match="reserve aux roles admin et analyst_senior"):
        logger.clear_logs(role="analyst")


def test_clear_logs_none_forbidden(logger_tmp) -> None:
    """M3 : clear_logs() sans role lève PermissionError."""
    logger, tmp_path = logger_tmp
    logger.log_event("10.0.0.1", "SYN Flood", "alert")
    with pytest.raises(PermissionError):
        logger.clear_logs(role=None)


def test_hash_chain_computed_on_log_event(logger_tmp) -> None:
    """M3 : chaque log_event ajoute un maillon à la hash chain."""
    logger, tmp_path = logger_tmp
    logger.log_event("10.0.0.1", "SYN Flood", "alert")
    logger.log_event("10.0.0.2", "Port Scan", "alert")

    chain_content = _read_chain(tmp_path)
    assert chain_content != ""
    assert len(chain_content) == 64  # SHA-256 hex digest


def test_hash_chain_detects_tampering(logger_tmp) -> None:
    """M3 : modifier le fichier de log doit être détectable via la hash chain."""
    logger, tmp_path = logger_tmp
    logger.log_event("10.0.0.1", "SYN Flood", "alert")
    original_hash = _read_chain(tmp_path)

    # Altérer le fichier de log directement.
    log_file = Path(tmp_path, "ids.log")
    with open(log_file, "a") as f:
        f.write("10.0.0.9 | FAKE | alert | High | block\n")

    # Recalculer la hash chain depuis le début pour vérifier la divergence.
    prev = ""
    with open(log_file) as f:
        for line in f:
            line = line.rstrip("\n")
            if "| chain=" in line:
                msg = line.rsplit("| chain=", 1)[0]
                prev = hashlib.sha256((prev + "|" + msg).encode("utf-8")).hexdigest()

    # Le hash stocké ne doit pas correspondre au hash recalculé après altération.
    assert original_hash != prev


def test_clear_logs_resets_hash_chain(logger_tmp) -> None:
    """M3 : après clear_logs() autorisé, la hash chain est réinitialisée."""
    logger, tmp_path = logger_tmp
    logger.log_event("10.0.0.1", "SYN Flood", "alert")
    logger.clear_logs(role="admin")

    chain_content = _read_chain(tmp_path)
    assert chain_content == ""
