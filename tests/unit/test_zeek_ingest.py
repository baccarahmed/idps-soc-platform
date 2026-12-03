"""Tests du capteur Zeek (scripts/zeek_ingest.py).

Verifient :
  * Lecture et normalisation d'un fichier conn.log ;
  * Lecture et normalisation d'un fichier dns.log (champs DNS remplis) ;
  * Fail-fast quand SOC_API_KEY est absente ;
  * Lignes malformees ignorees sans exception ;
  * Envoi par lots vers un mock de l'API SOC (POST /events/batch).
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from scripts.zeek_ingest import (
    ZeekConfig,
    ingest_file,
    run,
    send_events_batch,
)

DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "zeek"


# ------------------------------------------------------------------ configuration


def test_zeek_config_from_env_and_args_sets_defaults(monkeypatch):
    """SOC_API_URL et ZEEK_AGENT_ID prennent les valeurs par défaut."""
    monkeypatch.setenv("SOC_API_KEY", "test-key-123")
    monkeypatch.delenv("SOC_API_URL", raising=False)
    monkeypatch.delenv("ZEEK_AGENT_ID", raising=False)
    monkeypatch.delenv("ZEEK_BATCH_SIZE", raising=False)
    monkeypatch.delenv("ZEEK_FOLLOW", raising=False)

    config = ZeekConfig.from_env_and_args(
        soc_url="",
        agent_id="",
        batch_size=0,
        follow=False,
    )
    assert config.soc_api_key == "test-key-123"
    assert config.soc_api_url == "http://localhost:8001"
    assert config.agent_id == "zeek-1"
    assert config.batch_size == 100
    assert config.follow is False


def test_zeek_config_fail_fast_without_api_key(monkeypatch):
    """Absence de SOC_API_KEY => SystemExit (code 2)."""
    monkeypatch.delenv("SOC_API_KEY", raising=False)
    monkeypatch.delenv("SOC_API_URL", raising=False)
    monkeypatch.delenv("ZEEK_AGENT_ID", raising=False)
    monkeypatch.delenv("ZEEK_BATCH_SIZE", raising=False)
    monkeypatch.delenv("ZEEK_FOLLOW", raising=False)

    with pytest.raises(SystemExit) as exc_info:
        ZeekConfig.from_env_and_args(
            soc_url="",
            agent_id="",
            batch_size=0,
            follow=False,
        )
    assert exc_info.value.code == 2


# ------------------------------------------------------------------ ingestion conn.log


def test_ingest_conn_log_normalizes_events():
    """Lecture d'un fichier conn.log produit des evenements normalises."""
    from soc_platform.normalizer.zeek_adapter import from_zeek_conn

    conn_log = DATA_DIR / "sample_conn.log"
    assert conn_log.exists(), f"Fichier manquant : {conn_log}"

    sent, dropped = ingest_file(
        ZeekConfig(
            soc_api_url="http://localhost:8001",
            soc_api_key="test-key",
            agent_id="zeek-test",
            batch_size=10,
            follow=False,
        ),
        conn_log,
        from_zeek_conn,
        "conn",
    )

    assert sent >= 0
    assert dropped >= 0
    # Au moins quelques lignes valides dans le sample
    assert sent + dropped > 0


# ------------------------------------------------------------------ ingestion dns.log


def test_ingest_dns_log_fills_dns_fields():
    """Lecture d'un fichier dns.log remplit les champs DNS."""
    from soc_platform.normalizer.zeek_adapter import from_zeek_dns

    dns_log = DATA_DIR / "sample_dns.log"
    assert dns_log.exists(), f"Fichier manquant : {dns_log}"

    text = dns_log.read_text(encoding="utf-8")
    from scripts.zeek_ingest import parse_zeek_tsv

    fields, rows = parse_zeek_tsv(text)

    dns_events = []
    for row in rows:
        event = from_zeek_dns(row, agent_id="zeek-test")
        if event is not None:
            dns_events.append(event)

    assert len(dns_events) > 0, "Aucun evenement DNS normalise"
    # Au moins un evenement doit avoir dns_query renseigne
    assert any(e.dns_query for e in dns_events), "dns_query vide sur tous les evenements"
    # Tous doivent avoir une IP source
    assert all(e.source_ip for e in dns_events), "IP source manquante"


# ------------------------------------------------------------------ lignes malformees


def test_ingest_malformed_lines_ignored(tmp_path):
    """Lignes malformees ou sans #fields ne provoquent pas d'exception."""
    bad_log = tmp_path / "bad_conn.log"
    bad_log.write_text(
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n"
        "1699910400.000000\tC8\t10.0.0.5\t44321\t192.168.1.10\t22\ttcp\n"
        "ligne_completeement_malformee_sans_tab\n"
        "\n"
        "#commentaire_sans_fields\n",
        encoding="utf-8",
    )

    from soc_platform.normalizer.zeek_adapter import from_zeek_conn

    sent, dropped = ingest_file(
        ZeekConfig(
            soc_api_url="http://localhost:8001",
            soc_api_key="test-key",
            agent_id="zeek-test",
            batch_size=10,
            follow=False,
        ),
        bad_log,
        from_zeek_conn,
        "conn",
    )
    # Aucune exception levee, au moins l'en-tete est parse
    assert sent + dropped >= 0


# ------------------------------------------------------------------ envoi vers l'API SOC (mock)


@patch("scripts.zeek_ingest.urllib.request.urlopen")
def test_send_events_batch_success(mock_urlopen):
    """POST /events/batch retourne 200 => les evenements sont marques comme envoyes."""

    class _FakeResponse:
        status = 202

    mock_response = _FakeResponse()
    mock_urlopen.return_value.__enter__.return_value = mock_response

    config = ZeekConfig(
        soc_api_url="http://localhost:8001",
        soc_api_key="test-key",
        agent_id="zeek-test",
        batch_size=10,
        follow=False,
    )

    events = [
        {"agent_id": "zeek-test", "event_type": "zeek_conn", "source_ip": "10.0.0.5"},
    ]
    sent, rejected = send_events_batch(config, events)

    assert sent == 1
    assert rejected == 0
    # Verifier que l'en-tete X-API-Key est presente
    call_args = mock_urlopen.call_args
    req = call_args[0][0]
    headers = dict(req.header_items())
    assert any(k.lower() == "x-api-key" and v == "test-key" for k, v in headers.items())


@patch("scripts.zeek_ingest.urllib.request.urlopen")
def test_send_events_batch_server_error(mock_urlopen):
    """Erreur serveur => les evenements sont marques comme rejetes."""

    class _FakeResponse:
        status = 500

    mock_urlopen.return_value = _FakeResponse()

    config = ZeekConfig(
        soc_api_url="http://localhost:8001",
        soc_api_key="test-key",
        agent_id="zeek-test",
        batch_size=10,
        follow=False,
    )

    events = [
        {"agent_id": "zeek-test", "event_type": "zeek_conn", "source_ip": "10.0.0.5"},
    ]
    sent, rejected = send_events_batch(config, events)

    assert sent == 0
    assert rejected == 1


@patch("scripts.zeek_ingest.urllib.request.urlopen")
def test_send_events_batch_connection_error(mock_urlopen):
    """Erreur de connexion => les evenements sont marques comme rejetes, pas de plantage."""
    import urllib.error

    mock_urlopen.side_effect = urllib.error.URLError("connexion refusee")

    config = ZeekConfig(
        soc_api_url="http://localhost:8001",
        soc_api_key="test-key",
        agent_id="zeek-test",
        batch_size=10,
        follow=False,
    )

    events = [
        {"agent_id": "zeek-test", "event_type": "zeek_conn", "source_ip": "10.0.0.5"},
    ]
    sent, rejected = send_events_batch(config, events)

    assert sent == 0
    assert rejected == 1


# ------------------------------------------------------------------ run() avec fichier inexistant


def test_run_with_missing_file_returns_nonzero():
    """Fichier inexistant => ingestion gere l'erreur sans planter."""
    config = ZeekConfig(
        soc_api_url="http://localhost:8001",
        soc_api_key="test-key",
        agent_id="zeek-test",
        batch_size=10,
        follow=False,
    )

    code = run(config, Path("/tmp/fichier_inexistant_zeek.log"), None)
    assert code != 0


# ------------------------------------------------------------------ CLI parser


def test_cli_main_requires_at_least_one_log(monkeypatch):
    """Sans --conn-log ni --dns-log, main refuse (SystemExit)."""
    import sys

    monkeypatch.setattr(sys, "argv", ["zeek_ingest.py"])
    monkeypatch.delenv("SOC_API_KEY", raising=False)

    from scripts.zeek_ingest import main

    with pytest.raises(SystemExit):
        main()
