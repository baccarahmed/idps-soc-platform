"""Tests du contrat d'evenement etendu HIDS / HTTP (Option B, TP1/TP2).

Ces champs permettent de transporter les detections hote (FIM, auth.log,
webshell, comptes) et les detections HTTP (Nikto, sqlmap, SQLi) dans le meme
schema normalise que les alertes reseau, condition de la correlation hybride.
"""

from datetime import UTC, datetime

from soc_platform.db.models import Event
from soc_platform.normalizer.idps_adapter import (
    extract_host_fields,
    extract_http_fields,
    normalize_event_type,
)
from soc_platform.normalizer.normalizer import from_idps_alert
from soc_platform.normalizer.schema import NormalizedEvent

HIDS_FIELDS = (
    "file_path",
    "http_method",
    "http_uri",
    "http_user_agent",
    "auth_result",
    "process_name",
)


def test_normalized_event_accepts_hids_and_http_fields():
    event = NormalizedEvent(
        agent_id="hids-1",
        timestamp=datetime(2032, 1, 1, tzinfo=UTC),
        event_type="webshell_php",
        file_path="/var/www/html/shell.php",
        http_method="POST",
        http_uri="/upload.php",
        http_user_agent="sqlmap/1.8",
        auth_result="failure",
        process_name="sshd",
    )
    assert event.file_path == "/var/www/html/shell.php"
    assert event.http_method == "POST"
    assert event.http_uri == "/upload.php"
    assert event.http_user_agent == "sqlmap/1.8"
    assert event.auth_result == "failure"
    assert event.process_name == "sshd"


def test_event_model_exposes_hids_and_http_columns():
    columns = set(Event.__table__.columns.keys())
    for field in HIDS_FIELDS:
        assert field in columns, f"colonne events manquante: {field}"


def test_extract_http_fields_keeps_only_present_values():
    fields = extract_http_fields(
        {"http_method": "GET", "http_uri": "/x", "http_user_agent": None}
    )
    assert fields == {"http_method": "GET", "http_uri": "/x"}


def test_extract_host_fields_keeps_only_present_values():
    fields = extract_host_fields(
        {"file_path": "/etc/passwd", "process_name": "useradd", "auth_result": None}
    )
    assert fields == {"file_path": "/etc/passwd", "process_name": "useradd"}


def test_from_idps_alert_carries_http_fields():
    alert = {
        "agent_id": "edge-01",
        "attack_type": "Requete SQL suspecte",
        "severity": "Critical",
        "src_ip": "198.51.100.9",
        "dst_ip": "10.0.0.10",
        "dst_port": 80,
        "protocol": "tcp",
        "ts": "2032-01-01T00:05:00Z",
        "http_method": "GET",
        "http_uri": "/item?id=1%20UNION%20SELECT%20password",
        "http_user_agent": "sqlmap/1.8",
    }
    event = from_idps_alert(alert)
    assert event is not None
    assert event.event_type == "sql_injection"
    assert event.http_method == "GET"
    assert event.http_uri.startswith("/item?id=1")
    assert event.http_user_agent == "sqlmap/1.8"


def test_from_idps_alert_carries_host_fields():
    alert = {
        "agent_id": "hids-1",
        "attack_type": "Creation de compte",
        "severity": "High",
        "ts": "2032-01-01T00:06:00Z",
        "file_path": "/etc/passwd",
        "auth_result": "success",
        "process_name": "useradd",
        "user_name": "backdoor",
    }
    event = from_idps_alert(alert)
    assert event is not None
    assert event.event_type == "user_account_created"
    assert event.file_path == "/etc/passwd"
    assert event.auth_result == "success"
    assert event.process_name == "useradd"
    assert event.user_name == "backdoor"


def test_normalize_event_type_hids_and_http_labels():
    assert normalize_event_type("Outil d'attaque HTTP (Nikto)") == "http_attack_tool"
    assert normalize_event_type("Injection SQL detectee") == "sql_injection"
    assert normalize_event_type("Depot de webshell PHP") == "webshell_php"
    assert normalize_event_type("Creation de compte systeme") == "user_account_created"
    assert normalize_event_type("Modification de sudoers") == "sudoers_tampering"
    assert normalize_event_type("Integrite fichier modifiee") == "file_integrity"
    assert normalize_event_type("Erreur Apache") == "apache_error"


def test_normalize_event_type_hids_codes_are_idempotent():
    for code in (
        "http_attack_tool",
        "sql_injection",
        "webshell_php",
        "user_account_created",
        "sudoers_tampering",
        "file_integrity",
        "apache_error",
    ):
        assert normalize_event_type(code) == code
