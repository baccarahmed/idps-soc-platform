"""Tests de l'agent HIDS leger (equivalent Wazuh, TP2).

L'agent est en bibliotheque standard uniquement : lecture auth.log, FIM par
empreinte SHA-256, detection heuristique de webshell PHP et collecte Apache.
"""

from __future__ import annotations

from scripts.hids_agent import (
    diff_snapshots,
    fim_events,
    is_suspicious_php,
    parse_apache_line,
    parse_auth_line,
    scan_tree,
)

# --- auth.log ---------------------------------------------------------------


def test_parse_ssh_failed_password():
    event = parse_auth_line(
        "Dec  1 10:00:01 web-01 sshd[1234]: Failed password for invalid user "
        "admin from 198.51.100.66 port 56789 ssh2",
        host="web-01",
    )
    assert event is not None
    assert event["attack_type"] == "ssh_auth_failure"
    assert event["source_ip"] == "198.51.100.66"
    assert event["source_port"] == 56789
    assert event["user_name"] == "admin"
    assert event["auth_result"] == "failure"
    assert event["process_name"] == "sshd"
    assert event["mitre_technique"] == "T1110"
    assert event["host"] == "web-01"


def test_parse_ssh_accepted_publickey():
    event = parse_auth_line(
        "Dec  1 10:00:02 web-01 sshd[1235]: Accepted publickey for deploy "
        "from 192.168.10.20 port 52222 ssh2: RSA SHA256:abc",
        host="web-01",
    )
    assert event is not None
    assert event["attack_type"] == "ssh_auth_success"
    assert event["user_name"] == "deploy"
    assert event["auth_result"] == "success"
    assert event["source_ip"] == "192.168.10.20"


def test_parse_useradd_new_account():
    event = parse_auth_line(
        "Dec  1 10:05:00 web-01 useradd[2000]: new user: name=backdoor, "
        "UID=1001, GID=1001, home=/home/backdoor, shell=/bin/bash",
        host="web-01",
    )
    assert event is not None
    assert event["attack_type"] == "Creation de compte"
    assert event["user_name"] == "backdoor"
    assert event["process_name"] == "useradd"
    assert event["severity"] == "High"
    assert event["mitre_technique"] == "T1136.001"


def test_parse_sudoers_modification():
    event = parse_auth_line(
        "Dec  1 10:06:00 web-01 sudo[2001]: deploy : TTY=pts/0 ; "
        "PWD=/home/deploy ; USER=root ; COMMAND=/usr/sbin/visudo",
        host="web-01",
    )
    assert event is not None
    assert event["attack_type"] == "Modification de sudoers"
    assert event["severity"] == "Critical"
    assert event["mitre_technique"] == "T1548.003"


def test_parse_auth_benign_returns_none():
    assert (
        parse_auth_line("Dec  1 10:00:00 web-01 systemd[1]: Started cron.", host="web-01") is None
    )


# --- Apache -----------------------------------------------------------------


def test_parse_apache_error_line():
    event = parse_apache_line(
        "[Mon Dec 01 10:00:00.123456 2026] [php:error] [pid 42] "
        "[client 198.51.100.9:4321] PHP Fatal error: Uncaught Error in /var/www/html/shell.php:3"
    )
    assert event is not None
    assert event["attack_type"] == "Erreur Apache"
    assert event["source_ip"] == "198.51.100.9"
    assert event["file_path"] == "/var/www/html/shell.php"
    assert event["process_name"] == "apache2"


def test_parse_apache_garbage_returns_none():
    assert parse_apache_line("not an apache line") is None


# --- FIM --------------------------------------------------------------------


def test_scan_and_diff_detects_created_modified_deleted(tmp_path):
    root = tmp_path / "www"
    root.mkdir()
    (root / "index.php").write_text("<?php echo 'ok';", encoding="utf-8")
    (root / "old.txt").write_text("old", encoding="utf-8")

    previous = scan_tree(str(root))

    (root / "new.txt").write_text("new", encoding="utf-8")
    (root / "index.php").write_text("<?php echo 'changed';", encoding="utf-8")
    (root / "old.txt").unlink()

    current = scan_tree(str(root))
    changes = {item["file_path"]: item["change"] for item in diff_snapshots(previous, current)}

    assert changes[str(root / "new.txt")] == "created"
    assert changes[str(root / "index.php")] == "modified"
    assert changes[str(root / "old.txt")] == "deleted"


def test_is_suspicious_php_detects_webshell(tmp_path):
    shell = tmp_path / "shell.php"
    shell.write_text("<?php system($_GET['cmd']); ?>", encoding="utf-8")
    assert is_suspicious_php(str(shell)) is True


def test_is_suspicious_php_accepts_benign_file(tmp_path):
    page = tmp_path / "index.php"
    page.write_text("<?php echo 'Bienvenue'; ?>", encoding="utf-8")
    assert is_suspicious_php(str(page)) is False


def test_fim_events_flags_webshell_and_sudoers(tmp_path):
    shell = tmp_path / "shell.php"
    shell.write_text("<?php eval(base64_decode($_POST['p'])); ?>", encoding="utf-8")
    sudoers = tmp_path / "sudoers"
    sudoers.write_text("root ALL=(ALL) ALL", encoding="utf-8")

    previous = {}
    current = scan_tree(str(tmp_path))
    events = fim_events(diff_snapshots(previous, current), host="web-01")

    by_path = {event["file_path"]: event for event in events}
    assert by_path[str(shell)]["attack_type"] == "Webshell PHP"
    assert by_path[str(shell)]["mitre_technique"] == "T1505.003"
    assert by_path[str(sudoers)]["attack_type"] == "Modification de sudoers"
    assert by_path[str(sudoers)]["severity"] == "Critical"
