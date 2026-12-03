#!/usr/bin/env python3
"""Agent HIDS leger — equivalent pedagogique de Wazuh (TP2).

Fonctions couvertes, en bibliotheque standard uniquement :

  * lecture incrementale de ``/var/log/auth.log`` (SSH, useradd, sudoers) ;
  * FIM par empreinte SHA-256 sur des repertoires surveilles (``/etc`` et
    ``/var/www/html`` par defaut), avec detection heuristique de webshell PHP ;
  * collecte des erreurs Apache ;
  * remontee vers le SOC via ``POST /events/idps`` (meme schema normalise que
    le capteur reseau, ce qui rend la correlation hybride possible).

L'agent ne modifie jamais les fichiers surveilles : il lit, hache et compare.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger("hids_agent")

DEFAULT_WATCH_PATHS = ("/etc", "/var/www/html")
DEFAULT_STATE_FILE = "/var/lib/idps-hids/state.json"
DEFAULT_AUTH_LOG = "/var/log/auth.log"
DEFAULT_APACHE_ERROR = "/var/log/apache2/error.log"
MAX_HASH_BYTES = 2_000_000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".cache", ".venv", "proc", "sys"}

# Marqueurs forts d'un webshell PHP. Volontairement restreint : ces fonctions
# sont rares dans une page legitime et tres courantes dans un shell uploade.
PHP_WEBSHELL_MARKERS = (
    b"eval(",
    b"base64_decode(",
    b"system(",
    b"shell_exec(",
    b"passthru(",
    b"popen(",
    b"assert(",
    b"$_POST[",
    b"$_GET[",
    b"$_REQUEST[",
)

_AUTH_FAIL_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from "
    r"(?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)",
    re.IGNORECASE,
)
_AUTH_OK_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from "
    r"(?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)",
    re.IGNORECASE,
)
_USERADD_RE = re.compile(r"new user:\s*name=(?P<user>[^,\s]+)", re.IGNORECASE)
_SUDOERS_RE = re.compile(r"(?:sudoers|visudo|sudoedit)", re.IGNORECASE)
_APACHE_CLIENT_RE = re.compile(r"\[client (?P<ip>[0-9a-fA-F.:]+):(?P<port>\d+)\]")
_APACHE_FILE_RE = re.compile(r"(?P<file>/[\w./-]+\.(?:php|phtml|php5|py|jsp|asp|aspx))")
_APACHE_LEVEL_RE = re.compile(
    r"\[(?:php|core|authz_core|proxy|ssl)?:?(?:error|crit|warn|alert)\]", re.IGNORECASE
)


def _now_iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).isoformat() if ts else datetime.now(UTC).isoformat()


def _event(**fields: Any) -> dict[str, Any]:
    """Base commune a tous les evenements HIDS (champs None retires)."""
    return {key: value for key, value in fields.items() if value is not None}


def parse_auth_line(line: str, host: str = "", ts: float | None = None) -> dict[str, Any] | None:
    """Transforme une ligne auth.log en evenement HIDS normalisable."""
    if not line or not line.strip():
        return None
    message = line.strip()[:2000]
    base = {"ts": _now_iso(ts), "host": host, "message": message}

    # Modification de sudoers : signal fort, prioritaire sur une commande sudo.
    if _SUDOERS_RE.search(message):
        user_match = re.search(r"sudo\[\d+\]:\s+(\S+)\s+:", message)
        return _event(
            **base,
            attack_type="Modification de sudoers",
            severity="Critical",
            rule_id="sudoers_tampering",
            mitre_technique="T1548.003",
            file_path="/etc/sudoers",
            process_name="sudo",
            user_name=user_match.group(1) if user_match else None,
            auth_result="success",
        )

    # Creation de compte (useradd / adduser).
    useradd = _USERADD_RE.search(message)
    if useradd:
        return _event(
            **base,
            attack_type="Creation de compte",
            severity="High",
            rule_id="user_account_created",
            mitre_technique="T1136.001",
            process_name="useradd",
            user_name=useradd.group("user"),
            file_path="/etc/passwd",
        )

    failed = _AUTH_FAIL_RE.search(message)
    if failed:
        return _event(
            **base,
            attack_type="ssh_auth_failure",
            severity="Low",
            rule_id="ssh_failed_password",
            mitre_technique="T1110",
            source_ip=failed.group("ip"),
            source_port=int(failed.group("port")),
            dest_port=22,
            protocol="ssh",
            user_name=failed.group("user"),
            auth_result="failure",
            process_name="sshd",
        )

    accepted = _AUTH_OK_RE.search(message)
    if accepted:
        return _event(
            **base,
            attack_type="ssh_auth_success",
            severity="Info",
            source_ip=accepted.group("ip"),
            source_port=int(accepted.group("port")),
            dest_port=22,
            protocol="ssh",
            user_name=accepted.group("user"),
            auth_result="success",
            process_name="sshd",
        )

    return None


def parse_apache_line(line: str, ts: float | None = None) -> dict[str, Any] | None:
    """Transforme une ligne error.log Apache en evenement ``apache_error``."""
    if not line or not line.strip() or "[" not in line:
        return None
    message = line.strip()[:2000]
    client = _APACHE_CLIENT_RE.search(message)
    file_match = _APACHE_FILE_RE.search(message)
    if not _APACHE_LEVEL_RE.search(message) and not (client and file_match):
        return None
    return _event(
        ts=_now_iso(ts),
        attack_type="Erreur Apache",
        severity="Low",
        rule_id="apache_error",
        source_ip=client.group("ip") if client else None,
        source_port=int(client.group("port")) if client else None,
        file_path=file_match.group("file") if file_match else None,
        process_name="apache2",
        protocol="http",
        message=message,
    )


def _hash_file(path: str) -> str:
    digest = hashlib.sha256()
    remaining = MAX_HASH_BYTES
    with open(path, "rb") as handle:
        while remaining > 0:
            chunk = handle.read(min(65536, remaining))
            if not chunk:
                break
            digest.update(chunk)
            remaining -= len(chunk)
    return digest.hexdigest()


def scan_tree(root: str, max_bytes: int = MAX_HASH_BYTES) -> dict[str, dict[str, Any]]:
    """Construit un instantane {chemin: {sha256, size}} d'un repertoire."""
    snapshot: dict[str, dict[str, Any]] = {}
    if not os.path.isdir(root):
        return snapshot
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            try:
                stat = os.stat(path)
                if not os.path.isfile(path):
                    continue
                if stat.st_size > max_bytes:
                    snapshot[path] = {"sha256": f"too-large:{stat.st_size}", "size": stat.st_size}
                    continue
                snapshot[path] = {"sha256": _hash_file(path), "size": stat.st_size}
            except (OSError, PermissionError):
                continue
    return snapshot


def diff_snapshots(
    previous: dict[str, dict[str, Any]], current: dict[str, dict[str, Any]]
) -> list[dict[str, str]]:
    """Compare deux instantanes FIM et retourne created/modified/deleted."""
    changes: list[dict[str, str]] = []
    for path, info in current.items():
        if path not in previous:
            changes.append({"file_path": path, "change": "created"})
        elif previous[path].get("sha256") != info.get("sha256"):
            changes.append({"file_path": path, "change": "modified"})
    for path in previous:
        if path not in current:
            changes.append({"file_path": path, "change": "deleted"})
    return sorted(changes, key=lambda item: item["file_path"])


def is_suspicious_php(path: str) -> bool:
    """Heuristique webshell : marqueurs dangereux dans un fichier PHP."""
    if not path.lower().endswith((".php", ".phtml", ".php5", ".php7", ".phar")):
        return False
    try:
        with open(path, "rb") as handle:
            content = handle.read(MAX_HASH_BYTES)
    except (OSError, PermissionError):
        return False
    lowered = content.lower()
    return any(marker in lowered for marker in PHP_WEBSHELL_MARKERS)


def fim_events(
    changes: list[dict[str, str]], host: str = "", ts: float | None = None
) -> list[dict[str, Any]]:
    """Convertit des changements FIM en evenements HIDS priorises."""
    events: list[dict[str, Any]] = []
    for change in changes:
        path = change["file_path"]
        kind = change["change"]
        name = os.path.basename(path)
        common = {
            "ts": _now_iso(ts),
            "host": host,
            "file_path": path,
            "process_name": "fim",
            "message": f"{kind}: {path}",
        }
        if kind != "deleted" and is_suspicious_php(path):
            events.append(
                _event(
                    **common,
                    attack_type="Webshell PHP",
                    severity="Critical",
                    rule_id="webshell_php",
                    mitre_technique="T1505.003",
                )
            )
        elif name == "sudoers":
            events.append(
                _event(
                    **common,
                    attack_type="Modification de sudoers",
                    severity="Critical",
                    rule_id="sudoers_tampering",
                    mitre_technique="T1548.003",
                )
            )
        else:
            severity = "High" if name in {"passwd", "shadow", "group", "sshd_config"} else "Medium"
            events.append(
                _event(
                    **common,
                    attack_type="Integrite fichier",
                    severity=severity,
                    rule_id="file_integrity",
                    mitre_technique="T1565.001",
                )
            )
    return events


def _read_new_lines(path: str, offset: int) -> tuple[list[str], int]:
    """Lit les lignes ajoutees depuis ``offset`` ; retourne (lignes, nouvel offset)."""
    try:
        size = os.path.getsize(path)
        if size < offset:  # rotation de log
            offset = 0
        if size == offset:
            return [], offset
        with open(path, "rb") as handle:
            handle.seek(offset)
            data = handle.read()
        return data.decode("utf-8", errors="replace").splitlines(), offset + len(data)
    except OSError:
        return [], offset


def _tail_offset(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def load_state(path: str) -> dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as handle:
            state = json.load(handle)
        if isinstance(state, dict):
            return state
    except (OSError, ValueError):
        pass
    return {}


def save_state(path: str, state: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(state, handle, ensure_ascii=False, sort_keys=True)
    os.replace(tmp, path)


def post_events(
    events: list[dict[str, Any]],
    soc_url: str,
    api_key: str | None,
    timeout: float = 5.0,
) -> int:
    """Envoie les evenements a ``/events/idps`` ; retourne le nombre accepte."""
    if not events:
        return 0
    url = soc_url.rstrip("/") + "/events/idps"
    body = json.dumps(events, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(url, data=body, method="POST")
    request.add_header("Content-Type", "application/json")
    if api_key:
        request.add_header("X-API-Key", api_key)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8") or "{}")
            return int(payload.get("accepted", 0))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        logger.warning("Envoi SOC impossible (%s): %s", url, exc)
        return 0


def collect_once(args: argparse.Namespace, state: dict[str, Any]) -> list[dict[str, Any]]:
    """Execute un cycle complet (auth.log + Apache + FIM) et met a jour l'etat."""
    events: list[dict[str, Any]] = []

    auth_offset = int(state.get("auth_offset", 0))
    if not auth_offset and not args.from_start:
        auth_offset = _tail_offset(args.auth_log)
    lines, auth_offset = _read_new_lines(args.auth_log, auth_offset)
    for line in lines:
        event = parse_auth_line(line, host=args.host)
        if event:
            events.append(event)
    state["auth_offset"] = auth_offset

    apache_offset = int(state.get("apache_offset", 0))
    if not apache_offset and not args.from_start:
        apache_offset = _tail_offset(args.apache_error)
    lines, apache_offset = _read_new_lines(args.apache_error, apache_offset)
    for line in lines:
        event = parse_apache_line(line)
        if event:
            events.append(event)
    state["apache_offset"] = apache_offset

    previous = state.get("snapshot") or {}
    current: dict[str, dict[str, Any]] = {}
    for root in args.watch:
        current.update(scan_tree(root))
    changes = diff_snapshots(previous, current) if previous else []
    events.extend(fim_events(changes, host=args.host))
    state["snapshot"] = current

    for event in events:
        event.setdefault("agent_id", args.agent_id)
    return events


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Agent HIDS leger (auth.log, FIM, Apache) pour le SOC IDPS."
    )
    parser.add_argument("--agent-id", default=f"hids-{socket.gethostname()}")
    parser.add_argument("--host", default=socket.gethostname())
    parser.add_argument("--soc-url", default=os.environ.get("SOC_URL", "http://localhost:8001"))
    parser.add_argument("--api-key", default=os.environ.get("SOC_API_KEY", ""))
    parser.add_argument("--auth-log", default=DEFAULT_AUTH_LOG)
    parser.add_argument("--apache-error", default=DEFAULT_APACHE_ERROR)
    parser.add_argument(
        "--watch", action="append", default=None, help="repertoire surveille (repetable)"
    )
    parser.add_argument("--state-file", default=DEFAULT_STATE_FILE)
    parser.add_argument("--interval", type=int, default=30)
    parser.add_argument("--once", action="store_true", help="un seul cycle puis sortie")
    parser.add_argument(
        "--dry-run", action="store_true", help="affiche les evenements sans les envoyer"
    )
    parser.add_argument("--from-start", action="store_true", help="relire les logs depuis le debut")
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = build_parser()
    args = parser.parse_args(argv)
    args.watch = args.watch or list(DEFAULT_WATCH_PATHS)
    state = load_state(args.state_file)

    while True:
        events = collect_once(args, state)
        if args.dry_run:
            print(json.dumps(events, ensure_ascii=False, indent=2))
        else:
            accepted = post_events(events, args.soc_url, args.api_key or None)
            logger.info("%d evenement(s) HIDS collecte(s), %d accepte(s)", len(events), accepted)
            save_state(args.state_file, state)
        if args.once:
            return 0
        time.sleep(max(1, args.interval))


if __name__ == "__main__":
    sys.exit(main())
