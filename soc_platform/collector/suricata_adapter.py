"""Adaptateur Suricata EVE JSON -> evenements SOC (P0-6 / TP 1.1-1.2).

Lit le fichier ``eve.json`` produit par Suricata (mode IDS, capture passive),
normalise chaque alerte en evenement SOC (``event_type=suricata_alert``) et
l'envoie au pipeline existant via ``POST /events/batch``. Aucune nouvelle
dependance Python : uniquement la bibliotheque standard.

Deduplication par cle ``flow_id:signature_id`` pour eviter les doublons
lors des rejeux.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

SEVERITY_MAP: dict[int, str] = {1: "critical", 2: "high", 3: "medium", 4: "low"}


def map_eve_alert(event: dict) -> dict | None:
    """Normalise une ligne EVE Suricata en evenement SOC (dict) ou None.

    Seules les alertes (``event_type == "alert"``) sont conservees ; les
    autres types (flow, http, dns, tls) sont ignores.
    """
    if not isinstance(event, dict):
        return None
    if str(event.get("event_type", "")).lower() != "alert":
        return None

    alert = event.get("alert") or {}
    if not isinstance(alert, dict):
        alert = {}

    severity_raw = alert.get("severity", 3)
    try:
        severity_int = int(severity_raw)
    except (TypeError, ValueError):
        severity_int = 3
    severity = SEVERITY_MAP.get(severity_int, "medium")

    signature_id = alert.get("signature_id")
    flow_id = event.get("flow_id")
    try:
        flow_int = int(flow_id) if flow_id is not None else None
    except (TypeError, ValueError):
        flow_int = None

    http = event.get("http") or {}
    if not isinstance(http, dict):
        http = {}

    timestamp = event.get("timestamp")
    if not timestamp:
        from datetime import UTC, datetime

        timestamp = datetime.now(UTC).isoformat()

    src_ip = event.get("src_ip") or event.get("source_ip")
    dest_ip = event.get("dest_ip") or event.get("dest_ip")

    out: dict[str, Any] = {
        "agent_id": "suricata-1",
        "timestamp": timestamp,
        "event_type": "suricata_alert",
        "source_ip": src_ip,
        "dest_ip": dest_ip,
        "source_port": event.get("src_port") or event.get("source_port"),
        "dest_port": event.get("dest_port") or event.get("dest_port"),
        "protocol": (str(event.get("proto")).lower() if event.get("proto") else None),
        "rule_id": str(signature_id) if signature_id is not None else None,
        "severity": severity,
        "raw_message": alert.get("signature") or alert.get("info"),
        "http_uri": http.get("url") or http.get("uri"),
        "http_user_agent": http.get("http_user_agent") or http.get("user_agent"),
        "host": http.get("hostname") or http.get("host"),
        "flow_id": flow_int,
    }
    # Nettoyage des None pour allegement (le schema ignore les extras).
    return {k: v for k, v in out.items() if v is not None or k in ("agent_id", "timestamp", "event_type", "severity")}


class InMemoryDeduplicator:
    """Deduplication en memoire par cle (flow_id:signature_id) avec TTL."""

    def __init__(self, ttl_seconds: int = 600) -> None:
        self.ttl_seconds = ttl_seconds
        self._seen: dict[str, float] = {}

    def seen(self, key: str) -> bool:
        """Renvoie True si la cle a deja ete vue (dans le TTL)."""
        now = time.time()
        # Nettoyage des entrees expirees.
        expired = [k for k, ts in self._seen.items() if now - ts > self.ttl_seconds]
        for k in expired:
            del self._seen[k]
        if key in self._seen:
            return True
        self._seen[key] = now
        return False


class EveTailer:
    """Lecture incrementale d'un fichier eve.json (lignes JSON)."""

    def __init__(self, path: str, checkpoint: str, batch_size: int = 500) -> None:
        self.path = path
        self.checkpoint = checkpoint
        self.batch_size = batch_size
        self._dedup = InMemoryDeduplicator()

    def _load_checkpoint(self) -> tuple[int | None, int]:
        try:
            with open(self.checkpoint, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data.get("inode"), int(data.get("offset", 0))
        except (OSError, ValueError, TypeError):
            return None, 0

    def _save_checkpoint(self, inode: int, offset: int) -> None:
        try:
            os.makedirs(os.path.dirname(self.checkpoint) or ".", exist_ok=True)
            with open(self.checkpoint, "w", encoding="utf-8") as f:
                json.dump({"inode": inode, "offset": offset}, f)
        except OSError:
            logger.warning("impossible d'ecrire le checkpoint %s", self.checkpoint)

    def read_new(self) -> list[dict]:
        """Retourne les nouvelles lignes parsees depuis le dernier checkpoint."""
        results: list[dict] = []
        try:
            st = os.stat(self.path)
        except OSError:
            return results
        inode = st.st_ino
        prev_inode, offset = self._load_checkpoint()
        if prev_inode is not None and prev_inode != inode:
            # Rotation du fichier : on recommence du debut.
            offset = 0
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                f.seek(offset)
                data = f.read()
        except OSError:
            return results
        # Traiter ligne par ligne, en ignorant la derniere ligne incomplete.
        lines = data.split("\n")
        # Si le fichier ne se termine pas par \n, la derniere entree est partielle.
        if data and not data.endswith("\n"):
            lines = lines[:-1]
            consumed = data.rfind("\n") + 1
        else:
            consumed = len(data)
        new_offset = offset + consumed
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            # Deduplication par flow_id:signature_id.
            alert = obj.get("alert") or {}
            fid = obj.get("flow_id")
            sid = alert.get("signature_id") if isinstance(alert, dict) else None
            if fid is not None and sid is not None:
                key = f"{fid}:{sid}"
                if self._dedup.seen(key):
                    continue
            results.append(obj)
        self._save_checkpoint(inode, new_offset)
        return results


class SuricataForwarder:
    """Envoie des evenements Suricata normalises au SOC via POST /events/batch."""

    def __init__(self, url: str, api_key: str, timeout: float = 5.0) -> None:
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self._dedup = InMemoryDeduplicator()

    def send(self, events: list[dict]) -> int:
        """Envoie les evenements par lots de 500 ; renvoie le nombre accepte."""
        if not events:
            return 0
        # Filtrage dedup.
        to_send: list[dict] = []
        for ev in events:
            fid = ev.get("flow_id")
            sid = ev.get("rule_id") or ev.get("signature_id")
            if fid is not None and sid is not None:
                key = f"{fid}:{sid}"
                if self._dedup.seen(key):
                    continue
            to_send.append(ev)
        if not to_send:
            return 0
        total_accepted = 0
        batch_size = 500
        for i in range(0, len(to_send), batch_size):
            chunk = to_send[i : i + batch_size]
            accepted = self._post_with_retry(chunk)
            total_accepted += accepted
        return total_accepted

    def _post_with_retry(self, chunk: list[dict]) -> int:
        url = f"{self.url}/events/batch"
        data = json.dumps(chunk).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-API-Key": self.api_key,
        }
        for attempt in range(3):
            try:
                req = urllib.request.Request(url, data=data, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    if resp.status == 202:
                        body = json.loads(resp.read().decode("utf-8"))
                        return int(body.get("accepted", len(chunk)))
                    return 0
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
                logger.warning("envoi Suricata echoue (tentative %d): %s", attempt + 1, exc)
                time.sleep(2 ** attempt)
        return 0


def _run_once(eve_path: str) -> int:
    tailer = EveTailer(path=eve_path, checkpoint=eve_path + ".checkpoint", batch_size=500)
    raw_events = tailer.read_new()
    normalized = []
    for raw in raw_events:
        mapped = map_eve_alert(raw)
        if mapped is not None:
            normalized.append(mapped)
    url = os.environ.get("SOC_API_URL", "http://127.0.0.1:8001")
    api_key = os.environ.get("SOC_API_KEY", "")
    forwarder = SuricataForwarder(url=url, api_key=api_key)
    accepted = forwarder.send(normalized)
    logger.info("Suricata : %d evenements envoyes, %d acceptes", len(normalized), accepted)
    return accepted


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description="Adaptateur Suricata EVE -> SOC")
    parser.add_argument("--eve", required=True, help="Chemin du fichier eve.json")
    parser.add_argument("--once", action="store_true", help="Traiter une fois puis quitter")
    args = parser.parse_args()
    if args.once:
        _run_once(args.eve)
    else:
        # Mode continu : polling.
        while True:
            _run_once(args.eve)
            time.sleep(5)


if __name__ == "__main__":
    main()