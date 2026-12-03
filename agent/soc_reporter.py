"""Remontee des detections IDPS vers l'API SOC (V9, BF01/BF02).

Client HTTP minimal fonde sur la bibliotheque standard (``urllib``) : le
conteneur agent n'embarque ni ``requests`` ni ``httpx``. Une detection IDPS est
convertie au contrat d'alerte attendu par ``POST /events/idps``
(``attack_type``, ``severity``, ``src_ip``, ``ts``, ...) puis poussee par lots.

DEBUG : des logs detailles sont emis a chaque envoi pour diagnostiquer les
pertes d'evenements (notamment les alertes DNS qui ne remontaient pas au SOC).
"""

from __future__ import annotations

import http.client
import json
import logging
import time
import urllib.error
import urllib.request

logger = logging.getLogger(__name__)

# Erreurs réseau transitoires (dont WinError 10053 sous Windows / WSL2 port
# forwarding) sur lesquelles on retente l'envoi en meilleur effort.
_TRANSIENT_ERRORS = (
    urllib.error.URLError,
    OSError,  # inclut ConnectionAbortedError (10053), ConnectionResetError
    ValueError,  # corps JSON invalide / status line inattendu
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
)


def parse_log_detection(log_message: str) -> tuple[str, str]:
    """Extrait ``(attack_type, severity)`` d'une ligne de log IDPS.

    Format produit par ``IDPSLogger.log_event`` :
    ``horodatage | ip_source | type_attaque | severite | decision | ...``.
    Les anciens appels lisaient les champs 1 et 2 (IP puis type d'attaque),
    ce qui envoyait l'IP comme ``attack_type`` et le libellé d'attaque comme
    ``severite`` : le SOC ne pouvait alors créer aucune alerte.
    """
    parts = [part.strip() for part in str(log_message or "").split("|")]
    attack_type = parts[2] if len(parts) > 2 and parts[2] else "alert"
    severity = parts[3] if len(parts) > 3 and parts[3] else "Medium"
    return attack_type, severity


def parse_log_ml_score(log_message: str) -> float | None:
    """Extrait ``ml_score=0.87`` d'une ligne de log IDPS.

    ``IDPSLogger.log_event`` ajoute ce champ dès que le modèle ML a évalué le
    trafic. Sans cette extraction, le score était perdu lors de la remontée
    vers le SOC et la colonne ``Score ML`` restait vide.
    """
    for part in str(log_message or "").split("|"):
        token = part.strip()
        if token.startswith("ml_score="):
            try:
                value = float(token.split("=", 1)[1].strip())
            except (TypeError, ValueError):
                return None
            return max(0.0, min(1.0, value))
    return None


def alert_payload(detection: dict, agent_id: str) -> dict:
    """Convertit une detection IDPS en alerte au format ``/events/idps``."""
    return {
        "agent_id": agent_id,
        "ts": detection.get("ts") or detection.get("timestamp"),
        "attack_type": detection.get("attack_type") or detection.get("type") or "alert",
        "severity": detection.get("severity", "Medium"),
        "src_ip": detection.get("src_ip") or detection.get("source_ip"),
        "dst_ip": detection.get("dst_ip") or detection.get("dest_ip"),
        "src_port": detection.get("src_port"),
        "dst_port": detection.get("dst_port"),
        "protocol": detection.get("protocol"),
        "rule_id": detection.get("rule_id"),
        "message": detection.get("message") or detection.get("raw_message"),
        "mitre_technique": detection.get("mitre_technique") or detection.get("_mitre_technique"),
        "ml_score": detection.get("ml_score"),
        # Option B : champs HTTP (NIDS) et hote (HIDS) transmis au SOC.
        "http_method": detection.get("http_method"),
        "http_uri": detection.get("http_uri"),
        "http_user_agent": detection.get("http_user_agent"),
        "file_path": detection.get("file_path"),
        "auth_result": detection.get("auth_result"),
        "process_name": detection.get("process_name"),
    }


class SocReporter:
    """Pousse des detections vers le collecteur SOC (best-effort, non bloquant)."""

    def __init__(
        self,
        base_url: str,
        agent_id: str,
        api_key: str,
        timeout: float = 5.0,
        max_retries: int = 3,
    ) -> None:
        self._url = base_url.rstrip("/") + "/events/idps"
        self._agent_id = agent_id
        self._api_key = api_key
        self._timeout = timeout
        self._max_retries = max_retries
        logger.info(
            "SocReporter initialise : url=%s agent_id=%s timeout=%.1fs max_retries=%d",
            self._url,
            self._agent_id,
            self._timeout,
            self._max_retries,
        )

    def report(self, detections: list[dict]) -> int:
        """Envoie un lot ; retourne le nombre accepte (0 si indisponible).

        Les erreurs transitoires (connexion abandonnee par l'hote sous
        Windows, etc.) sont retryes avec un backoff exponentiel : le rapport
        reste "meilleur effort" et ne bloque jamais la detection locale.
        """
        if not detections:
            print("[SocReporter] liste vide, rien a envoyer", flush=True)
            return 0

        # Log detaille de chaque detection a envoyer
        for i, d in enumerate(detections):
            print(
                f"[SocReporter] detection[{i}] attack_type={d.get('attack_type') or d.get('type') or 'N/A'} "
                f"severity={d.get('severity') or 'N/A'} src_ip={d.get('src_ip') or d.get('source_ip') or 'N/A'} "
                f"decision={d.get('decision') or 'N/A'} ts={d.get('ts') or d.get('timestamp') or 'N/A'}",
                flush=True,
            )

        body = [alert_payload(d, self._agent_id) for d in detections]
        print(
            f"[SocReporter] envoi HTTP POST {self._url} count={len(body)} "
            f"payload={json.dumps(body, ensure_ascii=False)[:300]}",
            flush=True,
        )
        last_exc: Exception | None = None
        for attempt in range(1, self._max_retries + 1):
            request = urllib.request.Request(
                self._url,
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-API-Key": self._api_key},
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=self._timeout) as response:
                    resp_body = response.read() or b"{}"
                    try:
                        payload = json.loads(resp_body)
                    except (json.JSONDecodeError, ValueError):
                        payload = {}
                    accepted = int(payload.get("accepted", len(body)))
                    print(
                        f"[SocReporter] SUCCES HTTP {response.status} accepted={accepted} "
                        f"rejected={payload.get('rejected', 0)} count={len(body)}",
                        flush=True,
                    )
                    return accepted
            except urllib.error.HTTPError as exc:
                try:
                    err_body = exc.read().decode("utf-8", errors="replace")[:500]
                except Exception:
                    err_body = "<non lisible>"
                print(
                    f"[SocReporter] ERREUR HTTP {exc.code} (tentative {attempt}/{self._max_retries}) "
                    f"{exc.reason} | body={err_body}",
                    flush=True,
                )
                last_exc = exc
                if exc.code and 400 <= exc.code < 500 and exc.code != 429:
                    return 0
                if attempt < self._max_retries:
                    backoff = min(0.5 * 2 ** (attempt - 1), 4.0)
                    time.sleep(backoff)
            except _TRANSIENT_ERRORS as exc:
                last_exc = exc
                backoff = min(0.5 * 2 ** (attempt - 1), 4.0)
                print(
                    (
                        f"[SocReporter] ERREUR transitoire (tentative {attempt}/{self._max_retries}) : {exc} "
                        f"retry dans {backoff:.1f}s"
                        if attempt < self._max_retries
                        else f" : {exc}"
                    ),
                    flush=True,
                )
                if attempt < self._max_retries:
                    time.sleep(backoff)
            except Exception as exc:  # noqa: BLE001 - meilleur effort, ne jamais bloquer
                print(
                    f"[SocReporter] ERREUR non-retentable : {exc} ({type(exc).__name__})",
                    flush=True,
                )
                return 0
        print(
            f"[SocReporter] ECHEC apres {self._max_retries} tentatives : {last_exc}",
            flush=True,
        )
        return 0

    def report_one(self, detection: dict) -> int:
        """Envoie une detection isolee."""
        print(
            f"[SocReporter.report_one] attack_type={detection.get('attack_type') or detection.get('type') or 'N/A'} "
            f"severity={detection.get('severity') or 'N/A'} src_ip={detection.get('src_ip') or detection.get('source_ip') or 'N/A'}",
            flush=True,
        )
        return self.report([detection])
