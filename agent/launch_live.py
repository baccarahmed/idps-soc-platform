"""Lancement de l'agent IDPS en mode capture réelle (headless).

Capture le trafic réseau sur l'interface spécifiée, analyse chaque paquet
avec le moteur de détection (règles + ML ensemble), applique le blocage IPS
et remonte les alertes vers l'API SOC via SocReporter.

Usage:
    sudo python3 agent/launch_live.py [interface]
    # Exemple : sudo python3 agent/launch_live.py eth0

Variables d'environnement importantes :
    AGENT_ID              Identifiant de l'agent (défaut: agent-live-1)
    SOC_URL               URL de l'API SOC (défaut: http://localhost:8001)
    AGENT_API_KEY         Clé API de l'agent pour l'authentification vers le SOC
    CAPTURE_INTERFACE     Interface réseau à capturer (défaut: eth0)
    ML_RETRAIN_INTERVAL   Intervalle de ré-entraînement ML (défaut: 3600s)
"""

from __future__ import annotations

import os
import signal
import sys
import time
import logging

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("idps.launch_live")

# S'assurer que le paquet agent est importable
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from agent.main import IDPS_Core, PACKET_QUEUE, GUI_QUEUE  # noqa: E402
from agent.sniffing import PacketSniffer  # noqa: E402
from agent.soc_reporter import (  # noqa: E402
    SocReporter,
    parse_log_detection,
    parse_log_ml_score,
)


class IDPSLiveAgent:
    """Agent IDPS en mode capture réelle, sans interface graphique."""

    def __init__(self, interface: str | None = None):
        self.interface = interface or os.environ.get(
            "CAPTURE_INTERFACE", "eth0"
        )
        self.agent_id = os.environ.get("AGENT_ID", "agent-live-1")
        self.soc_url = os.environ.get("SOC_URL", "http://localhost:8001")
        self.api_key = os.environ.get("AGENT_API_KEY", "")

        self.core: IDPS_Core | None = None
        self.reporter: SocReporter | None = None
        self._stop = False

        # Initialisation du noyau IDPS (charge/entraîne les modèles ML si nécessaire)
        logger.info("Initialisation du cœur IDPS...")
        self.core = IDPS_Core()
        logger.info("Cœur IDPS initialisé. Modèle ML entraîné: %s",
                    self.core.ml_model.is_trained)
        logger.info("Modèle ensemble entraîné: %s",
                    self.core.detection_engine.ml_ensemble.is_trained)

        # Configuration du reporter SOC
        if self.api_key:
            self.reporter = SocReporter(
                base_url=self.soc_url,
                agent_id=self.agent_id,
                api_key=self.api_key,
                timeout=5.0,
                max_retries=3,
            )
            logger.info("SocReporter configuré : %s (agent=%s)",
                        self.soc_url, self.agent_id)
        else:
            logger.warning(
                "AGENT_API_KEY non définie : les alertes ne seront pas "
                "remontées vers le SOC."
            )

    def _handle_detection(self, data: dict, log_message: str, decision: str):
        """Callback appelé quand une détection significative a lieu.
        Envoie l'alerte vers le SOC si le reporter est configuré."""
        if self.reporter is None:
            return
        detection = {
            "ts": data.get("timestamp"),
            "attack_type": data.get("_attack_type", "alert"),
            "severity": data.get("_severity", "Medium"),
            "src_ip": data.get("src_ip"),
            "dst_ip": data.get("dst_ip"),
            "src_port": data.get("src_port"),
            "dst_port": data.get("dst_port"),
            "protocol": data.get("protocol"),
            "rule_id": data.get("_rule_id"),
            "message": log_message,
            "ml_score": data.get("_ml_score"),
            "decision": decision,
            "mitre_technique": data.get("_mitre_technique"),
            "http_method": data.get("http_method"),
            "http_uri": data.get("http_uri"),
            "http_user_agent": data.get("http_user_agent"),
        }
        try:
            self.reporter.report_one(detection)
        except Exception as exc:  # noqa: BLE001 — ne jamais bloquer la capture
            logger.debug("Échec envoi alerte SOC: %s", exc)

    def run(self):
        """Démarre la capture et l'analyse en boucle principale."""
        logger.info("=" * 60)
        logger.info("IDPS Live Agent — Capture de trafic réel")
        logger.info("  Interface : %s", self.interface)
        logger.info("  Agent ID  : %s", self.agent_id)
        logger.info("  SOC URL   : %s", self.soc_url)
        logger.info("=" * 60)

        # Vérification des privilèges pour la capture
        is_root = False
        if hasattr(os, "geteuid"):
            is_root = (os.geteuid() == 0)
        if not is_root:
            logger.warning(
                "PRIVILÈGES INSUFFISANTS : la capture de paquets bruts "
                "nécessite les droits root. Relancez avec sudo."
            )
            return

        # Démarrage de la surveillance (sniffer + analyse + ré-entraînement ML)
        self.core.start_monitoring(interface=self.interface)

        # Boucle principale : vide la GUI_QUEUE et remonte les alertes vers le SOC
        try:
            while not self._stop:
                try:
                    data, log_message, decision = GUI_QUEUE.get(timeout=0.5)
                    # Ajouter les métadonnées de détection pour le reporter.
                    # Les champs 2 et 3 de la ligne de log sont le type
                    # d'attaque et la sévérité (voir parse_log_detection) :
                    # lire 1 et 2 envoyait l'IP comme type d'attaque.
                    data["_attack_type"], data["_severity"] = parse_log_detection(log_message)
                    data["_rule_id"] = None
                    # Le score ML est transporté dans ``data`` par main.py ;
                    # en repli, on le relit depuis la ligne de log.
                    if data.get("_ml_score") is None:
                        data["_ml_score"] = parse_log_ml_score(log_message)
                    self._handle_detection(data, log_message, decision)
                    GUI_QUEUE.task_done()
                except Exception:  # queue.Empty ou autre
                    continue
        except KeyboardInterrupt:
            logger.info("Interruption clavier reçue.")
        finally:
            self.stop()

    def stop(self):
        self._stop = True
        if self.core:
            self.core.stop_monitoring()
        logger.info("Agent IDPS arrêté.")


def main():
    interface = sys.argv[1] if len(sys.argv) > 1 else None
    agent = IDPSLiveAgent(interface=interface)

    def handle_signal(signum, frame):
        agent.stop()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    agent.run()


if __name__ == "__main__":
    main()
