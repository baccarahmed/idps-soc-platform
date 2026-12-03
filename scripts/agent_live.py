"""Agent IDPS en mode live (capture réseau directe).

Ce script est destine a ete lance sur l'hote physique (pas dans un conteneur
Docker sur Windows) pour capturer le trafic reseau reel avec Scapy et remonter
les detections vers l'API SOC.

Usage :

    python scripts/agent_live.py \
        --agent-id agent-live-1 \
        --interface Ethernet \
        --soc-url http://localhost:8001 \
        --soc-key <SOC_API_KEY>

Variables d'environnement :

    AGENT_ID        Identifiant de l'agent (defaut: agent-live-1)
    SOC_API_URL     URL de l'API SOC (defaut: http://localhost:8001)
    SOC_API_KEY     Cle d'authentification X-API-Key (requise)
    AGENT_INTERFACE Interface reseau a ecouter (defaut: interface par defaut de Scapy)
    AGENT_REPORT    Activer la remontee vers le SOC (true/false, defaut: true)

Contraintes de securite :

    * Droits administrateur requis (Windows : terminal Administrateur, Linux : sudo)
    * Npcap requis sur Windows pour le mode promiscuous
    * Aucun secret en dur : SOC_API_KEY provient de l'environnement ou de l'argument
    * Pas de shell=True : utilisation de listes d'arguments uniquement
"""

from __future__ import annotations

from dotenv import load_dotenv

load_dotenv()  # Charge les variables d'environnement depuis .env

import argparse
import logging
import os
import queue
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Rendre le paquet `agent` importable depuis n'importe quel repertoire d'appel.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from agent.detection import DetectionEngine  # noqa: E402
from agent.logger import Logger  # noqa: E402
from agent.ml_model import MLModel  # noqa: E402
from agent.prevention import PreventionSystem  # noqa: E402
from agent.sniffing import PacketSniffer  # noqa: E402
from agent.soc_reporter import SocReporter  # noqa: E402

# --------------------------------------------------------------------------- Logging JSON structure

_logger = logging.getLogger("agent-live")
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
_logger.addHandler(_handler)
_logger.setLevel(logging.INFO)


def log(level: int, msg: str, **extra: Any) -> None:
    """Emet un log structure."""
    if extra:
        msg = f"{msg} | extra={extra}"
    _logger.log(level, msg)


# --------------------------------------------------------------------------- Configuration


@dataclass
class AgentLiveConfig:
    """Configuration de l'agent live, issue exclusivement de l'environnement
    et des arguments de ligne de commande (jamais de secret en dur)."""

    agent_id: str
    soc_api_url: str
    soc_api_key: str
    interface: str | None
    enable_report: bool

    @classmethod
    def from_env_and_args(
        cls,
        agent_id: str,
        soc_url: str,
        soc_key: str,
        interface: str | None,
        report: bool,
    ) -> AgentLiveConfig:
        api_key = soc_key or os.environ.get("SOC_API_KEY", "")
        if not api_key:
            log(
                logging.CRITICAL,
                "SOC_API_KEY manquante : refus de demarrer (fail-fast).",
                agent_id=agent_id or os.environ.get("AGENT_ID", "agent-live-1"),
            )
            raise SystemExit(2)

        return cls(
            agent_id=agent_id or os.environ.get("AGENT_ID", "agent-live-1"),
            soc_api_url=soc_url or os.environ.get("SOC_API_URL", "http://localhost:8001"),
            soc_api_key=api_key,
            interface=interface or os.environ.get("AGENT_INTERFACE", None),
            enable_report=report or os.environ.get("AGENT_REPORT", "true").lower() == "true",
        )


# --------------------------------------------------------------------------- Agent live


class AgentLive:
    """Orchestre la capture live, la detection et la remonte SOC."""

    def __init__(self, config: AgentLiveConfig) -> None:
        self.config = config
        self.packet_queue: queue.Queue[tuple[Any, dict[str, Any]]] = queue.Queue()
        self.stop_event = threading.Event()
        self.detections_reported = 0
        self.detections_dropped = 0
        self.packets_processed = 0

        # SECURITE (P0-4) : verification des privilèges root (Linux) / Npcap (Windows)
        # avant toute tentative de capture sur interface reseau reelle.
        self._verify_capture_privileges()

        # Systemes de support
        self.logger_system = Logger()
        self.prevention_system = PreventionSystem()

        # Moteur ML (entraine si necessaire)
        self.ml_model = MLModel(model_type="RandomForest")
        if not self.ml_model.is_trained:
            ml_dataset_path = os.environ.get("ML_DATASET_PATH", "")
            if ml_dataset_path:
                if not os.path.exists(ml_dataset_path):
                    log(
                        logging.ERROR,
                        "ML_DATASET_PATH introuvable : %s",
                        ml_dataset_path,
                        agent_id=config.agent_id,
                    )
                    raise FileNotFoundError(f"Dataset ML introuvable : {ml_dataset_path}")
                log(
                    logging.INFO,
                    "Entrainement du modele ML sur dataset reel.",
                    agent_id=config.agent_id,
                    csv_path=ml_dataset_path,
                )
                self.ml_model.train_from_csv(csv_path=ml_dataset_path)
            else:
                log(
                    logging.INFO,
                    "Entrainement du modele ML sur dataset simule (mode degrade).",
                    agent_id=config.agent_id,
                )
                self.ml_model.train_model(n_samples=2000)

        # Moteur de detection
        self.detection_engine = DetectionEngine(
            ml_model_system=self.ml_model,
            prevention_system=self.prevention_system,
            logger_system=self.logger_system,
        )

        # Reporter SOC (best-effort)
        self.soc_reporter: SocReporter | None = None
        if config.enable_report and config.soc_api_key:
            self.soc_reporter = SocReporter(
                base_url=config.soc_api_url,
                agent_id=config.agent_id,
                api_key=config.soc_api_key,
            )

        self.sniffer: PacketSniffer | None = None
        self.analysis_thread: threading.Thread | None = None

        # Mise en lot des remontées SOC : une seule requête HTTP par lot
        # évite l'épuisement des connexions (Windows/WSL2 port forwarding)
        # sous un fort trafic de détections.
        self._detection_buffer: list[dict[str, Any]] = []
        self._buffer_lock = threading.Lock()
        self._last_flush = time.time()
        self.DETECTION_BATCH_SIZE = 20
        self.DETECTION_FLUSH_INTERVAL = 2.0  # secondes

    # ------------------------------------------------------------------ Verification des privileges de capture

    def _verify_capture_privileges(self) -> None:
        """Verifie que le processus dispose des privileges necessaires pour
        la capture live sur interface reseau reelle.

        * Linux : droits root (euid == 0) requis pour l'ouverture de socket
          raw / mode promiscuous.
        * Windows : Npcap doit etre installe en mode WinPcap-compatible.
        """
        import ctypes
        import platform

        system = platform.system().lower()

        if system == "linux":
            try:
                if ctypes.CDLL("libc.so.6").geteuid() != 0:
                    log(
                        logging.CRITICAL,
                        "Droits root requis pour la capture live sur Linux. " "Lancer avec sudo.",
                        agent_id=self.config.agent_id,
                    )
                    raise PermissionError("Capture live sur Linux requiert les droits root (sudo).")
            except OSError:
                # libc introuvable : on ne peut pas verifier, on avertit seulement
                log(
                    logging.WARNING,
                    "Impossible de verifier les droits root (libc introuvable).",
                    agent_id=self.config.agent_id,
                )
        elif system == "windows":
            # Verifier que Npcap est present (verification simple : presence
            # du repertoire Npcap ou de la cle de registre).
            import ctypes.wintypes

            npcap_paths = [
                r"C:\Program Files\Npcap",
                r"C:\Program Files (x86)\Npcap",
            ]
            if not any(os.path.isdir(p) for p in npcap_paths):
                log(
                    logging.WARNING,
                    "Npcap non detecte dans les repertoires standards. "
                    "La capture live peut echouer sans Npcap en mode "
                    "WinPcap-compatible.",
                    agent_id=self.config.agent_id,
                )
        # Autres plateformes (macOS, etc.) : pas de verification specifique.

    # ------------------------------------------------------------------ Analyse

    def _process_packet(self, packet: Any, data: dict[str, Any]) -> None:
        """Callback appele pour chaque paquet capture."""
        if self.stop_event.is_set():
            return

        self.packets_processed += 1

        # Verification de la blacklist avant analyse完整
        ip_src = data.get("src_ip")
        if ip_src and self.prevention_system.is_blocked(ip_src):
            return

        # Analyse par le moteur de detection
        try:
            attack_type, decision, severity = self.detection_engine.analyze_packet(packet, data)
        except Exception as exc:  # noqa: BLE001 - log explicite requis
            log(
                logging.ERROR,
                "Erreur lors de l'analyse du paquet",
                agent_id=self.config.agent_id,
                error=str(exc),
            )
            return

        if decision != "monitor" or "Normal" not in str(attack_type):
            self._handle_detection(ip_src, attack_type, decision, severity, data)

    def _handle_detection(
        self,
        ip_src: str | None,
        attack_type: str,
        decision: str,
        severity: str,
        data: dict[str, Any],
    ) -> None:
        """Gere une detection : log, blocage si necessaire, remonte SOC."""
        try:
            # Blocage automatique pour les menaces elevées
            if decision == "block" and ip_src and ip_src != "N/A":
                self.prevention_system.block_ip(ip_src)

            # Log de l'evenement
            log_message = self.logger_system.log_event(
                ip_src or "N/A", str(attack_type), decision, severity
            )

            # Remonte vers le SOC
            detection_payload = {
                "agent_id": self.config.agent_id,
                "ts": data.get("timestamp", time.time()),
                "attack_type": str(attack_type),
                "severity": severity,
                "src_ip": data.get("src_ip"),
                "dst_ip": data.get("dst_ip"),
                "src_port": data.get("src_port"),
                "dst_port": data.get("dst_port"),
                "protocol": data.get("protocol"),
                "rule_id": data.get("rule_id"),
                "message": log_message,
                "ml_score": data.get("ml_score"),
            }

            if self.soc_reporter is not None:
                # Mise en lot des détections : une seule requête HTTP par lot.
                with self._buffer_lock:
                    self._detection_buffer.append(detection_payload)
                if len(self._detection_buffer) >= self.DETECTION_BATCH_SIZE:
                    self._flush_buffer()
            else:
                self.detections_dropped += 1

        except Exception as exc:  # noqa: BLE001 - log explicite requis
            log(
                logging.ERROR,
                "Erreur lors du traitement de la detection",
                agent_id=self.config.agent_id,
                error=str(exc),
            )

    def _flush_buffer(self) -> None:
        """Envoie le tampon de détections en une seule requête HTTP."""
        with self._buffer_lock:
            buffer = self._detection_buffer
            self._detection_buffer = []
        if not buffer:
            return
        if self.soc_reporter is None:
            self.detections_dropped += len(buffer)
            return
        try:
            accepted = self.soc_reporter.report(buffer)
            if accepted > 0:
                self.detections_reported += accepted
            else:
                self.detections_dropped += len(buffer) - accepted
        except Exception as exc:  # noqa: BLE001 - meilleur effort
            log(
                logging.WARNING,
                "Echec de la remise du lot SOC",
                agent_id=self.config.agent_id,
                error=str(exc),
            )
            self.detections_dropped += len(buffer)
        finally:
            self._last_flush = time.time()

    # ------------------------------------------------------------------ Boucle d'analyse

    def _analysis_loop(self) -> None:
        """Boucle d'analyse des paquets (thread separé)."""
        while not self.stop_event.is_set():
            try:
                packet, data = self.packet_queue.get(timeout=0.5)
                self._process_packet(packet, data)
                self.packet_queue.task_done()
            except queue.Empty:
                pass
            except Exception as exc:  # noqa: BLE001 - log explicite requis
                log(
                    logging.ERROR,
                    "Erreur dans la boucle d'analyse",
                    agent_id=self.config.agent_id,
                    error=str(exc),
                )
                time.sleep(1)

            # Vidange périodique du tampon même si le trafic est faible.
            now = time.time()
            if self._detection_buffer and (now - self._last_flush) >= self.DETECTION_FLUSH_INTERVAL:
                self._flush_buffer()

    # ------------------------------------------------------------------ Cycle de vie

    def start(self) -> None:
        """Demarre la capture live et l'analyse."""
        log(
            logging.INFO,
            "Demarrage de l'agent live",
            agent_id=self.config.agent_id,
            interface=self.config.interface or "defaut",
            soc_url=self.config.soc_api_url,
            report=self.config.enable_report,
        )

        self.sniffer = PacketSniffer(
            packet_queue=self.packet_queue,
            interface=self.config.interface,
        )
        self.sniffer.start()

        self.analysis_thread = threading.Thread(target=self._analysis_loop, daemon=True)
        self.analysis_thread.start()

    def stop(self) -> None:
        """Arrete la capture et l'analyse."""
        log(
            logging.INFO,
            "Arret de l'agent live",
            agent_id=self.config.agent_id,
            packets=self.packets_processed,
            detections_reported=self.detections_reported,
            detections_dropped=self.detections_dropped,
        )
        self.stop_event.set()
        if self.sniffer is not None:
            self.sniffer.stop()
            self.sniffer.join(timeout=2)
        if self.analysis_thread is not None:
            self.analysis_thread.join(timeout=2)
        # Vidange finale des détections encore en tampon.
        self._flush_buffer()

    def run(self) -> int:
        """Point d'entree principal."""
        try:
            self.start()
            # Boucle principale : attend l'arret (Ctrl+C)
            while not self.stop_event.is_set():
                time.sleep(1.0)
        except KeyboardInterrupt:
            log(logging.INFO, "Interruption utilisateur (Ctrl+C)", agent_id=self.config.agent_id)
        finally:
            self.stop()
        return 0


# --------------------------------------------------------------------------- CLI


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Agent IDPS en mode live : capture reseau directe vers l'API SOC.",
    )
    parser.add_argument(
        "--agent-id",
        default="",
        help="Identifiant de l'agent (defaut: AGENT_ID ou agent-live-1)",
    )
    parser.add_argument(
        "--soc-url",
        default="",
        help="URL de l'API SOC (defaut: SOC_API_URL ou http://localhost:8001)",
    )
    parser.add_argument(
        "--soc-key",
        default="",
        help="Cle API SOC X-API-Key (defaut: SOC_API_KEY, requise)",
    )
    parser.add_argument(
        "--interface",
        default="",
        help="Interface reseau a ecouter (defaut: interface par defaut de Scapy)",
    )
    parser.add_argument(
        "--no-report",
        action="store_true",
        help="Desactive la remonte vers le SOC (AGENT_REPORT=false)",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    try:
        config = AgentLiveConfig.from_env_and_args(
            agent_id=args.agent_id,
            soc_url=args.soc_url,
            soc_key=args.soc_key,
            interface=args.interface or None,
            report=not args.no_report,
        )
    except SystemExit:
        raise

    log(
        logging.INFO,
        "Configuration chargee",
        agent_id=config.agent_id,
        soc_api_url=config.soc_api_url,
        interface=config.interface,
        report=config.enable_report,
    )

    agent = AgentLive(config)
    raise SystemExit(agent.run())


if __name__ == "__main__":
    main()
