import logging
import os
import queue
import sys
import threading
import time
import warnings

warnings.filterwarnings("ignore", category=ResourceWarning, message="unclosed database")

_logger = logging.getLogger("idps.main")

# Rend le paquet `agent` importable quel que soit le répertoire d'appel.
# Avant le déplacement dans agent/, les modules s'importaient à plat
# (`from logger import Logger`) et ce sys.path était le seul mécanisme qui
# fonctionnait. Les imports sont maintenant explicites et préfixés.
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

# Import des modules du projet
try:
    from agent.detection import DetectionEngine
    from agent.logger import Logger
    from agent.ml_ensemble import MLEnsemble  # Nouveau modèle d'ensemble hybride  # noqa: F401
    from agent.ml_model import MLModel
    from agent.prevention import PreventionSystem
    from agent.sniffing import PacketSniffer
except ImportError as e:
    print(f"Erreur d'importation: {e}")
    print(f"Detail : {type(e).__name__}")
    print("Lancez depuis la racine du projet, ou via `python -m agent.main`.")
    sys.exit(1)

# --- Configuration Globale ---
# Queue pour la communication thread-safe entre le sniffer et le moteur de détection/GUI
PACKET_QUEUE = queue.Queue()
# Queue pour la communication thread-safe entre le moteur de détection et la GUI
GUI_QUEUE = queue.Queue()


class IDPS_Core:
    """
    Classe principale orchestrant l'ensemble du système IDPS.
    """

    def __init__(self):
        """
        Initialise tous les composants du système.
        """
        print("Initialisation de l'IDPS...")

        # 1. Initialisation des systèmes de support
        self.logger = Logger()
        self.prevention = PreventionSystem()

        # 2. Initialisation du système ML (entraîne si le modèle n'existe pas)
        self.ml_model = MLModel(model_type="RandomForest")
        if not self.ml_model.is_trained:
            print("Entraînement du modèle ML requis...")
            # Entraînement dans un thread séparé pour ne pas bloquer l'interface
            ml_thread = threading.Thread(target=self.ml_model.train_model, args=(2000,))
            ml_thread.start()
            ml_thread.join()  # Attendre la fin de l'entraînement pour continuer

        # 3. Initialisation du moteur de détection
        self.detection_engine = DetectionEngine(self.ml_model, self.prevention, self.logger)

        # 2b. Initialisation du modèle d'ensemble ML hybride (entraîné si absent)
        if not self.detection_engine.ml_ensemble.is_trained:
            print("Entraînement du modèle ML d'ensemble requis...")
            ml_ensemble_thread = threading.Thread(
                target=self.detection_engine.ml_ensemble.train_model, args=(2000,)
            )
            ml_ensemble_thread.start()
            ml_ensemble_thread.join()

        # 4. Initialisation du sniffer (pas encore démarré)
        self.sniffer: PacketSniffer = None
        self.sniffer_thread: threading.Thread = None
        self.analysis_thread: threading.Thread = None
        self.is_running = False
        # Cooldown des logs de drop pour ne pas inonder les journaux.
        self.recent_blocked_logs: dict[str, float] = {}

        print("Initialisation terminée.")

    def _analysis_loop(self):
        """
        Boucle d'analyse des paquets. S'exécute dans un thread séparé.
        """
        while self.is_running:
            try:
                # Récupère le paquet et les données extraites du sniffer
                packet, data = PACKET_QUEUE.get(timeout=0.1)

                # Vérifie si l'IP source est bloquée avant l'analyse complète
                ip_src = data.get("src_ip")
                if ip_src and self.prevention.is_blocked(ip_src):
                    # Cooldown pour ne pas inonder les logs avec des messages de drop
                    current_time = time.time()
                    if (
                        ip_src not in self.recent_blocked_logs
                        or current_time - self.recent_blocked_logs[ip_src] > 30
                    ):
                        self.recent_blocked_logs[ip_src] = current_time
                        # Log l'événement de drop (seulement une fois toutes les 30s)
                        log_message = self.logger.log_event(
                            ip_src, "BLOCKED (Packet Dropped)", "drop", "Low"
                        )
                        # Le score ML n'est pas évalué pour un paquet déjà bloqué.
                        data["_ml_score"] = None
                        # Envoie à la GUI pour affichage dans le tableau
                        GUI_QUEUE.put((data, log_message, "drop"))

                    PACKET_QUEUE.task_done()
                    continue

                # Analyse du paquet par le moteur de détection
                attack_type, decision, severity = self.detection_engine.analyze_packet(packet, data)

                # Journalisation et action si nécessaire
                if decision != "monitor" or "Normal" not in attack_type:
                    # Action IPS : Blocage automatique si demandé
                    if decision == "block" and ip_src and ip_src != "N/A":
                        if self.prevention.block_ip(ip_src):
                            # On s'assure que la GUI reçoit bien l'info de blocage
                            decision = "block"

                    # Score de confiance ML (R4) : calculé dès que le modèle a
                    # évalué la fenêtre de trafic, même si une règle signature
                    # a déclenché l'alerte. Transporté vers le SOC via ``data``.
                    ml_score = self.detection_engine.last_ml_score
                    data["_ml_score"] = ml_score
                    log_message = self.logger.log_event(
                        ip_src, attack_type, decision, severity, ml_score=ml_score
                    )

                    # Mise à jour GUI (Alerte ou Log)
                    GUI_QUEUE.put((data, log_message, decision))

                PACKET_QUEUE.task_done()

            except queue.Empty:
                # C'est normal si aucun paquet n'est arrivé pendant le timeout
                continue
            except Exception as e:
                # On ignore l'exception Empty même si elle arrive sous une autre forme
                if type(e).__name__ == "Empty":
                    continue
                _logger.exception("Erreur critique dans la boucle d'analyse: %s", e)
                time.sleep(1)  # Attendre plus longtemps en cas d'erreur critique

    def start_monitoring(self, interface: str | None = None):
        """
        Démarre la surveillance réseau (sniffer et analyse).
        """
        if self.is_running:
            print("La surveillance est déjà en cours.")
            return

        print(f"Démarrage de la surveillance sur {interface if interface else 'défaut'}...")
        self.is_running = True

        # 1. Démarrage du sniffer
        self.sniffer = PacketSniffer(PACKET_QUEUE, interface=interface)
        self.sniffer.start()

        # 2. Démarrage du thread d'analyse
        self.analysis_thread = threading.Thread(target=self._analysis_loop)
        self.analysis_thread.daemon = True
        self.analysis_thread.start()

        # 3. Thread de ré-entraînement ML continu (R3) — ne bloque pas la capture live.
        retrain_interval = float(os.environ.get("ML_RETRAIN_INTERVAL", "3600"))

        # H4 : en production, le ré-entraînement automatique est désactivé.
        # Tout ré-entraînement nécessite une approbation humaine (role
        # analyst_senior, flag ML_RETRAINING_APPROVED=1) vérifiée dans
        # MLModel.retrain_on_new_data().
        if os.environ.get("APP_ENV", "development").lower() == "production":
            print(
                "Production : ré-entraînement ML continu désactivé (approbation humaine requise)."
            )
        else:

            def _retrain_loop():
                import time as _time

                while self.is_running:
                    _time.sleep(retrain_interval)
                    if not self.is_running:
                        break
                    try:
                        self.ml_model.retrain_on_new_data()
                    except Exception as exc:  # noqa: BLE001 — ne doit pas bloquer la capture
                        print(f"Erreur lors du ré-entraînement ML continu : {exc}")

            self.retrain_thread = threading.Thread(target=_retrain_loop, daemon=True)
            self.retrain_thread.start()

        print("Surveillance démarrée.")

    def stop_monitoring(self):
        """
        Arrête la surveillance réseau.
        """
        if not self.is_running:
            print("La surveillance est déjà arrêtée.")
            return

        print("Arrêt de la surveillance...")
        self.is_running = False

        # 1. Arrêt du sniffer
        if self.sniffer:
            self.sniffer.stop()
            self.sniffer.join(timeout=2)
            self.sniffer = None

        # 2. Arrêt du thread d'analyse
        if self.analysis_thread:
            self.analysis_thread.join(timeout=2)
            self.analysis_thread = None

        print("Surveillance arrêtée.")

    # SECURITE (P2-3) : répertoires autorisés pour l'export de logs.
    _EXPORT_ALLOWED_DIRS = (
        os.path.abspath("data"),
        os.path.abspath("logs"),
        os.path.abspath("."),
    )

    def _validate_export_path(self, filepath: str) -> str:
        """Canonise et valide que le chemin de destination reste dans un
        répertoire autorisé (protection contre l'écriture arbitraire de fichier).

        Retourne le chemin canonique absolu si valide, lève ValueError sinon.
        """
        abs_path = os.path.abspath(filepath)
        real_path = os.path.realpath(abs_path)
        for allowed in self._EXPORT_ALLOWED_DIRS:
            allowed_real = os.path.realpath(allowed)
            if real_path == allowed_real or real_path.startswith(allowed_real + os.sep):
                return real_path
        raise ValueError(
            f"Chemin d'export non autorisé : {filepath} "
            f"(résolu : {real_path}). Répertoires autorisés : {self._EXPORT_ALLOWED_DIRS}"
        )

    def export_logs_to_file(self, filepath: str):
        """
        Copie le contenu du fichier de log vers un autre emplacement.

        Le chemin de destination est validé contre une liste blanche de
        répertoires et canonisé pour éviter l'écriture hors des zones
        autorisées (traversal de chemin).
        """
        try:
            safe_path = self._validate_export_path(filepath)
            with open(self.logger.LOG_FILE) as src:
                with open(safe_path, "w") as dst:
                    dst.write(src.read())
        except Exception as e:
            print(f"Erreur lors de l'exportation des logs: {e}")
            raise

    def run_gui(self):
        """
        Démarre l'interface graphique.
        """
        # Récupération des interfaces disponibles
        available_ifaces = ["Défaut"] + PacketSniffer.get_available_interfaces()

        # Création de l'instance GUI avec les callbacks nécessaires
        self.gui = IDPS_GUI(
            start_sniffer_cb=self.start_monitoring,
            stop_sniffer_cb=self.stop_monitoring,
            block_ip_cb=self.prevention.block_ip,
            unblock_ip_cb=self.prevention.unblock_ip,
            get_blocked_ips_cb=self.prevention.get_blocked_ips,
            export_logs_cb=self.export_logs_to_file,
            clear_logs_cb=self.logger.clear_logs,
            packet_queue=GUI_QUEUE,  # Utilise la queue dédiée à la GUI
            available_interfaces=available_ifaces,
        )

        # Démarrage de la boucle principale de la GUI
        try:
            self.gui.run()
        except (Exception, KeyboardInterrupt):
            # Arrêt gracieux en cas d'erreur ou d'interruption clavier (Ctrl+C)
            pass
        finally:
            self.stop_monitoring()


if __name__ == "__main__":
    # Vérification des privilèges Administrateur / Root
    is_admin = False
    if hasattr(os, "geteuid"):
        is_admin = os.geteuid() == 0
    else:
        import ctypes

        try:
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        except:
            is_admin = False

    if is_admin:
        # H5 : l'agent ne devrait pas tourner en root/admin en production.
        print("!" * 60)
        print("AVERTISSEMENT SECURITE: L'agent IDPS tourne en tant que root/administrateur.")
        print("En production, executer l'agent avec le moindre privilege (non-root).")
        print("Si la capture de trafic ou le blocage pare-feu est necessaire, utiliser")
        print("un conteneur avec des capacites limitees (CAP_NET_ADMIN uniquement si")
        print("strictement necessaire) et un utilisateur dedie sans droits administrateur.")
        print("L'utilisateur lançant l'agent ne doit pas etre administrateur de la machine.")
        print("-" * 60)
    else:
        print("!" * 60)
        print("ATTENTION: PRIVILÈGES INSUFFISANTS")
        print("Ce programme nécessite des droits ADMINISTRATEUR pour :")
        print("1. Capturer le trafic réseau (Scapy/Npcap)")
        print("2. Bloquer des IPs au niveau du pare-feu (netsh)")
        print("3. Scanner le réseau local (requêtes ARP)")
        print("-" * 60)
        if os.name == "nt":
            print("Veuillez relancer votre terminal (PowerShell/CMD) en mode 'Administrateur'.")
        else:
            print("Veuillez exécuter avec 'sudo python3 main.py'")
        print("!" * 60 + "\n")

    core = IDPS_Core()
    core.run_gui()
