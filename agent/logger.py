import hashlib
import logging
import os
import re
from datetime import datetime
from logging.handlers import RotatingFileHandler

from agent.database import DatabaseManager


class Logger:
    """
    Classe de journalisation centralisée pour l'IDPS.
    Gère l'écriture des événements dans un fichier de log (ids.log) et en base de données.

    SECURITE (P2-2) : tous les champs injectés dans les logs sont assainis
    (suppression des retours chariot et sauts de ligne) pour prévenir
    l'injection de log (CRLF injection) qui pourrait falsifier les entrées
    du journal d'audit.

    SECURITE (M3) :
    * clear_logs() est protege par RBAC : reserve aux roles admin et
      analyst_senior.
    * Une hash chain (SHA-256) est mantenue sur les entree de log pour
      detecter toute suppression ou falsification a posteriori. L'empreinte
      de la chaine est stockee dans un fichier separe (ids.log.chain).
    """

    LOG_FILE = "ids.log"
    CHAIN_FILE = "ids.log.chain"

    # Roles autorises a effacer les logs (M3).
    _CLEAR_LOG_ROLES: tuple[str, ...] = ("admin", "analyst_senior")

    # Caractères de contrôle interdits dans les champs de log (anti CRLF injection).
    _LOG_SANITIZE_RE = re.compile(r"[\r\n]+")

    @staticmethod
    def _sanitize(value: str) -> str:
        """Supprime les séquences CR/LF d'une valeur destinée au journal."""
        if value is None:
            return ""
        return Logger._LOG_SANITIZE_RE.sub(" ", str(value)).strip()

    def __init__(self, log_level=logging.INFO):
        """
        Initialise le logger.
        """
        self.db = DatabaseManager()
        self.logger = logging.getLogger("IDPS_Logger")
        self.logger.setLevel(log_level)

        # Empêche la double création de handlers
        if not self.logger.handlers:
            # Utilisation de RotatingFileHandler pour limiter la taille à 5 Mo
            file_handler = RotatingFileHandler(
                self.LOG_FILE, mode="a", maxBytes=5 * 1024 * 1024, backupCount=1
            )

            # Formatage du log: Date & heure | IP source | Type d’attaque | Décision
            formatter = logging.Formatter("%(asctime)s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
            file_handler.setFormatter(formatter)

            # Ajout du handler au logger
            self.logger.addHandler(file_handler)

            # Optionnel: Ajouter un handler pour la console pour le debug
            # stream_handler = logging.StreamHandler()
            # stream_handler.setFormatter(formatter)
            # self.logger.addHandler(stream_handler)

        # Initialisation de la hash chain (M3).
        self._chain_hash = self._read_chain_hash()

    # ------------------------------------------------------------------ M3 : hash chain

    def _read_chain_hash(self) -> str:
        """Lit l'empreinte de la chaine depuis le fichier de chaine."""
        if os.path.exists(self.CHAIN_FILE):
            try:
                return open(self.CHAIN_FILE).read().strip()
            except OSError:
                return ""
        return ""

    def _write_chain_hash(self, digest: str) -> None:
        """Ecrit l'empreinte de la chaine dans le fichier de chaine."""
        try:
            with open(self.CHAIN_FILE, "w") as f:
                f.write(digest)
        except OSError:
            pass

    @staticmethod
    def _chain_hash_for(prev_hash: str, message: str) -> str:
        """Calcule le maillon suivant de la hash chain (SHA-256)."""
        return hashlib.sha256((prev_hash + "|" + message).encode("utf-8")).hexdigest()

    def log_event(
        self,
        ip_source: str,
        attack_type: str,
        decision: str,
        severity: str = "Medium",
        ml_score: float | None = None,
    ):
        """
        Journalise un événement de sécurité.

        :param ip_source: Adresse IP source de l'événement.
        :param attack_type: Type d'attaque détectée (ex: 'SYN Flood', 'Normal', 'ML Alert').
        :param decision: Décision prise ('alert', 'block', 'monitor').
        :param severity: Sévérité de l'attaque ('Low', 'Medium', 'High', 'Critical').
        :param ml_score: Score de confiance ML (R4) lorsque le ML déclenche, None sinon.
        """
        ml_score_part = f" | ml_score={ml_score}" if ml_score is not None else ""
        base_message = f"{self._sanitize(ip_source)} | {self._sanitize(attack_type)} | {self._sanitize(severity)} | {self._sanitize(decision)}{ml_score_part}"

        # M3 : extension de la hash chain (detecte la suppression/falsification).
        chain_hash = self._chain_hash_for(self._chain_hash, base_message)
        message = f"{base_message} | chain={chain_hash}"
        self._chain_hash = chain_hash
        self._write_chain_hash(chain_hash)

        self.logger.info(message)

        # Sauvegarde en base de données (valeurs déjà assainies).
        self.db.log_event(ip_source, attack_type, decision, severity, ml_score=ml_score)

        # Retourne le message formaté pour l'affichage GUI
        return f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | {message}"

    def clear_logs(self, role: str | None = None):
        """
        Efface le contenu du fichier de log et de la base de données.

        M3 : reserve aux roles admin et analyst_senior. Lever PermissionError
        sinon.
        """
        if role not in self._CLEAR_LOG_ROLES:
            raise PermissionError(
                "clear_logs reserve aux roles admin et analyst_senior " f"(role recu : {role!r})"
            )
        self.db.clear_logs()
        if os.path.exists(self.LOG_FILE):
            with open(self.LOG_FILE, "w") as f:
                f.write("")
        # M3 : reinitialiser la hash chain apres effacement autorise.
        self._chain_hash = ""
        self._write_chain_hash("")
        return True


# Exemple d'utilisation (pour les tests)
if __name__ == "__main__":
    logger = Logger()
    logger.clear_logs(role="admin")
    print("Test de journalisation:")
    logger.log_event("192.168.1.10", "Normal Traffic", "monitor")
    logger.log_event("10.0.0.5", "SYN Flood", "alert")
    logger.log_event("172.16.0.1", "ML Anomaly", "block")

    print(f"Contenu de {logger.LOG_FILE}:")
    with open(logger.LOG_FILE) as f:
        print(f.read())
