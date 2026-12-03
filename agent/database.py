import sqlite3
import threading


class DatabaseManager:
    """
    Gère la persistance des données de l'IDPS via SQLite.

    SECURITE (P2-1) :
      * Une connexion dediee par thread (threading.local) remplace l'ancienne
        connexion partagee avec check_same_thread=False, qui n'est pas
        thread-safe (ecritures concurrentes => base corrompue).
      * Le mode journal WAL (Write-Ahead Logging) est active pour permettre
        des lectures concurrentes pendant les ecritures et reduire les risques
        de verrouillage de la base.
    """

    DB_FILE = "idps_data.db"

    # L1 : la base SQLite idps_data.db n'est pas chiffree par defaut.
    # Recommandation (defense en profondeur) : activer le chiffrement au repos
    # via SQLCipher (remplacer sqlite3 par sqlcipher3_binary/dbapi) ou compter
    # sur le chiffrement du disque (LUKS / BitLocker / EFS) au niveau deploiement.
    # Restreindre les permissions du fichier a chmod 600 (proprietaire uniquement)
    # dans le dossier deploiement — TODO a implémenter au niveau des scripts
    # d'installation / conteneur (non fait en dur ici pour rester pédagogique).

    def __init__(self):
        self._local = threading.local()
        self._init_db()

    def _get_connection(self):
        """Retourne une connexion SQLite dediee au thread appelant."""
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.DB_FILE)
            # Mode WAL : lectures concurrentes autorisees pendant les ecritures.
            conn.execute("PRAGMA journal_mode=WAL")
            # Activer les contraintes de cle etrangere.
            conn.execute("PRAGMA foreign_keys=ON")
            self._local.conn = conn
        return conn

    def close(self):
        """Ferme la connexion dediee au thread courant."""
        conn = getattr(self._local, "conn", None)
        if conn:
            conn.close()
            self._local.conn = None

    def _init_db(self):
        """Initialise les tables de la base de données."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            # Table pour les logs d'evenements
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    ip_source TEXT,
                    attack_type TEXT,
                    severity TEXT DEFAULT 'Medium',
                    decision TEXT,
                    ml_score REAL
                )
            """)

            # Verifier si la colonne severity existe deja (pour les bases existantes)
            cursor.execute("PRAGMA table_info(logs)")
            columns = [column[1] for column in cursor.fetchall()]
            if "severity" not in columns:
                cursor.execute("ALTER TABLE logs ADD COLUMN severity TEXT DEFAULT 'Medium'")
            # Migration : ajouter la colonne ml_score sur les bases existantes (R4)
            if "ml_score" not in columns:
                cursor.execute("ALTER TABLE logs ADD COLUMN ml_score REAL")
            # Table pour la blacklist (IPS)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS blacklist (
                    ip TEXT PRIMARY KEY,
                    added_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            # Table pour les statistiques de trafic (optionnel pour le futur)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS traffic_stats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    packet_count INTEGER,
                    avg_packet_size REAL
                )
            """)
            # R3 : table d'entraînement continu (features + labels capturés).
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS ml_training_data (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    src_ip TEXT,
                    features TEXT,
                    label INTEGER,
                    source TEXT
                )
            """)
            conn.commit()

    def log_event(
        self,
        ip_source: str,
        attack_type: str,
        decision: str,
        severity: str = "Medium",
        ml_score: float | None = None,
    ):
        """Insère un événement de log dans la base de données.

        :param ml_score: Score de confiance ML (R4) optionnel.
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO logs (ip_source, attack_type, severity, decision, ml_score) VALUES (?, ?, ?, ?, ?)",
                (ip_source, attack_type, severity, decision, ml_score),
            )
            conn.commit()

    def get_logs(self, limit: int = 100) -> list[tuple]:
        """Récupère les derniers logs (inclut ml_score)."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT timestamp, ip_source, attack_type, severity, decision, ml_score FROM logs ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            )
            return cursor.fetchall()

    def clear_logs(self):
        """Efface tous les logs."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM logs")
            conn.commit()

    def add_to_blacklist(self, ip: str):
        """Ajoute une IP à la blacklist."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("INSERT OR IGNORE INTO blacklist (ip) VALUES (?)", (ip,))
                conn.commit()
        except sqlite3.Error as e:
            print(f"Erreur DB lors de l'ajout à la blacklist: {e}")

    def remove_from_blacklist(self, ip: str):
        """Retire une IP de la blacklist."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM blacklist WHERE ip = ?", (ip,))
            conn.commit()

    def get_blacklist(self) -> set[str]:
        """Récupère toutes les IPs de la blacklist."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT ip FROM blacklist")
            return {row[0] for row in cursor.fetchall()}

    # ------------------------------------------------------------------ R3 : données d'entraînement continu

    def save_ml_training_sample(
        self, src_ip: str, features: list[int | float], label: int, source: str = "ml_prediction"
    ) -> None:
        """Enregistre un échantillon (features + label) pour le ré-entraînement continu.

        :param src_ip: IP source de l'échantillon.
        :param features: Liste des 11 features ML.
        :param label: Label (0=normal, 1=attaque).
        :param source: Origine ('ml_prediction', 'manual', 'replay').
        """
        import json

        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "INSERT INTO ml_training_data (src_ip, features, label, source) VALUES (?, ?, ?, ?)",
                    (src_ip, json.dumps(features), int(label), source),
                )
                conn.commit()
        except sqlite3.Error as e:
            print(f"Erreur DB lors de l'enregistrement d'un échantillon ML: {e}")

    def get_ml_training_data(self, limit: int = 1000) -> list[tuple[str, int]]:
        """Récupère les échantillons stockés pour le ré-entraînement.

        :return: Liste de (features_json, label).
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT features, label FROM ml_training_data ORDER BY id DESC LIMIT ?",
                    (limit,),
                )
                return [(row[0], row[1]) for row in cursor.fetchall()]
        except sqlite3.Error as e:
            print(f"Erreur DB lors de la lecture des échantillons ML: {e}")
            return []

    def clear_ml_training_data(self) -> None:
        """Efface tous les échantillons d'entraînement continu."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM ml_training_data")
                conn.commit()
        except sqlite3.Error as e:
            print(f"Erreur DB lors de l'effacement des échantillons ML: {e}")
