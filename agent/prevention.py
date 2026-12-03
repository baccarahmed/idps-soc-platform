# SECURITE (P0-4) : remplacement de subprocess avec exécution shell par des
# listes d'arguments (mode liste, pas de shell) sur netsh/iptables pour
# eviter toute injection de commande. L'IP est validee par _valid_ip
# (ipaddress) avant d'atteindre le pare-feu.
import os
import platform
import subprocess
import time

from scapy.all import IP, TCP, send

from agent.database import DatabaseManager
from agent.extraction import is_blockable_ip


class PreventionSystem:
    """
    Système de prévention (IPS) gérant la liste noire d'adresses IP.
    Le blocage est à la fois logique (Python) et physique (Pare-feu OS).
    """

    # M4 : chemin absolu canonique du fichier de liste noire (plus de chemin
    # relatif susceptible de traversal). Le fichier est place sous data/.
    BLACKLIST_FILE = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "data", "blacklist.txt")
    )

    # Répertoires dans lesquels le fichier blacklist.txt est autorise
    # (modele réutilise de IDPS_Core._validate_export_path dans agent/main.py).
    _BLACKLIST_ALLOWED_DIRS: tuple[str, ...] = (
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data")),
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..")),
    )

    def __init__(self):
        """
        Initialise le système de prévention en chargeant la liste noire existante.
        """
        self.db = DatabaseManager()
        self.blocked_ips: set[str] = self.db.get_blacklist()
        # Charger aussi depuis le fichier pour compatibilité
        self._load_blacklist_file()
        # Cache des règles pare-feu : {ip: (applied_at, rule_exists_bool)}
        # Évite les appels redondants à netsh/iptables pour une IP déjà bloquée.
        self._firewall_cache: dict[str, tuple[float, bool]] = {}
        self._cache_ttl: float = 60.0  # secondes

    def _validate_blacklist_path(self, filepath: str) -> str:
        """Canonise et valide que le chemin de la liste noire reste dans un
        répertoire autorisé (protection contre l'écriture arbitraire / traversal).

        Retourne le chemin canonique absolu si valide, lève ValueError sinon.
        """
        abs_path = os.path.abspath(filepath)
        real_path = os.path.realpath(abs_path)
        for allowed in self._BLACKLIST_ALLOWED_DIRS:
            allowed_real = os.path.realpath(allowed)
            if real_path == allowed_real or real_path.startswith(allowed_real + os.sep):
                return real_path
        raise ValueError(
            f"Chemin de liste noire non autorisé : {filepath} "
            f"(résolu : {real_path}). Répertoires autorisés : {self._BLACKLIST_ALLOWED_DIRS}"
        )

    def _load_blacklist_file(self):
        """
        Charge les adresses IP bloquées depuis le fichier texte.
        """
        safe_path = self._validate_blacklist_path(self.BLACKLIST_FILE)
        if os.path.exists(safe_path):
            with open(safe_path) as f:
                ips = [line.strip() for line in f if line.strip() and not line.startswith("#")]
                for ip in ips:
                    if ip not in self.blocked_ips:
                        self.blocked_ips.add(ip)
                        self.db.add_to_blacklist(ip)

    def _save_blacklist_file(self):
        """
        Sauvegarde la liste noire actuelle dans le fichier texte.
        """
        safe_path = self._validate_blacklist_path(self.BLACKLIST_FILE)
        with open(safe_path, "w") as f:
            for ip in sorted(list(self.blocked_ips)):
                f.write(f"{ip}\n")

    def _firewall_rule_exists(self, ip: str) -> bool:
        """
        Vérifie si une règle de blocage existe déjà dans le pare-feu OS.
        Utilise un cache pour éviter les appels redondants à netsh.
        """
        now = time.time()
        cached = self._firewall_cache.get(ip)
        if cached and (now - cached[0]) < self._cache_ttl:
            return cached[1]

        system = platform.system()
        exists = False
        try:
            if system == "Windows":
                rule_name = f"IDPS_Block_{ip}"
                cmd = [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "show",
                    "rule",
                    f"name={rule_name}",
                ]
                result = subprocess.run(cmd, capture_output=True)
                # netsh retourne 0 si la règle existe, non-zéro sinon
                exists = result.returncode == 0
            elif system == "Linux":
                cmd = ["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"]
                result = subprocess.run(cmd, capture_output=True)
                exists = result.returncode == 0
        except Exception:
            exists = False

        self._firewall_cache[ip] = (now, exists)
        return exists

    def _invalidate_cache(self, ip: str) -> None:
        """Invalide l'entrée cache pour une IP donnée."""
        self._firewall_cache.pop(ip, None)

    def _apply_firewall_rule(self, ip: str, block: bool = True):
        """
        Applique une règle de blocage au niveau du pare-feu du système d'exploitation.
        Supporte Windows (netsh) et Linux (iptables).
        """
        if ip == "127.0.0.1" or ip == "::1":
            return  # Ne jamais bloquer l'interface loopback

        system = platform.system()
        try:
            if system == "Windows":
                rule_name = f"IDPS_Block_{ip}"
                if block:
                    # Ne pas recréer une règle qui existe déjà (cache)
                    if self._firewall_rule_exists(ip):
                        print(f"Règle pare-feu déjà présente pour {ip} (cache).")
                        return
                    cmd = [
                        "netsh",
                        "advfirewall",
                        "firewall",
                        "add",
                        "rule",
                        f"name={rule_name}",
                        "dir=in",
                        "action=block",
                        f"remoteip={ip}",
                    ]
                else:
                    # Ne pas tenter de supprimer une règle qui n'existe pas
                    if not self._firewall_rule_exists(ip):
                        print(f"Aucune règle pare-feu à supprimer pour {ip} (cache).")
                        return
                    cmd = [
                        "netsh",
                        "advfirewall",
                        "firewall",
                        "delete",
                        "rule",
                        f"name={rule_name}",
                    ]

                # SECURITE (P0-4) : shell=False (liste d'arguments) pour eviter
                # toute injection de commande via netsh. L'IP est deja validee
                # par _valid_ip (ipaddress.ip_address) avant d'arriver ici.
                result = subprocess.run(cmd, capture_output=True)

                if result.returncode != 0:
                    stderr = result.stderr.decode("utf-8", errors="ignore").strip()
                    # On ignore les erreurs de suppression si la règle n'existe pas
                    # ou les erreurs d'ajout si la règle existe déjà (code 1)
                    if not stderr:
                        if block:
                            # Tentative silencieuse de vérifier si c'est "déjà existant"
                            check_cmd = [
                                "netsh",
                                "advfirewall",
                                "firewall",
                                "show",
                                "rule",
                                f"name={rule_name}",
                            ]
                            check_res = subprocess.run(check_cmd, capture_output=True)
                            if check_res.returncode != 0:
                                print(
                                    f"Erreur pare-feu Windows: Privilèges Administrateur probablement manquants (code {result.returncode})"
                                )
                        pass
                    elif (
                        " rule name= " in stderr
                        or "не найден" in stderr
                        or "not found" in stderr.lower()
                        or "already exists" in stderr.lower()
                    ):
                        pass
                    else:
                        print(f"Erreur pare-feu Windows: {stderr}")
                else:
                    self._invalidate_cache(ip)
                    if block:
                        print(f"Règle pare-feu ajoutée pour {ip}")
                    else:
                        print(f"Règle pare-feu supprimée pour {ip}")

            elif system == "Linux":
                action = "-A" if block else "-D"
                cmd = f"iptables {action} INPUT -s {ip} -j DROP"
                result = subprocess.run(cmd.split(), capture_output=True)
                if result.returncode != 0:
                    stderr = result.stderr.decode("utf-8", errors="ignore").strip()
                    if "No chain/target/match" not in stderr and "Bad rule" not in stderr:
                        print(f"Erreur pare-feu Linux: {stderr}")
                else:
                    self._invalidate_cache(ip)

        except Exception as e:
            print(f"Erreur lors de l'application de la règle pare-feu ({system}): {e}")

    @staticmethod
    def _valid_ip(ip: str) -> bool:
        """Garde-fou central F-15 : delegation a ``is_blockable_ip()``.

        Loopback, link-local, multicast, broadcast et adresses non routables
        sont refuses avant toute ecriture en blacklist ou regle pare-feu.
        """
        return is_blockable_ip(ip)

    def block_ip(self, ip: str) -> bool:
        """
        Ajoute une adresse IP à la liste noire et au pare-feu.
        """
        if not self._valid_ip(ip):
            return False
        if ip not in self.blocked_ips:
            self.blocked_ips.add(ip)
            self.db.add_to_blacklist(ip)
            self._save_blacklist_file()
            self._apply_firewall_rule(ip, block=True)
            return True
        return False

    def unblock_ip(self, ip: str) -> bool:
        """
        Retire une adresse IP de la liste noire et du pare-feu.
        """
        if not self._valid_ip(ip):
            return False
        if ip in self.blocked_ips:
            self.blocked_ips.remove(ip)
            self.db.remove_from_blacklist(ip)
            self._save_blacklist_file()
            self._apply_firewall_rule(ip, block=False)
            return True
        return False

    def send_tcp_reset(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, seq: int):
        """
        Envoie un paquet TCP RST pour couper une connexion malveillante.
        Utile pour protéger les autres périphériques du réseau.
        """
        # Ne pas envoyer de RST pour le trafic loopback
        if src_ip == "127.0.0.1" or dst_ip == "127.0.0.1":
            return

        try:
            # On forge un paquet RST en inversant source et destination
            # On utilise une vérification simple pour éviter getaddrinfo failed sur des IPs mal formées
            import ipaddress

            ipaddress.ip_address(src_ip)
            ipaddress.ip_address(dst_ip)

            rst_packet = IP(src=dst_ip, dst=src_ip) / TCP(
                sport=dst_port, dport=src_port, flags="R", seq=seq
            )
            send(rst_packet, verbose=0)
            print(f"TCP RST envoyé à {src_ip}:{src_port} pour protéger {dst_ip}")
        except ValueError:
            # IP mal formées (N/A, etc.)
            pass
        except Exception as e:
            print(f"Erreur lors de l'envoi du TCP RST: {e}")

    def is_blocked(self, ip: str) -> bool:
        """
        Vérifie si une adresse IP est dans la liste noire.

        :param ip: L'adresse IP à vérifier.
        :return: True si l'IP est bloquée, False sinon.
        """
        if not ip or ip == "N/A":
            return False
        return ip.strip() in self.blocked_ips

    def get_blocked_ips(self) -> set[str]:
        """
        Retourne la liste des adresses IP bloquées.
        """
        return self.blocked_ips


# Exemple d'utilisation (pour les tests)
if __name__ == "__main__":
    ps = PreventionSystem()
    print(f"IPs bloquées initiales: {ps.get_blocked_ips()}")

    ps.block_ip("192.168.1.1")
    ps.block_ip("10.0.0.5")
    print(f"IPs bloquées après ajout: {ps.get_blocked_ips()}")

    print(f"192.168.1.1 est bloquée: {ps.is_blocked('192.168.1.1')}")
    print(f"192.168.1.2 est bloquée: {ps.is_blocked('192.168.1.2')}")

    ps.unblock_ip("192.168.1.1")
    print(f"IPs bloquées après déblocage: {ps.get_blocked_ips()}")

    # Vérification de la persistance (le fichier blacklist.txt est mis à jour)
    print(f"Contenu de {ps.BLACKLIST_FILE}:")
    with open(ps.BLACKLIST_FILE) as f:
        print(f.read())
