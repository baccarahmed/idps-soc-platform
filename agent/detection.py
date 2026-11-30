import json
import logging
import os
import re
import time
from collections import defaultdict, deque
from typing import Any
from urllib.parse import unquote

from scapy.all import Packet

from agent.database import DatabaseManager
from agent.extraction import dns_qtype_name
from agent.ml_ensemble import MLEnsemble  # Nouveau modèle d'ensemble hybride
from agent.ml_model import log  # logs JSON structurés pour l'observabilité ML

# Constantes pour la détection par règles
SYN_FLOOD_THRESHOLD = 100  # Nombre de paquets SYN sans ACK en 5 secondes
PORT_SCAN_THRESHOLD = 10   # Nombre de ports uniques scannés en 10 secondes
UDP_FLOOD_THRESHOLD = 500  # Nombre de paquets UDP en 5 secondes
ARP_SPOOFING_THRESHOLD = 2 # Nombre de changements MAC/IP suspects en 10 secondes

# Constantes pour la détection DNS (Phase 4 D-4.3)
DNS_EXFILTRATION_THRESHOLD = 100   # Nombre de requêtes DNS depuis une même source en 60 s
DNS_TUNNELING_DOMAIN_MIN_LEN = 50  # Longueur minimale d'un sous-domaine suspect (caractères)
DNS_TUNNELING_TXT_THRESHOLD = 16    # F-16 : requêtes TXT en 60 s avant alerte (FA aux TXT légitimes)

# Constantes pour la détection de balisage C2 (beaconing) (Phase 4 D-4.4)
BEACON_MIN_CONNECTIONS = 5         # Nombre minimum de connexions pour evaluer la periodicite
BEACON_CV_TOLERANCE = 0.35         # Coefficient de variation max pour considerar un intervalle regulier
BEACON_MIN_INTERVAL = 5.0          # Intervalle minimum entre deux balises (secondes)
BEACON_MAX_INTERVAL = 3600.0       # Intervalle maximum entre deux balises (secondes)

# Constantes pour la détection HTTP (Option B, equivalent NIDS TP1).
# Outils de scan dont le User-Agent est un indicateur fiable (T1595.002).
HTTP_ATTACK_TOOLS: dict[str, str] = {
    "nikto": "Nikto",
    "sqlmap": "sqlmap",
    "nmap scripting engine": "Nmap NSE",
    "masscan": "masscan",
    "gobuster": "Gobuster",
    "dirbuster": "DirBuster",
    "wpscan": "WPScan",
    "zgrab": "zgrab",
    "acunetix": "Acunetix",
    "nessus": "Nessus",
}
# Motifs d'injection SQL dans l'URI (T1190). Volontairement cibles pour
# limitter les faux positifs sur une recherche contenant le mot "select".
SQL_INJECTION_PATTERNS = (
    re.compile(r"(?is)\bunion\b[^;]{0,120}\bselect\b"),
    re.compile(r"(?i)\b(?:or|and)\b\s+'?\d+'?\s*=\s*'?\d+"),
    re.compile(r"(?i)\b(?:sleep|benchmark|pg_sleep)\s*\("),
    re.compile(r"(?i)\binformation_schema\b"),
    re.compile(r"(?i);\s*(?:drop|truncate|delete|update|insert)\s+"),
    re.compile(r"(?i)\bwaitfor\s+delay\b"),
    re.compile(r"(?i)\bextractvalue\s*\("),
)

# Constantes pour la détection par comportement (ML)
ML_WINDOW_SIZE = 5 # Taille de la fenêtre temporelle en secondes pour les features ML

# Durée de vie du score ML mis en cache par IP source (secondes de trafic).
# Le score est exposé dans la colonne « Score ML » du SOC même quand une règle
# signature déclenche l'alerte. Recalculer à chaque paquet coûterait ~114 ms
# par inférence (RandomForest calibré + Isolation Forest) : on réutilise donc
# le dernier score pendant cette fenêtre. La détection ML complète (alerte)
# reste évaluée à chaque seconde et n'est pas concernée par ce cache.
ML_SCORE_TTL = 10.0

# Seuil de confiance ML (R4) : en dessous, pas d'alerte ML, trace "incertain".
# Configurable via la variable d'environnement ML_CONFIDENCE_THRESHOLD (défaut 0.75).
ML_CONFIDENCE_THRESHOLD = float(os.environ.get("ML_CONFIDENCE_THRESHOLD", "0.75"))

# Délai minimum entre deux alertes identiques (en secondes)
ALERT_COOLDOWN = 60

# --- P1 : nettoyage périodique des historiques ---
# Intervalle (secondes) entre deux nettoyages forcés des structures de
# détection pour éviter les fuites mémoire sur les longues sessions.
CLEANUP_INTERVAL = 30.0

# --- P1 : rate limiting par IP source ---
# Nombre maximum de paquets par seconde accepté d'une même IP source.
# Au-delà, les paquets supplémentaires de cette IP sont ignorés (drop)
# pour éviter qu'un flood extrême ne sature le CPU d'analyse.
RATE_LIMIT_PPS = 20000  # paquets/seconde/IP
RATE_LIMIT_WINDOW = 1.0  # fenêtre de mesure du rate limiting (secondes)
RATE_LIMIT_COOLDOWN = 10.0  # durée d'ignoration d'une IP en surrégime (secondes)


def _format_shap_contributions(
    contributions: dict[str, float] | None, limit: int = 5
) -> str:
    """Formate les contributions SHAP qui poussent vers la classe « attaque ».

    SHAP retourne des valeurs signées : seules les valeurs positives augmentent
    la probabilité d'attaque. Les contributions negatives sont donc exclues du
    resume destine a l'analyste (elles represents des effets protecteurs).
    """
    if not contributions:
        return ""
    positives = [
        (feature, float(value))
        for feature, value in contributions.items()
        if float(value) > 0
    ][:limit]
    if not positives:
        return (
            "\nExplication SHAP : aucune feature ne pousse vers l'attaque "
            "sur cet échantillon."
        )
    detail = ", ".join(f"{feature} (+{value:.3f})" for feature, value in positives)
    return (
        "\nExplication SHAP (features ayant poussé vers l'attaque) : "
        f"{detail}."
    )


class DetectionEngine:
    """
    Moteur de détection d'intrusions (IDS) implémentant:
    1. Détection par règles (Signature-based)
    2. Détection par comportement (Anomaly-based) via Machine Learning
    """

    def __init__(self, ml_model_system, prevention_system, logger_system):
        """
        Initialise le moteur de détection.

        :param ml_model_system: Instance de MLModel.
        :param prevention_system: Instance de PreventionSystem.
        :param logger_system: Instance de Logger.
        """
        self.ml_model = ml_model_system
        # MLEnsemble : modèle d'ensemble hybride (RandomForest + Isolation Forest)
        # pour détection avancée des attaques connues et inconnues (zero-day).
        self.ml_ensemble = MLEnsemble(
            confidence_threshold=float(
                os.environ.get("ML_CONFIDENCE_THRESHOLD", "0.75")
            ),
        )
        self.prevention = prevention_system
        self.logger = logger_system

        # Structures de données pour la détection par règles
        self.syn_counts: dict[str, list[float]] = defaultdict(list) # {ip_src: [timestamp, ...]}
        self.port_scan_history: dict[str, dict[str, Any]] = defaultdict(lambda: {'ports': set(), 'last_time': 0.0}) # {ip_src: {'ports': {port_dst, ...}, 'last_time': timestamp}}
        self.udp_counts: dict[str, list[float]] = defaultdict(list) # {ip_src: [timestamp, ...]}
        self.dns_counts: dict[str, list[float]] = defaultdict(list) # {ip_src: [timestamp, ...]} (Phase 4)
        # F-16 : les requetes TXT sont comptees a part (seuil dedie).
        self.dns_txt_counts: dict[str, list[float]] = defaultdict(list)
        self.arp_mac_ip: dict[str, dict[str, float]] = {} # {ip_src: {mac_src: timestamp}}
        # Connexions pour detection de balisage C2 (Phase 4 D-4.4).
        # Cle : (src_ip, dest_ip, dest_port, proto) -> liste des timestamps.
        self.beacon_connections: dict[tuple[str, str, int | None, str | None], list[float]] = defaultdict(list)

        # --- R2 : nouvelles structures pour les 11 features ML ---
        # Flux 5-tuple pour connection_duration et unique_dst_ports_per_conn.
        # Cle : (src_ip, src_port, dst_ip, dst_port, proto) -> (first_ts, last_ts, set(dst_ports))
        self.flow_states: dict[tuple, tuple[float, float, set]] = {}
        # Octets par IP pour bytes_in_out_ratio : {ip: {'in': int, 'out': int}}
        self.bytes_by_ip: dict[str, dict[str, int]] = defaultdict(lambda: {"in": 0, "out": 0})
        # Flags TCP distincts observés par IP source pour tcp_flags_variety.
        self.flags_by_ip: dict[str, set[str]] = defaultdict(set)

        # Structure de données pour la détection par comportement (ML)
        # Stocke les données agrégées pour la fenêtre ML
        self.ml_features_window: dict[str, deque] = defaultdict(lambda: deque(maxlen=1000)) # {ip_src: deque([(timestamp, packet_size, is_syn, is_udp), ...])}
        self.last_ml_check: dict[str, float] = defaultdict(float)
        # Cache du dernier score ML par IP : {ip_src: (timestamp_trafic, score)}.
        self.ml_score_cache: dict[str, tuple[float, float]] = {}

        # Structure pour éviter les alertes en double
        self.recent_alerts: dict[tuple[str, str], float] = {} # {(ip_src, attack_type): last_alert_time}

        # Dernier score de confiance ML (R4) et features associées, pour exposition ml_score vers le SOC.
        # None tant qu'aucune évaluation ML n'a produit une alerte (réinitialisé à chaque fenêtre ML).
        self.last_ml_score: float | None = None
        self.last_ml_features: list[int | float] | None = None

        # R3 : accès DB pour stocker les échantillons d'entraînement continu.
        self._db = DatabaseManager()

        # --- P1 : état du rate limiting ---
        # {ip_src: [timestamps]} pour la fenêtre de rate limiting
        self._rate_counts: dict[str, list[float]] = defaultdict(list)
        # {ip_src: timestamp_fin_cooldown} : IPs actuellement ignorées
        self._rate_limited_until: dict[str, float] = {}
        # Dernier moment où le nettoyage périodique a été exécuté
        self._last_cleanup: float = 0.0

    # ------------------------------------------------------------------ nettoyage périodique (P1)

    def _clean_history(self, history: dict[str, list[float]], window: int, now: float):
        """ Nettoie les entrées trop anciennes dans l'historique.

        :param now: horodatage du paquet en cours d'analyse. Doit provenir de
            data['timestamp'] et jamais de time.time() : en rejeu de pcap c'est
            la seule facon de garder les fenetres glissantes coherentes.
        """
        current_time = now
        for ip in list(history.keys()):
            history[ip] = [t for t in history[ip] if current_time - t < window]
            if not history[ip]:
                del history[ip]

    def cleanup_histories(self, now: float) -> None:
        """
        Nettoyage forcé de toutes les structures d'historique.

        Appelé périodiquement (toutes les CLEANUP_INTERVAL secondes) depuis la
        boucle d'analyse pour éviter les fuites mémoire lors de longues
        sessions de capture.

        :param now: horodatage courant (time.time()).
        """
        # Fenêtres de détection par règles
        self._clean_history(self.syn_counts, 5, now)
        self._clean_history(self.udp_counts, 5, now)
        self._clean_history(self.dns_counts, 60, now)
        self._clean_history(self.dns_txt_counts, 60, now)

        # Port scan : réinitialiser les entrées dont la dernière activité
        # dépasse la fenêtre de 10 secondes.
        for ip in list(self.port_scan_history.keys()):
            entry = self.port_scan_history[ip]
            if now - entry.get('last_time', 0) > 10:
                del self.port_scan_history[ip]

        # ARP : nettoyer les entrées de plus de 60 secondes.
        for ip in list(self.arp_mac_ip.keys()):
            self.arp_mac_ip[ip] = {
                mac: t for mac, t in self.arp_mac_ip[ip].items() if now - t < 60
            }
            if not self.arp_mac_ip[ip]:
                del self.arp_mac_ip[ip]

        # Beaconing : conserver seulement les connexions récentes (24h).
        cutoff = now - 86400.0
        for key in list(self.beacon_connections.keys()):
            self.beacon_connections[key] = [
                t for t in self.beacon_connections[key] if t > cutoff
            ]
            if not self.beacon_connections[key]:
                del self.beacon_connections[key]

        # R2 : nettoyer les flux 5-tuple inactifs depuis plus de 24h.
        for key in list(self.flow_states.keys()):
            _first_ts, last_ts, _ports = self.flow_states[key]
            if last_ts < cutoff:
                del self.flow_states[key]

        # ML features window : déjà borné par deque(maxlen=1000), mais on
        # élimine aussi les entrées trop anciennes pour les IPs inactives.
        for ip in list(self.ml_features_window.keys()):
            dq = self.ml_features_window[ip]
            while dq and now - dq[0][0] > ML_WINDOW_SIZE * 2:
                dq.popleft()
            if not dq:
                del self.ml_features_window[ip]

        # Rate limiting : purger les entrées trop anciennes et lever les
        # cooldowns expirés.
        now_ts = now
        for ip in list(self._rate_counts.keys()):
            self._rate_counts[ip] = [
                t for t in self._rate_counts[ip] if now_ts - t < RATE_LIMIT_WINDOW
            ]
            if not self._rate_counts[ip]:
                del self._rate_counts[ip]
        for ip in list(self._rate_limited_until.keys()):
            if now_ts >= self._rate_limited_until[ip]:
                del self._rate_limited_until[ip]

        self._last_cleanup = now_ts

    def _should_cleanup(self, now: float) -> bool:
        """Détermine si un nettoyage périodique doit être exécuté."""
        return self._last_cleanup == 0.0 or (now - self._last_cleanup) >= CLEANUP_INTERVAL

    # ------------------------------------------------------------------ rate limiting par IP (P1)

    def _is_rate_limited(self, ip_src: str, now: float) -> bool:
        """
        Vérifie si une IP source dépasse le taux de paquets autorisé.

        Retourne True si l'IP doit être ignorée (en surrégime ou en cooldown).
        Met à jour les compteurs de rate limiting.

        :param ip_src: adresse IP source du paquet.
        :param now: horodatage du paquet.
        :return: True si le paquet doit être ignoré (rate limited).
        """
        # L'IP est-elle en cooldown de rate limiting ?
        limited_until = self._rate_limited_until.get(ip_src, 0.0)
        if now < limited_until:
            return True

        # Enregistrement du paquet dans la fenêtre de rate limiting
        self._rate_counts[ip_src].append(now)
        window_start = now - RATE_LIMIT_WINDOW
        self._rate_counts[ip_src] = [
            t for t in self._rate_counts[ip_src] if t > window_start
        ]

        pps = len(self._rate_counts[ip_src]) / RATE_LIMIT_WINDOW
        if pps > RATE_LIMIT_PPS:
            # Surrégime détecté : ignorer cette IP pendant RATE_LIMIT_COOLDOWN s
            self._rate_limited_until[ip_src] = now + RATE_LIMIT_COOLDOWN
            print(
                f"[RateLimit] IP {ip_src} ignorée pendant {RATE_LIMIT_COOLDOWN}s "
                f"(taux {pps:.0f} pps > {RATE_LIMIT_PPS} pps)"
            )
            return True

        return False

    # ------------------------------------------------------------------ détection par règles

    def _check_syn_flood(self, data: dict[str, Any]) -> tuple[bool, str, str]:
        """ Détection de SYN Flood. """
        if data['protocol'] == 'TCP' and data['tcp_flags'] == 'S':
            ip_src = data['src_ip']

            current_time = data['timestamp']
            self.syn_counts[ip_src].append(current_time)

            # Nettoyage de l'historique sur une fenêtre de 5 secondes
            self._clean_history(self.syn_counts, 5, current_time)

            syn_count = len(self.syn_counts[ip_src])

            if syn_count >= SYN_FLOOD_THRESHOLD:
                desc = (f"SYN Flood détecté ({syn_count} paquets SYN en 5s).\n"
                        f"Explication: L'attaquant envoie une avalanche de requêtes de connexion (SYN) sans les terminer, "
                        f"ce qui sature les ressources du serveur cible (DDoS).")
                return True, desc, "High"

        return False, "Normal", "Info"

    def _check_port_scan(self, data: dict[str, Any]) -> tuple[bool, str, str]:
        """ Détection de Port Scan. """
        if data['protocol'] in ['TCP', 'UDP']:
            ip_src = data['src_ip']
            port_dst = data['dst_port']

            current_time = data['timestamp']
            history = self.port_scan_history[ip_src]

            # Si le dernier check est trop vieux, on réinitialise l'historique pour cette IP
            if current_time - history['last_time'] > 10:
                history['ports'] = set()

            history['ports'].add(port_dst)
            history['last_time'] = current_time

            if len(history['ports']) >= PORT_SCAN_THRESHOLD:
                desc = (f"Scan de Ports détecté ({len(history['ports'])} ports différents en 10s).\n"
                        f"Explication: Un attaquant tente de découvrir quels services sont ouverts sur votre machine "
                        f"pour trouver une faille de sécurité potentielle.")
                return True, desc, "Medium"

        return False, "Normal", "Info"

    def _check_udp_flood(self, data: dict[str, Any]) -> tuple[bool, str, str]:
        """ Détection de UDP Flood. """
        if data['protocol'] == 'UDP':
            ip_src = data['src_ip']

            current_time = data['timestamp']
            self.udp_counts[ip_src].append(current_time)

            # Nettoyage de l'historique sur une fenêtre de 5 secondes
            self._clean_history(self.udp_counts, 5, current_time)

            udp_count = len(self.udp_counts[ip_src])

            if udp_count >= UDP_FLOOD_THRESHOLD:
                desc = (f"UDP Flood détecté ({udp_count} paquets UDP en 5s).\n"
                        f"Explication: Envoi massif de paquets UDP pour saturer la bande passante et "
                        f"forcer le système à répondre par des messages d'erreur ICMP, ralentissant tout le réseau.")
                return True, desc, "High"

        return False, "Normal", "Info"

    def _check_http_attack_tool(self, data: dict[str, Any]) -> tuple[bool, str, str]:
        """Detecte les outils de scan web via leur User-Agent (TP1 S2).

        Equivalent pedagogique des signatures Suricata ``local.rules`` : un
        User-Agent Nikto/sqlmap est un signal fort de reconnaissance ou
        d'exploitation automatisee.
        """
        user_agent = str(data.get("http_user_agent") or "")
        if not user_agent:
            return False, "Normal", "Info"
        lowered = user_agent.lower()
        for marker, display_name in HTTP_ATTACK_TOOLS.items():
            if marker in lowered:
                data["_mitre_technique"] = "T1595.002"
                desc = (
                    f"Outil d'attaque HTTP ({display_name}) detecte.\n"
                    f"Explication: User-Agent '{user_agent}' associe a un outil "
                    f"de scan/exploitation automatise (reconnaissance active)."
                )
                return True, desc, "High"
        return False, "Normal", "Info"

    def _check_sql_injection(self, data: dict[str, Any]) -> tuple[bool, str, str]:
        """Detecte une tentative d'injection SQL dans l'URI (TP1 S3).

        La charge utile est decodee (percent-encoding) avant analyse. Le motif
        reste volontairement cible pour eviter de signaler une simple recherche
        contenant le mot ``select``.
        """
        raw_uri = data.get("http_uri")
        if not raw_uri:
            return False, "Normal", "Info"
        uri = unquote(str(raw_uri))
        for pattern in SQL_INJECTION_PATTERNS:
            if pattern.search(uri):
                data["_mitre_technique"] = "T1190"
                desc = (
                    "Injection SQL detectee dans la requete HTTP.\n"
                    f"Explication: l'URI '{uri[:200]}' contient un motif "
                    "d'injection SQL (UNION SELECT, OR 1=1, SLEEP, ...)."
                )
                return True, desc, "Critical"
        return False, "Normal", "Info"

    def _check_arp_spoofing(self, data: dict[str, Any]) -> tuple[bool, str, str]:
        """
        Détection d'ARP Spoofing améliorée.
        Vérifie les changements MAC pour une IP donnée et détecte les réponses non sollicitées.
        """
        if data['protocol'] == 'ARP' and 'src_mac' in data:
            ip_src = data['src_ip']
            mac_src = data['src_mac']

            # On ignore les adresses non spécifiées
            if ip_src == "0.0.0.0" or mac_src == "00:00:00:00:00:00":
                return False, "Normal", "Info"

            current_time = data['timestamp']

            if ip_src not in self.arp_mac_ip:
                self.arp_mac_ip[ip_src] = {mac_src: current_time}
            else:
                # Si la MAC a changé pour cette IP
                if mac_src not in self.arp_mac_ip[ip_src]:
                    # On vérifie si le changement est trop fréquent
                    old_macs = list(self.arp_mac_ip[ip_src].keys())
                    self.arp_mac_ip[ip_src][mac_src] = current_time

                    if len(self.arp_mac_ip[ip_src]) >= ARP_SPOOFING_THRESHOLD:
                        desc = (f"ARP Spoofing détecté (L'IP {ip_src} change de MAC trop souvent).\n"
                                f"Anciennes MAC: {old_macs} -> Nouvelle: {mac_src}.\n"
                                f"Explication: Une machine usurpe l'identité d'une autre (ex: votre box) pour "
                                f"intercepter votre trafic (Attaque Man-In-The-Middle).")
                        return True, desc, "Critical"
                else:
                    # Mise à jour du timestamp pour la MAC existante
                    self.arp_mac_ip[ip_src][mac_src] = current_time

            # Nettoyage des entrées trop anciennes (60 secondes pour ARP)
            self.arp_mac_ip[ip_src] = {
                mac: t for mac, t in self.arp_mac_ip[ip_src].items() if current_time - t < 60
            }

        return False, "Normal", "Info"

    def _check_dns_exfiltration(self, data: dict[str, Any]) -> tuple[bool, str, str]:
        """Détection d'exfiltration par DNS (volume anormal de requêtes).

        Seuil : DNS_EXFILTRATION_THRESHOLD requêtes DNS depuis une même source
        dans une fenêtre glissante de 60 secondes (MITRE T1048.003).
        """
        if data.get("protocol") != "DNS":
            return False, "Normal", "Info"
        ip_src = data.get("src_ip")
        if not ip_src or ip_src == "N/A":
            return False, "Normal", "Info"

        current_time = data.get("timestamp", 0.0)
        self.dns_counts[ip_src].append(current_time)
        # Fenêtre glissante de 60 secondes
        cutoff = current_time - 60.0
        self.dns_counts[ip_src] = [t for t in self.dns_counts[ip_src] if t >= cutoff]

        if len(self.dns_counts[ip_src]) >= DNS_EXFILTRATION_THRESHOLD:
            desc = (
                f"Exfiltration par DNS détectée ({len(self.dns_counts[ip_src])} "
                f"requêtes DNS en 60s depuis {ip_src})."
            )
            return True, desc, "High"
        return False, "Normal", "Info"

    def _check_dns_tunneling(self, data: dict[str, Any]) -> tuple[bool, str, str]:
        """Détection de tunnel DNS (sous-domaine long ou volume de requêtes TXT).

        MITRE T1071.004 (Application Layer Protocol - DNS). F-16 : le qtype
        Scapy numérique (16) est normalisé en TXT, et une requête TXT isolée ne
        déclenche plus d'alerte : il faut ``DNS_TUNNELING_TXT_THRESHOLD``
        requêtes en 60 s depuis la même source.
        """
        if data.get("protocol") != "DNS":
            return False, "Normal", "Info"
        raw_query = str(data.get("dns_query", "") or "")
        dns_type = dns_qtype_name(data.get("dns_type", ""))
        long_domain = len(raw_query) > DNS_TUNNELING_DOMAIN_MIN_LEN
        txt_flood = False
        txt_count = 0
        if dns_type == "TXT":
            ip_src = str(data.get("src_ip", "") or "")
            now = float(data.get("timestamp", 0.0) or 0.0)
            cutoff = now - 60.0
            self.dns_txt_counts[ip_src] = [
                t for t in self.dns_txt_counts[ip_src] if t > cutoff
            ]
            self.dns_txt_counts[ip_src].append(now)
            txt_count = len(self.dns_txt_counts[ip_src])
            txt_flood = txt_count >= DNS_TUNNELING_TXT_THRESHOLD
        if not (long_domain or txt_flood):
            return False, "Normal", "Info"

        # F-16 : le domaine est interpolé dans ids.log et la GUI ; retirer le
        # séparateur '|' et les caractères de contrôle évite l'injection.
        query = "".join(
            ch for ch in raw_query if ch not in "|\r\n\t" and ord(ch) >= 32
        )[:120]
        ip_src = str(data.get("src_ip", "N/A") or "N/A")
        reason = (
            f"{txt_count} requetes TXT en 60s"
            if txt_flood
            else f"domaine de {len(raw_query)} caracteres"
        )
        desc = (
            f"Tunnel DNS suspect detecte ({reason}, type {dns_type}, "
            f"domaine '{query}') depuis {ip_src}."
        )
        return True, desc, "Critical"

    def _check_beaconing(self, data: dict[str, Any]) -> tuple[bool, str, str]:
        """Détection de balisage C2 (beaconing) par periodicite des connexions.

        Une balise C2 se manifeste par des connexions periodiques vers la meme
        destination (IP:port) a des intervalles reguliers. On calcule le
        coefficient de variation (ecart-type / moyenne) des intervalles : un
        CV faible indique une periodicite sospecte (MITRE T1071).

        Le balisage est signale uniquement quand assez de connexions ont ete
        observees pour etablir un patron fiable.
        """
        if data.get("protocol") in (None, "UNKNOWN", "ARP"):
            return False, "Normal", "Info"
        src_ip = data.get("src_ip")
        dst_ip = data.get("dst_ip")
        dst_port = data.get("dst_port")
        proto = data.get("protocol")
        if not src_ip or src_ip == "N/A" or not dst_ip or dst_ip == "N/A":
            return False, "Normal", "Info"
        if dst_port is None:
            return False, "Normal", "Info"

        current_time = data.get("timestamp", 0.0)
        key = (src_ip, dst_ip, dst_port, proto)
        self.beacon_connections[key].append(current_time)
        timestamps = self.beacon_connections[key]

        if len(timestamps) < BEACON_MIN_CONNECTIONS:
            return False, "Normal", "Info"

        # Calculer les intervalles entre connexions consecutives.
        intervals = [
            timestamps[i] - timestamps[i - 1]
            for i in range(1, len(timestamps))
        ]
        intervals = [iv for iv in intervals if BEACON_MIN_INTERVAL <= iv <= BEACON_MAX_INTERVAL]
        if len(intervals) < BEACON_MIN_CONNECTIONS - 1:
            return False, "Normal", "Info"

        mean_iv = sum(intervals) / len(intervals)
        if mean_iv <= 0:
            return False, "Normal", "Info"
        variance = sum((iv - mean_iv) ** 2 for iv in intervals) / len(intervals)
        std_iv = variance ** 0.5
        cv = std_iv / mean_iv

        if cv <= BEACON_CV_TOLERANCE:
            desc = (
                f"Balisage C2 détecté (beaconing) vers {dst_ip}:{dst_port} "
                f"({len(timestamps)} connexions, intervalle moyen {mean_iv:.1f}s, "
                f"CV {cv:.2f})."
            )
            return True, desc, "High"
        return False, "Normal", "Info"

    def _check_beaconing_ml(self, data: dict[str, Any]) -> tuple[bool, str, str]:
        """Détection de balisage C2 par ML (complément de la détection par règles).

        Utilise le modèle ML beaconing si entraîné. Les features sont calculées
        à partir de l'historique des connexions vers la même destination.
        """
        if (
            not getattr(self.ml_model, "beacon_is_trained", False)
            or getattr(self.ml_model, "beacon_model", None) is None
        ):
            return False, "Normal", "Info"

        src_ip = data.get("src_ip")
        dst_ip = data.get("dst_ip")
        dst_port = data.get("dst_port")
        proto = data.get("protocol")
        if not src_ip or src_ip == "N/A" or not dst_ip or dst_ip == "N/A":
            return False, "Normal", "Info"
        if dst_port is None:
            return False, "Normal", "Info"

        key = (src_ip, dst_ip, dst_port, proto)
        timestamps = self.beacon_connections.get(key, [])

        if len(timestamps) < BEACON_MIN_CONNECTIONS:
            return False, "Normal", "Info"

        intervals = [
            timestamps[i] - timestamps[i - 1]
            for i in range(1, len(timestamps))
        ]
        intervals = [iv for iv in intervals if BEACON_MIN_INTERVAL <= iv <= BEACON_MAX_INTERVAL]
        if len(intervals) < BEACON_MIN_CONNECTIONS - 1:
            return False, "Normal", "Info"

        mean_iv = sum(intervals) / len(intervals)
        if mean_iv <= 0:
            return False, "Normal", "Info"
        variance = sum((iv - mean_iv) ** 2 for iv in intervals) / len(intervals)
        std_iv = variance ** 0.5
        cv = std_iv / mean_iv

        features = [
            mean_iv,
            std_iv,
            cv,
            len(timestamps),
            1,  # diversite_ports (fixe par la cle de connexion)
            1,  # diversite_ips (fixe par la cle de connexion)
        ]

        if self.ml_model.predict_beaconing(features):
            desc = (
                f"Balisage C2 détecté par ML vers {dst_ip}:{dst_port} "
                f"({len(timestamps)} connexions, CV {cv:.2f})."
            )
            return True, desc, "High"
        return False, "Normal", "Info"

    def _extract_ml_features(self, ip_src: str, now: float) -> list[int | float]:
        """
        Extrait les 11 caractéristiques pour le modèle ML à partir de la fenêtre temporelle (R2).

        Retourne :
            [packet_rate, unique_ports, syn_count, udp_count, icmp_count,
             packet_size_avg, unique_dst_ips, connection_duration,
             tcp_flags_variety, payload_size_avg, bytes_in_out_ratio,
             unique_dst_ports_per_conn, src_port_variety,
             time_between_packets, hour_of_day]

        :param now: horodatage du paquet courant (data['timestamp']).
        """
        current_time = now

        # Filtrage et déballage sécurisé pour éviter les erreurs si la structure a changé
        window_data = []
        for item in self.ml_features_window[ip_src]:
            if current_time - item[0] <= ML_WINDOW_SIZE:
                # On s'assure d'avoir au moins 9 éléments (nouveau format R2), sinon on complète
                if len(item) >= 10:
                    window_data.append(item)
                elif len(item) >= 9:
                    # Rétrocompatibilité : ancien format sans icmp_flag
                    extended = list(item) + [0]
                    window_data.append(tuple(extended))
                else:
                    extended = list(item) + ['N/A'] * (10 - len(item))
                    window_data.append(tuple(extended))

        if not window_data:
            return [0.0] * 15

        timestamps = [d[0] for d in window_data]
        packet_sizes = [d[1] for d in window_data]
        syn_counts = sum(d[2] for d in window_data)
        udp_counts = sum(d[3] for d in window_data)
        icmp_counts = sum(d[9] for d in window_data if isinstance(d[9], (int, float)))
        dst_ports = {d[4] for d in window_data if d[4] != 'N/A'}
        dst_ips = {d[5] for d in window_data if d[5] != 'N/A'}
        src_ports = {d[6] for d in window_data if d[6] != 'N/A'}

        # Calcul du taux de paquets (packets/seconde)
        time_span = max(timestamps) - min(timestamps) if len(timestamps) > 1 else 1
        packet_rate = len(window_data) / time_span

        # Intervalle moyen entre paquets
        if len(timestamps) > 1:
            sorted_ts = sorted(timestamps)
            intervals = [
                sorted_ts[i] - sorted_ts[i - 1]
                for i in range(1, len(sorted_ts))
            ]
            time_between_packets = sum(intervals) / len(intervals)
        else:
            time_between_packets = 0.0

        # Heure de la journée (0-23)
        import datetime
        hour_of_day = float(datetime.datetime.fromtimestamp(current_time).hour)

        unique_ports = len(dst_ports)
        packet_size_avg = sum(packet_sizes) / len(packet_sizes)
        unique_dst_ips = len(dst_ips)

        # --- R2/R3 : nouvelles features (7 à 15) ---

        # 7. Durée de connexion moyenne par flux où cette IP est la source
        durations = []
        for key, (first_ts, last_ts, _ports) in self.flow_states.items():
            if key[0] == ip_src:
                durations.append(last_ts - first_ts)
        connection_duration = sum(durations) / len(durations) if durations else 0.0

        # 8. Nombre de flags TCP distincts observés pour cette IP source
        tcp_flags_variety = len(self.flags_by_ip.get(ip_src, set()))

        # 9. Taille moyenne du payload = taille paquet - en-têtes IP (20) - TCP (20 si TCP)
        payload_sizes = []
        for d in window_data:
            pkt_size = d[1] if isinstance(d[1], (int, float)) else 0
            flags = d[7]
            header_len = 20  # en-tête IP
            if isinstance(flags, str) and flags != 'N/A':
                header_len += 20  # en-tête TCP approximatif (sans options)
            payload_sizes.append(max(0, pkt_size - header_len))
        payload_size_avg = sum(payload_sizes) / len(payload_sizes) if payload_sizes else 0.0

        # 10. Ratio octets src->dst / dst->src par IP source
        b = self.bytes_by_ip.get(ip_src, {"in": 0, "out": 0})
        bytes_in_out_ratio = b["out"] / max(b["in"], 1)

        # 11. Nombre moyen de ports dst uniques par connexion (flux 5-tuple) pour cette IP
        ports_per_conn = []
        for key, (_first_ts, _last_ts, ports) in self.flow_states.items():
            if key[0] == ip_src:
                ports_per_conn.append(len(ports))
        unique_dst_ports_per_conn = sum(ports_per_conn) / len(ports_per_conn) if ports_per_conn else 0.0

        # 12. Nombre de paquets ICMP dans la fenêtre
        icmp_count = float(icmp_counts)

        # 13. Variété des ports source observés
        src_port_variety = float(len(src_ports))

        # 14. et 15. déjà calculés ci-dessus : time_between_packets, hour_of_day

        # IMPORTANT : l'ordre doit correspondre exactement a ENSEMBLE_FEATURES
        # (utilise pour l'entrainement du modele). icmp_count etait
        # historiquement en position 4 ici alors que le modele l'attend en
        # position 11 : decalage corrige pour eviter des predictions fausses.
        return [
            packet_rate,                    # 0
            unique_ports,                   # 1
            syn_counts,                     # 2
            udp_counts,                     # 3
            packet_size_avg,                # 4
            unique_dst_ips,                 # 5
            connection_duration,            # 6
            tcp_flags_variety,              # 7
            payload_size_avg,               # 8
            bytes_in_out_ratio,             # 9
            unique_dst_ports_per_conn,      # 10
            icmp_count,                     # 11
            src_port_variety,               # 12
            time_between_packets,           # 13
            hour_of_day,                    # 14
        ]

    def _check_ml_anomaly(
        self,
        data: dict[str, Any],
        include_explanation: bool = True,
        score_only: bool = False,
    ) -> tuple[bool, str, str]:
        """ Détection d'anomalie via Machine Learning avec seuil de confiance (R4).

        Utilise predict_with_confidence() pour obtenir (classe, proba).
        Si proba < ML_CONFIDENCE_THRESHold : pas d'alerte, trace "incertain".
        Si proba >= seuil et classe == 1 : alerte avec ml_score renseigné.

        ``include_explanation=False`` désactive SHAP : utilisé pour l'évaluation
        systématique du score ML, afin de ne pas pénaliser le temps réel sur
        le trafic traité par les règles signature.

        ``score_only=True`` (évaluation anticipée du score) réutilise le score
        mis en cache pendant ``ML_SCORE_TTL`` secondes de trafic. La détection
        d'alertes ML complète n'est jamais court-circuitée par ce cache.
        """
        ip_src = data['src_ip']
        now = data['timestamp']

        # Le score déjà calculé pour cette IP reste affichable entre deux
        # inférences : la colonne « Score ML » est ainsi renseignée même pour
        # les paquets traités uniquement par les règles signature.
        cached = self.ml_score_cache.get(ip_src)
        if cached is not None:
            self.last_ml_score = cached[1]

        # Mise à jour de la fenêtre de données ML
        is_syn = 1 if data['protocol'] == 'TCP' and data['tcp_flags'] == 'S' else 0
        is_udp = 1 if data['protocol'] == 'UDP' else 0
        dst_port = data.get('dst_port', 'N/A')
        dst_ip = data.get('dst_ip', 'N/A')

        # R2 : enrichissement des données stockées pour le calcul des 11 features.
        src_port = data.get('src_port', 'N/A')
        tcp_flags = data.get('tcp_flags', 'N/A')
        protocol = data.get('protocol', 'UNKNOWN')
        flow_key = (ip_src, src_port, dst_ip, dst_port, protocol)

        self.ml_features_window[ip_src].append((
            now,
            data['packet_size'],
            is_syn,
            is_udp,
            dst_port,
            dst_ip,
            src_port,
            tcp_flags,
            flow_key,
            1 if data.get('protocol') == 'ICMP' else 0,  # icmp_flag (index 9)
        ))

        # R2 : mise à jour des structures persistantes par IP / flux.
        try:
            pkt_size = int(data.get('packet_size', 0))
        except (ValueError, TypeError):
            pkt_size = 0
        # Octets émis par la source
        self.bytes_by_ip[ip_src]["out"] += pkt_size
        # Octets reçus par la destination (si IP valide et non loopback)
        if dst_ip and dst_ip != "N/A":
            self.bytes_by_ip[dst_ip]["in"] += pkt_size
        # Flags TCP distincts par IP source
        if protocol == "TCP" and tcp_flags not in (None, "N/A"):
            self.flags_by_ip[ip_src].add(str(tcp_flags))
        # État du flux 5-tuple (premier/dernier ts, ports dst uniques)
        if flow_key not in self.flow_states:
            self.flow_states[flow_key] = (now, now, {dst_port} if dst_port != 'N/A' else set())
        else:
            first_ts, last_ts, ports = self.flow_states[flow_key]
            self.flow_states[flow_key] = (first_ts, now, ports | ({dst_port} if dst_port != 'N/A' else set()))

        # Vérification ML toutes les 1 seconde par IP source
        current_time = now
        if current_time - self.last_ml_check[ip_src] >= 1.0:
            self.last_ml_check[ip_src] = current_time

            # Évaluation anticipée : réutilise le score récent au lieu de
            # relancer une inférence coûteuse (~114 ms). Le cache ne concerne
            # que l'affichage ; l'évaluation complète (score_only=False)
            # continue de détecter les alertes ML à chaque seconde.
            if (
                score_only
                and cached is not None
                and current_time - cached[0] < ML_SCORE_TTL
            ):
                self.last_ml_score = cached[1]
                return False, "Normal", "Info"

            features = self._extract_ml_features(ip_src, current_time)

            # Surveillance du drift : observer la fenetre courante et verifier
            # periodiquement si la distribution s'ecarte de l'entrainement.
            # Les stubs de tests peuvent ne pas exposer de moniteur : fail-open.
            drift_monitor = getattr(self.ml_ensemble, "drift_monitor", None)
            if drift_monitor is not None:
                drift_monitor.observe(features)
                drift_monitor.check_if_due(current_time)

            if self.ml_ensemble.is_trained:
                # Explications SHAP calculees uniquement si alerte confirmee (temps reel).
                if include_explanation:
                    prediction, proba, shap_contrib = (
                        self.ml_ensemble.predict_with_explanation(features)
                    )
                else:
                    prediction, proba = self.ml_ensemble.predict_with_confidence(features)
                    shap_contrib = None

                # Exposition du score ML pour le SOC (lu par main.py / logger).
                # Le score est renseigné dès que le modèle a évalué la fenêtre,
                # même sous le seuil de confiance ou quand une règle signature
                # déclenche finalement l'alerte.
                self.last_ml_score = round(proba, 4)
                self.last_ml_features = features
                self.ml_score_cache[ip_src] = (current_time, self.last_ml_score)

                if proba < self.ml_ensemble.confidence_threshold:
                    # Seuil de confiance non atteint : pas d'alerte ML, trace "incertain".
                    log(
                        logging.WARNING,
                        "ML score sous le seuil de confiance : pas d'alerte (incertain).",
                        ip_src=ip_src,
                        ml_score=round(proba, 4),
                        seuil=self.ml_ensemble.confidence_threshold,
                        status="incertain",
                    )
                    return False, "Normal", "Info"

                if prediction == 1:
                    # Alerte ML confirmée : le score est déjà exposé ci-dessus.

                    # R3 : enregistrement de l'échantillon pour ré-entraînement continu.
                    try:
                        self._db.save_ml_training_sample(
                            ip_src, features, int(prediction), "ml_prediction"
                        )
                    except Exception as exc:  # noqa: BLE001 — ne doit pas bloquer la détection
                        log(
                            logging.WARNING,
                            "Impossible d'enregistrer l'échantillon ML d'entraînement continu.",
                            ip_src=ip_src,
                            error=str(exc),
                        )

                    # Explications SHAP : quelles features ont pousse vers "attaque".
                    shap_summary = _format_shap_contributions(shap_contrib)

                    desc = (
                        f"Anomalie comportementale (IA) détectée (confiance {proba:.2f} >= seuil "
                        f"{self.ml_ensemble.confidence_threshold}).\n"
                        f"Caractéristiques: [Taux:{features[0]:.1f} pkts/s, Ports:{int(features[1])}, "
                        f"SYN:{int(features[2])}, UDP:{int(features[3])}, "
                        f"Taille Moy:{int(features[4])} octets, IPsDst:{int(features[5])}, "
                        f"DuréeConn:{features[6]:.1f}s, FlagsTCP:{int(features[7])}, "
                        f"PayloadMoy:{int(features[8])} octets, RatioIO:{features[9]:.2f}, "
                        f"PortsDst/Conn:{features[10]:.1f}, ICMP:{int(features[11])}, "
                        f"VariétéSrcPort:{int(features[12])}, "
                        f"IntervalleMoy:{features[13]:.3f}s, Heure:{int(features[14])}h]."
                        f"{shap_summary}\n"
                        f"Explication: Le modèle d'ensemble ML (RandomForest + Isolation Forest) a identifié "
                        f"un motif de trafic inhabituel qui ne correspond pas au trafic normal appris, "
                        f"suggérant une attaque complexe ou inconnue (zero-day possible)."
                    )

                    # Log JSON structuré avec contributions SHAP pour le SOC.
                    log(
                        logging.INFO,
                        "Alerte ML confirmée avec explications SHAP.",
                        ip_src=ip_src,
                        ml_score=round(proba, 4),
                        shap_top5=shap_contrib and {
                            k: round(v, 4) for k, v in list(shap_contrib.items())[:5]
                        },
                    )
                    return True, desc, "High"

        return False, "Normal", "Info"

    def analyze_packet(self, packet: Packet, data: dict[str, Any]) -> tuple[str, str, str]:
        """
        Analyse un paquet pour détecter les intrusions.

        :param packet: Le paquet Scapy original.
        :param data: Les données extraites du paquet.
        :return: Tuple (type_attaque, decision, severity)
        """
        ip_src = data.get('src_ip')
        now = data['timestamp']

        # 0. Ignorer le trafic Loopback (Auto-blocage)
        if ip_src == "127.0.0.1" or ip_src == "::1":
            return "Normal", "monitor", "Info"

        # 1. Vérification blacklist — IP déjà bloquée signalée immédiatement,
        # avant toute règle de détection (évite de rejouer les compteurs).
        if ip_src and ip_src != 'N/A' and self.prevention.is_blocked(ip_src):
            return "BLOCKED", "drop", "Critical"

        # --- P1 : rate limiting par IP source ---
        # Ignorer les paquets d'une IP en surrégime pour protéger le CPU.
        if ip_src and ip_src != 'N/A':
            if self._is_rate_limited(ip_src, now):
                return "RATE_LIMITED", "drop", "Low"

        # 1.5 Évaluation anticipée du score ML (cache TTL, sans SHAP). Le score
        # est exposé même lorsqu'une règle signature déclenche l'alerte : la
        # colonne « Score ML » du SOC est ainsi renseignée pour tous les
        # événements évalués par le modèle. Les alertes ML proprement dites
        # restent évaluées en 3. avec une inférence complète.
        self.last_ml_score = None
        ml_result: tuple[bool, str, str] = (False, "Normal", "Info")
        if ip_src and ip_src != 'N/A' and self.ml_ensemble.is_trained:
            ml_result = self._check_ml_anomaly(
                data, include_explanation=False, score_only=True
            )

        # 2. Détection périodique du nettoyage des historiques
        if self._should_cleanup(now):
            self.cleanup_histories(now)

        # 2. Détection par Règles (IDS) — exécution INDÉPENDANTE du blocage
        # Un IP déjà bloqué doit continuer à être analysé pour détecter
        # d'autres types d'attaques (ex: DNS tunneling + SYN flood simultanés).
        best_detection: tuple[bool, str, str] | None = None

        # --- Règles de détection (ordre de priorité : spécifique → générique) ---
        detection_checks = [
            self._check_sql_injection,
            self._check_http_attack_tool,
            self._check_syn_flood,
            self._check_port_scan,
            self._check_udp_flood,
            self._check_arp_spoofing,
            self._check_dns_tunneling,
            self._check_dns_exfiltration,
            self._check_beaconing,
            self._check_beaconing_ml,
        ]

        for check_fn in detection_checks:
            is_attack, attack_type, severity = check_fn(data)
            if is_attack and attack_type != "BLOCKED (Pre-check)":
                # Garder la détection la plus sévère
                sev_rank = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
                if best_detection is None or sev_rank.get(severity, 0) > sev_rank.get(best_detection[2], 0):
                    best_detection = (is_attack, attack_type, severity)

        if best_detection:
            _, attack_type, severity = best_detection
            if self._should_alert(ip_src, attack_type, now):
                decision = self._handle_attack(ip_src, attack_type, severity, data)
                return attack_type, decision, severity
            return attack_type, "monitor", severity

        # 3. Détection par Comportement (ML) — résultat déjà calculé en 1.5.
        # SHAP n'est calculé que maintenant, uniquement pour une alerte ML
        # confirmée (l'évaluation initiale ne fait que produire le score).
        if ip_src and ip_src != 'N/A' and ml_result[0]:
            is_attack, attack_type, severity = ml_result
            if is_attack:
                shap_contrib = self.ml_ensemble.explain_with_shap(
                    self.last_ml_features or []
                )
                if shap_contrib:
                    attack_type += _format_shap_contributions(shap_contrib)
                if self._should_alert(ip_src, attack_type, now):
                    decision = self._handle_attack(ip_src, attack_type, severity, data)
                    return attack_type, decision, severity
                return attack_type, "monitor", severity

        # 4. Trafic normal
        return "Normal Traffic", "monitor", "Info"

    def _should_alert(self, ip_src: str, attack_type: str, now: float) -> bool:
        """
        Vérifie si une alerte doit être envoyée en fonction du cooldown.

        :param now: horodatage du paquet courant (data['timestamp']). Le cooldown
            est donc exprimé dans le temps du trafic, pas dans le temps machine :
            en rejeu il reste cohérent avec les autres fenêtres.
        """
        current_time = now
        # On extrait le type d'attaque simplifié pour le cooldown (sans les détails variables)
        simple_type = attack_type.split('(')[0].strip()
        key = (ip_src, simple_type)

        if key in self.recent_alerts:
            last_time = self.recent_alerts[key]
            if current_time - last_time < ALERT_COOLDOWN:
                return False # Cooldown actif

        # Mise à jour du timestamp du dernier envoi
        self.recent_alerts[key] = current_time

        # Nettoyage optionnel des anciennes entrées du dictionnaire (pour éviter une fuite mémoire à long terme)
        if len(self.recent_alerts) > 1000:
            self.recent_alerts = {k: v for k, v in self.recent_alerts.items() if current_time - v < ALERT_COOLDOWN}

        return True

    def _handle_attack(self, ip_src: str, attack_type: str, severity: str, data: dict[str, Any] | None = None) -> str:
        """
        Gère l'action à prendre en cas de détection d'attaque.
        Désormais, retourne 'block' pour les risques élevés, et 'ask' pour les risques moyens.
        """
        if ip_src and ip_src != 'N/A':
            if severity in ["Critical", "High"]:
                # Blocage automatique pour les menaces critiques ou élevées
                return "block"
            elif severity == "Medium":
                # Demande de permission pour les menaces modérées
                return "ask"
            else:
                return "alert"
        else:
            return "alert"

# Exemple d'utilisation (pour les tests)
if __name__ == '__main__':
    # Les tests réels nécessitent les autres modules et un environnement de capture
    print("Ce module est conçu pour être intégré aux autres composants.")
    print("Veuillez exécuter main.py pour un test complet.")