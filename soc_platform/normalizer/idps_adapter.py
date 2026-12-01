"""Adaptateur de normalisation des types d'evenements IDPS pour la corrélation SOC.

Le capteur IDPS remonte des libellés bruts en français (ex:
``"SYN Flood détecté (501 paquets syn en 5s)."``) tandis que le moteur de
corrélation SOC attend des codes courts et stables (ex: ``syn_flood``).
Cet adaptateur fait le pont sans dépendre de la base de données ni du
pipeline, afin d'être testable unitairement.
"""

from __future__ import annotations

# Libellé brut (lowercase) -> code court attendu par les règles de corrélation YAML.
# La recherche est une sous-chaîne, donc chaque entrée suffit à reconnaître
# les messages verbeux du capteur (ex: "Tunnel DNS suspect (40 requetes)").
EVENT_TYPE_MAP: dict[str, str] = {
    "syn flood": "syn_flood",
    "udp flood": "udp_flood",
    "scan de ports": "port_scan",
    "arp spoofing": "arp_spoofing",
    "ssh_auth_failure": "ssh_auth_failure",
    "ssh_auth_success": "ssh_auth_success",
    "ssh_bruteforce": "ssh_bruteforce",
    "brute_force": "ssh_auth_failure",
    "brute force": "ssh_auth_failure",
    "dns exfiltration": "dns_exfiltration",
    "exfiltration dns": "dns_exfiltration",
    "exfiltration par dns": "dns_exfiltration",
    "dns tunneling": "dns_tunneling",
    "tunnel dns": "dns_tunneling",
    # F-08 : detections de balisage C2 et d'anomalies ML remontees par l'agent.
    "balisage c2": "c2_beaconing",
    "beaconing": "c2_beaconing",
    "anomalie comportementale": "ml_anomaly",
    "anomalie comportementale (ia)": "ml_anomaly",
    # Option B (TP1/TP2) : detections HTTP cote NIDS et detections hote HIDS.
    "outil d'attaque http": "http_attack_tool",
    "outil d attaque http": "http_attack_tool",
    "http attack tool": "http_attack_tool",
    "nikto": "http_attack_tool",
    "sqlmap": "http_attack_tool",
    "injection sql": "sql_injection",
    "sql injection": "sql_injection",
    "requete sql suspecte": "sql_injection",
    "webshell": "webshell_php",
    "shell php": "webshell_php",
    "creation de compte": "user_account_created",
    "création de compte": "user_account_created",
    "user_account_created": "user_account_created",
    "useradd": "user_account_created",
    "sudoers": "sudoers_tampering",
    "modification de sudoers": "sudoers_tampering",
    "integrite fichier": "file_integrity",
    "intégrité fichier": "file_integrity",
    "file integrity": "file_integrity",
    "fim": "file_integrity",
    "erreur apache": "apache_error",
    "apache error": "apache_error",
    "apache": "apache_error",
    # Suricata IDS (P0-6) : alertes remontees par le capteur Suricata.
    "suricata_alert": "suricata_alert",
    "suricata": "suricata_alert",
}


def normalize_event_type(raw: str | None) -> str:
    """Convertit un libellé de détection IDPS en code court pour le moteur de corrélation.

    La comparaison est insensible à la casse et effectue une recherche de
    sous-chaîne, de sorte qu'un message verbeux comme
    ``"SYN Flood détecté (501 paquets syn en 5s)."`` est reconnu comme
    ``syn_flood``. Retourne ``"unknown"`` quand aucun libellé connu n'est
    détecté ou quand l'entrée est vide/None.

    Si ``raw`` est déjà un code court (valeur du map, ex: ``dns_tunneling``),
    il est retourné tel quel afin d'éviter une double normalisation qui le
    transformerait erronément en ``"unknown"`` (appel depuis le pipeline SOC).
    """
    if not raw:
        return "unknown"
    raw_lower = str(raw).lower()
    # Déjà un code court connu ? Le retourner tel quel (évite la double
    # normalisation qui casserait les underscores).
    if raw_lower in EVENT_TYPE_MAP.values():
        return raw_lower
    for key, value in EVENT_TYPE_MAP.items():
        if key in raw_lower:
            return value
    return "unknown"


def extract_dns_fields(item: dict) -> dict[str, str | int | list[str] | None]:
    """Extrait les champs DNS d'une alerte IDPS brute.

    Les clés attendues dans ``item`` (noms libres selon le capteur) :
      ``dns_query``, ``dns_type``, ``dns_rcode``, ``dns_response_ips``,
      ``dns_ttl``. Retourne un dictionnaire contenant uniquement les clés
      présentes et non nulles, prêt à alimenter un ``NormalizedEvent``.
    """
    dns_keys = ("dns_query", "dns_type", "dns_rcode", "dns_response_ips", "dns_ttl")
    fields: dict[str, str | int | list[str] | None] = {}
    for key in dns_keys:
        if key in item and item[key] is not None:
            fields[key] = item[key]
    return fields


def extract_http_fields(item: dict) -> dict[str, str]:
    """Extrait les champs HTTP d'une alerte (detections Nikto/sqlmap/SQLi)."""
    http_keys = ("http_method", "http_uri", "http_user_agent")
    return {
        key: str(item[key])
        for key in http_keys
        if key in item and item[key] is not None
    }


def extract_host_fields(item: dict) -> dict[str, str]:
    """Extrait les champs hote d'un evenement HIDS (FIM, auth.log, processus)."""
    host_keys = ("file_path", "auth_result", "process_name")
    return {
        key: str(item[key])
        for key in host_keys
        if key in item and item[key] is not None
    }
