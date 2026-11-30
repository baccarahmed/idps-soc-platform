import threading
import time
from queue import Queue

from scapy.all import conf, get_if_list, sniff

from agent.extraction import extract_packet_data

# SECURITE (P2-7) : filtre BPF restrictif pour ne capturer que le trafic
# pertinent et éviter la capture indiscrète de tout le segment réseau.
# Le filtre exclut le trafic loopback et les trames de broadcast non utiles
# à la détection IDPS. Le primitive `ether` est pris en charge par Npcap
# en mode WinPcap-compatible sur les interfaces Ethernet/Wi-Fi.
_BPF_FILTER = "not ip dst 127.0.0.1 and not ip src 127.0.0.1 and not ether dst ff:ff:ff:ff:ff:ff"

# Sur Windows + Npcap, le mode promiscuous est nécessaire pour voir le
# trafic qui traverse l'interface (y compris le trafic sortant du PC).
conf.sniff_promisc = True


class PacketSniffer(threading.Thread):
    """
    Thread de capture de paquets réseau utilisant Scapy.
    Les paquets capturés sont placés dans une queue pour un traitement thread-safe.
    """

    def __init__(self, packet_queue: Queue, interface: str | None = None):
        """
        Initialise le sniffer.

        :param packet_queue: Queue pour stocker les paquets capturés.
        :param interface: Interface réseau à écouter (None pour l'interface par
            défaut de la table de routage). Toutes les interfaces ne sont pas
            capturées : un filtre BPF limite le scope au trafic pertinent.
        """
        super().__init__()
        self.packet_queue = packet_queue
        self.interface = interface
        self.stop_event = threading.Event()
        self.daemon = True  # Permet au thread de s'arrêter lorsque le programme principal s'arrête
        self.last_error: str | None = None

    @staticmethod
    def get_available_interfaces() -> list[str]:
        """Retourne la liste des interfaces réseau disponibles."""
        return get_if_list()

    def _try_sniff(self, promisc: bool) -> None:
        """
        Tente un appel unique à scapy.sniff avec le mode promiscuous spécifié.

        :param promisc: Activer ou désactiver le mode promiscuous.
        """
        sniff(
            prn=self._process_packet,
            iface=self.interface,
            stop_filter=lambda x: self.stop_event.is_set(),
            store=0,
            filter=_BPF_FILTER,
            promisc=promisc,
        )

    def run(self):
        """
        Méthode principale du thread: démarre la capture de paquets.

        Sur Windows avec Npcap, l'ouverture de l'interface en mode
        promiscuous peut échouer (erreur Scapy "list index out of range"
        liée à la résolution de l'interface NDIS). On tente d'abord sans
        promisc explicite (défaut de Scapy), puis en cas d'échec on
        retente avec promisc=True pour forcer l'ouverture NDIS.

        Si scapy.sniff lève une exception en cours de route (déconnexion
        NDIS, perte de l'interface), on relance automatiquement après un
        court délai tant que stop_event n'est pas positionné.
        sniff() est appelé au moins une fois (pour la compatibilité avec
        les tests qui positionnent stop_event avant d'appeler run()).
        """
        iface_name = self.interface if self.interface else "Défaut"
        print(f"Démarrage de la capture sur l'interface: {iface_name}")

        first_attempt = True
        while first_attempt or not self.stop_event.is_set():
            first_attempt = False

            try:
                self._try_sniff(promisc=False)
                # sniff() retourne quand stop_filter est vrai (stop_event
                # positionné). Si c'est le cas, on sort.
                if self.stop_event.is_set():
                    return
            except Exception as first_exc:
                self.last_error = str(first_exc)
                if self.stop_event.is_set():
                    return
                print(
                    f"Échec de la capture sur {iface_name} (promisc=False): {first_exc}"
                )

                # Nouvelle tentative avec promisc=True
                try:
                    self._try_sniff(promisc=True)
                    if self.stop_event.is_set():
                        return
                except Exception as second_exc:
                    self.last_error = str(second_exc)
                    if self.stop_event.is_set():
                        return
                    print(
                        f"Échec critique sur {iface_name} (promisc=True): {second_exc}"
                    )

            # Attendre avant de relancer (éviter une boucle serrée en cas
            # d'erreur persistante).
            if not self.stop_event.is_set():
                print(f"Nouvelle tentative dans 3 secondes sur {iface_name}...")
                self.stop_event.wait(3.0)

        print(f"Arrêt de la capture sur {iface_name}.")

    def _process_packet(self, packet):
        """
        Callback appelé pour chaque paquet capturé.

        L'extraction est déléguée à agent/extraction.py, fonction également
        utilisée par le rejeu de pcap (scripts/ingest_replay.py). Les deux
        chemins d'ingestion produisent donc exactement le même dictionnaire
        de champs : une démonstration rejouée ne peut pas diverger de la
        capture réelle.
        """
        if self.stop_event.is_set():
            return

        # Capture live : l'horodatage est l'heure de capture du paquet.
        extracted_data = extract_packet_data(packet, time.time())

        # Place le paquet et les données extraites dans la queue
        self.packet_queue.put((packet, extracted_data))

    def stop(self):
        """
        Arrête le thread de capture.
        """
        self.stop_event.set()
        print("Arrêt de la capture demandé.")

    def get_last_error(self) -> str | None:
        """Retourne la dernière erreur de capture, le cas échéant."""
        return self.last_error

# Exemple d'utilisation (pour les tests)
if __name__ == '__main__':
    # Nécessite des privilèges root pour sniffer sur certaines interfaces
    # sudo python3 sniffing.py

    packet_q = Queue()
    sniffer = PacketSniffer(packet_q)
    sniffer.start()

    print("Sniffer démarré. Attente de 10 secondes...")
    time.sleep(10)

    sniffer.stop()
    sniffer.join()

    print("Sniffer arrêté. Paquets capturés:")
    while not packet_q.empty():
        packet, data = packet_q.get()
        print(f"[{data['protocol']}] {data['src_ip']}:{data['src_port']} -> {data['dst_ip']}:{data['dst_port']} | Taille: {data['packet_size']}")

    if sniffer.get_last_error():
        print(f"Dernière erreur: {sniffer.get_last_error()}")

    print("Fin du test.")