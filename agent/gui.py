import time
import tkinter as tk
from collections.abc import Callable
from queue import Queue
from tkinter import filedialog, messagebox, ttk
from typing import Any


class IDPS_GUI:
    """
    Interface graphique (GUI) pour l'IDPS utilisant Tkinter.
    Gère l'affichage en temps réel du trafic, des alertes et de la liste noire.
    """

    def __init__(
        self,
        start_sniffer_cb: Callable,
        stop_sniffer_cb: Callable,
        block_ip_cb: Callable,
        unblock_ip_cb: Callable,
        get_blocked_ips_cb: Callable,
        export_logs_cb: Callable,
        clear_logs_cb: Callable,
        packet_queue: Queue,
        available_interfaces: list[str] = None,
    ):
        """
        Initialise l'interface graphique.
        """
        # Initialisation de la racine Tkinter en PREMIER
        self.root = tk.Tk()
        self.root.title("IPDS")
        self.root.protocol("WM_DELETE_WINDOW", self._on_closing)

        self.start_sniffer = start_sniffer_cb
        self.stop_sniffer = stop_sniffer_cb
        self.block_ip = block_ip_cb
        self.unblock_ip = unblock_ip_cb
        self.get_blocked_ips = get_blocked_ips_cb
        self.export_logs = export_logs_cb
        self.clear_logs = clear_logs_cb
        self.packet_queue = packet_queue
        self.available_interfaces = available_interfaces if available_interfaces else ["Défaut"]

        # Variable pour la plage de scan
        self.scan_range_var = tk.StringVar(value="")

        self.is_running = False
        self.max_traffic_rows = 500  # Augmenté pour une meilleure visibilité
        self.last_packet_time = 0
        self.all_packets_buffer: list[dict[str, Any]] = []
        self.pending_updates: list[dict[str, Any]] = (
            []
        )  # Stocke les paquets en attente de mise à jour GUI

        # Variables de filtrage
        self.filter_src_ip = tk.StringVar()
        self.filter_dst_ip = tk.StringVar()
        self.filter_port = tk.StringVar()
        self.filter_protocol = tk.StringVar(value="Tous")
        self.filter_time_start = tk.StringVar()  # Format HH:MM:SS
        self.filter_time_end = tk.StringVar()  # Format HH:MM:SS

        # Ajout de traces pour le filtrage dynamique
        for var in [
            self.filter_src_ip,
            self.filter_dst_ip,
            self.filter_port,
            self.filter_protocol,
            self.filter_time_start,
            self.filter_time_end,
        ]:
            var.trace_add("write", lambda *args: self._apply_filters())

        self._create_widgets()
        self._update_gui()  # Démarrer la boucle de rafraîchissement

    def _create_widgets(self):
        """Crée tous les composants de l'interface."""

        # --- Notebook pour les onglets ---
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(expand=True, fill="both", padx=10, pady=10)

        # Onglet Principal
        self.main_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.main_tab, text="Surveillance & Logs")

        self._create_main_tab_widgets()

        # --- Barre de statut ---
        self.status_var = tk.StringVar(value="Système prêt.")
        self.status_bar = ttk.Label(
            self.root, textvariable=self.status_var, relief=tk.SUNKEN, anchor=tk.W
        )
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)

    def _create_main_tab_widgets(self):
        """Crée les widgets de l'onglet principal."""
        main_frame = ttk.Frame(self.main_tab, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        self.main_tab.columnconfigure(0, weight=1)
        self.main_tab.rowconfigure(0, weight=1)

        # --- Cadre des contrôles ---
        control_frame = ttk.LabelFrame(main_frame, text="Contrôles et Interface", padding="5")
        control_frame.grid(row=0, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=5)

        # Sélection de l'interface
        ttk.Label(control_frame, text="Interface:").grid(row=0, column=0, padx=5, pady=5)
        self.interface_var = tk.StringVar(value=self.available_interfaces[0])
        self.interface_combo = ttk.Combobox(
            control_frame,
            textvariable=self.interface_var,
            values=self.available_interfaces,
            state="readonly",
            width=30,
        )
        self.interface_combo.grid(row=0, column=1, padx=5, pady=5)

        self.start_button = ttk.Button(
            control_frame,
            text="▶ Démarrer Surveillance",
            command=self._handle_start,
            style="Green.TButton",
        )
        self.start_button.grid(row=0, column=2, padx=5, pady=5)

        self.stop_button = ttk.Button(
            control_frame,
            text="⏹ Arrêter Surveillance",
            command=self._handle_stop,
            state=tk.DISABLED,
            style="Red.TButton",
        )
        self.stop_button.grid(row=0, column=3, padx=5, pady=5)

        ttk.Button(control_frame, text="📄 Exporter Logs", command=self._handle_export_logs).grid(
            row=0, column=4, padx=5, pady=5
        )
        ttk.Button(control_frame, text="🗑 Effacer Logs", command=self._handle_clear_logs).grid(
            row=0, column=5, padx=5, pady=5
        )

        # --- Cadre des filtres ---
        filter_frame = ttk.LabelFrame(main_frame, text="Filtres d'affichage du Trafic", padding="5")
        filter_frame.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=5)

        # Ligne 1 des filtres
        ttk.Label(filter_frame, text="IP Source:").grid(row=0, column=0, padx=2)
        ttk.Entry(filter_frame, textvariable=self.filter_src_ip, width=15).grid(
            row=0, column=1, padx=5
        )

        ttk.Label(filter_frame, text="IP Dest:").grid(row=0, column=2, padx=2)
        ttk.Entry(filter_frame, textvariable=self.filter_dst_ip, width=15).grid(
            row=0, column=3, padx=5
        )

        ttk.Label(filter_frame, text="Port:").grid(row=0, column=4, padx=2)
        ttk.Entry(filter_frame, textvariable=self.filter_port, width=8).grid(
            row=0, column=5, padx=5
        )

        ttk.Label(filter_frame, text="Protocole:").grid(row=0, column=6, padx=2)
        ttk.Combobox(
            filter_frame,
            textvariable=self.filter_protocol,
            values=["Tous", "TCP", "UDP", "ICMP", "ARP", "DNS"],
            width=10,
            state="readonly",
        ).grid(row=0, column=7, padx=5)

        # Ligne 2 des filtres
        ttk.Label(filter_frame, text="Heure Début (HH:MM:SS):").grid(
            row=1, column=0, padx=2, pady=5
        )
        ttk.Entry(filter_frame, textvariable=self.filter_time_start, width=12).grid(
            row=1, column=1, padx=5
        )

        ttk.Label(filter_frame, text="Heure Fin (HH:MM:SS):").grid(row=1, column=2, padx=2, pady=5)
        ttk.Entry(filter_frame, textvariable=self.filter_time_end, width=12).grid(
            row=1, column=3, padx=5
        )

        ttk.Button(filter_frame, text="Reset Filtres", command=self._reset_filters).grid(
            row=1, column=7, padx=5
        )

        # Styles personnalisés
        self.root.style = ttk.Style()
        self.root.style.configure("Red.TButton", foreground="red")
        self.root.style.configure("Green.TButton", foreground="green")

        # --- Cadre du trafic en temps réel ---
        traffic_frame = ttk.LabelFrame(main_frame, text="Trafic Réseau en Temps Réel", padding="5")
        traffic_frame.grid(row=2, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), padx=5, pady=5)
        main_frame.columnconfigure(0, weight=3)
        main_frame.rowconfigure(2, weight=1)

        # Treeview pour le trafic
        columns = ("timestamp", "src_ip", "dst_ip", "protocol", "src_port", "dst_port", "size")
        self.traffic_tree = ttk.Treeview(traffic_frame, columns=columns, show="headings")
        self.traffic_tree.heading("timestamp", text="Heure")
        self.traffic_tree.heading("src_ip", text="IP Source")
        self.traffic_tree.heading("dst_ip", text="IP Dest.")
        self.traffic_tree.heading("protocol", text="Protocole")
        self.traffic_tree.heading("src_port", text="Port Source")
        self.traffic_tree.heading("dst_port", text="Port Dest.")
        self.traffic_tree.heading("size", text="Taille (octets)")

        # Configuration des colonnes
        self.traffic_tree.column("timestamp", width=100, anchor="center")
        self.traffic_tree.column("src_ip", width=100, anchor="center")
        self.traffic_tree.column("dst_ip", width=100, anchor="center")
        self.traffic_tree.column("protocol", width=70, anchor="center")
        self.traffic_tree.column("src_port", width=70, anchor="center")
        self.traffic_tree.column("dst_port", width=70, anchor="center")
        self.traffic_tree.column("size", width=70, anchor="center")

        self.traffic_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        traffic_frame.columnconfigure(0, weight=1)
        traffic_frame.rowconfigure(0, weight=1)

        # Scrollbar
        traffic_scrollbar = ttk.Scrollbar(
            traffic_frame, orient=tk.VERTICAL, command=self.traffic_tree.yview
        )
        self.traffic_tree.configure(yscrollcommand=traffic_scrollbar.set)
        traffic_scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))

        # --- Cadre des alertes et de la liste noire ---
        side_frame = ttk.Frame(main_frame, padding="5")
        side_frame.grid(row=2, column=1, sticky=(tk.N, tk.S, tk.E, tk.W), padx=5, pady=5)
        main_frame.columnconfigure(1, weight=1)

        # Zone d'alertes
        alert_frame = ttk.LabelFrame(side_frame, text="Alertes et Journalisation", padding="5")
        alert_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), pady=5)
        side_frame.rowconfigure(0, weight=2)
        side_frame.columnconfigure(0, weight=1)

        self.alert_text = tk.Text(alert_frame, height=15, width=50, state=tk.DISABLED, wrap=tk.WORD)
        self.alert_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        alert_frame.columnconfigure(0, weight=1)
        alert_frame.rowconfigure(0, weight=1)

        # Configuration des tags de couleur
        self.alert_text.tag_config("alert", foreground="orange")
        self.alert_text.tag_config("block", foreground="red", font=("TkDefaultFont", 10, "bold"))
        self.alert_text.tag_config("normal", foreground="green")
        self.alert_text.tag_config(
            "critical", foreground="purple", font=("TkDefaultFont", 10, "bold")
        )
        self.alert_text.tag_config("high", foreground="red")
        self.alert_text.tag_config("medium", foreground="orange")
        self.alert_text.tag_config("low", foreground="blue")
        self.alert_text.tag_config("info", foreground="green")

        # Liste des IP bloquées
        blacklist_frame = ttk.LabelFrame(
            side_frame, text="Liste des IP Bloquées (IPS)", padding="5"
        )
        blacklist_frame.grid(row=1, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), pady=5)
        side_frame.rowconfigure(1, weight=1)

        self.blacklist_listbox = tk.Listbox(blacklist_frame, height=10)
        self.blacklist_listbox.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), columnspan=2)
        blacklist_frame.columnconfigure(0, weight=1)
        blacklist_frame.rowconfigure(0, weight=1)

        # Boutons de gestion de la liste noire
        ttk.Button(
            blacklist_frame, text="Débloquer IP Sélectionnée", command=self._handle_unblock_ip
        ).grid(row=1, column=0, sticky=tk.W, pady=5)

        # Champ pour bloquer manuellement
        self.ip_to_block_entry = ttk.Entry(blacklist_frame, width=15)
        self.ip_to_block_entry.grid(row=2, column=0, sticky=tk.W, pady=5)
        ttk.Button(
            blacklist_frame, text="Bloquer IP Manuellement", command=self._handle_block_ip_manual
        ).grid(row=2, column=1, sticky=tk.W, padx=5, pady=5)

        self._refresh_blacklist_display()

    def _reset_filters(self):
        """Réinitialise tous les filtres d'affichage."""
        self.filter_src_ip.set("")
        self.filter_dst_ip.set("")
        self.filter_port.set("")
        self.filter_protocol.set("Tous")
        self.filter_time_start.set("")
        self.filter_time_end.set("")
        self._log_alert("Filtres réinitialisés.", "normal")

    def _handle_start(self):
        """Gère l'action du bouton Démarrer."""
        if not self.is_running:
            selected_iface = self.interface_var.get()
            if selected_iface == "Défaut":
                selected_iface = None

            self.start_sniffer(selected_iface)
            self.is_running = True
            self.start_button.config(state=tk.DISABLED)
            self.interface_combo.config(state=tk.DISABLED)
            self.stop_button.config(state=tk.NORMAL)

            iface_name = selected_iface if selected_iface else "l'interface par défaut"
            self._log_alert(f"Surveillance démarrée sur {iface_name}.", "normal")

    def _handle_stop(self):
        """Gère l'arrêt de la surveillance."""
        self.stop_sniffer()
        self.is_running = False
        self.start_button.config(state=tk.NORMAL)
        self.stop_button.config(state=tk.DISABLED)
        self.interface_combo.config(state="readonly")
        self.status_var.set("Surveillance arrêtée.")
        self._log_alert("Surveillance réseau arrêtée.", "normal")

    def _handle_export_logs(self):
        """Gère l'exportation des logs."""
        filepath = filedialog.asksaveasfilename(
            defaultextension=".log", filetypes=[("Log files", "*.log")]
        )
        if filepath:
            try:
                self.export_logs(filepath)
                messagebox.showinfo("Exportation", "Les logs ont été exportés avec succès.")
            except Exception as e:
                messagebox.showerror("Erreur", f"Échec de l'exportation : {e}")

    def _handle_clear_logs(self):
        """Gère l'action du bouton Effacer Logs."""
        if self.clear_logs():
            self._log_alert("Logs effacés avec succès.", "normal")
            self.alert_text.config(state=tk.NORMAL)
            self.alert_text.delete("1.0", tk.END)
            self.alert_text.config(state=tk.DISABLED)
        else:
            self._log_alert("Erreur lors de l'effacement des logs.", "block")

    def _handle_block_ip_manual(self):
        """Gère le blocage manuel d'une IP."""
        ip = self.ip_to_block_entry.get().strip()
        if ip:
            if self.block_ip(ip):
                self._log_alert(f"IP {ip} bloquée manuellement.", "block")
                self._refresh_blacklist_display()
            else:
                self._log_alert(f"IP {ip} déjà bloquée.", "alert")
            self.ip_to_block_entry.delete(0, tk.END)

    def _handle_unblock_ip(self):
        """Gère le déblocage d'une IP sélectionnée."""
        try:
            selected_index = self.blacklist_listbox.curselection()[0]
            ip = self.blacklist_listbox.get(selected_index)
            if self.unblock_ip(ip):
                self._log_alert(f"IP {ip} débloquée manuellement.", "normal")
                self._refresh_blacklist_display()
        except IndexError:
            pass  # Aucune sélection

    def _refresh_blacklist_display(self):
        """Met à jour l'affichage de la liste noire."""
        self.blacklist_listbox.delete(0, tk.END)
        for ip in sorted(list(self.get_blocked_ips())):
            self.blacklist_listbox.insert(tk.END, ip)

    def _log_alert(self, message: str, tag: str = "normal"):
        """Ajoute un message à la zone d'alertes."""
        self.alert_text.config(state=tk.NORMAL)
        timestamp = time.strftime("[%H:%M:%S] ")
        self.alert_text.insert(tk.END, timestamp + message + "\n", tag)
        self.alert_text.see(tk.END)  # Scroll vers le bas
        self.alert_text.config(state=tk.DISABLED)

    def _update_gui(self):
        """Boucle de rafraîchissement de l'interface (thread-safe)."""

        # Traitement des paquets dans la queue (limité par cycle pour la performance)
        processed_count = 0
        max_per_cycle = 100  # Augmenté pour éviter l'accumulation dans la queue

        while not self.packet_queue.empty() and processed_count < max_per_cycle:
            try:
                # data_for_gui est un tuple (data_dict, log_message, decision)
                data_for_gui = self.packet_queue.get_nowait()
                processed_count += 1
                data_dict, log_message, decision = data_for_gui

                # 1. Mise à jour du tableau de trafic (avec filtrage)
                self._update_traffic_table(data_dict)
                self.last_packet_time = data_dict["timestamp"]

                # 2. Mise à jour de la zone d'alertes
                # (On affiche toujours les alertes de blocage/alerte, même si filtrées dans le tableau)
                if decision in ["alert", "block", "ask"] or "Normal" not in log_message:
                    # On détermine le tag en fonction de la sévérité présente dans le message
                    tag = "info"
                    if "Critical" in log_message:
                        tag = "critical"
                    elif "High" in log_message:
                        tag = "high"
                    elif "Medium" in log_message:
                        tag = "medium"
                    elif "Low" in log_message:
                        tag = "low"

                    # Exception pour le blocage qui reste très visible
                    if decision == "block" or decision == "ask":
                        tag = "block"

                    self.alert_text.config(state=tk.NORMAL)
                    self.alert_text.insert(tk.END, log_message + "\n", tag)
                    self.alert_text.see(tk.END)
                    self.alert_text.config(state=tk.DISABLED)

                # 3. Demande de permission ou Notification de blocage
                if decision in ["ask", "block"] and "Normal" not in log_message:
                    # On évite de redemander pour une IP déjà bloquée (le message de drop ne doit pas déclencher de popup)
                    if "Packet Dropped" in log_message or "BLOCKED" in log_message:
                        # On rafraîchit quand même la liste au cas où
                        if decision == "block":
                            self._refresh_blacklist_display()
                        continue

                    src_ip = data_dict.get("src_ip", "N/A")

                    # Format attendu: timestamp | IP | attack_type | severity | decision
                    try:
                        parts = log_message.split("|")
                        severity = parts[3].strip()
                        explanation = parts[2].strip()
                    except:
                        severity = "Inconnue"
                        explanation = "Activité suspecte détectée."

                    if decision == "ask":
                        # Cas classique : Demande avant blocage (Risque Medium)
                        title = f"🚨 Alerte de Sécurité {severity} (IPS)"
                        message = (
                            f"L'IDPS a détecté une menace sur votre réseau :\n\n"
                            f"🌐 SOURCE : {src_ip}\n"
                            f"📊 SÉVÉRITÉ : {severity}\n\n"
                            f"🔍 DÉTAILS :\n{explanation}\n\n"
                            f"Voulez-vous BLOQUER cette adresse IP et l'ajouter à la liste noire ?"
                        )

                        if messagebox.askyesno(title, message, icon="warning"):
                            self.block_ip(src_ip)
                            self._log_alert(
                                f"Utilisateur a CONFIRMÉ le blocage de {src_ip}", "block"
                            )
                            self._refresh_blacklist_display()
                        else:
                            self._log_alert(
                                f"Utilisateur a IGNORÉ l'alerte pour {src_ip}", "normal"
                            )

                    elif decision == "block":
                        # Nouveau : Notification après blocage automatique (Risque High/Critical)
                        title = f"🛡️ Blocage Automatique {severity} (IPS)"
                        message = (
                            f"L'IDPS a AUTOMATIQUEMENT bloqué une menace critique :\n\n"
                            f"🌐 SOURCE : {src_ip}\n"
                            f"📊 SÉVÉRITÉ : {severity}\n\n"
                            f"🔍 DÉTAILS :\n{explanation}\n\n"
                            f"L'adresse IP a été bannie pour protéger votre système.\n"
                            f"Souhaitez-vous MAINTENIR le blocage ?"
                        )

                        # Si l'utilisateur dit NON, on débloque
                        if not messagebox.askyesno(title, message, icon="error", default="yes"):
                            self.unblock_ip(src_ip)
                            self._log_alert(
                                f"Utilisateur a ANNULÉ le blocage automatique de {src_ip}", "normal"
                            )
                            self._refresh_blacklist_display()
                        else:
                            self._log_alert(
                                f"Utilisateur a VALIDÉ le blocage automatique de {src_ip}", "block"
                            )

                # 4. Mise à jour de la liste noire si une IP a été bloquée automatiquement (pour compatibilité)
                if decision == "block":
                    self._refresh_blacklist_display()

            except Exception as e:
                # Log l'erreur pour débogage
                print(f"Erreur GUI update: {e}")

        # Mise à jour du statut
        if self.is_running:
            if self.last_packet_time > 0:
                t_diff = time.time() - self.last_packet_time
                t_str = time.strftime("%H:%M:%S", time.localtime(self.last_packet_time))
                self.status_var.set(
                    f"Surveillance active | Dernier paquet : {t_str} ({int(t_diff)}s)"
                )
            else:
                self.status_var.set("Surveillance active | En attente de paquets...")
        else:
            self.status_var.set("Surveillance arrêtée.")

        # Planifier le prochain rafraîchissement
        self.root.after(100, self._update_gui)

    def _apply_filters(self):
        """Applique les filtres sur l'ensemble du buffer de paquets."""
        # Nettoyage du tableau
        for item in self.traffic_tree.get_children():
            self.traffic_tree.delete(item)

        # Ré-insertion des paquets qui correspondent aux filtres
        # On parcourt à l'envers car on veut les plus récents en haut
        for data in reversed(self.all_packets_buffer):
            self._insert_if_matches(data)

    def _insert_if_matches(self, data: dict[str, Any]):
        """Insère un paquet dans le tableau s'il correspond aux filtres."""
        src_ip = data.get("src_ip", "")
        dst_ip = data.get("dst_ip", "")
        src_port = str(data.get("src_port", ""))
        dst_port = str(data.get("dst_port", ""))
        protocol = data.get("protocol", "")
        timestamp = data.get("timestamp", time.time())
        time_str = time.strftime("%H:%M:%S", time.localtime(timestamp))

        # Filtre IP Source
        f_src = self.filter_src_ip.get().strip()
        if f_src and f_src not in src_ip:
            return

        # Filtre IP Dest
        f_dst = self.filter_dst_ip.get().strip()
        if f_dst and f_dst not in dst_ip:
            return

        # Filtre Port (Source ou Destination)
        f_port = self.filter_port.get().strip()
        if f_port and (f_port != src_port and f_port != dst_port):
            return

        # Filtre Protocole
        f_proto = self.filter_protocol.get()
        if f_proto != "Tous" and f_proto != protocol:
            return

        # Filtre Plage Horaire
        f_t_start = self.filter_time_start.get().strip()
        f_t_end = self.filter_time_end.get().strip()
        if f_t_start and time_str < f_t_start:
            return
        if f_t_end and time_str > f_t_end:
            return

        # Insertion
        self.traffic_tree.insert(
            "",
            tk.END,
            values=(time_str, src_ip, dst_ip, protocol, src_port, dst_port, data["packet_size"]),
        )

    def _update_traffic_table(self, data: dict[str, Any]):
        """Ajoute un paquet à la file d'attente de mise à jour."""
        self.pending_updates.append(data)

    def _update_traffic_table_immediate(self, data: dict[str, Any]):
        """Ajoute réellement un paquet au buffer et l'insère dans le tableau."""
        # Ajout au buffer
        self.all_packets_buffer.append(data)
        if len(self.all_packets_buffer) > self.max_traffic_rows:
            self.all_packets_buffer.pop(0)

        # Vérification si on doit l'insérer immédiatement
        # Note: Pour éviter de tout recalculer à chaque paquet, on insère juste le nouveau s'il matche
        # mais si l'utilisateur vient de changer un filtre, _apply_filters s'en est déjà chargé.

        # On vérifie les filtres pour le nouveau paquet
        src_ip = data.get("src_ip", "")
        dst_ip = data.get("dst_ip", "")
        src_port = str(data.get("src_port", ""))
        dst_port = str(data.get("dst_port", ""))
        protocol = data.get("protocol", "")
        timestamp = data.get("timestamp", time.time())
        time_str = time.strftime("%H:%M:%S", time.localtime(timestamp))

        f_src = self.filter_src_ip.get().strip()
        if f_src and f_src not in src_ip:
            return
        f_dst = self.filter_dst_ip.get().strip()
        if f_dst and f_dst not in dst_ip:
            return
        f_port = self.filter_port.get().strip()
        if f_port and (f_port != src_port and f_port != dst_port):
            return
        f_proto = self.filter_protocol.get()
        if f_proto != "Tous" and f_proto != protocol:
            return
        f_t_start = self.filter_time_start.get().strip()
        f_t_end = self.filter_time_end.get().strip()
        if f_t_start and time_str < f_t_start:
            return
        if f_t_end and time_str > f_t_end:
            return

        # Insertion en haut (0)
        self.traffic_tree.insert(
            "",
            0,
            values=(time_str, src_ip, dst_ip, protocol, src_port, dst_port, data["packet_size"]),
        )

        # Limitation de l'affichage
        if len(self.traffic_tree.get_children()) > self.max_traffic_rows:
            self.traffic_tree.delete(self.traffic_tree.get_children()[-1])

    def _on_closing(self):
        """Gère la fermeture de la fenêtre."""
        self._handle_stop()  # Assurez-vous que le sniffer est arrêté
        self.root.destroy()

    def run(self):
        """Démarre la boucle principale de l'interface."""
        self._periodic_gui_update()  # Lance la mise à jour périodique
        self.root.mainloop()

    def _periodic_gui_update(self):
        """Met à jour la GUI par paquets pour améliorer les performances."""
        if self.pending_updates:
            # On ne prend que les 50 derniers pour ne pas bloquer la GUI
            to_process = self.pending_updates[:50]
            self.pending_updates = self.pending_updates[50:]

            for data in to_process:
                self._update_traffic_table_immediate(data)

        # Prochaine mise à jour dans 100ms
        self.root.after(100, self._periodic_gui_update)


# Exemple d'utilisation (pour les tests)
if __name__ == "__main__":
    # Fonctions factices pour le test
    def mock_start():
        print("Sniffer démarré (Mock)")

    def mock_stop():
        print("Sniffer arrêté (Mock)")

    def mock_block(ip):
        if ip not in mock_blocked_ips:
            mock_blocked_ips.add(ip)
            return True
        return False

    def mock_unblock(ip):
        if ip in mock_blocked_ips:
            mock_blocked_ips.remove(ip)
            return True
        return False

    def mock_get_blocked():
        return mock_blocked_ips

    def mock_export(path):
        print(f"Export vers {path} (Mock)")

    def mock_clear():
        print("Logs effacés (Mock)")
        return True

    mock_blocked_ips = set(["1.1.1.1", "8.8.8.8"])
    mock_queue = Queue()

    # Simulation de données de paquets
    mock_queue.put(
        (
            {
                "timestamp": time.time(),
                "src_ip": "192.168.1.10",
                "dst_ip": "8.8.8.8",
                "protocol": "DNS",
                "src_port": 54321,
                "dst_port": 53,
                "packet_size": 75,
            },
            "2026-01-16 10:00:00 | 192.168.1.10 | Normal Traffic | monitor",
            "monitor",
        )
    )
    mock_queue.put(
        (
            {
                "timestamp": time.time(),
                "src_ip": "10.0.0.5",
                "dst_ip": "192.168.1.1",
                "protocol": "TCP",
                "src_port": 12345,
                "dst_port": 80,
                "packet_size": 60,
            },
            "2026-01-16 10:00:01 | 10.0.0.5 | SYN Flood | block",
            "block",
        )
    )

    gui = IDPS_GUI(
        mock_start,
        mock_stop,
        mock_block,
        mock_unblock,
        mock_get_blocked,
        mock_export,
        mock_clear,
        mock_queue,
    )
    gui.run()
