"""Dashboard SOC natif Streamlit.

Interface analyste en français, design sombre cohérent avec le design system
AGENTS.md. Appelle l'API FastAPI SOC via httpx avec authentification X-API-Key.

Sections :
  * Vue d'ensemble : KPIs + timeline événements
  * Capteurs : répartition par segment
  * Règles : liste des règles de corrélation YAML
  * Événements : tableau avec filtres + pagination
  * Enrichissement TI : verdicts Threat Intelligence (VirusTotal, AbuseIPDB, GreyNoise, OTX)
  * Santé du SIEM : Postgres, Redis, Worker
"""

from __future__ import annotations

import logging
import os
from datetime import UTC, datetime

import httpx
import streamlit as st

# ------------------------------------------------------------------ Configuration
SOC_API_URL = os.environ.get("SOC_API_URL", "http://localhost:8001").rstrip("/")
SOC_API_KEY = os.environ.get("SOC_API_KEY", "")

REQUEST_TIMEOUT = 10.0
logger = logging.getLogger(__name__)

SEVERITY_COLORS = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#f59e0b",
    "low": "#3b82f6",
    "info": "#38bdf8",
}

VERDICT_COLORS = {
    "malicious": "#ef4444",
    "suspicious": "#f59e0b",
    "info": "#38bdf8",
    "clean": "#22c55e",
    "unknown": "#64748b",
    "no_keys_configured": "#64748b",
    "error": "#64748b",
}

# ------------------------------------------------------------------ CSS du design system
_CSS = """
<style>
:root {
  --bg: #0b0d12;
  --bg-surface: #11141c;
  --bg-card: #161b24;
  --bg-hover: #1c2330;
  --border: #262e3a;
  --border-focus: #3b82f6;
  --text: #e5e7eb;
  --text-muted: #94a3b8;
  --text-dim: #64748b;
  --accent: #3b82f6;
  --critical: #ef4444;
  --high: #f97316;
  --medium: #f59e0b;
  --low: #3b82f6;
  --info: #38bdf8;
  --radius: 10px;
  --transition: 150ms ease;
}
.stApp { background: var(--bg); color: var(--text); }
.block-container { padding-top: 1rem; padding-bottom: 2rem; max-width: 1400px; }
[data-testid="stMetricValue"] { font-family: "JetBrains Mono", ui-monospace, monospace; }
[data-testid="stMetricDelta"] { font-size: 0.875rem; }
.soc-card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 1rem 1.25rem;
  margin-bottom: 1rem;
  box-shadow: 0 1px 3px rgba(0,0,0,0.4);
}
.soc-card h3 { margin: 0 0 0.5rem 0; font-size: 0.875rem; text-transform: uppercase; letter-spacing: -0.02em; color: var(--text-muted); }
.soc-card .value { font-size: 2rem; font-weight: 600; font-family: "JetBrains Mono", ui-monospace, monospace; color: var(--text); }
.soc-chip {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 12px;
  font-size: 0.75rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: -0.01em;
}
.soc-chip-critical { background: rgba(239,68,68,0.15); color: #ef4444; border: 1px solid rgba(239,68,68,0.3); }
.soc-chip-high { background: rgba(249,115,22,0.15); color: #f97316; border: 1px solid rgba(249,115,22,0.3); }
.soc-chip-medium { background: rgba(245,158,11,0.15); color: #f59e0b; border: 1px solid rgba(245,158,11,0.3); }
.soc-chip-low { background: rgba(59,130,246,0.15); color: #3b82f6; border: 1px solid rgba(59,130,246,0.3); }
.soc-chip-info { background: rgba(56,189,248,0.15); color: #38bdf8; border: 1px solid rgba(56,189,248,0.3); }
.soc-chip-malicious { background: rgba(239,68,68,0.2); color: #ef4444; }
.soc-chip-suspicious { background: rgba(245,158,11,0.2); color: #f59e0b; }
.soc-chip-clean { background: rgba(34,197,94,0.2); color: #22c55e; }
.soc-chip-unknown { background: rgba(100,116,139,0.2); color: #94a3b8; }
.soc-chip-error { background: rgba(100,116,139,0.2); color: #94a3b8; }
.soc-table { width: 100%; border-collapse: collapse; font-size: 0.875rem; }
.soc-table th {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  color: var(--text-muted);
  font-size: 0.75rem;
  text-transform: uppercase;
  letter-spacing: -0.01em;
}
.soc-table td {
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  color: var(--text);
}
.soc-table tr:hover { background: var(--bg-hover); }
.soc-mono { font-family: "JetBrains Mono", ui-monospace, monospace; font-size: 0.875rem; }
.empty-state {
  text-align: center;
  padding: 3rem 1rem;
  color: var(--text-muted);
}
.error-banner {
  background: rgba(239,68,68,0.1);
  border: 1px solid rgba(239,68,68,0.3);
  color: #ef4444;
  padding: 1rem 1.25rem;
  border-radius: var(--radius);
  margin-bottom: 1rem;
}
</style>
"""

st.set_page_config(
    page_title="IDPS / SOC — Tableau de bord analyste", page_icon="🛡️", layout="wide"
)
st.markdown(_CSS, unsafe_allow_html=True)


# ------------------------------------------------------------------ Helpers API
def _headers() -> dict[str, str]:
    """Construit les en-têtes HTTP avec authentification X-API-Key.

    La clé est lue depuis st.session_state (saisie utilisateur dans la sidebar)
    avec fallback sur la variable d'environnement SOC_API_KEY.
    """
    h = {"Accept": "application/json"}
    api_key = st.session_state.get("soc_api_key") or SOC_API_KEY
    if api_key:
        h["X-API-Key"] = api_key
    return h


def _api_get(path: str, params: dict | None = None) -> dict | list | None:
    """Appel GET vers l'API SOC. Retourne None en cas d'erreur."""
    try:
        with httpx.Client(timeout=REQUEST_TIMEOUT) as client:
            resp = client.get(f"{SOC_API_URL}{path}", headers=_headers(), params=params)
            resp.raise_for_status()
            return resp.json()
    except Exception as exc:  # noqa: BLE001 - F-30 : detail journalisé, jamais affiché
        logger.warning("Erreur API %s : %s", path, exc)
        st.error("Erreur API : données indisponibles (voir les journaux serveur).")
        return None


def sev_chip(severity: str | None) -> str:
    """Retourne le HTML d'une puce de sévérité."""
    sev = (severity or "info").lower()
    cls = f"soc-chip-{sev}" if sev in SEVERITY_COLORS else "soc-chip-unknown"
    return f'<span class="soc-chip {cls}">{sev or "Info"}</span>'


def verdict_chip(verdict: str | None) -> str:
    """Retourne le HTML d'une puce de verdict TI."""
    v = (verdict or "unknown").lower()
    cls = f"soc-chip-{v}" if v in VERDICT_COLORS else "soc-chip-unknown"
    return f'<span class="soc-chip {cls}">{v or "Inconnu"}</span>'


def format_ts(iso: str | None) -> str:
    if not iso:
        return "–"
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        return dt.astimezone(UTC).strftime("%d/%m/%Y %H:%M")
    except Exception:
        return str(iso)


# ------------------------------------------------------------------ Sidebar : authentification + navigation
with st.sidebar:
    st.markdown("### 🛡️ IDPS SOC")
    st.caption("Console analyste — Plateforme SOC")

    st.divider()
    st.subheader("🔐 Authentification")
    if not SOC_API_KEY:
        api_key_input = st.text_input(
            "Clé API SOC",
            type="password",
            placeholder="X-API-Key",
            key="sidebar_api_key_input",
        )
        if st.button(
            "Connexion", use_container_width=True, type="primary", key="sidebar_login_button"
        ):
            if api_key_input:
                st.session_state["soc_api_key"] = api_key_input
                st.rerun()
            else:
                st.error("Veuillez saisir une clé API.")
    else:
        st.success("Clé API configurée (variable d'environnement).")

    # Priorité : variable d'environnement, puis session state
    effective_key = SOC_API_KEY or st.session_state.get("soc_api_key", "")

    st.divider()
    st.subheader("📊 Navigation")
    page = st.radio(
        "Vue",
        [
            "Vue d'ensemble",
            "Capteurs",
            "Règles",
            "Événements",
            "Enrichissement TI",
            "Santé du SIEM",
        ],
        label_visibility="collapsed",
        key="sidebar_page_radio",
    )

    st.divider()
    st.caption(f"API : {SOC_API_URL}")

# ------------------------------------------------------------------ Guard : clé API requise
if not effective_key:
    st.info(
        "Veuillez saisir votre clé API SOC dans la barre latérale pour accéder au tableau de bord."
    )
    st.stop()

# ------------------------------------------------------------------ PAGE : Vue d'ensemble
if page == "Vue d'ensemble":
    st.title("🛡️ Vue d'ensemble")
    st.caption("État global de la plateforme SOC et métriques clés.")

    stats = _api_get("/stats/overview")
    if stats is None:
        st.stop()

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.markdown('<div class="soc-card">', unsafe_allow_html=True)
        st.metric("Événements ingérés (24h)", stats.get("total_events", 0))
        st.markdown("</div>", unsafe_allow_html=True)
    with col2:
        st.markdown('<div class="soc-card">', unsafe_allow_html=True)
        st.metric("Alertes actives", stats.get("total_alerts", 0))
        st.markdown("</div>", unsafe_allow_html=True)
    with col3:
        st.markdown('<div class="soc-card">', unsafe_allow_html=True)
        st.metric("Incidents ouverts", stats.get("total_incidents", 0))
        st.markdown("</div>", unsafe_allow_html=True)
    with col4:
        st.markdown('<div class="soc-card">', unsafe_allow_html=True)
        st.metric("IP bloquées", stats.get("total_blocked", 0))
        st.markdown("</div>", unsafe_allow_html=True)

    st.divider()

    col_left, col_right = st.columns([2, 1])

    with col_left:
        st.markdown('<div class="soc-card">', unsafe_allow_html=True)
        st.subheader("📈 Événements par heure (24h)")
        timeline = _api_get("/stats/timeline", {"hours": 24})
        if timeline:
            import pandas as pd

            df = pd.DataFrame(timeline)
            df["hour"] = pd.to_datetime(df["hour"])
            st.line_chart(df.set_index("hour")["count"], use_container_width=True)
        else:
            st.markdown(
                '<div class="empty-state">Aucune donnée de timeline.</div>', unsafe_allow_html=True
            )
        st.markdown("</div>", unsafe_allow_html=True)

    with col_right:
        st.markdown('<div class="soc-card">', unsafe_allow_html=True)
        st.subheader("🎯 Répartition par sévérité")
        alerts_by_sev = _api_get("/stats/alerts-by-severity")
        if alerts_by_sev:
            import pandas as pd

            df = pd.DataFrame(alerts_by_sev)
            st.bar_chart(df.set_index("severity")["count"], use_container_width=True)
        else:
            st.markdown('<div class="empty-state">Aucune alerte.</div>', unsafe_allow_html=True)
        st.markdown("</div>", unsafe_allow_html=True)

# ------------------------------------------------------------------ PAGE : Capteurs
elif page == "Capteurs":
    st.title("📡 Santé des capteurs")
    st.caption("État de chaque capteur IDPS déployé sur le terrain.")

    segments = _api_get("/stats/segments")
    if segments is None:
        st.stop()

    st.markdown('<div class="soc-card">', unsafe_allow_html=True)
    st.subheader("📊 Répartition par segment réseau")
    if segments:
        import pandas as pd

        df = pd.DataFrame(segments)
        df = df.rename(
            columns={
                "agent_id": "Agent",
                "segment_name": "Segment",
                "event_count": "Événements",
                "last_seen": "Dernière activité",
            }
        )
        if "Dernière activité" in df.columns:
            df["Dernière activité"] = df["Dernière activité"].apply(format_ts)
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.markdown(
            '<div class="empty-state">Aucun capteur rapportant des événements.</div>',
            unsafe_allow_html=True,
        )
    st.markdown("</div>", unsafe_allow_html=True)

# ------------------------------------------------------------------ PAGE : Règles
elif page == "Règles":
    st.title("📜 Éditeur de règles")
    st.caption("Déclarations de corrélation IDPS (YAML).")

    rules = _api_get("/rules")
    if rules is None:
        st.stop()

    st.markdown('<div class="soc-card">', unsafe_allow_html=True)
    st.subheader("📋 Règles déclaratives")
    if rules:
        import pandas as pd

        df = pd.DataFrame(rules)
        display_cols = [c for c in ["id", "name", "type", "severity", "enabled"] if c in df.columns]
        if display_cols:
            df = df[display_cols]
            df["severity"] = df["severity"].apply(lambda s: sev_chip(s))
            df["enabled"] = df["enabled"].apply(lambda e: "✅" if e else "❌")
            st.write(df.to_html(escape=False, index=False), unsafe_allow_html=True)
        else:
            st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.markdown(
            '<div class="empty-state">Aucune règle configurée.</div>', unsafe_allow_html=True
        )
    st.markdown("</div>", unsafe_allow_html=True)

# ------------------------------------------------------------------ PAGE : Événements
elif page == "Événements":
    st.title("🔍 Événements et recherche")
    st.caption("Filtrez et enquêtez sur les événements normalisés.")

    with st.form("filters_form"):
        col_f1, col_f2, col_f3, col_f4 = st.columns(4)
        with col_f1:
            search_q = st.text_input(
                "Rechercher (IP, type, règle…)", placeholder="", key="events_search_input"
            )
        with col_f2:
            filter_type = st.selectbox(
                "Type d'événement",
                [
                    "",
                    "syn_flood",
                    "udp_flood",
                    "port_scan",
                    "arp_spoofing",
                    "ssh_auth_failure",
                    "dns_tunneling",
                    "dns_exfiltration",
                    "apt_data_exfil",
                ],
                key="events_type_selectbox",
            )
        with col_f3:
            filter_severity = st.selectbox(
                "Sévérité",
                ["", "Critical", "High", "Medium", "Low", "Info"],
                key="events_severity_selectbox",
            )
        with col_f4:
            filter_agent = st.text_input(
                "Agent ID", placeholder="agent-1…", key="events_agent_input"
            )
        submitted = st.form_submit_button(
            "Appliquer les filtres",
            use_container_width=True,
            type="primary",
            key="events_filters_submit",
        )

    params = {"limit": 100, "offset": 0}
    if search_q:
        params["q"] = search_q
    if filter_type:
        params["event_type"] = filter_type
    if filter_severity:
        params["severity"] = filter_severity
    if filter_agent:
        params["agent_id"] = filter_agent

    events = _api_get("/events", params=params)
    if events is None:
        st.stop()

    st.markdown('<div class="soc-card">', unsafe_allow_html=True)
    st.subheader(f"📋 Événements normalisés ({len(events) if events else 0})")
    if events:
        import pandas as pd

        df = pd.DataFrame(events)
        df["timestamp"] = df["timestamp"].apply(format_ts)
        df["severity"] = df["severity"].apply(lambda s: sev_chip(s))
        display_cols = [
            c
            for c in [
                "timestamp",
                "agent_id",
                "event_type",
                "source_ip",
                "dest_ip",
                "protocol",
                "severity",
                "rule_id",
                "ml_score",
            ]
            if c in df.columns
        ]
        if display_cols:
            df = df[display_cols]
            df = df.rename(
                columns={
                    "timestamp": "Horodatage",
                    "agent_id": "Agent",
                    "event_type": "Type",
                    "source_ip": "Source IP",
                    "dest_ip": "Destination",
                    "protocol": "Proto",
                    "severity": "Sévérité",
                    "rule_id": "Règle",
                    "ml_score": "Score ML",
                }
            )
            st.write(df.to_html(escape=False, index=False), unsafe_allow_html=True)
        else:
            st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.markdown(
            '<div class="empty-state">Aucun événement trouvé.</div>', unsafe_allow_html=True
        )
    st.markdown("</div>", unsafe_allow_html=True)

# ------------------------------------------------------------------ PAGE : Enrichissement TI
elif page == "Enrichissement TI":
    st.title("🎯 Enrichissement Threat Intelligence")
    st.caption("Verdicts TI agrégés par observable (VirusTotal, AbuseIPDB, GreyNoise, OTX).")

    enrichments = _api_get("/stats/enrichments")
    if enrichments is None:
        st.stop()

    col_chart, col_list = st.columns([1, 2])

    with col_chart:
        st.markdown('<div class="soc-card">', unsafe_allow_html=True)
        st.subheader("📊 Répartition des verdicts TI")
        if enrichments:
            import pandas as pd

            df = pd.DataFrame(enrichments)
            st.bar_chart(df.set_index("verdict")["count"], use_container_width=True)
        else:
            st.markdown(
                '<div class="empty-state">Aucun enrichissement TI.</div>', unsafe_allow_html=True
            )
        st.markdown("</div>", unsafe_allow_html=True)

    with col_list:
        st.markdown('<div class="soc-card">', unsafe_allow_html=True)
        st.subheader("🔍 Détails par verdict")
        if enrichments:
            import pandas as pd

            df = pd.DataFrame(enrichments)
            df["verdict"] = df["verdict"].apply(lambda v: verdict_chip(v))
            st.write(df.to_html(escape=False, index=False), unsafe_allow_html=True)
        else:
            st.markdown(
                '<div class="empty-state">Aucun enrichissement TI.</div>', unsafe_allow_html=True
            )
        st.markdown("</div>", unsafe_allow_html=True)

    st.divider()
    st.info(
        "Les clés API VirusTotal, AbuseIPDB, GreyNoise et OTX doivent être configurées "
        "dans le fichier `.env` (VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, GREYNOISE_API_KEY, OTX_API_KEY). "
        "L'enrichissement s'applique aux observables (source_ip, dest_ip) des alertes de corrélation."
    )

# ------------------------------------------------------------------ PAGE : Santé du SIEM
elif page == "Santé du SIEM":
    st.title("🩺 Santé du SIEM")
    st.caption("Auto-surveillance de la plateforme SOC (Postgres, Redis, Worker).")

    health = _api_get("/health/detailed")
    if health is None:
        st.stop()

    col1, col2, col3 = st.columns(3)
    overall = health.get("status", "inconnu")
    overall_color = "soc-chip-ok" if overall in ("ok", "ready") else "soc-chip-critical"

    with col1:
        st.markdown('<div class="soc-card">', unsafe_allow_html=True)
        st.metric("Statut global", overall)
        st.markdown(
            f'<span class="soc-chip {overall_color}">{overall}</span>', unsafe_allow_html=True
        )
        st.markdown("</div>", unsafe_allow_html=True)
    with col2:
        st.markdown('<div class="soc-card">', unsafe_allow_html=True)
        pg = health.get("postgres", "inconnu")
        pg_color = "soc-chip-ok" if pg == "ok" else "soc-chip-critical"
        st.metric("PostgreSQL", pg)
        st.markdown(f'<span class="soc-chip {pg_color}">{pg}</span>', unsafe_allow_html=True)
        st.markdown("</div>", unsafe_allow_html=True)
    with col3:
        st.markdown('<div class="soc-card">', unsafe_allow_html=True)
        rd = health.get("redis", "inconnu")
        rd_color = "soc-chip-ok" if rd == "ok" else "soc-chip-critical"
        st.metric("Redis", rd)
        st.markdown(f'<span class="soc-chip {rd_color}">{rd}</span>', unsafe_allow_html=True)
        st.markdown("</div>", unsafe_allow_html=True)

    # Worker health endpoint
    worker = _api_get("/health/worker")
    st.markdown('<div class="soc-card">', unsafe_allow_html=True)
    st.subheader("⚙️ Worker de traitement")
    if worker:
        w_status = worker.get("status", "inconnu")
        w_color = "soc-chip-ok" if w_status == "ok" else "soc-chip-critical"
        st.metric("Statut worker", w_status)
        st.markdown(f'<span class="soc-chip {w_color}">{w_status}</span>', unsafe_allow_html=True)
        dlq = worker.get("dlq_size", 0)
        st.metric("Messages DLQ", dlq)
        pending = worker.get("pending_messages", 0)
        st.metric("Messages en attente", pending)
    else:
        st.markdown(
            '<div class="empty-state">Endpoint /health/worker indisponible.</div>',
            unsafe_allow_html=True,
        )
    st.markdown("</div>", unsafe_allow_html=True)

    if health.get("timestamp"):
        st.caption(f"Dernière vérification : {format_ts(health['timestamp'])}")

    if overall not in ("ok", "ready"):
        st.error("Le SIEM SOC est dégradé ou indisponible. Voir les logs et /metrics.")

# ------------------------------------------------------------------ Pied de page
st.divider()
st.caption(
    "IDPS / SOC — Tableau de bord analyste • Interface en français • Design system AGENTS.md"
)
