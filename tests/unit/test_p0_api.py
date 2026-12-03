"""Tests P0.1 - exposition CRUD API BF08 (OpenAPI + endpoints de base)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from soc_platform.api.server import create_app
from soc_platform.collector.queue import InMemoryQueue
from soc_platform.config.settings import Settings


class _FakeStore:
    def __init__(self):
        self.incidents = {}
        self.alerts = {
            1: {"alert_id": 1, "rule_id": "r1", "severity": "High", "source_ip": "1.2.3.4"}
        }
        self.events_query = None
        self._id = 0

    async def insert_many(self, events):
        return len(events)

    async def get_incidents(self, limit=50, offset=0, status=None, severity=None):
        return list(self.incidents.values())

    async def create_incident(self, payload):
        self._id += 1
        inc = {
            "incident_id": self._id,
            "reference": f"SOC-TEST-{self._id}",
            "status": payload.get("status", "NEW"),
            "severity": payload.get("severity", "Medium"),
            "title": payload.get("title", "t"),
            "description": payload.get("description"),
        }
        self.incidents[self._id] = inc
        return inc

    async def get_incident(self, incident_id):
        return self.incidents.get(incident_id)

    async def update_incident(self, incident_id, payload):
        inc = self.incidents.get(incident_id)
        if not inc:
            return None
        inc.update({k: v for k, v in payload.items() if k in {"title", "description", "severity"}})
        return inc

    async def delete_incident(self, incident_id):
        return self.incidents.pop(incident_id, None) is not None

    async def get_alerts(self, limit=50, offset=0, source_ip=None, rule_id=None, agent_id=None):
        rows = list(self.alerts.values())
        if agent_id:
            rows = [row for row in rows if row.get("agent_id") == agent_id]
        return rows

    async def get_events(self, **kwargs):
        self.events_query = kwargs
        return []

    async def get_alert(self, alert_id):
        return self.alerts.get(alert_id)

    async def update_alert(self, alert_id, payload):
        a = self.alerts.get(alert_id)
        if not a:
            return None
        a.update(payload)
        return a

    # minimal methods used elsewhere
    async def get_blocked_ips(self, *args, **kwargs):
        return []

    async def get_pending_blocks(self, *args, **kwargs):
        return []

    async def get_stats_overview(self, *args, **kwargs):
        return {
            "total_events": 0,
            "total_incidents": 0,
            "total_alerts": 0,
            "total_blocked": 0,
            "critical_incidents": 0,
            "high_incidents": 0,
        }

    async def get_stats_by_segment(self, *args, **kwargs):
        return []

    async def get_stats_alerts_by_severity(self, *args, **kwargs):
        return []

    async def get_stats_events_by_type(self, *args, **kwargs):
        return []

    async def get_stats_top_source_ips(self, *args, **kwargs):
        return []

    async def get_stats_timeline(self, *args, **kwargs):
        return []

    async def get_stats_protocols(self, *args, **kwargs):
        return []

    async def get_stats_top_dest_ports(self, *args, **kwargs):
        return []

    async def get_stats_top_source_ips_events(self, *args, **kwargs):
        return []

    async def get_stats_alerts_by_attack_type(self, *args, **kwargs):
        return []

    async def get_stats_top_attackers(self, *args, **kwargs):
        return []

    async def get_stats_enrichments(self, *args, **kwargs):
        return []

    async def get_stats_mttd(self, *args, **kwargs):
        return {"mttd_minutes": None, "total_alerts": 0, "matched_alerts": 0}

    async def get_stats_mttr(self, *args, **kwargs):
        return {"mttr_minutes": None, "total_block_alerts": 0, "blocked_alerts": 0}

    async def get_stats_false_positive_rate(self, *args, **kwargs):
        return {"false_positive_rate_percent": 0.0, "total_alerts": 0, "false_positives": 0}

    async def get_stats_mitre_coverage(self, *args, **kwargs):
        return {"mitre_coverage_percent": 0.0, "detected_techniques": 0, "reference_techniques": 0}

    async def get_stats_critical_assets_attacks(self, *args, **kwargs):
        return []

    async def get_stats_attacks_timeline(self, *args, **kwargs):
        return []

    async def get_stats_top_dest_ips(self, *args, **kwargs):
        return []

    async def get_stats_network_flows(self, *args, **kwargs):
        return []

    async def get_stats_traffic_direction(self, *args, **kwargs):
        return {
            "east_west_percent": 0,
            "north_south_percent": 0,
            "east_west_events": 0,
            "north_south_events": 0,
            "total_events": 0,
        }

    async def get_stats_lateral_movement(self, *args, **kwargs):
        return []

    async def get_stats_risk_score(self, *args, **kwargs):
        return []

    async def get_asset_by_ip(self, ip):
        return None

    async def get_threat_vectors(self, *args, **kwargs):
        self.vectors_query = kwargs
        return [
            {
                "attack_type": "DNS Tunneling",
                "alert_count": 4,
                "previous_count": 1,
                "false_positives": 1,
                "max_severity_rank": 4,
                "source_count": 2,
                "techniques": ["T1071.004"],
            },
            {
                "attack_type": "dns_tunneling",
                "alert_count": 6,
                "previous_count": 2,
                "false_positives": 1,
                "max_severity_rank": 3,
                "source_count": 3,
                "techniques": [],
            },
        ]

    async def get_threat_signals(self, *args, **kwargs):
        self.threat_query = kwargs
        return {
            "severity": 0.5,
            "threat_intelligence": 0.5,
            "ml": 0.5,
            "critical_assets": 0.2,
            "lateral_movement": 0.1,
            "mitre_breadth": 0.15,
            "alert_count": 12,
            "event_count": 100,
            "enrichment_count": 20,
            "previous": {
                "severity": 0.4,
                "threat_intelligence": 0.5,
                "ml": 0.5,
                "critical_assets": 0.2,
                "lateral_movement": 0.1,
                "mitre_breadth": 0.15,
                "alert_count": 8,
                "event_count": 90,
                "enrichment_count": 15,
            },
        }


def _app():
    settings = Settings(
        soc_api_key="test-key",
        agent_1_key="k1",
        agent_2_key="k2",
        agent_3_key="k3",
        auth_disabled=True,
    )
    store = _FakeStore()
    app = create_app(
        settings=settings, queue=InMemoryQueue(), store=store, pipeline=None, syslog_enabled=False
    )
    return app, store


def test_openapi_exposes_bf08_routes():
    app, _ = _app()
    with TestClient(app) as client:
        schema = client.get("/openapi.json").json()
    paths = schema["paths"]
    for p, method in [
        ("/incidents", "get"),
        ("/incidents", "post"),
        ("/incidents/{incident_id}", "get"),
        ("/incidents/{incident_id}", "patch"),
        ("/incidents/{incident_id}", "delete"),
        ("/incidents/{incident_id}/transition", "post"),
        ("/alerts/{alert_id}", "get"),
        ("/alerts/{alert_id}", "patch"),
        ("/playbooks", "get"),
        ("/playbooks", "post"),
        ("/playbooks/{playbook_id}", "get"),
        ("/playbooks/{playbook_id}", "put"),
        ("/playbooks/{playbook_id}", "delete"),
        ("/playbooks/{playbook_id}/run", "post"),
    ]:
        assert method in paths[p], (p, method)
    # P1.3 - pas de doublon /events/idps
    assert "post" in paths.get("/events/idps", {}), "route /events/idps manquante"
    idps_posts = [p for p, ops in paths.items() if p == "/events/idps" and "post" in ops]
    assert len(idps_posts) == 1


def test_openapi_declares_events_search_parameter():
    app, _ = _app()
    with TestClient(app) as client:
        schema = client.get("/openapi.json").json()
    params = schema["paths"]["/events"]["get"]["parameters"]
    q_param = next((p for p in params if p["name"] == "q"), None)
    assert q_param is not None
    # Le paramètre est nullable : OpenAPI place la contrainte dans `anyOf`.
    variants = q_param["schema"].get("anyOf", [q_param["schema"]])
    assert any(v.get("maxLength") == 200 for v in variants)


def test_events_search_q_is_forwarded_to_store():
    app, store = _app()
    headers = {"X-API-Key": "test-key"}
    with TestClient(app) as client:
        r = client.get("/events?q=dns%20tunneling&limit=5", headers=headers)
    assert r.status_code == 200
    assert store.events_query["q"] == "dns tunneling"
    assert store.events_query["limit"] == 5
    assert store.events_query["source_ip"] is None


def test_openapi_declares_threat_indicator():
    """L'indicateur de menace est expose en GET avec les bornes de fenetre v1."""
    app, _ = _app()
    with TestClient(app) as client:
        schema = client.get("/openapi.json").json()
    operation = schema["paths"]["/threat/indicator"]["get"]
    params = {p["name"]: p for p in operation["parameters"]}
    assert "agent_id" in params
    hours_schema = params["hours"]["schema"]
    assert hours_schema["minimum"] == 1
    assert hours_schema["maximum"] == 720


def test_threat_catalog_contract():
    """Le catalogue statique est exposé sans base et conserve l'APT multi-techniques."""
    app, _ = _app()
    with TestClient(app) as client:
        schema = client.get("/openapi.json").json()
        assert "get" in schema["paths"]["/threat/catalog"]
        response = client.get("/threat/catalog", headers={"X-API-Key": "test-key"})
    assert response.status_code == 200
    data = response.json()
    assert data["formula_version"] == "v1"
    ids = [vector["id"] for vector in data["vectors"]]
    assert ids == sorted(ids)
    apt = next(vector for vector in data["vectors"] if vector["id"] == "apt_data_exfil")
    assert len(apt["techniques"]) == 3


def test_openapi_declares_threat_vectors():
    app, _ = _app()
    with TestClient(app) as client:
        schema = client.get("/openapi.json").json()
    operation = schema["paths"]["/threat/vectors"]["get"]
    params = {p["name"]: p for p in operation["parameters"]}
    assert params["hours"]["schema"]["maximum"] == 720
    assert params["limit"]["schema"]["maximum"] == 10


def test_threat_vectors_contract_merges_case_and_exposes_false_positives():
    app, _ = _app()
    with TestClient(app) as client:
        response = client.get("/threat/vectors", headers={"X-API-Key": "test-key"})
    assert response.status_code == 200
    data = response.json()
    assert data["hours"] == 24
    assert data["count"] == 1
    vector = data["vectors"][0]
    assert vector["id"] == "dns_tunneling"
    assert vector["alert_count"] == 10
    assert vector["trend"] == 7
    assert vector["false_positives"] == 2
    assert vector["false_positive_rate_percent"] == 20.0
    assert vector["tactic"] == "Command and Control"
    assert vector["techniques"] == ["T1071.004"]


def test_threat_vectors_forwards_filters():
    app, store = _app()
    with TestClient(app) as client:
        response = client.get(
            "/threat/vectors?hours=48&agent_id=agent-1&limit=5",
            headers={"X-API-Key": "test-key"},
        )
    assert response.status_code == 200
    assert store.vectors_query == {"hours": 48, "agent_id": "agent-1"}


def test_threat_indicator_contract():
    """Contrat v1 : score borne, niveau francais, somme des facteurs = score."""
    app, _ = _app()
    with TestClient(app) as client:
        response = client.get("/threat/indicator", headers={"X-API-Key": "test-key"})
    assert response.status_code == 200
    data = response.json()
    assert data["formula_version"] == "v1"
    assert 0 <= data["score"] <= 100
    assert data["level_label"] in {"Faible", "Modéré", "Élevé", "Critique"}
    assert sum(f["contribution"] for f in data["factors"]) == pytest.approx(data["score"], abs=1e-3)
    assert data["data_quality"] == {"alerts": 12, "events": 100, "enrichments": 20}


def test_threat_indicator_forwards_hours_and_agent_id():
    app, store = _app()
    with TestClient(app) as client:
        response = client.get(
            "/threat/indicator?hours=48&agent_id=agent-1",
            headers={"X-API-Key": "test-key"},
        )
    assert response.status_code == 200
    assert store.threat_query == {"hours": 48, "agent_id": "agent-1"}
    assert response.json()["window_hours"] == 48


def test_incident_crud_and_alert_patch():
    app, _ = _app()
    headers = {"X-API-Key": "test-key", "X-User-Role": "admin"}
    with TestClient(app) as client:
        r = client.post("/incidents", json={"title": "Inc", "severity": "High"}, headers=headers)
        assert r.status_code == 200
        inc = r.json()
        iid = inc["incident_id"]
        r = client.get(f"/incidents/{iid}", headers=headers)
        assert r.status_code == 200
        r = client.patch(f"/incidents/{iid}", json={"title": "Inc2"}, headers=headers)
        assert r.status_code == 200
        assert r.json()["title"] == "Inc2"
        r = client.get("/alerts/1", headers=headers)
        assert r.status_code == 200
        r = client.patch("/alerts/1", json={"severity": "Medium"}, headers=headers)
        assert r.status_code == 200
        r = client.delete(f"/incidents/{iid}", headers=headers)
        assert r.status_code == 200
