"""Scénarios de démonstration SOC/IDPS (code-level, sans Docker/Redis).

Scénarios:
1. Brute-force SSH -> alerte corrélation -> incident High -> playbook SOAR.
2. Alerte ML score élevé (gte) -> alerte/incidente selon seuil.
3. Faux positif / faible sévérité -> pas d'incident automatique au seuil High.

Exécution:
    python scripts/demo_scenarios.py
"""

from __future__ import annotations

import asyncio
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from soc_platform.config.loader import load_playbooks, load_rules
from soc_platform.config.models import Playbook, PlaybookStep, Rule, RuleMatch
from soc_platform.correlation.engine import CorrelationEngine
from soc_platform.correlation.pipeline import Pipeline
from soc_platform.soar.runner import SoarRunner

RULES_DIR = ROOT / "soc_platform" / "config" / "rules"


class FakeStore:
    def __init__(self):
        self.events, self.alerts, self.actions = [], [], []

    async def insert_many(self, events):
        self.events.extend(events)
        return len(events)

    async def insert_alert(self, row):
        self.alerts.append(row)
        return len(self.alerts)

    async def insert_action(self, row):
        self.actions.append(row)
        return len(self.actions)


class FakeIncidents:
    def __init__(self):
        self.items = []

    async def __call__(self, alert):
        self.items.append(
            {
                "id": len(self.items) + 1,
                "rule_id": alert.rule_id,
                "severity": alert.severity,
                "src": alert.source_ip,
            }
        )
        return len(self.items)


async def scenario_ssh_bruteforce():
    print("\n=== Scenario 1: SSH brute force ===")
    rules = load_rules(RULES_DIR)
    engine = CorrelationEngine(rules)
    store = FakeStore()
    incidents = FakeIncidents()

    async def _block(a, i, p):
        return {"blocked": a.source_ip, **p}

    async def _status(a, i, p):
        return {"status": p.get("status"), "incident_id": i}

    async def _notify(a, i, p):
        return {"notified": True, "channel": p.get("channel")}

    soar = SoarRunner(
        playbooks=load_playbooks(ROOT / "soc_platform" / "config" / "playbooks"),
        effectors={"block_ip": _block, "set_status": _status, "notify": _notify},
        audit_sink=store,
    )
    pipeline = Pipeline(
        engine,
        store.insert_many,
        incidents,
        soar=soar,
        alert_persist=store.insert_alert,
        min_incident_severity="High",
    )
    now = datetime(2032, 1, 1, tzinfo=UTC)
    events = []
    for i in range(12):
        events.append(
            {
                "agent_id": "agent-ssh",
                "timestamp": now + timedelta(seconds=i),
                "event_type": "ssh_auth_failure",
                "source_ip": "198.51.100.66",
                "dest_ip": "10.0.0.10",
                "dest_port": 22,
            }
        )
    inserted = await pipeline.run(events)
    print(
        f"events={inserted} alerts={len(store.alerts)} incidents={len(incidents.items)} actions={len(store.actions)}"
    )
    for a in store.alerts:
        print(
            f"  alert rule={a.get('rule_id')} severity={a.get('severity')} incident_id={a.get('incident_id')}"
        )
    for inc in incidents.items:
        print(f"  incident {inc}")
    return len(store.alerts) > 0 and len(incidents.items) > 0


async def scenario_ml_high_score():
    print("\n=== Scenario 2: ML score eleve (gte) ===")
    rule = Rule(
        id="ml_high",
        name="ML High",
        severity="High",
        type="frequency",
        window_seconds=60,
        threshold=1,
        group_by=["src_ip"],
        match=[
            RuleMatch(field="event_type", op="eq", value="syn_flood"),
            RuleMatch(field="ml_score", op="gte", value=0.8),
        ],
        playbook=None,
    )
    engine = CorrelationEngine([rule])
    store = FakeStore()
    incidents = FakeIncidents()
    pipeline = Pipeline(
        engine,
        store.insert_many,
        incidents,
        alert_persist=store.insert_alert,
        min_incident_severity="High",
    )
    event = {
        "agent_id": "agent-ml",
        "timestamp": datetime(2032, 1, 1, tzinfo=UTC),
        "event_type": "syn_flood",
        "source_ip": "203.0.113.9",
        "ml_score": 0.93,
    }
    await pipeline.run([event])
    print(f"alerts={len(store.alerts)} incidents={len(incidents.items)}")
    for a in store.alerts:
        print(f"  alert rule={a.get('rule_id')} severity={a.get('severity')}")
    return len(store.alerts) == 1 and len(incidents.items) == 1


async def scenario_false_positive_low_severity():
    print("\n=== Scenario 3: Faible severite / faux positif potentiel ===")
    rule = Rule(
        id="low_noise",
        name="Low noise",
        severity="Low",
        type="frequency",
        window_seconds=60,
        threshold=1,
        group_by=["src_ip"],
        match=[RuleMatch(field="event_type", op="eq", value="port_scan")],
        playbook="pb",
    )
    store = FakeStore()
    incidents = FakeIncidents()

    async def _notify(a, i, p):
        return {"ok": True}

    soar = SoarRunner(
        playbooks=[
            Playbook(
                id="pb",
                name="pb",
                description="",
                enabled=True,
                trigger="auto",
                requires_approval=False,
                steps=[PlaybookStep(action="notify", params={"channel": "dashboard"})],
            )
        ],
        effectors={"notify": _notify},
    )
    pipeline = Pipeline(
        CorrelationEngine([rule]),
        store.insert_many,
        incidents,
        soar=soar,
        alert_persist=store.insert_alert,
        min_incident_severity="High",
    )
    await pipeline.run(
        [
            {
                "agent_id": "a1",
                "timestamp": datetime(2032, 1, 1, tzinfo=UTC),
                "event_type": "port_scan",
                "source_ip": "10.0.0.5",
            }
        ]
    )
    print(
        f"alerts={len(store.alerts)} incidents={len(incidents.items)} (attendu: incident non cree au seuil High)"
    )
    return len(store.alerts) == 1 and len(incidents.items) == 0


async def main():
    results = []
    results.append(("SSH brute force", await scenario_ssh_bruteforce()))
    results.append(("ML high score", await scenario_ml_high_score()))
    results.append(("Low severity no incident", await scenario_false_positive_low_severity()))
    print("\n=== Resume ===")
    ok = True
    for name, passed in results:
        print(f"[{'OK' if passed else 'FAIL'}] {name}")
        ok = ok and passed
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    asyncio.run(main())
