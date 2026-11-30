"""Test end-to-end de la tranche verticale (hors Redis/Timescale).

Le flux complet : generateur (V1) -> pipeline persistance + correlation (BF03)
-> incidents (BF04) -> SOAR/blocage (BF06). Il se termine par des actions de
blocage sur les IP sources du generateur.
"""

import asyncio
import random
from pathlib import Path

from soc_platform.config.loader import load_rules
from soc_platform.correlation.engine import CorrelationEngine
from soc_platform.correlation.pipeline import Pipeline
from soc_platform.scripts.generate_events import _base_timestamp, make_events

RULES_DIR = Path(__file__).resolve().parent.parent.parent / "soc_platform" / "config" / "rules"


class _FakeStore:
    def __init__(self) -> None:
        self.seen: list[dict] = []

    async def insert_many(self, events: list[dict]) -> int:
        self.seen.extend(events)
        return len(events)


class _FakeIncidents:
    def __init__(self) -> None:
        self.opened: list = []
        self._next = 1

    async def __call__(self, alert):
        self.opened.append(alert)
        incident_id = self._next
        self._next += 1
        return incident_id


class _FakeSoar:
    def __init__(self) -> None:
        self.runs: list[tuple] = []

    async def run(self, alert, incident_id):
        self.runs.append((alert.rule_id, alert.source_ip, incident_id))
        return [{"action": "block_ip", "ok": True}]


def _events():
    rng = random.Random(1)
    return make_events(
        rng,
        agent_id="generator-1",
        base=_base_timestamp(None),
        attacker_count=2,
        failures_per_burst=16,
        bursts=3,
        burst_interval_s=300,
        benign_interval_s=1800,
    )


def test_vertical_slice_generates_blocks():
    store = _FakeStore()
    incidents = _FakeIncidents()
    soar = _FakeSoar()
    pipeline = Pipeline(
        engine=CorrelationEngine(load_rules(RULES_DIR)),
        persist=store.insert_many,
        incident_sink=incidents,
        soar=soar,
    )
    events = _events()
    inserted = asyncio.run(pipeline.run(events))

    assert inserted == len(events) == len(store.seen)
    assert len(soar.runs) == 6  # 2 sources x 3 salves
    blocked_ips = {run[1] for run in soar.runs}
    assert blocked_ips == {"198.51.100.66", "198.51.100.67"}
    # Chaque alerte a ouvert un incident (ids croissants pour le SOAR).
    assert [run[2] for run in soar.runs] == list(range(1, 7))


def test_vertical_slice_no_playbook_no_action():
    soar = _FakeSoar()
    engine = CorrelationEngine([rule for rule in load_rules(RULES_DIR) if rule.playbook is None])
    pipeline = Pipeline(
        engine=engine, persist=_FakeStore().insert_many, incident_sink=_FakeIncidents(), soar=soar
    )
    asyncio.run(pipeline.run(_events()))
    assert soar.runs == []
