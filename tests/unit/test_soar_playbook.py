"""Tests du micro-moteur de playbooks (V6, BF06) : planification + execution."""

from datetime import UTC, datetime

from soc_platform.config.loader import load_playbooks
from soc_platform.config.models import Playbook, PlaybookStep
from soc_platform.correlation.engine import FiredAlert
from soc_platform.db.models import AttackPhase, IncidentStatus
from soc_platform.incident.manager import is_transition_allowed
from soc_platform.soar.actions import build_block_row
from soc_platform.soar.playbook import plan
from soc_platform.soar.runner import SoarRunner

PLAYBOOKS_DIR = (
    __import__("pathlib").Path(__file__).resolve().parent.parent.parent
    / "soc_platform"
    / "config"
    / "playbooks"
)


def _alert(source_ip: str = "198.51.100.66") -> FiredAlert:
    now = datetime(2032, 1, 1, tzinfo=UTC)
    return FiredAlert(
        rule_id="ssh_bruteforce",
        rule_name="Brute-force SSH",
        severity="High",
        attack_type="ssh_bruteforce",
        source_ip=source_ip,
        dest_ip="10.0.0.10",
        dest_port=22,
        protocol="ssh",
        count=10,
        first_seen=now,
        last_seen=now,
        message="alert",
        mitre=["T1110"],
        phase=AttackPhase.EXPLOITATION,
        playbook_id="block_ssh_bruteforce",
    )


def _block_playbook() -> Playbook:
    return next(p for p in load_playbooks(PLAYBOOKS_DIR) if p.id == "block_ssh_bruteforce")


def test_plan_block_ip_resolves_source():
    plans = plan(_block_playbook(), _alert())
    block = next(p for p in plans if p.action == "block_ip")
    assert block.ready
    assert block.params["ip"] == "198.51.100.66"
    assert block.params["reason"] == "ssh_bruteforce"
    assert block.params["human_approved"] is True


def test_plan_set_status_and_notify_ready():
    plans = plan(_block_playbook(), _alert())
    statuses = [p.params["status"] for p in plans if p.action == "set_status"]
    notify = next(p for p in plans if p.action == "notify")
    assert statuses == ["TRIAGED", "INVESTIGATING", "CONTAINED"]
    assert all(p.ready for p in plans if p.action == "set_status")
    assert notify.ready


def test_shipped_playbooks_follow_incident_status_graph():
    """Les statuts demandés par les playbooks livrés respectent le graphe BF04."""
    for playbook in load_playbooks(PLAYBOOKS_DIR):
        current = IncidentStatus.NEW
        for step in playbook.steps:
            if step.action != "set_status":
                continue
            target = IncidentStatus(str(step.params["status"]))
            assert is_transition_allowed(
                current, target
            ), f"{playbook.id}: transition interdite {current.value} -> {target.value}"
            current = target


def test_plan_unknown_status_not_ready():
    playbook = Playbook(
        id="p",
        name="test",
        steps=[PlaybookStep(action="set_status", params={"status": "INVALID"})],
    )
    plans = plan(playbook, _alert())
    assert plans[0].ready is False
    assert "statut" in plans[0].reason


def test_plan_without_source_not_ready():
    playbook = Playbook(
        id="p",
        name="test",
        steps=[PlaybookStep(action="block_ip", params={})],
    )
    plans = plan(playbook, _alert(source_ip=None))
    assert plans[0].ready is False


def _approval_alert() -> FiredAlert:
    alert = _alert()
    alert.playbook_id = "block_dns_exfiltration"
    return alert


def test_plan_requires_approval_keeps_block_pending():
    playbook = next(p for p in load_playbooks(PLAYBOOKS_DIR) if p.id == "block_dns_exfiltration")
    block = next(p for p in plan(playbook, _approval_alert()) if p.action == "block_ip")
    assert block.ready
    assert block.params["human_approved"] is False


def test_plan_requires_approval_with_explicit_approval():
    playbook = next(p for p in load_playbooks(PLAYBOOKS_DIR) if p.id == "block_dns_exfiltration")
    block = next(
        p for p in plan(playbook, _approval_alert(), approved=True) if p.action == "block_ip"
    )
    assert block.params["human_approved"] is True


class _Effectors:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.blocks: list[dict] = []

    def block(self):
        async def _block(alert, incident_id, params):
            self.calls.append(("block_ip", incident_id))
            self.blocks.append(dict(params))
            approved = bool(params.get("human_approved", True))
            return {
                "ip": params.get("ip"),
                "ttl": params.get("ttl_seconds"),
                "human_approved": approved,
                "status": "approved" if approved else "pending_approval",
            }

        return _block

    def status(self):
        async def _status(alert, incident_id, params):
            self.calls.append(("set_status", incident_id))
            return {"status": params.get("status")}

        return _status

    def notify(self):
        async def _notify(alert, incident_id, params):
            self.calls.append(("notify", incident_id))
            return {"channel": params.get("channel")}

        return _notify


class _AuditSink:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    async def insert_action(self, row: dict) -> int:
        self.rows.append(row)
        return 1


def test_runner_executes_and_audits():
    effectors = _Effectors()
    audit = _AuditSink()
    runner = SoarRunner(
        playbooks=load_playbooks(PLAYBOOKS_DIR),
        effectors={
            "block_ip": effectors.block(),
            "set_status": effectors.status(),
            "notify": effectors.notify(),
        },
        audit_sink=audit,
    )
    results = __import__("asyncio").run(runner.run(_alert(), incident_id=7))
    assert [r["action"] for r in results] == [
        "block_ip",
        "set_status",
        "set_status",
        "set_status",
        "notify",
    ]
    assert all(r["ok"] for r in results)
    assert effectors.calls == [
        ("block_ip", 7),
        ("set_status", 7),
        ("set_status", 7),
        ("set_status", 7),
        ("notify", 7),
    ]
    assert len(audit.rows) == 5
    assert audit.rows[0]["actor_type"] == "system"
    assert audit.rows[0]["action"] == "block_ip"


def test_runner_requires_approval_keeps_block_pending():
    effectors = _Effectors()
    audit = _AuditSink()
    runner = SoarRunner(
        playbooks=load_playbooks(PLAYBOOKS_DIR),
        effectors={
            "block_ip": effectors.block(),
            "set_status": effectors.status(),
            "notify": effectors.notify(),
        },
        audit_sink=audit,
    )
    results = __import__("asyncio").run(runner.run(_approval_alert(), incident_id=7))
    block = next(r for r in results if r["action"] == "block_ip")
    assert block["human_approved"] is False
    assert block["status"] == "pending_approval"
    assert effectors.blocks[0]["human_approved"] is False
    assert audit.rows[0]["action"] == "block_ip"
    assert audit.rows[0]["human_approved"] is False


def test_runner_manual_playbook_is_explicit_approval():
    effectors = _Effectors()
    runner = SoarRunner(
        playbooks=load_playbooks(PLAYBOOKS_DIR),
        effectors={
            "block_ip": effectors.block(),
            "set_status": effectors.status(),
            "notify": effectors.notify(),
        },
    )
    results = __import__("asyncio").run(
        runner.run_playbook("block_dns_exfiltration", _alert(), incident_id=7, approved=True)
    )
    block = next(r for r in results if r["action"] == "block_ip")
    assert block["human_approved"] is True
    assert block["status"] == "approved"


def test_block_effector_honours_approval_flag(monkeypatch):
    from soc_platform.scripts import run_api

    class FakeManager:
        seen = None

        def __init__(self, block_store, agent_clients):
            pass

        async def block(self, alert, ttl_seconds, reason="", human_approved=False):
            type(self).seen = human_approved
            return {
                "row": {
                    "ip": alert.source_ip,
                    "expires_at": datetime(2032, 1, 1, tzinfo=UTC),
                },
                "inserted": 1,
                "agent": {"status": "pending_approval" if not human_approved else "ok"},
                "human_approved": human_approved,
            }

    monkeypatch.setattr(run_api, "BlockManager", FakeManager)
    effector = run_api._block_effector(None, {})
    result = __import__("asyncio").run(
        effector(_alert(), 7, {"ttl_seconds": 60, "human_approved": False})
    )
    assert FakeManager.seen is False
    assert result["human_approved"] is False
    assert result["status"] == "pending_approval"


def test_runner_no_playbook_no_action():
    audit = _AuditSink()
    runner = SoarRunner(playbooks=[], effectors={}, audit_sink=audit)
    alert = _alert()
    alert.playbook_id = None
    results = __import__("asyncio").run(runner.run(alert))
    assert results == []
    assert audit.rows == []


def test_build_block_row_has_expiry():
    now = datetime(2032, 1, 1, tzinfo=UTC)
    row = build_block_row(_alert(), "soc", ttl_seconds=3600, reason="ssh", now=now)
    assert row["ip"] == "198.51.100.66"
    assert row["expires_at"] > row["blocked_at"]
    assert row["reason"] == "ssh"


class _RecordingClient:
    def __init__(self, label: str) -> None:
        self.label = label
        self.blocked: list[tuple[str, int]] = []

    async def block(self, ip: str, ttl_seconds: int, reason: str) -> dict:
        self.blocked.append((ip, ttl_seconds))
        return {"by": self.label, "ip": ip}

    async def unblock(self, ip: str) -> dict:
        return {"by": self.label, "ip": ip}


class _RecordingStore:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    async def insert_blocked(self, row: dict) -> int:
        self.rows.append(row)
        return 1


def test_block_manager_routes_to_agent_client():
    from soc_platform.soar.actions import BlockManager

    store = _RecordingStore()
    agent_1 = _RecordingClient("agent-1")
    agent_2 = _RecordingClient("agent-2")
    manager = BlockManager(
        block_store=store, agent_clients={"agent-1": agent_1, "agent-2": agent_2}
    )
    alert = _alert()
    alert.agent_id = "agent-2"
    result = __import__("asyncio").run(
        manager.block(alert, ttl_seconds=60, reason="ssh", human_approved=True)
    )
    assert agent_2.blocked == [("198.51.100.66", 60)]
    assert agent_1.blocked == []
    assert result["agent"] == {"by": "agent-2", "ip": "198.51.100.66"}
    assert len(store.rows) == 1


def test_block_manager_falls_back_to_single_client():
    from soc_platform.soar.actions import BlockManager

    default = _RecordingClient("default")
    manager = BlockManager(agent_client=default, agent_clients={})
    alert = _alert()
    alert.agent_id = "agent-3"
    __import__("asyncio").run(manager.block(alert, ttl_seconds=60, human_approved=True))
    assert default.blocked == [("198.51.100.66", 60)]
