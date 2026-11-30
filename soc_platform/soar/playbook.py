"""Micro-moteur de playbooks SOAR (BF06).

La planification est pure : un playbook + une alerte donnent une liste de pas
prets a executer (``StepPlan``) ou non (``ready``/``reason``). L'execution est
portee par ``soar.runner.SoarRunner`` qui appelle les effecteurs injectes.
Chaque pas trace une ligne ``actions`` (audit append-only, BNF04).
"""

from __future__ import annotations

from dataclasses import dataclass, fields

from soc_platform.config.models import Playbook
from soc_platform.correlation.engine import FiredAlert
from soc_platform.db.models import IncidentStatus

IP_ACTIONS = {"block_ip", "unblock_ip"}


def _valid_status(value) -> bool:
    return any(value == status.value for status in IncidentStatus)


@dataclass
class StepPlan:
    """Un pas de playbook resolu : action, parametres, executabilite."""

    action: str
    params: dict
    ready: bool = True
    reason: str = ""

    def as_dict(self) -> dict:
        return {field.name: getattr(self, field.name) for field in fields(self)}


def plan(
    playbook: Playbook, alert: FiredAlert, approved: bool = False
) -> list[StepPlan]:
    """Resout les pas d'un playbook pour une alerte (BF06, pur/testable).

    ``approved`` represente une approbation humaine explicite (ex. execution
    manuelle par un role senior). Pour un playbook ``requires_approval`` sans
    cette approbation, les actions IP restent en ``human_approved=False`` :
    l'effecteur cree un blocage ``pending`` sans appeler le capteur.
    """
    approval_granted = (not playbook.requires_approval) or approved
    plans: list[StepPlan] = []
    for step in playbook.steps:
        params = dict(step.params)
        if step.action in IP_ACTIONS:
            ip = alert.source_ip
            if not ip:
                plans.append(
                    StepPlan(step.action, params, ready=False, reason="source_ip inconnue")
                )
                continue
            params.setdefault("ip", ip)
            params.setdefault("reason", alert.rule_id)
            params.setdefault("human_approved", approval_granted)
            plans.append(StepPlan(step.action, params, ready=True))
        elif step.action == "set_status":
            status = params.get("status")
            if not _valid_status(status):
                plans.append(
                    StepPlan(step.action, params, ready=False, reason="statut inconnu")
                )
            else:
                plans.append(StepPlan(step.action, params, ready=True))
        elif step.action in {"notify", "webhook", "misp_push"}:
            plans.append(StepPlan(step.action, params, ready=True))
        else:
            plans.append(StepPlan(step.action, params, ready=False, reason="action inconnue"))
    return plans
