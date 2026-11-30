"""Orchestrateur d'execution des playbooks (BF06) + tracabilite (BNF04).

``SoarRunner`` resout le playbook associe a l'alerte, planifie ses pas
(``soar.playbook.plan``), execute chaque pas executable via un effecteur
injectable et enregistre chaque action dans le sink d'audit (append-only).

Les effecteurs sont dependencies injectees : les tests fournissent des faux,
l'integration compose fournit ``BlockManager`` + log.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable

from soc_platform.config.models import Playbook
from soc_platform.correlation.engine import FiredAlert
from soc_platform.soar.playbook import IP_ACTIONS, plan

logger = logging.getLogger(__name__)

# effector: action -> async (alert, incident_id, params) -> dict (resultat/retour)
Effector = Callable[[FiredAlert, int | None, dict], Awaitable[dict]]


class SoarRunner:
    """Execute un playbook sur une alerte et audite chaque action."""

    def __init__(
        self,
        playbooks: list[Playbook],
        effectors: dict[str, Effector],
        audit_sink=None,
    ) -> None:
        self._playbooks = {playbook.id: playbook for playbook in playbooks if playbook.enabled}
        self._effectors = effectors
        self._audit_sink = audit_sink  # expose async insert_action(row) -> int

    def find(self, playbook_id: str) -> Playbook | None:
        return self._playbooks.get(playbook_id)

    async def run(
        self,
        alert: FiredAlert,
        incident_id: int | None = None,
        approved: bool = False,
    ) -> list[dict]:
        """Execute et audite les pas du playbook de l'alerte.

        ``approved`` doit rester False pour le declenchement automatique :
        les playbooks ``requires_approval`` creent alors un blocage ``pending``
        sans appel au capteur. Une approbation explicite est fournie par
        l'execution manuelle senior (BF08) ou par ``POST /block/{id}/approve``.
        """
        results: list[dict] = []
        if alert.playbook_id is None:
            return results
        playbook = self._playbooks.get(alert.playbook_id)
        if playbook is None:
            logger.warning("playbook inconnu pour %s", alert.rule_id)
            return results
        if playbook.requires_approval and not approved:
            logger.info(
                "playbook %s : approbation humaine requise, blocages laisses en pending",
                playbook.id,
            )

        for step in plan(playbook, alert, approved=approved):
            if not step.ready:
                logger.warning("pas non executable (action=%s): %s", step.action, step.reason)
                results.append({"action": step.action, "ok": False, "reason": step.reason})
                continue
            effector = self._effectors.get(step.action)
            if effector is None:
                results.append({"action": step.action, "ok": False, "reason": "effecteur absent"})
                continue
            try:
                outcome = await effector(alert, incident_id, step.params)
            except Exception:  # noqa: BLE001 - un pas ne fait pas echouer le playbook
                logger.exception("action %s en erreur", step.action)
                # F-30 : jamais de detail d'exception dans un resultat expose.
                outcome = {"error": "action_failed"}
            results.append({"action": step.action, "ok": True, **outcome})
            # F-03 : l'audit doit refLEter la valeur effectivement transmise a
            # l'effecteur (plan() la met a False sans approbation explicite).
            step_approved = (
                bool(step.params.get("human_approved", False))
                if step.action in IP_ACTIONS
                else False
            )
            row = _audit_row(
                alert,
                playbook.id,
                step.action,
                outcome,
                human_approved=step_approved,
            )
            if self._audit_sink is not None:
                await self._audit_sink.insert_action(row)
        return results

    async def run_playbook(
        self,
        playbook_id: str,
        alert: FiredAlert,
        incident_id: int | None = None,
        approved: bool = False,
    ) -> list[dict]:
        """Execution manuelle d'un playbook (BF08)."""
        original = alert.playbook_id
        alert.playbook_id = playbook_id
        try:
            return await self.run(alert, incident_id, approved=approved)
        finally:
            alert.playbook_id = original


def _audit_row(
    alert: FiredAlert,
    playbook_id: str,
    action: str,
    outcome: dict,
    human_approved: bool = False,
) -> dict:
    """Ligne d'audit typee systeme pour le playbook courant (BNF04)."""
    return {
        "actor_type": "system",
        "actor_id": playbook_id,
        "action": action,
        "target_type": "incident" if alert.rule_id else "alert",
        "target_ref": f"{alert.rule_id}",
        "human_approved": human_approved,
        "justification": alert.message,
        "meta": {"source_ip": alert.source_ip, "outcome": outcome},
    }
