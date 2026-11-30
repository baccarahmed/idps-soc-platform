"""Effecteurs SOAR (BF06) : blocage avec TTL + audit append-only (BNF04).

``BlockManager`` rend un blocage effectif (insertion ``blocked_ips`` avec
expiration) et appelle l'API de prevention de l'IDPS via un client injectable
(``AgentBlockClient``). ``build_action`` produit une ligne d'audit conforme a la
table ``actions`` : toute decision et toute action sont tracables (BNF04).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from agent.extraction import is_blockable_ip
from soc_platform.correlation.engine import FiredAlert


def build_block_row(
    alert: FiredAlert,
    agent_id: str,
    ttl_seconds: int,
    reason: str,
    now: datetime | None = None,
) -> dict:
    """Ligne `blocked_ips` : blocage d'une source avec expiration obligatoire."""
    now = now or datetime.now(UTC)
    expires = now + timedelta(seconds=ttl_seconds)
    return {
        "agent_id": agent_id,
        "ip": alert.source_ip,
        "reason": reason or alert.rule_id,
        "blocked_at": now,
        "expires_at": expires,
    }


class AgentBlockClient(Protocol):
    """Contrat minimal vers l'API de prevention des IDPS (sortie, V8)."""

    async def block(self, ip: str, ttl_seconds: int, reason: str) -> dict: ...

    async def unblock(self, ip: str) -> dict: ...


class BlockManager:
    """Applique un blocage : journalise puis demande le blocage a l'IDPS."""

    def __init__(
        self,
        block_store=None,
        agent_client: AgentBlockClient | None = None,
        agent_clients: dict[str, AgentBlockClient] | None = None,
        agent_id: str = "soc",
    ) -> None:
        self._store = block_store  # expose async insert_blocked(row) -> int
        self._client = agent_client
        self._clients = agent_clients or {}
        self._agent_id = agent_id

    def _client_for(self, alert: FiredAlert) -> AgentBlockClient | None:
        """Choisit l'effecteur du capteur ayant tire l'alerte (BF06/V8)."""
        if alert.agent_id and alert.agent_id in self._clients:
            return self._clients[alert.agent_id]
        return self._client

    # SECURITE (P3-2) : approbation humaine obligatoire avant tout blocage automatique.
    # Si human_approved=False, le blocage vers l'agent est sauté et l'action
    # reste en statut "pending_approval" (four-eyes principle).
    async def block(
        self,
        alert: FiredAlert,
        ttl_seconds: int,
        reason: str = "",
        now: datetime | None = None,
        human_approved: bool = False,
    ) -> dict:
        # F-03 : tracer le capteur a l'origine de l'alerte (et non le service
        # SOC) pour que POST /block/{id}/approve sache quel agent contacter.
        target_agent_id = alert.agent_id or self._agent_id
        row = build_block_row(alert, target_agent_id, ttl_seconds, reason, now)
        # F-15 : garde-fou final cote SOAR. Meme si une regle, un playbook ou
        # un enrichissement TI propose une adresse non routable, aucun blocage
        # n'est journalise et aucun effecteur n'est appele.
        if not is_blockable_ip(str(alert.source_ip or "")):
            return {
                "row": row,
                "inserted": 0,
                "agent": {
                    "status": "rejected",
                    "detail": "IP non blocable (loopback, link-local, multicast ou invalide)",
                },
                "human_approved": human_approved,
                "blocked_id": None,
            }
        inserted = 0
        blocked_id: int | None = None
        if self._store is not None:
            inserted = await self._store.insert_blocked(row)
            # Recuperer le blocked_id pour pouvoir mettre a jour le statut
            # apres approbation humaine (optionnel selon le store).
            if alert.source_ip:
                get_blocked_by_ip = getattr(
                    self._store, "get_blocked_by_ip", None
                )
                if get_blocked_by_ip:
                    existing = await get_blocked_by_ip(
                        target_agent_id, alert.source_ip
                    )
                    if existing:
                        blocked_id = existing["blocked_id"]
        agent_response: dict[str, Any] = {}
        client = self._client_for(alert)
        if human_approved:
            if client is not None and alert.source_ip:
                agent_response = await client.block(
                    alert.source_ip, ttl_seconds, row["reason"]
                )
            # Passer le statut en approved des que l'agent confirme.
            if self._store is not None and blocked_id is not None:
                await self._store.update_block_status(blocked_id, "approved")
        else:
            agent_response = {
                "status": "pending_approval",
                "detail": "blocage suspendu en attente d'approbation humaine",
                "human_approved": False,
                "blocked_id": blocked_id,
            }
        return {
            "row": row,
            "inserted": inserted,
            "agent": agent_response,
            "human_approved": human_approved,
            "blocked_id": blocked_id,
        }

    @staticmethod
    def build_action(
        actor_type: str,
        actor_id: str,
        action: str,
        target_type: str,
        target_ref: str,
        human_approved: bool = False,
        justification: str | None = None,
        meta: dict | None = None,
    ) -> dict:
        """Ligne d'audit `actions` (append-only, BNF04)."""
        return {
            "actor_type": actor_type,
            "actor_id": actor_id,
            "action": action,
            "target_type": target_type,
            "target_ref": target_ref,
            "human_approved": human_approved,
            "justification": justification,
            "meta": meta,
        }
