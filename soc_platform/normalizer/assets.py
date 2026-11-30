"""Resolution des actifs pour la normalisation (BF02).

Le normaliseur enrichit chaque evenement avec la criticite / le proprietaire de
la cible quand celle-ci figure dans l'inventaire `assets`. Resolver en memoire,
rechargeable depuis la base (table ``assets``) en W (administration) - ici on
fournit une implementation deterministe et testable.
"""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel


class AssetRecord(BaseModel):
    """Une entree d'inventaire (table ``assets``, §5.5)."""

    asset_id: int | None = None
    ip: str | None = None
    hostname: str | None = None
    owner: str | None = None
    criticality: str = "medium"
    tags: list[str] = []


class AssetResolver:
    """Resout un actif par IP ou hostname, avec cache et dernier contact."""

    def __init__(self, assets: list[AssetRecord | dict] | None = None) -> None:
        self._by_ip: dict[str, AssetRecord] = {}
        self._by_host: dict[str, AssetRecord] = {}
        self._last_seen: dict[str, datetime] = {}
        if assets:
            self.register(assets)

    def register(self, assets: list[AssetRecord | dict]) -> None:
        for item in assets:
            record = item if isinstance(item, AssetRecord) else AssetRecord.model_validate(item)
            if record.ip:
                self._by_ip[record.ip] = record
            if record.hostname:
                self._by_host[record.hostname] = record

    def resolve(self, ip: str | None = None, hostname: str | None = None) -> AssetRecord | None:
        record = self._by_ip.get(str(ip)) if ip else None
        record = record or (self._by_host.get(hostname) if hostname else None)
        if record is not None:
            key = record.ip or record.hostname
            if key:
                self._last_seen[key] = datetime.now(UTC)
        return record

    def enrich(self, event: dict) -> dict:
        """Retourne l'evenement augmente des attributs d'actif (BF02)."""
        target = event.get("dest_ip") or event.get("source_ip")
        hostname = event.get("host")
        record = self.resolve(ip=target, hostname=hostname) if target else None
        if record is None:
            return event
        enriched = dict(event)
        enriched["asset_criticality"] = record.criticality
        if record.owner:
            enriched["asset_owner"] = record.owner
        if record.tags:
            enriched["asset_tags"] = record.tags
        return enriched
