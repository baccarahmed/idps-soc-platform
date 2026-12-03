"""Normalisation des vecteurs d'attaque et construction du catalogue (v1).

Module pur : aucune E/S, aucune dépendance à FastAPI ou à la base de données.
La taxonomie vient du catalogue YAML validé par ``load_threat_vectors()``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from soc_platform.config.models import ThreatVectorCatalog

UNKNOWN_TACTIC = "Non classifié"


def normalize_key(value: str | None) -> str | None:
    """Clé canonique minimale : minuscules, espaces/tirets → soulignés."""
    if value is None:
        return None
    key = str(value).strip().lower().replace("-", "_").replace(" ", "_")
    while "__" in key:
        key = key.replace("__", "_")
    return key or None


def normalize_attack_type(
    value: str | None, aliases: Mapping[str, str] | None = None
) -> str | None:
    """Ramène un type d'attaque à l'identifiant du catalogue.

    Les données live contiennent les deux formes (``dns_tunneling`` et
    ``DNS Tunneling``) : la casse et les séparateurs sont normalisés avant
    l'application des alias explicites du catalogue.
    """
    key = normalize_key(value)
    if key is None:
        return None
    alias_lookup = {
        normalize_key(alias): canonical
        for alias, canonical in (aliases or {}).items()
        if normalize_key(alias) is not None
    }
    return alias_lookup.get(key, key)


def resolve_tactic(techniques: list[str], tactics: Mapping[str, str]) -> str:
    """Tactique MITRE d'un vecteur ; « Non classifié » si aucune correspondance."""
    for technique in techniques:
        if technique in tactics:
            return tactics[technique]
    return UNKNOWN_TACTIC


def build_catalog(catalog: ThreatVectorCatalog) -> dict[str, Any]:
    """Sérialise le catalogue pour ``GET /threat/catalog``."""
    return {
        "version": catalog.version,
        "formula_version": catalog.formula_version,
        "tactics": dict(catalog.mitre_tactics),
        "attack_type_aliases": dict(catalog.attack_type_aliases),
        "vectors": [
            {
                "id": vector.id,
                "label": vector.label,
                "family": vector.family,
                "tactic": vector.tactic,
                "techniques": list(vector.techniques),
                "protocol": vector.protocol,
            }
            for vector in sorted(catalog.vectors, key=lambda item: item.id)
        ],
    }


def catalog_index(catalog: ThreatVectorCatalog) -> dict[str, dict[str, Any]]:
    """Index des vecteurs par identifiant canonique, pour l'agrégation."""
    return {
        vector.id: {
            "id": vector.id,
            "label": vector.label,
            "family": vector.family,
            "tactic": vector.tactic,
            "techniques": list(vector.techniques),
            "protocol": vector.protocol,
        }
        for vector in catalog.vectors
    }


SEVERITY_RANKS = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Info"}
UNKNOWN_VECTOR = {
    "id": "unknown",
    "label": "Non catalogué",
    "family": "Autre",
    "tactic": UNKNOWN_TACTIC,
    "techniques": [],
    "protocol": None,
}


def aggregate_vectors(
    rows: list[dict[str, Any]], catalog: ThreatVectorCatalog
) -> list[dict[str, Any]]:
    """Agrège les lignes SQL par vecteur canonique.

    Les variantes de casse (``dns_tunneling`` / ``DNS Tunneling``) et les alias
    du catalogue sont fusionnées avant le comptage. Les types absents du
    catalogue sont regroupés sous ``unknown`` : aucune catégorie n'est inventée.
    """
    index = catalog_index(catalog)
    aliases = catalog.attack_type_aliases
    tactics = catalog.mitre_tactics

    merged: dict[str, dict[str, Any]] = {}

    def bucket(vector_id: str) -> dict[str, Any]:
        if vector_id not in merged:
            meta = index.get(vector_id, UNKNOWN_VECTOR)
            merged[vector_id] = {
                "id": vector_id,
                "label": meta["label"],
                "family": meta["family"],
                "tactic": meta["tactic"],
                "techniques": [],
                "protocol": meta["protocol"],
                "alert_count": 0,
                "previous_count": 0,
                "false_positives": 0,
                "max_severity_rank": 0,
                "source_count": 0,
                "raw_types": set(),
            }
        return merged[vector_id]

    for row in rows:
        canonical = normalize_attack_type(row.get("attack_type"), aliases) or "unknown"
        if canonical not in index:
            canonical = "unknown"
        group = bucket(canonical)
        count = int(row.get("alert_count") or 0)
        group["alert_count"] += count
        group["previous_count"] += int(row.get("previous_count") or 0)
        group["false_positives"] += int(row.get("false_positives") or 0)
        group["max_severity_rank"] = max(
            group["max_severity_rank"], int(row.get("max_severity_rank") or 0)
        )
        group["source_count"] += int(row.get("source_count") or 0)
        group["raw_types"].add(str(row.get("attack_type") or "unknown"))
        for technique in row.get("techniques") or []:
            if technique not in group["techniques"]:
                group["techniques"].append(technique)

    result: list[dict[str, Any]] = []
    for group in merged.values():
        if group["id"] == "unknown":
            group["tactic"] = (
                resolve_tactic(group["techniques"], tactics)
                if group["techniques"]
                else UNKNOWN_TACTIC
            )
        count = group["alert_count"]
        result.append(
            {
                "id": group["id"],
                "label": group["label"],
                "family": group["family"],
                "tactic": group["tactic"],
                "tactics": sorted(
                    {
                        tactics[technique]
                        for technique in group["techniques"]
                        if technique in tactics
                    }
                ),
                "techniques": group["techniques"],
                "protocol": group["protocol"],
                "alert_count": count,
                "previous_count": group["previous_count"],
                "trend": count - group["previous_count"],
                "false_positives": group["false_positives"],
                "false_positive_rate_percent": (
                    round(group["false_positives"] / count * 100.0, 2) if count else None
                ),
                "severity": SEVERITY_RANKS[group["max_severity_rank"]],
                "source_count": group["source_count"],
                "raw_types": sorted(group["raw_types"]),
            }
        )
    return sorted(result, key=lambda item: (-item["alert_count"], item["id"]))
