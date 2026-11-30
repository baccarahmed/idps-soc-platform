"""Modeles declaratifs des regles et des playbooks (BF03, BF06, BNF07).

Ces modeles valident le YAML au chargement : une regle ou un playbook malforme
echoue tot et bruyamment, jamais silencieusement en production.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["Info", "Low", "Medium", "High", "Critical"]

# Ops supportes par une condition de regle. Volontairement restreint : un jeu
# ferme est testable et documentable (BNF09).
RuleOperator = Literal["eq", "neq", "in", "not_in", "contains", "regex", "gt", "lt", "gte", "lte"]

# Actions supportees par un playbook SOAR (BF06).
PlaybookAction = Literal[
    "block_ip",  # appel de l'API de prevention de l'IDPS (sortie -> IDPS)
    "unblock_ip",
    "set_status",  # transition d'etat d'un incident (BF04)
    "notify",  # notification analyste (dashboard)
    "misp_push",  # publication d'un indicateur vers MISP (BF05)
    "webhook",  # appel HTTP generique
]


class RuleMatch(BaseModel):
    """Une condition elementaire sur un champ d'evenement normalise."""

    field: str
    op: RuleOperator = "eq"
    value: Any
    # Pour les regles de type 'sequence' : rang de l'etape dans la chaine
    # d'attaque (1 = premiere etape, 2 = deuxieme, etc.). Optionnel pour le
    # mode 'frequency'.
    order: int | None = None


class Rule(BaseModel):
    """Regle de correlation declarative pilote par le moteur (BF03)."""

    id: str
    name: str
    description: str = ""
    enabled: bool = True
    severity: Severity = "Medium"

    # 'frequency' : seuil sur un nombre d'evenements dans une fenetre.
    # 'sequence'  : ordre d'evenements attendu (attaque multi-etapes).
    type: Literal["frequency", "sequence"] = "frequency"

    window_seconds: int = Field(60, gt=0)
    threshold: int = Field(1, gt=0)
    group_by: list[str] = Field(default_factory=lambda: ["src_ip"])

    match: list[RuleMatch] = Field(default_factory=list)

    # Techniques MITRE ATT&CK (ex: ["T1110"]), pour la couverture (BF07).
    mitre: list[str] = Field(default_factory=list)

    # Playbook declenche a la creation de l'incident (BF06), optionnel.
    playbook: str | None = None

    # --- Metadonnees Phase 4 (detection avancee) ---
    version: str = "1.0"
    owner: str = "soc-detection"
    status: Literal["experimental", "stable"] = "stable"
    fp_rate: str = "low"


class PlaybookStep(BaseModel):
    """Une etape d'action d'un playbook."""

    action: PlaybookAction
    params: dict[str, Any] = Field(default_factory=dict)
    on_error: Literal["abort", "continue"] = "continue"


class Playbook(BaseModel):
    """Playbook SOAR declaratif (BF06)."""

    id: str
    name: str
    description: str = ""
    enabled: bool = True

    # 'auto'   : declenche par le moteur de correlation (BF06).
    # 'manual' : lance par un analyste depuis le dashboard (BF07).
    trigger: Literal["auto", "manual"] = "manual"

    requires_approval: bool = False
    steps: list[PlaybookStep] = Field(default_factory=list)


class ThreatVector(BaseModel):
    """Vecteur d'attaque catalogue, utilise par l'indicateur de menace."""

    id: str
    label: str
    family: str
    tactic: str
    techniques: list[str] = Field(default_factory=list)
    protocol: str | None = None


class ThreatVectorCatalog(BaseModel):
    """Taxonomie statique des vecteurs (statut v1, aucune donnee applicative)."""

    version: str
    formula_version: str
    attack_type_aliases: dict[str, str] = Field(default_factory=dict)
    mitre_tactics: dict[str, str] = Field(default_factory=dict)
    vectors: list[ThreatVector] = Field(default_factory=list)
