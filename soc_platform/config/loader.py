"""Chargement des regles, playbooks et vecteurs declaratifs depuis le disque (BNF07).

Le moteur de correlation, le SOAR et l'indicateur de menace ne connaissent que
ces structures validees : ajouter une regle, un playbook ou un vecteur = deposer
un fichier YAML, sans toucher au code.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from soc_platform.config.models import Playbook, Rule, ThreatVectorCatalog

THREAT_VECTORS_PATH = Path(__file__).resolve().parent / "threat_vectors.yaml"


class ConfigError(ValueError):
    """Erreur de configuration declarative (fichier absent ou invalide)."""


def _iter_yaml_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        raise ConfigError(f"Repertoire de configuration introuvable : {directory}")
    return sorted(p for p in directory.glob("*.y*ml") if p.is_file())


def _load_documents(path: Path) -> list[dict]:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:  # pragma: no cover - message d'erreur explicite
        raise ConfigError(f"YAML invalide dans {path.name} : {exc}") from exc

    if raw is None:
        return []
    # Un fichier peut contenir une liste de documents ou un seul document.
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict):
        return [raw]
    raise ConfigError(
        f"{path.name} : structure attendue (mapping ou liste), recu {type(raw).__name__}"
    )


def load_rules(directory: Path) -> list[Rule]:
    """Charge et valide toutes les regles d'un repertoire (BF03)."""
    rules: list[Rule] = []
    for path in _iter_yaml_files(directory):
        for doc in _load_documents(path):
            try:
                rules.append(Rule.model_validate(doc))
            except ValidationError as exc:
                raise ConfigError(f"Regle invalide dans {path.name} : {exc}") from exc
    return rules


def load_playbooks(directory: Path) -> list[Playbook]:
    """Charge et valide tous les playbooks d'un repertoire (BF06)."""
    playbooks: list[Playbook] = []
    for path in _iter_yaml_files(directory):
        for doc in _load_documents(path):
            try:
                playbooks.append(Playbook.model_validate(doc))
            except ValidationError as exc:
                raise ConfigError(f"Playbook invalide dans {path.name} : {exc}") from exc
    return playbooks


def load_threat_vectors(path: Path = THREAT_VECTORS_PATH) -> ThreatVectorCatalog:
    """Charge et valide le catalogue statique des vecteurs d'attaque (v1)."""
    documents = _load_documents(path)
    if len(documents) != 1:
        raise ConfigError(f"{path.name} : un seul document est attendu")
    try:
        return ThreatVectorCatalog.model_validate(documents[0])
    except ValidationError as exc:
        raise ConfigError(f"Catalogue de vecteurs invalide dans {path.name} : {exc}") from exc
