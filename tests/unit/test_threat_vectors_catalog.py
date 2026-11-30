"""Cohérence du catalogue statique des vecteurs d'attaque (phase 1)."""

from __future__ import annotations

from pathlib import Path

import yaml

CATALOG = (
    Path(__file__).resolve().parents[2]
    / "soc_platform"
    / "config"
    / "threat_vectors.yaml"
)


def test_catalog_is_consistent():
    data = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    assert data["version"] == "1"
    assert data["formula_version"] == "v1"

    vectors = data["vectors"]
    ids = [vector["id"] for vector in vectors]
    assert len(ids) == len(set(ids)), "identifiants de vecteurs dupliqués"

    tactics = data["mitre_tactics"]
    for vector in vectors:
        assert vector["label"], f"libellé manquant pour {vector['id']}"
        assert vector["techniques"], f"technique manquante pour {vector['id']}"
        assert set(vector["techniques"]) <= set(tactics)
        if vector["tactic"] != "Multi-étapes":
            resolved = {tactics[technique] for technique in vector["techniques"]}
            assert resolved == {vector["tactic"]}, vector["id"]

    for alias, canonical in data["attack_type_aliases"].items():
        assert canonical in ids, f"alias {alias!r} pointe vers un vecteur inconnu"
