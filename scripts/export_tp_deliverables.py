#!/usr/bin/env python3
"""Export reproductible des livrables TP1 (NIDS/SIEM) et TP2 (HIDS/SOC).

Les fichiers produits dans ``deliverables/tp/`` sont déterministes (mêmes noms
à chaque exécution) :

  * ``L1_synthese.md``      — conformité, dérogation et résultat des contrôles ;
  * ``L2_nids.json``        — preuves NIDS/SIEM (volumes, alertes, top sources) ;
  * ``L3_hids.json``        — preuves HIDS (auth.log, FIM, webshells, SCA) ;
  * ``L4_correlation.json`` — preuves de corrélation hybride et réponse SOAR ;
  * ``LIVRABLES.md``        — index lisible des livrables ;
  * ``manifest.json``       — traçabilité (endpoints, fenêtre, horodatage).

Exemple :
    python scripts/export_tp_deliverables.py --soc-url http://localhost:8001 \
        --api-key "$SOC_API_KEY" --hours 24
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.tp_validation import (  # noqa: E402 - bootstrap sys.path ci-dessus
    REQUIRED_PLAYBOOKS,
    REQUIRED_RULES,
    api_get,
    render_markdown,
    run_checks,
)

DEFAULT_OUTPUT_DIR = REPO_ROOT / "deliverables" / "tp"


def collect(base_url: str, api_key: str | None, hours: int) -> dict[str, dict[str, Any]]:
    """Interroge tous les endpoints nécessaires aux livrables."""
    endpoints = {
        "overview": "/stats/overview",
        "attacks_over_time": f"/stats/attacks-over-time?hours={hours}",
        "top_source_ips": "/stats/top-source-ips",
        "hids_overview": f"/stats/hids/overview?hours={hours}",
        "soc_unified": f"/stats/soc/unified?hours={hours}",
        "rules": "/rules",
        "playbooks": "/playbooks",
        "hybrid_alerts": "/alerts?rule_id=hybrid_nids_hids&limit=200",
        "alerts": "/alerts?limit=200",
    }
    return {
        name: dict(zip(("status", "data"), api_get(base_url, path, api_key), strict=False))
        for name, path in endpoints.items()
    }


def _ok(source: dict[str, Any]) -> bool:
    return source.get("status") == 200


def _select_rules(source: dict[str, Any]) -> list[dict[str, Any]]:
    data = source.get("data")
    if not isinstance(data, list):
        return []
    return [rule for rule in data if isinstance(rule, dict) and rule.get("id") in REQUIRED_RULES]


def _select_playbooks(source: dict[str, Any]) -> list[dict[str, Any]]:
    data = source.get("data")
    if not isinstance(data, list):
        return []
    return [
        playbook
        for playbook in data
        if isinstance(playbook, dict) and playbook.get("id") in REQUIRED_PLAYBOOKS
    ]


def build_deliverables(
    base_url: str, api_key: str | None, hours: int
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], dict[str, Any]]:
    """Construit les charges utiles L1–L4, les contrôles et le manifeste."""
    generated_at = datetime.now(UTC).isoformat()
    sources = collect(base_url, api_key, hours)
    checks = run_checks(base_url, api_key, hours, strict_data=False)

    rules = _select_rules(sources["rules"])
    playbooks = _select_playbooks(sources["playbooks"])
    unified = sources["soc_unified"].get("data") or {}
    hybrid = unified.get("hybrid") or {}

    common = {
        "generated_at": generated_at,
        "soc_url": base_url,
        "hours": hours,
    }
    payloads: dict[str, dict[str, Any]] = {
        "L2_nids": {
            **common,
            "deliverable": "L2 — Preuves NIDS / SIEM",
            "overview": sources["overview"],
            "attacks_over_time": sources["attacks_over_time"],
            "top_source_ips": sources["top_source_ips"],
            "alerts": sources["alerts"],
        },
        "L3_hids": {
            **common,
            "deliverable": "L3 — Preuves HIDS (auth.log, FIM, webshells)",
            "hids_overview": sources["hids_overview"],
            "soc_unified": sources["soc_unified"],
        },
        "L4_correlation": {
            **common,
            "deliverable": "L4 — Corrélation hybride et réponse SOAR",
            "hybrid_summary": hybrid,
            "hybrid_alerts": sources["hybrid_alerts"],
            "rules": rules,
            "playbooks": playbooks,
        },
    }

    files = [
        "L1_synthese.md",
        "L2_nids.json",
        "L3_hids.json",
        "L4_correlation.json",
        "LIVRABLES.md",
        "manifest.json",
    ]
    manifest = {
        **common,
        "files": files,
        "endpoints": {name: source.get("status") for name, source in sources.items()},
        "summary": {
            **checks["summary"],
            "rules_loaded": len(rules),
            "playbooks_loaded": len(playbooks),
            "hybrid_alerts": int(hybrid.get("alerts") or 0),
            "endpoints_failed": sum(1 for source in sources.values() if not _ok(source)),
        },
    }
    return manifest, payloads, checks


def render_index(manifest: dict[str, Any]) -> str:
    summary = manifest["summary"]
    return "\n".join(
        [
            "# Livrables TP1 / TP2 — index",
            "",
            f"- Généré le : {manifest['generated_at']}",
            f"- API : {manifest['soc_url']}",
            f"- Fenêtre : {manifest['hours']} h",
            f"- Règles Option B chargées : {summary['rules_loaded']}/{len(REQUIRED_RULES)}",
            f"- Playbooks Option B chargés : {summary['playbooks_loaded']}/{len(REQUIRED_PLAYBOOKS)}",
            f"- Alertes hybrides : {summary['hybrid_alerts']}",
            "",
            "| Fichier | Contenu |",
            "|---|---|",
            "| `L1_synthese.md` | Conformité, dérogation et contrôles |",
            "| `L2_nids.json` | Volumes NIDS/SIEM, alertes, top sources |",
            "| `L3_hids.json` | Agrégats HIDS et vue SOC unifiée |",
            "| `L4_correlation.json` | Alertes hybrides, règles et playbooks |",
            "| `manifest.json` | Traçabilité des endpoints et de la fenêtre |",
            "",
            "> Les données absentes sont conservées telles quelles (statut HTTP et "
            "message d'erreur) : un livrable ne masque jamais une collecte échouée.",
            "",
        ]
    )


def write_deliverables(
    manifest: dict[str, Any],
    payloads: dict[str, Any],
    checks: dict[str, Any],
    output_dir: Path,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "L1_synthese.md").write_text(render_markdown(checks), encoding="utf-8")
    for name, payload in payloads.items():
        (output_dir / f"{name}.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    (output_dir / "LIVRABLES.md").write_text(render_index(manifest), encoding="utf-8")
    (output_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Exporte les livrables L1–L4 des TP1/TP2.")
    parser.add_argument(
        "--soc-url",
        default=os.environ.get("SOC_URL", "http://localhost:8001"),
        help="URL de l'API SOC (défaut : SOC_URL ou http://localhost:8001)",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("SOC_API_KEY", ""),
        help="clé API SOC (défaut : SOC_API_KEY)",
    )
    parser.add_argument("--hours", type=int, default=24, help="fenêtre d'analyse (1..720)")
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR),
        help="répertoire de sortie (défaut : deliverables/tp)",
    )
    parser.add_argument(
        "--no-strict",
        dest="strict",
        action="store_false",
        help="retourne 0 même si un endpoint est en échec",
    )
    parser.set_defaults(strict=True)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    hours = min(max(args.hours, 1), 720)
    manifest, payloads, checks = build_deliverables(args.soc_url, args.api_key or None, hours)
    output_dir = Path(args.output_dir)
    write_deliverables(manifest, payloads, checks, output_dir)

    summary = manifest["summary"]
    print(
        f"Livrables TP écrits dans {output_dir} — règles {summary['rules_loaded']}, "
        f"playbooks {summary['playbooks_loaded']}, hybrides {summary['hybrid_alerts']}, "
        f"endpoints en échec {summary['endpoints_failed']}"
    )
    if summary["endpoints_failed"] and args.strict:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
