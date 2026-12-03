#!/usr/bin/env python3
"""Validation de la conformité TP1 (NIDS/SIEM) et TP2 (HIDS/SOC unifié).

Le script interroge l'API du SOC et vérifie :
  * la disponibilité des endpoints de santé et d'agrégation ;
  * le chargement des règles et playbooks Option B ;
  * la présence d'alertes de corrélation hybride NIDS → HIDS ;
  * les preuves de dérogation (documents, scripts, tests) dans le dépôt.

Sortie : JSON (machine) et Markdown (rapport lisible). Le code de sortie vaut
1 si une vérification obligatoire échoue (``--no-strict`` pour forcer 0).

Exemple :
    python scripts/tp_validation.py --soc-url http://localhost:8001 \
        --api-key "$SOC_API_KEY" --hours 24 --strict-data
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = Path("/tmp/opencode/tp_validation.json")

REQUIRED_RULES = (
    "http_attack_tool",
    "sql_injection",
    "webshell_php",
    "user_account_created",
    "sudoers_tampering",
    "file_integrity",
    "hybrid_nids_hids",
)
REQUIRED_PLAYBOOKS = (
    "block_http_attack",
    "block_sql_injection",
    "contain_webshell",
    "contain_account_creation",
    "contain_sudoers_tampering",
    "monitor_file_integrity",
    "block_hybrid_chain",
)
REQUIRED_DELIVERABLES = (
    "RULES_CATALOG.md",
    "docs/TP_MATRICE_CONFORMITE.md",
    "docs/TP_DEROGATION.md",
    "docs/TP_LIVRABLES.md",
    "docs/SCENARIO_ATTAQUE_VM.md",
    "scripts/hids_agent.py",
    "scripts/sca_check.py",
    "scripts/scenario_attaque_vm.py",
    "scripts/export_tp_deliverables.py",
    "tests/unit/test_tp_rules.py",
    "tests/unit/test_tp_dashboard_api.py",
    "tests/unit/test_scenario_attack_phases.py",
)


def api_get(
    base_url: str, path: str, api_key: str | None = None, timeout: float = 5.0
) -> tuple[int, Any]:
    """GET JSON ; retourne (statut HTTP, charge utile ou message d'erreur)."""
    url = base_url.rstrip("/") + path
    request = urllib.request.Request(url, method="GET")
    if api_key:
        request.add_header("X-API-Key", api_key)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            return response.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")[:300]
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return 0, f"{type(exc).__name__}: {exc}"


def _check(
    check_id: str,
    label: str,
    status: str,
    detail: str,
) -> dict[str, str]:
    return {"id": check_id, "label": label, "status": status, "detail": detail}


def _missing(required: tuple[str, ...], present: set[str]) -> list[str]:
    return sorted(set(required) - present)


def check_health(base_url: str, api_key: str | None) -> dict[str, str]:
    status, payload = api_get(base_url, "/health", api_key)
    ok = status == 200 and isinstance(payload, dict) and payload.get("status") == "ok"
    return _check(
        "health",
        "API SOC joignable",
        "pass" if ok else "fail",
        f"HTTP {status}" + (f" · {payload.get('service', '')}" if ok else ""),
    )


def check_rules(base_url: str, api_key: str | None) -> dict[str, str]:
    status, payload = api_get(base_url, "/rules", api_key)
    if status != 200 or not isinstance(payload, list):
        return _check("rules", "Règles Option B chargées", "fail", f"HTTP {status}")
    present = {str(rule.get("id")) for rule in payload if isinstance(rule, dict)}
    missing = _missing(REQUIRED_RULES, present)
    return _check(
        "rules",
        "Règles Option B chargées",
        "fail" if missing else "pass",
        f"{len(present)} règles · manquantes : {', '.join(missing) or 'aucune'}",
    )


def check_playbooks(base_url: str, api_key: str | None) -> dict[str, str]:
    status, payload = api_get(base_url, "/playbooks", api_key)
    if status != 200 or not isinstance(payload, list):
        return _check("playbooks", "Playbooks Option B chargés", "fail", f"HTTP {status}")
    present = {str(item.get("id")) for item in payload if isinstance(item, dict)}
    missing = _missing(REQUIRED_PLAYBOOKS, present)
    return _check(
        "playbooks",
        "Playbooks Option B chargés",
        "fail" if missing else "pass",
        f"{len(present)} playbooks · manquants : {', '.join(missing) or 'aucun'}",
    )


def check_hids(base_url: str, api_key: str | None, hours: int, strict_data: bool) -> dict[str, str]:
    status, payload = api_get(base_url, f"/stats/hids/overview?hours={hours}", api_key)
    if status != 200 or not isinstance(payload, dict):
        return _check("hids", "Agrégat HIDS disponible", "fail", f"HTTP {status}")
    total = int(payload.get("total") or 0)
    categories = payload.get("categories") or {}
    seen = sum(1 for value in categories.values() if value)
    if total == 0:
        return _check(
            "hids",
            "Agrégat HIDS disponible",
            "fail" if strict_data else "warn",
            f"aucun événement HIDS sur {hours} h",
        )
    return _check(
        "hids",
        "Agrégat HIDS disponible",
        "pass",
        f"{total} événements · {seen} catégories renseignées",
    )


def check_unified(
    base_url: str, api_key: str | None, hours: int, strict_data: bool
) -> dict[str, str]:
    status, payload = api_get(base_url, f"/stats/soc/unified?hours={hours}", api_key)
    if status != 200 or not isinstance(payload, dict):
        return _check("unified", "Vue SOC unifiée disponible", "fail", f"HTTP {status}")
    hybrid = payload.get("hybrid") or {}
    alerts = int(hybrid.get("alerts") or 0)
    ips = hybrid.get("source_ips") or []
    if alerts == 0:
        return _check(
            "unified",
            "Corrélation hybride NIDS → HIDS",
            "fail" if strict_data else "warn",
            "aucune alerte hybrid_nids_hids sur la période",
        )
    return _check(
        "unified",
        "Corrélation hybride NIDS → HIDS",
        "pass",
        f"{alerts} alerte(s) · sources : {', '.join(map(str, ips[:5])) or 'n/a'}",
    )


def check_suricata(
    base_url: str, api_key: str | None, hours: int, strict_data: bool
) -> dict[str, str]:
    """Contrôle optionnel de l'adaptateur Suricata (IDS, P0-6 / TP 1.1-1.2)."""
    # Preuve au niveau du dépôt : l'adaptateur et la règle doivent exister.
    adapter = REPO_ROOT / "soc_platform" / "collector" / "suricata_adapter.py"
    rule = REPO_ROOT / "soc_platform" / "config" / "rules" / "suricata_alert.yaml"
    playbook = REPO_ROOT / "soc_platform" / "config" / "playbooks" / "triage_suricata_alert.yaml"
    compose = REPO_ROOT / "docker-compose.suricata.yml"
    missing = [path.name for path in (adapter, rule, playbook, compose) if not path.is_file()]
    if missing:
        return _check(
            "suricata",
            "Adaptateur Suricata (IDS)",
            "fail",
            f"fichiers manquants : {', '.join(missing)}",
        )
    # Contrôle optionnel des données.
    status, payload = api_get(base_url, "/events?event_type=suricata_alert&limit=5", api_key)
    if status != 200:
        return _check(
            "suricata",
            "Adaptateur Suricata (IDS)",
            "warn",
            f"fichiers OK · API HTTP {status}",
        )
    items = payload if isinstance(payload, list) else []
    if not items:
        return _check(
            "suricata",
            "Adaptateur Suricata (IDS)",
            "warn",
            "fichiers OK · aucune alerte suricata_alert sur la période (Suricata optionnel)",
        )
    return _check(
        "suricata",
        "Adaptateur Suricata (IDS)",
        "pass",
        f"fichiers OK · {len(items)} alerte(s) Suricata",
    )


def check_deliverables() -> dict[str, str]:
    missing = [path for path in REQUIRED_DELIVERABLES if not (REPO_ROOT / path).is_file()]
    return _check(
        "deliverables",
        "Livrables et preuves présents",
        "fail" if missing else "pass",
        f"manquants : {', '.join(missing) or 'aucun'}",
    )


def check_catalog() -> dict[str, str]:
    catalog = REPO_ROOT / "RULES_CATALOG.md"
    if not catalog.is_file():
        return _check("catalog", "Catalogue de règles à jour", "fail", "fichier absent")
    text = catalog.read_text(encoding="utf-8")
    missing = [rule for rule in REQUIRED_RULES if rule not in text]
    return _check(
        "catalog",
        "Catalogue de règles à jour",
        "fail" if missing else "pass",
        f"règles absentes du catalogue : {', '.join(missing) or 'aucune'}",
    )


def run_checks(
    base_url: str, api_key: str | None, hours: int, strict_data: bool = False
) -> dict[str, Any]:
    checks = [
        check_health(base_url, api_key),
        check_rules(base_url, api_key),
        check_playbooks(base_url, api_key),
        check_hids(base_url, api_key, hours, strict_data),
        check_unified(base_url, api_key, hours, strict_data),
        check_suricata(base_url, api_key, hours, strict_data),
        check_deliverables(),
        check_catalog(),
    ]
    summary = {
        "passed": sum(1 for check in checks if check["status"] == "pass"),
        "warnings": sum(1 for check in checks if check["status"] == "warn"),
        "failed": sum(1 for check in checks if check["status"] == "fail"),
    }
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "soc_url": base_url,
        "hours": hours,
        "strict_data": strict_data,
        "checks": checks,
        "summary": summary,
    }


def render_markdown(report: dict[str, Any]) -> str:
    icons = {"pass": "✅", "warn": "⚠️", "fail": "❌"}
    lines = [
        "# Validation TP1 / TP2 — SOC unifié",
        "",
        f"- Date : {report['generated_at']}",
        f"- API : {report['soc_url']}",
        f"- Fenêtre : {report['hours']} h",
        f"- Résultat : {report['summary']['passed']} OK · "
        f"{report['summary']['warnings']} avertissement(s) · "
        f"{report['summary']['failed']} échec(s)",
        "",
        "| Vérification | Statut | Détail |",
        "|---|---|---|",
    ]
    for check in report["checks"]:
        lines.append(
            f"| {check['label']} | {icons.get(check['status'], check['status'])} | "
            f"{check['detail']} |"
        )
    lines.extend(
        [
            "",
            "> Un statut ⚠️ indique une donnée absente mais non bloquante. "
            "Relancer le scénario de laboratoire (`--phase all`) puis "
            "`--strict-data` pour exiger la présence des détections.",
            "",
        ]
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Valide la conformité TP1/TP2 de la plateforme SOC."
    )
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
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT), help="rapport JSON")
    parser.add_argument(
        "--markdown", default=None, help="rapport Markdown (défaut : à côté du JSON)"
    )
    parser.add_argument(
        "--strict-data",
        action="store_true",
        help="échoue si aucune donnée HIDS/hybride n'est présente",
    )
    parser.add_argument(
        "--no-strict",
        dest="strict",
        action="store_false",
        help="retourne 0 même en cas d'échec",
    )
    parser.set_defaults(strict=True)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    hours = min(max(args.hours, 1), 720)
    report = run_checks(args.soc_url, args.api_key or None, hours, strict_data=args.strict_data)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    markdown_path = Path(args.markdown) if args.markdown else output.with_suffix(".md")
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.write_text(render_markdown(report), encoding="utf-8")

    summary = report["summary"]
    print(
        f"Validation TP : {summary['passed']} OK, {summary['warnings']} avertissement(s), "
        f"{summary['failed']} échec(s) — {output} / {markdown_path}"
    )
    if summary["failed"] and args.strict:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
