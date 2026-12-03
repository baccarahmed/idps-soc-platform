#!/usr/bin/env python3
"""Controle de configuration SCA leger — equivalent pedagogique de Wazuh SCA.

Six controles CIS-lite, sans dependance externe :

  * SSH-ROOT-LOGIN ......... PermitRootLogin doit valoir ``no`` ;
  * SSH-PASSWORD-AUTH ...... PasswordAuthentication doit valoir ``no`` ;
  * UID-ZERO-EXTRA ......... aucun compte hors ``root`` avec UID 0 ;
  * SHADOW-EMPTY-PASSWORD .. aucun compte sans mot de passe ;
  * SUDOERS-WORLD-WRITABLE . /etc/sudoers non modifiable par group/other ;
  * PASSWD-WORLD-WRITABLE .. /etc/passwd non modifiable par group/other.

Sortie JSON ou Markdown, avec au moins trois recommandations lorsqu'un
controle echoue. La racine est parametrable (``--root``) pour les tests.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from typing import Any

_SSH_DIRECTIVE_RE = re.compile(r"^\s*(?P<key>\w+)\s+(?P<value>\S+)", re.IGNORECASE)


def _path(root: str, absolute: str) -> str:
    return os.path.join(root, absolute.lstrip("/")) if root else absolute


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def _finding(
    check_id: str,
    title: str,
    status: str,
    severity: str,
    evidence: str,
    recommendation: str,
) -> dict[str, Any]:
    return {
        "check_id": check_id,
        "title": title,
        "status": status,
        "severity": severity,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def _ssh_directive(path: str, key: str) -> str | None:
    content = _read(path)
    if content is None:
        return None
    for line in content.splitlines():
        match = _SSH_DIRECTIVE_RE.match(line)
        if match and match.group("key").lower() == key.lower():
            return match.group("value").strip().lower()
    return None


def _check_ssh_root_login(root: str) -> dict[str, Any]:
    value = _ssh_directive(_path(root, "/etc/ssh/sshd_config"), "PermitRootLogin")
    if value is None:
        return _finding(
            "SSH-ROOT-LOGIN",
            "Connexion directe de root en SSH",
            "skipped",
            "High",
            "directive PermitRootLogin absente ou sshd_config illisible",
            "Definir PermitRootLogin no dans /etc/ssh/sshd_config.",
        )
    if value in {"no", "prohibit-password", "without-password"}:
        return _finding(
            "SSH-ROOT-LOGIN",
            "Connexion directe de root en SSH",
            "passed",
            "High",
            f"PermitRootLogin {value}",
            "Conserver PermitRootLogin no.",
        )
    return _finding(
        "SSH-ROOT-LOGIN",
        "Connexion directe de root en SSH",
        "failed",
        "High",
        f"PermitRootLogin {value}",
        "Definir PermitRootLogin no dans /etc/ssh/sshd_config.",
    )


def _check_ssh_password_auth(root: str) -> dict[str, Any]:
    value = _ssh_directive(_path(root, "/etc/ssh/sshd_config"), "PasswordAuthentication")
    if value is None:
        return _finding(
            "SSH-PASSWORD-AUTH",
            "Authentification SSH par mot de passe",
            "skipped",
            "Medium",
            "directive PasswordAuthentication absente ou sshd_config illisible",
            "Definir PasswordAuthentication no et imposer une cle SSH.",
        )
    if value == "no":
        return _finding(
            "SSH-PASSWORD-AUTH",
            "Authentification SSH par mot de passe",
            "passed",
            "Medium",
            "PasswordAuthentication no",
            "Conserver l'authentification par cle uniquement.",
        )
    return _finding(
        "SSH-PASSWORD-AUTH",
        "Authentification SSH par mot de passe",
        "failed",
        "Medium",
        f"PasswordAuthentication {value}",
        "Definir PasswordAuthentication no et imposer une cle SSH.",
    )


def _check_uid_zero_extra(root: str) -> dict[str, Any]:
    content = _read(_path(root, "/etc/passwd"))
    if content is None:
        return _finding(
            "UID-ZERO-EXTRA",
            "Comptes avec UID 0",
            "skipped",
            "Critical",
            "/etc/passwd illisible",
            "Supprimer tout compte non root avec UID 0.",
        )
    extras = []
    for line in content.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2] == "0" and parts[0] != "root":
            extras.append(parts[0])
    if extras:
        return _finding(
            "UID-ZERO-EXTRA",
            "Comptes avec UID 0",
            "failed",
            "Critical",
            "comptes UID 0 non root: " + ", ".join(extras),
            "Supprimer ou requalifier ces comptes (UID non nul).",
        )
    return _finding(
        "UID-ZERO-EXTRA",
        "Comptes avec UID 0",
        "passed",
        "Critical",
        "seul root possede l'UID 0",
        "Conserver un unique compte UID 0.",
    )


def _check_shadow_empty_password(root: str) -> dict[str, Any]:
    content = _read(_path(root, "/etc/shadow"))
    if content is None:
        return _finding(
            "SHADOW-EMPTY-PASSWORD",
            "Comptes sans mot de passe",
            "skipped",
            "Critical",
            "/etc/shadow illisible",
            "Verrouiller tout compte sans mot de passe.",
        )
    empty = []
    for line in content.splitlines():
        parts = line.split(":")
        if len(parts) >= 2 and parts[1] == "":
            empty.append(parts[0])
    if empty:
        return _finding(
            "SHADOW-EMPTY-PASSWORD",
            "Comptes sans mot de passe",
            "failed",
            "Critical",
            "comptes sans mot de passe: " + ", ".join(empty),
            "Definir un mot de passe ou verrouiller ces comptes (usermod -L).",
        )
    return _finding(
        "SHADOW-EMPTY-PASSWORD",
        "Comptes sans mot de passe",
        "passed",
        "Critical",
        "aucun compte sans mot de passe",
        "Conserver des mots de passe ou des comptes verrouilles.",
    )


def _check_permissions(root: str, absolute: str, check_id: str, title: str) -> dict[str, Any]:
    path = _path(root, absolute)
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        return _finding(
            check_id,
            title,
            "skipped",
            "High",
            f"{absolute} illisible",
            f"Restreindre les permissions de {absolute}.",
        )
    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        return _finding(
            check_id,
            title,
            "failed",
            "High",
            f"{absolute} mode {mode:04o}",
            f"Appliquer chmod 0440 (ou 0640 pour shadow) sur {absolute}.",
        )
    return _finding(
        check_id,
        title,
        "passed",
        "High",
        f"{absolute} mode {mode:04o}",
        f"Conserver des permissions restrictives sur {absolute}.",
    )


def run_checks(root: str = "") -> list[dict[str, Any]]:
    """Execute les six controles SCA sur ``root`` (racine reelle par defaut)."""
    return [
        _check_ssh_root_login(root),
        _check_ssh_password_auth(root),
        _check_uid_zero_extra(root),
        _check_shadow_empty_password(root),
        _check_permissions(
            root, "/etc/sudoers", "SUDOERS-WORLD-WRITABLE", "Permissions de sudoers"
        ),
        _check_permissions(root, "/etc/passwd", "PASSWD-WORLD-WRITABLE", "Permissions de passwd"),
    ]


def _summary(findings: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "total": len(findings),
        "passed": sum(1 for item in findings if item["status"] == "passed"),
        "failed": sum(1 for item in findings if item["status"] == "failed"),
        "skipped": sum(1 for item in findings if item["status"] == "skipped"),
    }


def to_json(findings: list[dict[str, Any]]) -> str:
    return json.dumps(
        {"summary": _summary(findings), "findings": findings},
        ensure_ascii=False,
        indent=2,
    )


def to_markdown(findings: list[dict[str, Any]]) -> str:
    summary = _summary(findings)
    lines = [
        "# SCA — Controle de configuration hote",
        "",
        f"Controles: {summary['total']} · reussis: {summary['passed']} · "
        f"echoues: {summary['failed']} · ignores: {summary['skipped']}",
        "",
        "| Controle | Statut | Severite | Preuve | Recommandation |",
        "|---|---|---|---|---|",
    ]
    for item in findings:
        lines.append(
            f"| {item['check_id']} — {item['title']} | {item['status']} | "
            f"{item['severity']} | {item['evidence']} | {item['recommendation']} |"
        )
    failed = [item for item in findings if item["status"] == "failed"]
    if failed:
        lines.extend(["", "## Recommandations prioritaires", ""])
        for item in sorted(failed, key=lambda entry: entry["severity"] != "Critical"):
            lines.append(
                f"- **{item['check_id']}** ({item['severity']}) : {item['recommendation']}"
            )
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Controle SCA leger (equivalent Wazuh SCA).")
    parser.add_argument("--root", default="", help="racine simulee (tests) ; vide = systeme reel")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--output", help="fichier de sortie (defaut: stdout)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    findings = run_checks(root=args.root)
    output = to_json(findings) if args.format == "json" else to_markdown(findings)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(output)
    else:
        print(output, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
