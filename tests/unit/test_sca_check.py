"""Tests du controle SCA leger (equivalent Wazuh SCA, TP2).

Les controles s'executent sur une racine simulee (tmp_path) afin de rester
reproductibles et de ne jamais dependre de l'etat de la machine de test.
"""

from __future__ import annotations

import json
import os

from scripts.sca_check import run_checks, to_json, to_markdown


def _write(path, content, mode=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if mode is not None:
        os.chmod(path, mode)


def _baseline(tmp_path):
    _write(
        tmp_path / "etc/ssh/sshd_config",
        "PermitRootLogin yes\nPasswordAuthentication yes\n",
    )
    _write(
        tmp_path / "etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\n"
        "svc:x:1000:1000:svc:/home/svc:/bin/bash\n"
        "backdoor:x:0:0:backdoor:/root:/bin/bash\n",
        mode=0o644,
    )
    _write(
        tmp_path / "etc/shadow",
        "root:$6$hash:19000:0:99999:7:::\n"
        "svc::19000:0:99999:7:::\n"
        "backdoor:$6$hash:19000:0:99999:7:::\n",
        mode=0o640,
    )
    _write(tmp_path / "etc/sudoers", "root ALL=(ALL) ALL\n", mode=0o666)


def test_run_checks_reports_major_findings(tmp_path):
    _baseline(tmp_path)
    findings = run_checks(root=str(tmp_path))
    by_id = {finding["check_id"]: finding for finding in findings}

    assert by_id["SSH-ROOT-LOGIN"]["status"] == "failed"
    assert by_id["SSH-ROOT-LOGIN"]["severity"] == "High"
    assert by_id["SSH-PASSWORD-AUTH"]["severity"] == "Medium"
    assert by_id["UID-ZERO-EXTRA"]["status"] == "failed"
    assert by_id["UID-ZERO-EXTRA"]["severity"] == "Critical"
    assert by_id["SHADOW-EMPTY-PASSWORD"]["status"] == "failed"
    assert by_id["SUDOERS-WORLD-WRITABLE"]["status"] == "failed"


def test_run_checks_passes_on_hardened_config(tmp_path):
    _write(tmp_path / "etc/ssh/sshd_config", "PermitRootLogin no\nPasswordAuthentication no\n")
    _write(tmp_path / "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n", mode=0o644)
    _write(tmp_path / "etc/shadow", "root:$6$hash:19000:0:99999:7:::\n", mode=0o640)
    _write(tmp_path / "etc/sudoers", "root ALL=(ALL) ALL\n", mode=0o440)

    findings = run_checks(root=str(tmp_path))
    failed = [finding for finding in findings if finding["status"] == "failed"]
    assert failed == []


def test_outputs_are_json_and_markdown(tmp_path):
    _baseline(tmp_path)
    findings = run_checks(root=str(tmp_path))

    payload = json.loads(to_json(findings))
    assert payload["summary"]["failed"] >= 3
    assert payload["summary"]["total"] == len(findings)

    markdown = to_markdown(findings)
    assert "SCA" in markdown
    assert "SSH-ROOT-LOGIN" in markdown
    assert markdown.count("|") > 10
