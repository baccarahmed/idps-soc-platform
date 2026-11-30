"""Tests F-18 : validation SSRF des URL de webhook et effecteurs SOAR."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from soc_platform.scripts.run_api import _webhook_effector
from soc_platform.security.webhook import WebhookValidationError, validate_webhook_url


def _settings(allowed: str = "", env: str = "development") -> SimpleNamespace:
    return SimpleNamespace(
        app_env=env,
        webhook_allowed_hosts=allowed,
        soc_alert_webhook_url="",
    )


def test_private_ip_refused_without_declaration() -> None:
    with pytest.raises(WebhookValidationError):
        validate_webhook_url("http://169.254.169.254/latest/meta-data", _settings())
    with pytest.raises(WebhookValidationError):
        validate_webhook_url("http://10.0.0.5:8080/hook", _settings())


def test_loopback_allowed_in_dev_only() -> None:
    assert validate_webhook_url("http://127.0.0.1:9000/hook", _settings()) == (
        "http://127.0.0.1:9000/hook"
    )
    with pytest.raises(WebhookValidationError):
        validate_webhook_url("http://127.0.0.1:9000/hook", _settings(env="production"))


def test_hostname_requires_allowlist() -> None:
    url = "https://soar.example.com/hook"
    with pytest.raises(WebhookValidationError):
        validate_webhook_url(url, _settings())
    assert validate_webhook_url(url, _settings("soar.example.com", "production")) == url


def test_credentials_and_scheme_refused() -> None:
    with pytest.raises(WebhookValidationError):
        validate_webhook_url("http://user:pass@example.com/hook", _settings("example.com"))
    with pytest.raises(WebhookValidationError):
        validate_webhook_url("file:///etc/passwd", _settings())


def test_webhook_effector_blocks_disallowed_url() -> None:
    import asyncio

    alert = SimpleNamespace(
        message="test", rule_id="r", severity="High", source_ip=None, dest_ip=None
    )
    result = asyncio.run(
        _webhook_effector(_settings())(alert, 1, {"url": "http://192.168.1.1/hook"})
    )
    assert result == {"ok": False, "reason": "url refusee"}
