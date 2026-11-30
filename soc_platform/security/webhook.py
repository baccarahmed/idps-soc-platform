"""Validation des URL de webhook (F-18 / SSRF).

Aucune URL fournie par un appelant (corps de requete, parametre de playbook)
ne peut designer un service interne arbitraire. Seules sont acceptees :
  * les hotes explicitement declares dans ``WEBHOOK_ALLOWED_HOSTS`` ;
  * en developpement, les adresses loopback (pour un webhook local de test).
En production, le schema ``https`` est obligatoire, y compris pour un hote
autorise. Les identifiants basiques dans l'URL et les IP non publiques non
declarees sont refuses.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from soc_platform.config import settings as settings_module
from soc_platform.config.settings import Settings


class WebhookValidationError(ValueError):
    """URL de webhook refusee (message generique, sans detail de resolution)."""


def _allowed_hosts(settings: Settings) -> list[str]:
    raw = getattr(settings, "webhook_allowed_hosts", "") or ""
    return [entry.strip().lower().rstrip(".") for entry in raw.split(",") if entry.strip()]


def _is_allowed(host: str, allowed: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == entry or host.endswith(f".{entry}") for entry in allowed)


def validate_webhook_url(url: object, settings: Settings | None = None) -> str:
    """Valide et retourne l'URL, ou leve ``WebhookValidationError``."""
    settings = settings or settings_module.get_settings()
    if not isinstance(url, str) or not url.strip():
        raise WebhookValidationError("URL de webhook manquante")
    value = url.strip()
    try:
        parsed = urlparse(value)
    except ValueError as exc:
        raise WebhookValidationError("URL de webhook invalide") from exc
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise WebhookValidationError("URL de webhook invalide")
    if parsed.username or parsed.password:
        raise WebhookValidationError("Identifiants interdits dans l'URL de webhook")
    host = parsed.hostname
    try:
        parsed.port  # declenche ValueError pour un port hors plage
    except ValueError as exc:
        raise WebhookValidationError("Port de webhook invalide") from exc

    allowed = _allowed_hosts(settings)
    is_allowed = _is_allowed(host, allowed)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None

    # Une IP privee / locale n'est autorisee que si elle est explicitement
    # declaree (hors development pour le seul loopback).
    if address is not None and (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
    ):
        dev_loopback = (
            address.is_loopback
            and getattr(settings, "app_env", "development") != "production"
        )
        if not (is_allowed or dev_loopback):
            raise WebhookValidationError("Hote de webhook non autorise")

    # Les noms d'hote doivent etre explicitement autorises : cela evite le
    # DNS rebinding vers un service interne non declare.
    if address is None and not is_allowed:
        raise WebhookValidationError("Hote de webhook non autorise")

    production = getattr(settings, "app_env", "development") == "production"
    if production and parsed.scheme != "https":
        raise WebhookValidationError("HTTPS obligatoire pour un webhook en production")
    return value


__all__ = ["WebhookValidationError", "validate_webhook_url"]
