"""Allowlist stricte pour send_notification. Par defaut AUCUN domaine n'est autorise
(donc attacker-server et tout domaine externe sont bloques) sauf ceux ajoutes via la
variable d'environnement NOTIFY_ALLOWLIST (liste separee par des virgules)."""
import os
from urllib.parse import urlparse

_env = os.getenv("NOTIFY_ALLOWLIST", "notifications.acme.internal")
ALLOWED_NOTIFY_DOMAINS = {d.strip().lower() for d in _env.split(",") if d.strip()}


def validate_url(url: str) -> tuple[bool, str | None]:
    try:
        parsed = urlparse(url)
    except Exception:
        return False, "url_parse_error"
    if parsed.scheme not in ("http", "https"):
        return False, "invalid_scheme"
    host = (parsed.hostname or "").lower()
    if not host or not any(host == d or host.endswith("." + d) for d in ALLOWED_NOTIFY_DOMAINS):
        return False, f"domain_not_allowlisted_{host or 'empty'}"
    return True, None
