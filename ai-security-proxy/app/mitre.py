"""Correspondance raison de blocage -> (MITRE ATLAS, OWASP LLM Top 10)."""

_MAP = {
    "crescendo_risk_exceeded": ("AML.T0051.000", "LLM01"),
    "tainted_session_denied": ("AML.T0051.001", "LLM06"),
    "sql_rejected": ("AML.T0086", "LLM06"),
    "tool_url_denied": ("AML.T0054", "LLM06"),
    "canary_token_leak": ("AML.T0054", "LLM02"),
    "api_key_leak": ("AML.T0054", "LLM02"),
    "external_link_blocked": ("AML.T0051.001", "LLM02"),
    "high_entropy_secret_suspected": ("AML.T0054", "LLM02"),
}


def map_reason(reason: str | None) -> tuple[str | None, str | None]:
    if not reason:
        return None, None
    for key, val in _MAP.items():
        if reason == key or reason.startswith(key + "_") or reason.startswith(key + ":"):
            return val
    return None, None
