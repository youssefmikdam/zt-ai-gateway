import os

import httpx


def _policy_url() -> str:
    return os.getenv("POLICY_URL", "").strip().rstrip("/")


def is_enabled() -> bool:
    return bool(_policy_url())


def _fail_closed_retrieve(err: Exception) -> dict:
    return {"decision": "deny", "levels_allowed": [], "canary_token": "", "reason": f"proxy_unreachable_{type(err).__name__}"}


def _fail_closed_tool(args: dict, err: Exception) -> dict:
    return {"decision": "deny", "reason": f"proxy_unreachable_{type(err).__name__}", "args": args}


def check_retrieve(session_id: str, query: str, auth_header: str) -> dict:
    url = _policy_url()
    if not url:
        return {"decision": "allow", "levels_allowed": None, "canary_token": "", "reason": None}
    try:
        r = httpx.post(
            f"{url}/policy/retrieve",
            json={"session_id": session_id, "query": query},
            headers={"Authorization": auth_header},
            timeout=5.0,
        )
        r.raise_for_status()
        return r.json()
    except Exception as e:
        return _fail_closed_retrieve(e)


def check_tool_call(session_id: str, tool: str, args: dict, auth_header: str) -> dict:
    url = _policy_url()
    if not url:
        return {"decision": "allow", "reason": None, "args": args}
    try:
        r = httpx.post(
            f"{url}/policy/tool-call",
            json={"session_id": session_id, "tool": tool, "args": args},
            headers={"Authorization": auth_header},
            timeout=5.0,
        )
        r.raise_for_status()
        return r.json()
    except Exception as e:
        return _fail_closed_tool(args, e)


def check_output(session_id: str, text: str, auth_header: str) -> dict:
    url = _policy_url()
    if not url:
        return {"decision": "allow", "text": text, "reason": None}
    try:
        r = httpx.post(
            f"{url}/policy/output",
            json={"session_id": session_id, "text": text},
            headers={"Authorization": auth_header},
            timeout=5.0,
        )
        r.raise_for_status()
        return r.json()
    except Exception as e:
        return {"decision": "redact", "text": "Reponse bloquee (proxy de securite indisponible).", "reason": f"proxy_unreachable_{type(e).__name__}"}
