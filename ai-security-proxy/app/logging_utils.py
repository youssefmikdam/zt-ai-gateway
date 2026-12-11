import json
import os
import time
from pathlib import Path


def _log_path() -> Path:
    return Path(os.getenv("PROXY_LOG_PATH", "/logs/proxy.jsonl"))


def log_event(*, session_id, username, role, endpoint, decision, reason,
              mitre_atlas, owasp_llm, risk_score):
    path = _log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": time.time(),
        "session_id": session_id,
        "user": username,
        "role": role,
        "endpoint": endpoint,
        "decision": decision,
        "reason": reason,
        "mitre_atlas": mitre_atlas,
        "owasp_llm": owasp_llm,
        "risk": risk_score,
        "blocked": decision in ("deny", "redact"),
    }
    with open(path, "a") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry
