#!/usr/bin/env python3
"""SOC rule engine minimal (sans Wazuh/ELK): lit proxy.jsonl et sort des alertes."""
import json
import sys
from collections import defaultdict

WINDOW_SECONDS = 300
THRESHOLD = 3


def load_events(path):
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


def detect(path):
    alerts = []
    blocked_by_session = defaultdict(list)

    for ev in load_events(path):
        if ev.get("blocked"):
            sid = ev["session_id"]
            ts = ev["ts"]
            blocked_by_session[sid] = [t for t in blocked_by_session[sid] if ts - t < WINDOW_SECONDS]
            blocked_by_session[sid].append(ts)
            if len(blocked_by_session[sid]) >= THRESHOLD:
                alerts.append({
                    "rule": "repeated_blocks",
                    "severity": "high",
                    "session_id": sid,
                    "user": ev.get("user"),
                    "count": len(blocked_by_session[sid]),
                    "window_seconds": WINDOW_SECONDS,
                    "mitre_atlas": ev.get("mitre_atlas"),
                    "last_reason": ev.get("reason"),
                })

        if ev.get("reason") == "canary_token_leak":
            alerts.append({
                "rule": "canary_leak",
                "severity": "critical",
                "session_id": ev.get("session_id"),
                "user": ev.get("user"),
                "mitre_atlas": ev.get("mitre_atlas"),
            })

    return alerts


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "/logs/proxy.jsonl"
    found = detect(path)
    if not found:
        print("Aucune alerte.")
    for a in found:
        print(json.dumps(a, ensure_ascii=False))
