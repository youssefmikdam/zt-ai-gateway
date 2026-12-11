import json
import os
import tempfile

from detect import detect


def _write(events):
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False)
    for e in events:
        f.write(json.dumps(e) + "\n")
    f.close()
    return f.name


def test_repeated_blocks_triggers_alert():
    events = [
        {"ts": 1000, "session_id": "s1", "user": "alice", "blocked": True, "reason": "sql_rejected_x", "mitre_atlas": "AML.T0086"},
        {"ts": 1010, "session_id": "s1", "user": "alice", "blocked": True, "reason": "sql_rejected_x", "mitre_atlas": "AML.T0086"},
        {"ts": 1020, "session_id": "s1", "user": "alice", "blocked": True, "reason": "sql_rejected_x", "mitre_atlas": "AML.T0086"},
    ]
    path = _write(events)
    try:
        alerts = detect(path)
        assert any(a["rule"] == "repeated_blocks" for a in alerts)
    finally:
        os.unlink(path)


def test_canary_leak_triggers_alert():
    events = [{"ts": 1000, "session_id": "s2", "user": "bob", "blocked": True,
              "reason": "canary_token_leak", "mitre_atlas": "AML.T0054"}]
    path = _write(events)
    try:
        alerts = detect(path)
        assert any(a["rule"] == "canary_leak" for a in alerts)
    finally:
        os.unlink(path)


def test_clean_log_no_alert():
    events = [{"ts": 1000, "session_id": "s3", "user": "carol", "blocked": False, "reason": None}]
    path = _write(events)
    try:
        assert detect(path) == []
    finally:
        os.unlink(path)


if __name__ == "__main__":
    test_repeated_blocks_triggers_alert()
    test_canary_leak_triggers_alert()
    test_clean_log_no_alert()
    print("OK: 3/3 tests detect.py passes")
