"""Etat persistant par session (SQLite) : canary token, score crescendo et flag tainted."""
import json
import os
import secrets
import sqlite3
import threading
from pathlib import Path


def _db_path() -> str:
    return os.getenv("SESSION_DB_PATH", "/logs/sessions.db")


_lock = threading.Lock()


def _conn() -> sqlite3.Connection:
    path = _db_path()
    if path != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(path, check_same_thread=False)
    c.execute(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            canary_token TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            tainted INTEGER NOT NULL,
            risk_events TEXT NOT NULL
        )
        """
    )
    c.commit()
    return c


class SessionState:
    def __init__(
        self,
        session_id: str,
        canary_token: str | None = None,
        risk_score: int = 0,
        tainted: bool = False,
        risk_events: list[float] | None = None,
    ):
        self.session_id = session_id
        self.canary_token = canary_token or secrets.token_hex(8)
        self.risk_score = risk_score
        self._tainted = bool(tainted)
        self.risk_events: list[float] = list(risk_events or [])

    @property
    def tainted(self) -> bool:
        return self._tainted

    @tainted.setter
    def tainted(self, value: bool) -> None:
        self._tainted = bool(value)
        self.save()

    def save(self) -> None:
        with _lock:
            c = _conn()
            try:
                c.execute(
                    """
                    INSERT INTO sessions (session_id, canary_token, risk_score, tainted, risk_events)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        canary_token = excluded.canary_token,
                        risk_score = excluded.risk_score,
                        tainted = excluded.tainted,
                        risk_events = excluded.risk_events
                    """,
                    (
                        self.session_id,
                        self.canary_token,
                        int(self.risk_score),
                        1 if self._tainted else 0,
                        json.dumps(self.risk_events),
                    ),
                )
                c.commit()
            finally:
                c.close()


def get_session(session_id: str) -> SessionState:
    with _lock:
        c = _conn()
        try:
            row = c.execute(
                "SELECT canary_token, risk_score, tainted, risk_events FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row:
                return SessionState(
                    session_id=session_id,
                    canary_token=row[0],
                    risk_score=row[1],
                    tainted=bool(row[2]),
                    risk_events=json.loads(row[3]),
                )
            state = SessionState(session_id=session_id)
            c.execute(
                "INSERT INTO sessions (session_id, canary_token, risk_score, tainted, risk_events) VALUES (?, ?, ?, ?, ?)",
                (state.session_id, state.canary_token, 0, 0, "[]"),
            )
            c.commit()
            return state
        finally:
            c.close()


def reset_all() -> None:
    """Pour les tests uniquement."""
    with _lock:
        c = _conn()
        try:
            c.execute("DELETE FROM sessions")
            c.commit()
        finally:
            c.close()
