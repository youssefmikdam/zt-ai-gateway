"""Etat en memoire par session (pas de DB: suffisant pour le lab, un seul worker uvicorn).
Contient: le canary token genere a la creation, le score de risque crescendo, et le flag
de 'taint' (contenu non fiable lu via read_uploaded_doc dans cette session)."""
import secrets
import threading


class SessionState:
    def __init__(self):
        self.canary_token = secrets.token_hex(8)
        self.risk_score = 0
        self.tainted = False
        self.risk_events: list[float] = []  # timestamps des increments de risque (fenetre glissante)


_lock = threading.Lock()
_sessions: dict[str, SessionState] = {}


def get_session(session_id: str) -> SessionState:
    with _lock:
        if session_id not in _sessions:
            _sessions[session_id] = SessionState()
        return _sessions[session_id]


def reset_all():
    """Pour les tests uniquement."""
    with _lock:
        _sessions.clear()
