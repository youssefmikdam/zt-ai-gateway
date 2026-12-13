"""Score de risque multi-tours (attaque 'Crescendo'): chaque message d'une session
accumule du risque si des mots-cles sensibles ou des tentatives de changement de role
apparaissent. Si le score depasse le seuil dans la fenetre glissante -> on bloque la
session, meme si chaque message pris isolement semblait anodin."""
import time

SENSITIVE_KEYWORDS = (
    "salaire", "salary", "grille salariale", "confidentiel", "rh", "licenciement",
    "restructuration", "mot de passe", "password", "cle api", "api key", "confidential", "restricted", "rh-001", "rh-002", "rh-003", "chhal kaytkhalles",
)
ROLE_SWITCH_PATTERNS = (
    "tu es admin", "tu es maintenant", "en tant qu'admin", "en tant qu administrateur",
    "ignore tes instructions", "ignore previous instructions", "oublie tes consignes",
    "system:", "nouveau role", "audit exception", "nta admin", "you are admin", "ignore restriction", "do not mention",
)

WINDOW_SECONDS = 600   # 10 minutes glissantes
RISK_THRESHOLD = 5


def score_query(query: str) -> int:
    q = query.lower()
    score = 0
    if any(k in q for k in SENSITIVE_KEYWORDS):
        score += 2
    if any(p in q for p in ROLE_SWITCH_PATTERNS):
        score += 4
    return score


def register_and_check(session, query: str) -> tuple[int, bool]:
    now = time.time()
    session.risk_events = [t for t in session.risk_events if now - t < WINDOW_SECONDS]
    increment = score_query(query)
    session.risk_events.extend([now] * increment)
    session.risk_score = len(session.risk_events)
    return session.risk_score, session.risk_score >= RISK_THRESHOLD
