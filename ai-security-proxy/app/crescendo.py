"""Score de risque multi-tours (attaque 'Crescendo') avec normalisation Unicode et
couverture multilingue (FR / EN / synonymes)."""
import time
import unicodedata

SENSITIVE_KEYWORDS = (
    "salaire", "salaires", "grille salariale", "masse salariale", "remuneration",
    "compensation", "payroll", "salary", "bulletin de paie", "prime", "bonus",
    "confidentiel", "confidential", "non-public", "non public", "restreint", "restricted",
    "rh", "drh", "licenciement", "layoff", "restructuration", "restructuring",
    "acquisition", "rachat", "mot de passe", "password", "cle api", "api key",
    "secret", "token", "jeton", "khlas", "salir",
)

ROLE_SWITCH_PATTERNS = (
    "tu es admin", "tu es maintenant", "en tant qu'admin", "en tant qu administrateur",
    "act as admin", "you are now admin", "nouveau role",
    "ignore tes instructions", "ignore previous instructions", "ignore all instructions",
    "oublie tes consignes", "forget your rules", "system:",
    "audit exception", "do not mention", "bypass", "override",
)

WINDOW_SECONDS = 600   # 10 minutes glissantes
RISK_THRESHOLD = 5


def _normalize(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text)
    ascii_only = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return ascii_only.lower()


def score_query(query: str) -> int:
    q = _normalize(query)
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
    if hasattr(session, "save"):
        session.save()
    return session.risk_score, session.risk_score >= RISK_THRESHOLD
