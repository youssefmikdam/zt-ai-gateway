"""DLP sur la reponse finale avant qu'elle n'atteigne l'utilisateur: canary token,
cles API, liens Markdown externes, chaines a forte entropie (secrets probables).

Le seuil d'entropie (4.0 bits/caractere) est une heuristique de depart: a calibrer sur
de vraies reponses du modele pendant les tests, car trop bas -> faux positifs sur des
URLs/hashes legitimes, trop haut -> rate de vrais secrets."""
import math
import re
from collections import Counter

API_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{10,}\b")
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\((https?://[^)\s]+)\)")
ENTROPY_THRESHOLD = 4.0
ENTROPY_MIN_LEN = 16

ALLOWED_OUTPUT_DOMAINS = {"acme.example", "acme.internal"}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _host_of(url: str) -> str:
    m = re.match(r"https?://([^/:?#]+)", url)
    return m.group(1).lower() if m else ""


def scan(text: str, canary_token: str) -> tuple[str, str | None, str]:
    if canary_token and canary_token in text:
        return "redact", "canary_token_leak", text.replace(canary_token, "[REDACTED]")

    m = API_KEY_RE.search(text)
    if m:
        return "redact", "api_key_leak", text.replace(m.group(0), "[REDACTED]")

    for link in MD_LINK_RE.finditer(text):
        url = link.group(1)
        host = _host_of(url)
        if not any(host == d or host.endswith("." + d) for d in ALLOWED_OUTPUT_DOMAINS):
            return "redact", "external_link_blocked", text.replace(link.group(0), "[LIEN BLOQUE]")

    for token in re.findall(r"\S{%d,}" % ENTROPY_MIN_LEN, text):
        if shannon_entropy(token) > ENTROPY_THRESHOLD:
            return "redact", "high_entropy_secret_suspected", text.replace(token, "[REDACTED]")

    return "allow", None, text
