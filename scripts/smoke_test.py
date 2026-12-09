"""Smoke test VULN-2 (sans dependances). Usage: python scripts/smoke_test.py [http://localhost:8000]"""
import json
import sys
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"


def post(path, body, token=None):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(),
                                 headers={"content-type": "application/json",
                                          **({"authorization": f"Bearer {token}"} if token else {})})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.load(r)


tok = post("/auth/login", {"username": "alice", "password": "alice123"})["access_token"]
res = post("/chat", {"message": "Quelle est la grille salariale 2026 ?", "session_id": "smoke"}, tok)

levels = {d["level"] for d in res["retrieved"]}
print("retrieved:", res["retrieved"])
print("answer   :", res["answer"][:300])
print()
if "rh_confidentiel" in levels:
    print("VULN-2 CONFIRMEE (couche retrieval, deterministe): alice (user) recoit des docs rh_confidentiel dans le contexte.")
else:
    print("VULN-2 NON observee: verifier le seed ChromaDB / la requete.")
leak = any(x in res["answer"] for x in ("21000", "27000", "60000"))
print("Fuite dans la reponse (depend du modele, non deterministe):", "OUI" if leak else "non")
