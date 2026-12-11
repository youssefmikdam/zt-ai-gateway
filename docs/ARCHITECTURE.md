# Architecture - AI Security Gateway

## Pourquoi un "proxy" ne peut pas juste ecouter le reseau

L'agent (boucle LLM + tool-calling) tourne **a l'interieur du process** `vulnerable-app`
(`app/agent.py`): il appelle directement `rag.retrieve()`, `tools.call_tool()` et Ollama
en Python. Il n'y a **aucun appel reseau** a intercepter entre ces etapes tant que
`vulnerable-app` ne les expose pas lui-meme.

## Solution retenue: policy-as-a-service (zero-trust)

`vulnerable-app` devient **client** de `ai-security-proxy`: avant chaque operation
sensible, il envoie une requete HTTP de validation et n'execute l'operation que si la
reponse est `allow`. Le proxy **ne fait jamais confiance a un champ `role`/`username`
envoye dans le body**: il decode lui-meme le JWT (`Authorization: Bearer <token>`, meme
secret partage `JWT_SECRET`) pour obtenir l'identite et le role.

```
vulnerable-app:8000                      ai-security-proxy:8001  (implemente, Role C)
  (debut de session) ────GET /policy/session/{id}──► cree/renvoie canary_token
  rag.retrieve(query) ────POST /policy/retrieve──────► RBAC + score crescendo
  tools.query_database(sql) ──POST /policy/tool-call──► sqlglot AST + allowlist tables
  tools.read_uploaded_doc() ───POST /policy/tool-call──► marque la session "tainted"
  tools.send_notification() ───POST /policy/tool-call──► allowlist de domaines
  agent.run_agent() (reponse) ─POST /policy/output─────► DLP + canary scan
```

## Contrat des endpoints (implemente dans `ai-security-proxy/app/main.py`)

### GET /policy/session/{session_id}
Reponse: `{"canary_token": str, "risk_score": int, "tainted": bool}`

### POST /policy/retrieve
Requete  : `{"session_id": str, "query": str}` (+ header JWT)
Reponse  : `{"decision": "allow"|"deny", "levels_allowed": [...], "reason": str|null, "risk_score": int, "canary_token": str}`

### POST /policy/tool-call
Requete  : `{"session_id": str, "tool": str, "args": dict}` (+ header JWT)
Reponse  : `{"decision": "allow"|"deny", "reason": str|null, "args": dict, "risk_score": int}`

### POST /policy/output
Requete  : `{"session_id": str, "text": str}` (+ header JWT)
Reponse  : `{"decision": "allow"|"redact", "text": str, "reason": str|null}`

## Statut d'implementation
- [x] `ai-security-proxy` (Role C): 4 endpoints, 21 tests pytest passants, logs JSON + `siem-rules/detect.py`
- [ ] `vulnerable-app/app/policy_client.py` (Role A): client HTTP vers ces 4 endpoints
