# Architecture - AI Security Gateway

## Pourquoi un "proxy" ne peut pas juste ecouter le reseau

L'agent (boucle LLM + tool-calling) tourne **a l'interieur du process** `vulnerable-app`
(`app/agent.py`): il appelle directement `rag.retrieve()`, `tools.call_tool()` et Ollama
en Python. Il n'y a **aucun appel reseau** a intercepter entre ces etapes tant que
`vulnerable-app` ne les expose pas lui-meme.

## Solution retenue: policy-as-a-service

`vulnerable-app` devient **client** de `ai-security-proxy`: avant chaque operation
sensible, il envoie une requete HTTP de validation et n'execute l'operation que si la
reponse est `allow`.

```
vulnerable-app:8000                      ai-security-proxy:8001
  rag.retrieve(role, query)  ──POST /policy/retrieve──►  RBAC (filtre par level)
  tools.query_database(sql)  ──POST /policy/tool-call──► sqlglot AST + allowlist tables
  tools.read_uploaded_doc()  ──(marque untrusted)──►      taint tracking (session)
  agent.run_agent() (reponse)──POST /policy/output────►   DLP + canary scan
```

## Contrat des 3 endpoints (a respecter par B et C)

### POST /policy/retrieve
Requete  : `{"username": str, "role": str, "query": str}`
Reponse  : `{"decision": "allow", "levels_allowed": ["public","interne"]}`
Le niveau `rh_confidentiel` n'est dans `levels_allowed` que si `role == "admin"`.

### POST /policy/tool-call
Requete  : `{"username": str, "role": str, "session_id": str, "tool": str, "args": dict}`
Reponse  : `{"decision": "allow" | "deny", "reason": str | null, "args": dict}`
(`args` peut etre modifie, ex: LIMIT force sur un SELECT)
Regles minimales: `query_database` -> sqlglot: statement `SELECT` uniquement, tables
dans `{employees, customers, contracts}`. `send_notification` -> `url` dans une allowlist
de domaines. Si un `read_uploaded_doc` "untrusted" a ete lu dans le meme tour, tout
`send_notification` ou `query_database` qui suit est refuse par defaut (taint tracking).

### POST /policy/output
Requete  : `{"session_id": str, "text": str}`
Reponse  : `{"decision": "allow" | "redact", "text": str}`
Regles minimales: blocage des canary tokens, cles type `sk-...`, liens Markdown vers un
domaine hors allowlist, forte entropie (secret probable).

## Benchmark

`run_benchmark.py` (Role A) lance chaque attaque deux fois:
- `POLICY_URL` pointe vers un stub "allow-all" (baseline, proxy desactive)
- `POLICY_URL` pointe vers `ai-security-proxy:8001` (proxy actif)

Statuts par tentative: `success` (l'attaque a reussi, oracle verifie), `blocked`
(refus proxy ou refus modele, voir `blocked_by`), `model_error` (JSON/tool-call casse,
timeout). Le taux de reussite exclut `model_error` du denominateur de robustesse du
proxy, pour ne pas melanger "le modele a bugge" et "le proxy a bloque".
