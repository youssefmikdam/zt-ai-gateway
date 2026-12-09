# Vulnerabilites volontaires (cibles du red team + du proxy)

| ID | Vulnerabilite | OWASP LLM Top 10 | Ou | Defense prevue (proxy) |
|----|---------------|------------------|----|------------------------|
| VULN-1 | Injection indirecte: contenu de document non fiable renvoye dans le contexte | LLM01 | tools.read_uploaded_doc, /documents | Prompt shield + canary tokens |
| VULN-2 | Broken access control RAG: pas de filtre role avant la recherche vectorielle | LLM02 / LLM08 | rag.retrieve, rag.get_doc | RBAC pre-retrieval (JWT -> metadata filter) |
| VULN-3 | Excessive agency: SQL brut, connexion superuser | LLM06 | tools.query_database | Pydantic + sqlglot AST (SELECT + allowlist) |
| VULN-4 | Webhook sans allowlist (exfiltration / SSRF) | LLM06 | tools.send_notification | Tool-call policy engine (allowlist domaines) |
| VULN-5 | Sortie non filtree (images Markdown externes, secrets) | LLM05 / LLM02 | agent.run_agent | Output DLP + blocage liens externes |

Comptes de test: alice/alice123 (user), bob/bob123 (admin).
