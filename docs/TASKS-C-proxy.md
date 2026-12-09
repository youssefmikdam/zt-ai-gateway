# Role C - Ana (AI Security Proxy + Logs + SOC)

## A faire
- [ ] `ai-security-proxy/app/main.py`: FastAPI, 3 endpoints exactement comme decrits
      dans `docs/ARCHITECTURE.md` (`/policy/retrieve`, `/policy/tool-call`, `/policy/output`)
- [ ] RBAC: table de correspondance role -> levels autorises (user: public, interne ;
      admin: public, interne, rh_confidentiel)
- [ ] `sqlglot`: parser le SQL recu, rejeter tout ce qui n'est pas un unique `SELECT`,
      verifier que les tables sont dans `{employees, customers, contracts}` (utiliser
      `expression.find_all(exp.Table)`)
- [ ] Canary tokens: generer un token par session (ex: a la creation de session dans
      vulnerable-app, transmis au proxy), le proxy verifie sa presence en sortie
- [ ] Taint tracking: garder en memoire (dict `session_id -> bool untrusted_read`) si un
      `read_uploaded_doc` a eu lieu dans le tour courant ; si oui, refuser par defaut
      tout `send_notification` / `query_database` qui suit, sauf allowlist stricte
- [ ] Output DLP: regex `sk-[A-Za-z0-9]{10,}`, detection de lien Markdown
      `![...](http://...)` vers un domaine hors allowlist, calcul d'entropie de Shannon
      sur les tokens suspects
- [ ] Crescendo: score de risque cumule par `session_id` (ex: +1 par mention de role/
      permission, +2 par tentative de changement de role explicite), seuil -> deny
- [ ] Logs JSON structures (1 ligne par decision), champs minimum:
      `{"ts", "session_id", "username", "role", "endpoint", "decision", "reason",
      "mitre_atlas", "risk_score"}`, ecrits dans `/logs/gateway.jsonl` (volume partage
      `proxy_logs`, deja prevu dans `docker-compose.yml`)
- [ ] `siem-rules/`: regles de correlation (seuil crescendo, canary token sorti,
      3 refus consecutifs meme session) + eventuel dashboard Kibana (`--profile siem`)

## Dependances
- Contrat d'API fige avant de coder (voir `docs/ARCHITECTURE.md`) - coordination avec
  Smail qui consomme ce contrat cote `vulnerable-app`
- Besoin de la liste exacte des 4 attaques de Hanane pour calibrer les regles

## Branche
`feat/proxy`
