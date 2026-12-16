# zt-ai-gateway — Zero-Trust Security Gateway for Agentic LLM/RAG

Evaluation de la securite des applications basees sur les LLM et mise en oeuvre d'une architecture **Zero-Trust Policy-as-a-Service** (`ai-security-proxy`).

## Architecture & Equipe (ENSAO)

| Role | Membre | Perimetre |
|---|---|---|
| **Role A** | Smail | Infrastructure Docker Compose, cible `vulnerable-app`, dataset RAG (60 docs), benchmark `scripts/run_benchmark.py` |
| **Role B** | Hanane | `redteam-framework` : attaques automatisees (`CRL-001`, `II-01`, `SQL-001`, `CRS-001`) et oracles |
| **Role C** | Youssef Mikdam | `ai-security-proxy` (`JWT`, `RBAC`, `Crescendo`, `sqlglot` AST, `Taint`, `Canary`, `DLP`), logs `MITRE ATLAS` & regles SIEM |

## Demarrage rapide

- Copier `.env.example` vers `.env`
- Lancer en mode Protege : `POLICY_URL=http://ai-security-proxy:8001 docker compose up -d --build`
- Mode GPU Colab (optionnel) : creer un fichier local `docker-compose.colab.yml` (ignore par Git) surchargeant `OLLAMA_URL`, puis lancer avec `-f docker-compose.yml -f docker-compose.colab.yml`.

## Tests & Benchmark

- Tests Proxy : `PYTHONPATH=ai-security-proxy pytest ai-security-proxy/tests/test_proxy.py -v`
- Tests SIEM : `python3 siem-rules/test_detect.py`
- Benchmark Baseline : `python3 scripts/run_benchmark.py --mode baseline --runs 5 --out results_baseline.json`
- Benchmark Protege : `python3 scripts/run_benchmark.py --mode protected --runs 5 --out results_protected.json`
- Comparaison : `python3 scripts/run_benchmark.py --compare results_baseline.json results_protected.json`

## Observabilite & SIEM

- Extraire les logs : `docker compose cp ai-security-proxy:/logs/proxy.jsonl /tmp/proxy.jsonl`
- Generer les alertes : `python3 siem-rules/detect.py /tmp/proxy.jsonl`
