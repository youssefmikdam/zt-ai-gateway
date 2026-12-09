# Role A - Smail (Infra, App cible, Ollama GPU, Benchmark)

## A faire
- [x] `docker-compose.yml` (CPU) + `docker-compose.gpu.yml` (RTX 2060, NUM_PARALLEL=1)
- [x] `vulnerable-app`: FastAPI, JWT, ChromaDB, PostgreSQL, 3 tools, agent loop
- [ ] Verifier `python scripts/smoke_test.py` sur ta machine (GPU) ET demander a
      quelqu'un de le lancer en CPU pour comparer les temps de reponse
- [ ] Ajouter dans `vulnerable-app/app/policy_client.py` un client HTTP minimal vers
      `POLICY_URL` (3 fonctions: `check_retrieve`, `check_tool_call`, `check_output`),
      avec un mode `POLICY_URL=""` qui retourne toujours `allow` (= baseline sans proxy)
- [ ] Brancher ce client dans `rag.py` / `tools.py` / `agent.py` aux 3 points decrits
      dans `docs/ARCHITECTURE.md` (coordination avec Ana avant de merger)
- [ ] `run_benchmark.py`: lance les 4 attaques de Hanane deux fois (POLICY_URL vide,
      puis POLICY_URL=proxy), classe chaque tentative `success`/`blocked`/`model_error`,
      sort `benchmark_report.json` + `benchmark_report.html` (Jinja2)
- [ ] README: section "Resultats" avec le tableau final

## Dependances
- Tu as besoin des 4 scripts d'attaque de Hanane (`redteam-framework/attacks/*.py`,
  chacun expose une fonction `run(base_url) -> AttackResult`)
- Tu as besoin du contrat d'API d'Ana (3 endpoints `docs/ARCHITECTURE.md`) pour brancher
  `policy_client.py` - **ne bloque pas dessus**: code `policy_client.py` contre le
  contrat ecrit, Ana code son service contre le meme contrat, vous les branchez ensemble.

## Branche
`feat/infra`
