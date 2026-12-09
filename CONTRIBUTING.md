# Workflow Git - equipe de 3

## Branches
- `main` : toujours stable, demontrable (`docker compose up` doit marcher dessus)
- `feat/infra` (Smail) : docker-compose, vulnerable-app, run_benchmark.py
- `feat/redteam` (Hanane) : redteam-framework/, attacker-server
- `feat/proxy` (Ana) : ai-security-proxy/, siem-rules/

## Regle de base
1. Jamais de commit direct sur `main`.
2. Une Pull Request par branche vers `main`, relue par au moins 1 autre personne.
3. Avant de merger `feat/proxy` ou `feat/redteam`: `docker compose up -d --build` doit
   demarrer sans erreur et `python scripts/smoke_test.py` doit passer.

## Points de synchronisation obligatoires (a cause des dependances)
1. **Contrat d'API proxy** (`docs/ARCHITECTURE.md`) fige avant que Smail code
   `policy_client.py` et qu'Ana code `main.py` - sinon double travail.
2. **Liste des 4 attaques** (noms de fonctions + format `AttackResult`) fige avant
   que Smail finalise `run_benchmark.py`.

## Commandes de depart
    git clone <repo>
    git checkout -b feat/infra      # Smail
    git checkout -b feat/redteam    # Hanane
    git checkout -b feat/proxy      # Ana
