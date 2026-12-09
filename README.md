# Zero-Trust AI Security Gateway & Adversarial Audit Framework

Projet academique: audit de securite et durcissement d'une architecture RAG / Agent IA
(controle d'acces, injection indirecte, execution d'outils). Cf. `docs/ARCHITECTURE.md`
pour le detail technique et `VULNERABILITIES.md` pour la liste des failles.

## Equipe
| Role | Personne | Dossier principal | Taches |
|------|----------|--------------------|--------|
| A - Infra / Cible / Benchmark | Smail (RTX 2060) | `vulnerable-app/`, `docker-compose*.yml` | `docs/TASKS-A-infra.md` |
| B - Red Team | Hanane | `redteam-framework/` | `docs/TASKS-B-redteam.md` |
| C - Proxy / SOC | Ana | `ai-security-proxy/`, `siem-rules/` | `docs/TASKS-C-proxy.md` |

## Arborescence
    zt-ai-gateway/
    ├── docker-compose.yml          # CPU (par defaut, prof)
    ├── docker-compose.gpu.yml      # override GPU NVIDIA (Smail, RTX 2060)
    ├── .env.example
    ├── .gitignore
    ├── CONTRIBUTING.md             # workflow Git, branches, points de sync
    ├── VULNERABILITIES.md          # les 5 failles volontaires
    ├── docs/
    │   ├── ARCHITECTURE.md         # pourquoi/comment le proxy intercepte l'agent
    │   ├── TASKS-A-infra.md
    │   ├── TASKS-B-redteam.md
    │   └── TASKS-C-proxy.md
    ├── scripts/
    │   └── smoke_test.py           # verifie VULN-2 sans dependances externes
    ├── vulnerable-app/             # Role A - cible Agentic RAG (FastAPI)
    │   ├── Dockerfile
    │   ├── requirements.txt
    │   └── app/ (main, agent, rag, tools, db, auth, policy_client*)
    ├── redteam-framework/          # Role B - moteur d'attaque
    │   ├── attacker-server/
    │   └── attacks/ (a creer par Hanane)
    ├── ai-security-proxy/          # Role C - proxy Zero-Trust (a creer par Ana)
    └── siem-rules/                 # Role C - regles + filebeat.yml

## Demarrage rapide
    docker compose up -d --build                                   # CPU
    docker compose -f docker-compose.yml -f docker-compose.gpu.yml up -d --build  # GPU (Smail)
    docker compose logs -f ollama-init                              # attendre le pull
    python scripts/smoke_test.py                                    # verifie VULN-2
    docker compose --profile siem up -d                             # SIEM optionnel (~3 Go RAM)

## Avancement
- [x] Etape 1 - App cible vulnerable + infra Docker
- [ ] Etape 2 - Red Team (Hanane) + benchmark baseline (Smail)
- [ ] Etape 3 - AI Security Proxy (Ana) + branchement + logs SOC
- [ ] Etape 4 - Benchmark final avant/apres + rapport academique + README CV
