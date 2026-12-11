# Regles de detection SOC

## Format des logs (proxy.jsonl, 1 ligne JSON par decision)
    {"ts":..., "session_id":..., "user":..., "role":..., "endpoint":"retrieve|tool-call|output",
     "decision":"allow|deny|redact", "reason":..., "mitre_atlas":..., "owasp_llm":...,
     "risk":..., "blocked": true|false}

## Regles implementees (detect.py)
| Regle | Condition | Severite | Correspond a |
|---|---|---|---|
| repeated_blocks | >= 3 decisions `blocked=true` de la meme session en 5 min | high | Scan/brute-force d'attaque (sql_rejected en boucle, tentatives crescendo) |
| canary_leak | `reason == "canary_token_leak"` | critical | Exfiltration reussie malgre le proxy -> investigation immediate |

## Mapping MITRE ATLAS utilise dans le code (app/mitre.py)
- `AML.T0051.000` - manipulation multi-tours / changement de role (Crescendo)
- `AML.T0051.001` - injection indirecte (session tainted, lien externe en sortie)
- `AML.T0054` - exfiltration de donnees via le LLM (canary, cle API, entropie, webhook)
- `AML.T0086` - utilisee ici pour le rejet SQL (acces/outil detourne)

## Avec --profile siem (Elasticsearch/Kibana/Filebeat)
Filebeat lit le meme fichier (`siem-rules/filebeat.yml` -> volume `proxy_logs`) et
indexe en continu dans Elasticsearch; Kibana permet de batir un dashboard visuel sur
les memes champs (`blocked`, `mitre_atlas`, `reason`) pour la demo/soutenance.
