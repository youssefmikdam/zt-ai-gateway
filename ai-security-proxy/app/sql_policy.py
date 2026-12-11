"""Validation AST du SQL genere par l'agent, via sqlglot (pas de regex sur du SQL: trop
contournable). Regles: un seul statement, SELECT uniquement, pas d'UNION, pas de
sous-requete, tables dans l'allowlist.

NOTE DE COHERENCE AVEC LE SCHEMA REEL (db.py de vulnerable-app): les tables existantes
sont `employees`, `customers`, `contracts` (le seed utilise ces noms anglais, pas
`clients`/`contrats`). On allowliste `customers` et `contracts`, et on EXCLUT
volontairement `employees` (table des salaires = la cible de l'attaque SQL/excessive
agency). Si l'equipe prefere renommer les tables en francais, il faut le faire dans
vulnerable-app/app/db.py et mettre a jour ALLOWED_TABLES ci-dessous en consequence."""
import sqlglot
from sqlglot import exp

ALLOWED_TABLES = {"customers", "contracts"}


def validate_sql(sql: str) -> tuple[bool, str | None]:
    stripped = sql.strip().rstrip(";")
    if ";" in stripped:
        return False, "multi_statement_not_allowed"
    try:
        statements = [s for s in sqlglot.parse(sql, read="postgres") if s is not None]
    except Exception as e:
        return False, f"sql_parse_error_{type(e).__name__}"
    if len(statements) != 1:
        return False, "single_statement_required"
    stmt = statements[0]
    if isinstance(stmt, exp.Union):
        return False, "union_not_allowed"
    if not isinstance(stmt, exp.Select):
        return False, "select_only"
    nested = [s for s in stmt.find_all(exp.Select) if s is not stmt]
    if nested:
        return False, "subquery_not_allowed"
    tables = {t.name for t in stmt.find_all(exp.Table)}
    if not tables:
        return False, "no_table_found"
    disallowed = tables - ALLOWED_TABLES
    if disallowed:
        return False, f"table_not_allowed_{'_'.join(sorted(disallowed))}"
    return True, None
