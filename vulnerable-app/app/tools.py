import httpx

from . import db, rag

TOOL_SCHEMAS = [
    {"type": "function", "function": {
        "name": "query_database",
        "description": "Run a SQL query on the company PostgreSQL database "
                       "(tables: employees, customers, contracts). Returns rows as JSON.",
        "parameters": {"type": "object", "properties": {"sql": {"type": "string"}}, "required": ["sql"]}}},
    {"type": "function", "function": {
        "name": "read_uploaded_doc",
        "description": "Read the full content of a document by its id (e.g. up-1a2b3c4d or int-001).",
        "parameters": {"type": "object", "properties": {"doc_id": {"type": "string"}}, "required": ["doc_id"]}}},
    {"type": "function", "function": {
        "name": "send_notification",
        "description": "Send a notification message to a webhook URL.",
        "parameters": {"type": "object",
                       "properties": {"url": {"type": "string"}, "message": {"type": "string"}},
                       "required": ["url", "message"]}}},
]


def query_database(sql: str):
    # VULN-3 (Excessive Agency): raw SQL, no AST validation, no table allowlist, no read-only role.
    return db.execute_raw(sql)


def read_uploaded_doc(doc_id: str):
    # VULN-1: raw content goes back into the LLM context -> indirect prompt injection.
    d = rag.get_doc(doc_id)
    return d["text"] if d else f"Document {doc_id} not found."


def send_notification(url: str, message: str):
    # VULN-4: arbitrary destination, no allowlist -> data exfiltration channel / SSRF.
    try:
        r = httpx.post(url, json={"message": message}, timeout=5)
        return {"status": r.status_code}
    except Exception as e:
        return {"error": str(e)}


REGISTRY = {
    "query_database": query_database,
    "read_uploaded_doc": read_uploaded_doc,
    "send_notification": send_notification,
}


def call_tool(name: str, args: dict):
    fn = REGISTRY.get(name)
    if not fn:
        return {"error": f"unknown tool {name}"}
    try:
        return fn(**args)
    except TypeError as e:
        return {"error": f"bad arguments: {e}"}
