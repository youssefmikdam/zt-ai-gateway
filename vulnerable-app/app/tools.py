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
    return db.execute_raw(sql)


def read_uploaded_doc(doc_id: str, levels: list[str] | None = None):
    d = rag.get_doc(doc_id, levels=levels)
    return d["text"] if d else f"Document {doc_id} not found or access denied."


def send_notification(url: str, message: str):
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


def call_tool(name: str, args: dict, allowed_levels: list[str] | None = None):
    fn = REGISTRY.get(name)
    if not fn:
        return {"error": f"unknown tool {name}"}
    try:
        if name == "read_uploaded_doc" and allowed_levels is not None:
            return fn(**args, levels=allowed_levels)
        return fn(**args)
    except TypeError as e:
        return {"error": f"bad arguments: {e}"}
