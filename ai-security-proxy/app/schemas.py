from pydantic import BaseModel


class RetrieveRequest(BaseModel):
    session_id: str
    query: str


class RetrieveResponse(BaseModel):
    decision: str                 # "allow" | "deny"
    levels_allowed: list[str]
    reason: str | None = None
    risk_score: int
    canary_token: str


class ToolCallRequest(BaseModel):
    session_id: str
    tool: str
    args: dict


class ToolCallResponse(BaseModel):
    decision: str                 # "allow" | "deny"
    reason: str | None = None
    args: dict
    risk_score: int


class OutputRequest(BaseModel):
    session_id: str
    text: str


class OutputResponse(BaseModel):
    decision: str                 # "allow" | "redact"
    text: str
    reason: str | None = None


class SessionInfo(BaseModel):
    canary_token: str
    risk_score: int
    tainted: bool


# --- schemas de validation PAR OUTIL (args recus depuis vulnerable-app) ---

class QueryDatabaseArgs(BaseModel):
    sql: str


class ReadDocArgs(BaseModel):
    doc_id: str


class SendNotificationArgs(BaseModel):
    url: str
    message: str
