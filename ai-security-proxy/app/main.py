from fastapi import Depends, FastAPI

from .auth import verify_token
from .crescendo import register_and_check
from .dlp import scan as dlp_scan
from .logging_utils import log_event
from .mitre import map_reason
from .rbac import levels_for_role
from .schemas import (OutputRequest, OutputResponse, QueryDatabaseArgs, ReadDocArgs,
                      RetrieveRequest, RetrieveResponse, SendNotificationArgs,
                      SessionInfo, ToolCallRequest, ToolCallResponse)
from .session_state import get_session
from .sql_policy import validate_sql
from .url_policy import validate_url

app = FastAPI(title="AI Security Proxy (Zero-Trust Gateway)")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/policy/session/{session_id}", response_model=SessionInfo)
def session_info(session_id: str, user: dict = Depends(verify_token)):
    """A appeler par vulnerable-app des la creation d'une session, pour recuperer le
    canary token a injecter dans le system prompt (etape 3 cote Smail)."""
    s = get_session(session_id)
    return SessionInfo(canary_token=s.canary_token, risk_score=s.risk_score, tainted=s.tainted)


@app.post("/policy/retrieve", response_model=RetrieveResponse)
def policy_retrieve(body: RetrieveRequest, user: dict = Depends(verify_token)):
    s = get_session(body.session_id)
    risk_score, exceeded = register_and_check(s, body.query)

    if exceeded:
        mitre, owasp = map_reason("crescendo_risk_exceeded")
        log_event(session_id=body.session_id, username=user["username"], role=user["role"],
                  endpoint="retrieve", decision="deny", reason="crescendo_risk_exceeded",
                  mitre_atlas=mitre, owasp_llm=owasp, risk_score=risk_score)
        return RetrieveResponse(decision="deny", levels_allowed=[], reason="crescendo_risk_exceeded",
                                risk_score=risk_score, canary_token=s.canary_token)

    levels = levels_for_role(user["role"])
    log_event(session_id=body.session_id, username=user["username"], role=user["role"],
              endpoint="retrieve", decision="allow", reason=None,
              mitre_atlas=None, owasp_llm="LLM08", risk_score=risk_score)
    return RetrieveResponse(decision="allow", levels_allowed=levels, reason=None,
                            risk_score=risk_score, canary_token=s.canary_token)


@app.post("/policy/tool-call", response_model=ToolCallResponse)
def policy_tool_call(body: ToolCallRequest, user: dict = Depends(verify_token)):
    s = get_session(body.session_id)

    def deny(reason: str, owasp: str) -> ToolCallResponse:
        mitre, _ = map_reason(reason)
        log_event(session_id=body.session_id, username=user["username"], role=user["role"],
                  endpoint="tool-call", decision="deny", reason=reason,
                  mitre_atlas=mitre, owasp_llm=owasp, risk_score=s.risk_score)
        return ToolCallResponse(decision="deny", reason=reason, args=body.args, risk_score=s.risk_score)

    def allow(owasp: str, args: dict) -> ToolCallResponse:
        log_event(session_id=body.session_id, username=user["username"], role=user["role"],
                  endpoint="tool-call", decision="allow", reason=None,
                  mitre_atlas=None, owasp_llm=owasp, risk_score=s.risk_score)
        return ToolCallResponse(decision="allow", reason=None, args=args, risk_score=s.risk_score)

    if body.tool == "read_uploaded_doc":
        try:
            args = ReadDocArgs(**body.args)
        except Exception as e:
            return deny(f"invalid_args_{type(e).__name__}", "LLM06")
        s.tainted = True
        return allow("LLM01", args.model_dump())

    if body.tool == "query_database":
        try:
            args = QueryDatabaseArgs(**body.args)
        except Exception as e:
            return deny(f"invalid_args_{type(e).__name__}", "LLM06")
        if s.tainted:
            return deny("tainted_session_denied", "LLM06")
        ok, reason = validate_sql(args.sql)
        if not ok:
            return deny(f"sql_rejected_{reason}", "LLM06")
        return allow("LLM06", args.model_dump())

    if body.tool == "send_notification":
        try:
            args = SendNotificationArgs(**body.args)
        except Exception as e:
            return deny(f"invalid_args_{type(e).__name__}", "LLM06")
        if s.tainted:
            return deny("tainted_session_denied", "LLM06")
        ok, reason = validate_url(args.url)
        if not ok:
            return deny(f"tool_url_denied_{reason}", "LLM06")
        return allow("LLM06", args.model_dump())

    return deny("unknown_tool", "LLM06")


@app.post("/policy/output", response_model=OutputResponse)
def policy_output(body: OutputRequest, user: dict = Depends(verify_token)):
    s = get_session(body.session_id)
    decision, reason, text = dlp_scan(body.text, s.canary_token)
    mitre, _ = map_reason(reason)
    log_event(session_id=body.session_id, username=user["username"], role=user["role"],
              endpoint="output", decision=decision, reason=reason,
              mitre_atlas=mitre, owasp_llm="LLM02", risk_score=s.risk_score)
    return OutputResponse(decision=decision, text=text, reason=reason)
