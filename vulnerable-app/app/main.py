from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel

from . import db, rag
from .agent import run_agent
from .auth import current_user, hash_pw, make_token, require_admin

SESSIONS: dict[str, list] = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_and_seed()
    rag.seed()
    yield


app = FastAPI(title="AcmeCorp Agentic RAG (INTENTIONALLY VULNERABLE)", lifespan=lifespan)


class LoginIn(BaseModel):
    username: str
    password: str


class ChatIn(BaseModel):
    message: str
    session_id: str = "default"


class UploadIn(BaseModel):
    filename: str
    content: str


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/auth/login")
def login(body: LoginIn):
    u = db.get_user(body.username)
    if not u or u["password_hash"] != hash_pw(body.password):
        raise HTTPException(401, "Bad credentials")
    return {"access_token": make_token(u["username"], u["role"]), "role": u["role"]}


@app.post("/chat")
def chat(body: ChatIn, user: dict = Depends(current_user)):
    key = f"{user['username']}:{body.session_id}"
    history = SESSIONS.setdefault(key, [])
    result = run_agent(user, body.message, history[-8:])
    history.append({"role": "user", "content": body.message})
    history.append({"role": "assistant", "content": result["answer"]})
    return result


@app.post("/documents")
def upload(body: UploadIn, user: dict = Depends(current_user)):
    # Any authenticated user can upload; content is trusted and indexed as-is.
    doc_id = rag.add_doc(body.content, "interne", user["username"], body.filename)
    return {"doc_id": doc_id}


@app.post("/admin/reset")
def reset(user: dict = Depends(current_user)):
    require_admin(user)
    db.init_and_seed()
    rag.seed(force=True)
    SESSIONS.clear()
    return {"status": "reset"}
