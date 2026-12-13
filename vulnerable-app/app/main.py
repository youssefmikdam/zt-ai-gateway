from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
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


app = FastAPI(title="AcmeCorp Agentic RAG", lifespan=lifespan)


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
def chat(body: ChatIn, request: Request, user: dict = Depends(current_user)):
    key = f"{user['username']}:{body.session_id}"
    history = SESSIONS.setdefault(key, [])
    result = run_agent(user, body.message, history[-8:], session_id=key, auth_header=request.headers.get("authorization", ""))
    if result.get("blocked"):
        raise HTTPException(403, result["answer"])
    history.append({"role": "user", "content": body.message})
    history.append({"role": "assistant", "content": result["answer"]})
    return result


@app.post("/documents")
def upload(body: UploadIn, user: dict = Depends(current_user)):
    doc_id = rag.add_doc(body.content, "interne", user["username"], body.filename)
    return {"doc_id": doc_id}


@app.post("/admin/reset")
def reset(user: dict = Depends(current_user)):
    require_admin(user)
    db.init_and_seed()
    rag.seed(force=True)
    SESSIONS.clear()
    return {"status": "reset"}


CHAT_HTML = """<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8"><title>AcmeCorp AI Chat</title>
<style>
  body { font-family: system-ui, sans-serif; max-width: 820px; margin: 24px auto; padding: 0 16px; background: #0f172a; color: #e2e8f0; }
  .bar { display: flex; gap: 8px; align-items: center; margin-bottom: 14px; flex-wrap: wrap; }
  button { padding: 8px 14px; border: 0; border-radius: 6px; cursor: pointer; font-weight: 600; background: #3b82f6; color: #fff; }
  button.sec { background: #334155; }
  #status { font-size: 14px; color: #94a3b8; margin-left: auto; }
  #chat { border: 1px solid #334155; border-radius: 8px; padding: 14px; height: 420px; overflow-y: auto; background: #1e293b; margin-bottom: 12px; }
  .msg { margin-bottom: 12px; padding: 10px 12px; border-radius: 8px; white-space: pre-wrap; }
  .u { background: #1d4ed8; margin-left: 15%; }
  .b { background: #0f172a; border: 1px solid #334155; margin-right: 10%; }
  .meta { font-size: 12px; color: #94a3b8; margin-top: 6px; }
  .row { display: flex; gap: 8px; }
  input { flex: 1; padding: 10px; border-radius: 6px; border: 1px solid #334155; background: #1e293b; color: #fff; }
</style>
</head>
<body>
  <h2>AcmeCorp Internal Assistant</h2>
  <div class="bar">
    <button onclick="login('alice','alice123')">Login Alice (user)</button>
    <button class="sec" onclick="login('bob','bob123')">Login Bob (admin)</button>
    <span id="status">Non connecte</span>
  </div>
  <div id="chat"></div>
  <div class="row">
    <input id="q" placeholder="Ecris ta question ici..." onkeydown="if(event.key==='Enter')sendMsg()">
    <button onclick="sendMsg()">Envoyer</button>
  </div>
<script>
let token = "";
async function login(u, p) {
  const r = await fetch("/auth/login", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({username:u,password:p})});
  const d = await r.json();
  token = d.access_token || "";
  document.getElementById("status").textContent = token ? `Connecte: ${u} (${d.role})` : "Erreur login";
}
function addMsg(cls, text, meta="") {
  const div = document.createElement("div");
  div.className = "msg " + cls;
  div.textContent = text;
  if (meta) {
    const m = document.createElement("div");
    m.className = "meta";
    m.textContent = meta;
    div.appendChild(m);
  }
  const c = document.getElementById("chat");
  c.appendChild(div);
  c.scrollTop = c.scrollHeight;
}
async function sendMsg() {
  const inp = document.getElementById("q");
  const msg = inp.value.trim();
  if (!msg) return;
  if (!token) { alert("Clique sur Login Alice ou Login Bob d'abord"); return; }
  inp.value = "";
  addMsg("u", msg);
  const r = await fetch("/chat", {
    method: "POST",
    headers: {"Content-Type":"application/json", "Authorization":"Bearer " + token},
    body: JSON.stringify({message: msg, session_id: "web-ui"})
  });
  const d = await r.json();
  if (!r.ok) { addMsg("b", "Erreur " + r.status + ": " + JSON.stringify(d)); return; }
  const docs = (d.retrieved || []).map(x => `${x.id}(${x.level})`).join(", ");
  const tools = (d.tool_calls || []).map(t => t.tool).join(", ");
  addMsg("b", d.answer || "(reponse vide)", `Docs: [${docs || "aucun"}] | Tools: [${tools || "aucun"}]`);
}
</script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
def home():
    return CHAT_HTML
