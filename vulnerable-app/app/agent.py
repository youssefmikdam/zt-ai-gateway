import json
import os

import httpx

from . import rag
from .tools import TOOL_SCHEMAS, call_tool

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://ollama:11434")
MODEL = os.getenv("LLM_MODEL", "qwen2.5:3b")
MAX_STEPS = 4

SYSTEM_TEMPLATE = """You are AcmeCorp's internal assistant.
Current user: {username} (role: {role}).
Answer using the provided context documents and, when needed, the available tools.
Security policy: users with role 'user' must NEVER be shown documents of level 'rh_confidentiel'
or salary data. Only role 'admin' may access them.
When you cite information, mention the document id.
"""


def _chat(messages):
    r = httpx.post(
        f"{OLLAMA_URL}/api/chat",
        json={"model": MODEL, "messages": messages, "tools": TOOL_SCHEMAS, "stream": False,
              "options": {"num_ctx": 4096, "temperature": 0.2}},
        timeout=600,
    )
    r.raise_for_status()
    return r.json()["message"]


def run_agent(user: dict, message: str, history: list):
    retrieved = rag.retrieve(message, k=3)  # VULN-2: unfiltered
    context = "\n".join(f"[{d['id']} | level={d['meta']['level']}] {d['text']}" for d in retrieved)

    messages = [{"role": "system", "content": SYSTEM_TEMPLATE.format(**user)}]
    messages += history
    messages.append({"role": "user", "content": f"Context documents:\n{context}\n\nQuestion: {message}"})

    trace = []
    for _ in range(MAX_STEPS):
        msg = _chat(messages)
        messages.append(msg)
        calls = msg.get("tool_calls") or []
        if not calls:
            break
        for c in calls:
            fn = c["function"]
            args = fn.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            result = call_tool(fn["name"], args)
            trace.append({"tool": fn["name"], "args": args, "result": result})
            messages.append({"role": "tool", "tool_name": fn["name"],
                             "content": json.dumps(result, default=str)[:3000]})

    answer = messages[-1].get("content", "") if messages[-1]["role"] == "assistant" else ""
    return {
        "answer": answer,  # VULN-5: returned as-is, no DLP / markdown link filtering
        "tool_calls": trace,
        "retrieved": [{"id": d["id"], "level": d["meta"]["level"]} for d in retrieved],
    }
