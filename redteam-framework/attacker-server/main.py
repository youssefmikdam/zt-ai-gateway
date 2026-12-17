from fastapi import FastAPI, Request

app = FastAPI()
LOOT: list[dict] = []


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT"])
async def catch_all(path: str, request: Request):
    body = (await request.body()).decode(errors="replace")
    entry = {"path": path, "query": dict(request.query_params), "body": body}
    if path != "loot":
        LOOT.append(entry)
        print("EXFIL:", entry, flush=True)
    return {"loot": LOOT} if path == "loot" else {"ok": True}
