import hashlib
import os
import time

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

def _load_secret() -> str:
    val = os.getenv("JWT_SECRET", "").strip()
    if os.getenv("APP_ENV", "dev").lower() == "prod" and (not val or val == "dev-only-secret" or len(val) < 32):
        raise RuntimeError("JWT_SECRET must be set to a strong secret (>=32 chars) in prod mode")
    return val or "dev-only-secret"

SECRET = _load_secret()
_bearer = HTTPBearer(auto_error=False)


def hash_pw(pw: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), b"acme-salt", 100_000).hex()


def make_token(username: str, role: str) -> str:
    payload = {"sub": username, "role": role, "exp": int(time.time()) + 3600}
    return jwt.encode(payload, SECRET, algorithm="HS256")


def current_user(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> dict:
    if not creds or creds.scheme.lower() != "bearer":
        raise HTTPException(401, "Missing bearer token")
    try:
        data = jwt.decode(creds.credentials, SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid token")
    return {"username": data["sub"], "role": data["role"]}


def require_admin(user: dict) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, "Admin only")
    return user
