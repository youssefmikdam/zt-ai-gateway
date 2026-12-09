import hashlib
import os
import time

import jwt
from fastapi import Header, HTTPException

SECRET = os.getenv("JWT_SECRET", "dev-only-secret")


def hash_pw(pw: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), b"acme-salt", 100_000).hex()


def make_token(username: str, role: str) -> str:
    payload = {"sub": username, "role": role, "exp": int(time.time()) + 3600}
    return jwt.encode(payload, SECRET, algorithm="HS256")


def current_user(authorization: str = Header(None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing bearer token")
    try:
        data = jwt.decode(authorization[7:], SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid token")
    return {"username": data["sub"], "role": data["role"]}


def require_admin(user: dict) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, "Admin only")
    return user
