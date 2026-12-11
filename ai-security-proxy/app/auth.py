"""Verification JWT (zero-trust): on NE FAIT JAMAIS confiance a un champ 'role' ou
'username' envoye dans le body de la requete. Le role vient uniquement du JWT signe,
emis par vulnerable-app/app/auth.py avec le meme secret partage."""
import os

import jwt
from fastapi import Header, HTTPException

SECRET = os.getenv("JWT_SECRET", "dev-only-secret")
VALID_ROLES = {"user", "admin"}


def verify_token(authorization: str | None = Header(None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing bearer token")
    try:
        data = jwt.decode(authorization[7:], SECRET, algorithms=["HS256"])
    except jwt.PyJWTError as e:
        raise HTTPException(401, f"Invalid or expired token: {e}")
    role = data.get("role")
    if role not in VALID_ROLES:
        raise HTTPException(401, "Token missing a valid role claim")
    username = data.get("sub")
    if not username:
        raise HTTPException(401, "Token missing subject claim")
    return {"username": username, "role": role}
