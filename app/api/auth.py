"""Auth endpoint'leri: register / login (README §5.1)."""

from __future__ import annotations

import re
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator

from app.api import get_db
from app.auth import CurrentUser, get_current_user
from app.auth.rate_limit import login_limiter
from app.auth.security import MAX_PASSWORD_BYTES, create_token, hash_password, verify_password
from app.config import get_settings
from app.db import repository

router = APIRouter(prefix="/api/auth", tags=["auth"])

MIN_PASSWORD_LEN = 10
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


class Credentials(BaseModel):
    username: str = Field(max_length=32)
    password: str = Field(max_length=256)


class RegisterBody(Credentials):
    @field_validator("username")
    @classmethod
    def _username(cls, v: str) -> str:
        if not _USERNAME_RE.fullmatch(v):
            raise ValueError("kullanıcı adı 3-32 karakter, yalnızca harf/rakam/_ . -")
        return v

    @field_validator("password")
    @classmethod
    def _password(cls, v: str) -> str:
        if len(v) < MIN_PASSWORD_LEN:
            raise ValueError(f"parola en az {MIN_PASSWORD_LEN} karakter olmalı")
        if len(v.encode("utf-8")) > MAX_PASSWORD_BYTES:
            raise ValueError(f"parola en fazla {MAX_PASSWORD_BYTES} byte olabilir")
        return v


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(body: RegisterBody, conn: sqlite3.Connection = Depends(get_db)) -> dict:
    if not get_settings().allow_registration:
        raise HTTPException(status_code=403, detail="Kayıt kapalı")
    if repository.get_user_by_username(conn, body.username) is not None:
        raise HTTPException(status_code=409, detail="Kullanıcı adı alınmış")
    try:
        uid = repository.create_user(conn, body.username, hash_password(body.password))
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Kullanıcı adı alınmış") from None
    return {"id": uid, "username": body.username}


@router.post("/login")
def login(
    body: Credentials, request: Request, conn: sqlite3.Connection = Depends(get_db)
) -> dict:
    ip = request.client.host if request.client else "unknown"
    key = f"{ip}|{body.username.lower()}"
    if not login_limiter.check(key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Çok fazla başarısız deneme, daha sonra tekrar deneyin",
            headers={"Retry-After": str(login_limiter.retry_after(key))},
        )

    user = repository.get_user_by_username(conn, body.username)
    ok = verify_password(body.password, user["password_hash"] if user else None)
    if not ok or user is None:
        login_limiter.hit(key)
        # Kullanıcı yok / parola yanlış ayrımı yapılmaz (enumeration'a karşı).
        raise HTTPException(status_code=401, detail="Kullanıcı adı veya parola hatalı")

    login_limiter.reset(key)
    s = get_settings()
    token = create_token(user["username"], s.jwt_secret, s.jwt_alg, s.jwt_ttl_min,
                         user_id=int(user["id"]))
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": s.jwt_ttl_min * 60,
        "username": user["username"],
    }


@router.get("/me")
def me(user: CurrentUser = Depends(get_current_user)) -> dict:
    return {"id": user.id, "username": user.username, "exp": user.exp}
