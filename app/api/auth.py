"""Auth endpoint'leri: register / login (README §5.1) — Faz 4."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/register")
def register() -> dict:
    raise HTTPException(status_code=501, detail="register Faz 4'te implemente edilecek")


@router.post("/login")
def login() -> dict:
    raise HTTPException(status_code=501, detail="login Faz 4'te implemente edilecek")
