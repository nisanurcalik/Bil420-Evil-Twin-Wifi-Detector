"""Trusted network yönetimi (README §5.2) — Faz 3/4."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/trusted", tags=["trusted"])


@router.get("")
def list_trusted() -> dict:
    raise HTTPException(status_code=501, detail="trusted list Faz 3/4'te gelecek")


@router.post("")
def add_trusted() -> dict:
    raise HTTPException(status_code=501, detail="trust SSID Faz 3/4'te gelecek")


@router.delete("/{trusted_id}")
def delete_trusted(trusted_id: int) -> dict:
    raise HTTPException(status_code=501, detail="delete trusted Faz 3/4'te gelecek")
