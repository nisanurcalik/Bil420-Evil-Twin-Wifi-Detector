"""Evaluation trial event'leri (README §5.2, §7) — Faz 7."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from app.auth import get_current_user

router = APIRouter(prefix="/api/trials", tags=["trials"], dependencies=[Depends(get_current_user)])


@router.post("/events")
def mark_event() -> dict:
    raise HTTPException(status_code=501, detail="trial events Faz 7'de gelecek")
