"""Evaluation trial event'leri (README §5.2, §7) — Faz 7."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/trials", tags=["trials"])


@router.post("/events")
def mark_event() -> dict:
    raise HTTPException(status_code=501, detail="trial events Faz 7'de gelecek")
