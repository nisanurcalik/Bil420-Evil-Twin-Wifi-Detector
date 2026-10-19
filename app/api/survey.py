"""Security survey endpoint'leri (README §6) — Faz 6."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/survey", tags=["survey"])


@router.get("")
def survey(session: str | None = None, format: str = "json") -> dict:
    raise HTTPException(status_code=501, detail="survey Faz 6'da gelecek")


@router.post("/sessions")
def survey_session() -> dict:
    raise HTTPException(status_code=501, detail="survey session Faz 6'da gelecek")
