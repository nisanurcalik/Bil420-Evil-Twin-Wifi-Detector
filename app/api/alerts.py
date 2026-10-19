"""Alarm endpoint'leri: list / ack / false-positive / trust-bssid (README §5.2) — Faz 3/4."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


@router.get("")
def list_alerts(status: str = "open") -> dict:
    raise HTTPException(status_code=501, detail="alerts list Faz 3'te gelecek")


@router.post("/{alert_id}/ack")
def ack(alert_id: int) -> dict:
    raise HTTPException(status_code=501, detail="ack Faz 3'te gelecek")


@router.post("/{alert_id}/false-positive")
def false_positive(alert_id: int) -> dict:
    raise HTTPException(status_code=501, detail="false-positive Faz 3'te gelecek")


@router.post("/{alert_id}/trust-bssid")
def trust_bssid(alert_id: int) -> dict:
    raise HTTPException(status_code=501, detail="trust-bssid Faz 3'te gelecek")
