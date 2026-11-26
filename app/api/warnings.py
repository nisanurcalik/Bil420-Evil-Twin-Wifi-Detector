"""Güvenilmeyen SSID şüphe uyarıları (README §3.4, §5.2).

Uyarılar ortam düzeyindedir (bir kullanıcının profiline bağlı değildir); giriş
yapmış her kullanıcı görür ve kapatabilir.
"""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api import get_db
from app.auth import get_current_user
from app.db import repository

router = APIRouter(prefix="/api/warnings", tags=["warnings"],
                   dependencies=[Depends(get_current_user)])


@router.get("")
def list_warnings(
    status: str = Query("open", pattern="^(open|dismissed|all)$"),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict:
    rows = repository.list_warnings(conn, None if status == "all" else status)
    return {"warnings": [repository.warning_to_dict(r) for r in rows]}


@router.post("/{warning_id}/dismiss")
def dismiss(warning_id: int, conn: sqlite3.Connection = Depends(get_db)) -> dict:
    if repository.get_warning(conn, warning_id) is None:
        raise HTTPException(status_code=404, detail="Uyarı bulunamadı")
    repository.set_warning_status(conn, warning_id, "dismissed")
    return repository.warning_to_dict(repository.get_warning(conn, warning_id))
