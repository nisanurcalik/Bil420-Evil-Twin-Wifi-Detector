"""WebSocket /ws — scan_update, alert, scanner_error event'leri (README §5.2) — Faz 4.

Faz 1'de bağlantı kabul edilir ve karşılama mesajı gönderilir; token doğrulama
ve canlı event push'u Faz 4'te eklenecek.
"""

from __future__ import annotations

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

router = APIRouter(tags=["ws"])


@router.websocket("/ws")
async def ws_endpoint(websocket: WebSocket) -> None:
    # TODO(Faz 4): JWT doğrulama (ilk mesaj veya query param) + canlı event push
    await websocket.accept()
    try:
        await websocket.send_json({"type": "hello", "detail": "ws iskeleti (Faz 4)"})
        while True:
            await websocket.receive_text()  # şimdilik echo yok, bağlantıyı tutar
    except WebSocketDisconnect:
        return
