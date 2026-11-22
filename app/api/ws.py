"""WebSocket /ws — scan_update, alert, scanner_error event'leri (README §5.1, §5.2).

Token, URL'de (query param) taşınmaz — erişim loglarına sızmasın diye ilk mesaj
olarak gönderilir: `{"type": "auth", "token": "<jwt>"}`. AUTH_TIMEOUT içinde
geçerli token gelmezse bağlantı 1008 ile kapatılır.
"""

from __future__ import annotations

import asyncio
import json

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.api.events import WS_CLOSE_POLICY, hub
from app.auth import user_from_token
from app.auth.security import TokenError

router = APIRouter(tags=["ws"])

AUTH_TIMEOUT_SEC = 5


@router.websocket("/ws")
async def ws_endpoint(websocket: WebSocket) -> None:
    await websocket.accept()
    try:
        raw = await asyncio.wait_for(websocket.receive_text(), timeout=AUTH_TIMEOUT_SEC)
        msg = json.loads(raw)
        if not isinstance(msg, dict) or msg.get("type") != "auth":
            raise TokenError("ilk mesaj auth olmalı")
        user = user_from_token(str(msg.get("token", "")))
    except WebSocketDisconnect:
        return
    except (asyncio.TimeoutError, ValueError, TokenError):
        await websocket.close(code=WS_CLOSE_POLICY, reason="auth required")
        return

    hub.add(websocket, user)
    try:
        await websocket.send_json({"type": "hello", "user": user.username})
        while True:
            await websocket.receive_text()  # istemci mesajları yok sayılır (ping vb.)
    except WebSocketDisconnect:
        pass
    finally:
        hub.remove(websocket)
