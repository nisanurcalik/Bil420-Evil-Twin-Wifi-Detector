"""WebSocket event hub — scan_update / alert / scanner_error push'u (README §5.2).

Scanner döngüsü (aynı event loop'ta) `hub.broadcast` çağırır. Alarm event'leri
yalnızca ilgili trusted ağın sahibine gider; scan event'leri herkese.
Süresi dolan token'lı bağlantılar bir sonraki gönderimde kapatılır.
"""

from __future__ import annotations

import asyncio
import contextlib
import time

from fastapi import WebSocket

from app.auth import CurrentUser

WS_CLOSE_POLICY = 1008  # policy violation (auth)


class EventHub:
    def __init__(self) -> None:
        self._clients: dict[WebSocket, CurrentUser] = {}

    def add(self, ws: WebSocket, user: CurrentUser) -> None:
        self._clients[ws] = user

    def remove(self, ws: WebSocket) -> None:
        self._clients.pop(ws, None)

    @property
    def count(self) -> int:
        return len(self._clients)

    async def broadcast(self, event: dict, user_id: int | None = None) -> None:
        now = time.time()
        for ws, user in list(self._clients.items()):
            if user_id is not None and user.id != user_id:
                continue
            if user.exp <= now:
                self.remove(ws)
                with contextlib.suppress(Exception):
                    await ws.close(code=WS_CLOSE_POLICY, reason="token expired")
                continue
            try:
                await asyncio.wait_for(ws.send_json(event), timeout=5)
            except Exception:  # noqa: BLE001 — kopmuş istemciyi düşür
                self.remove(ws)


hub = EventHub()
