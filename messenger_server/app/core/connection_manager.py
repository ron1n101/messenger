"""
Who is online right now: user_id -> open WebSocket.
Lives in the memory of a single server process, which is enough for this project.
"""

import uuid

from fastapi import WebSocket


class ConnectionManager:
    def __init__(self) -> None:
        self._connections: dict[uuid.UUID, WebSocket] = {}

    async def connect(self, user_id: uuid.UUID, websocket: WebSocket) -> None:
        # If the same user connects again, close the old connection.
        old = self._connections.get(user_id)
        if old is not None and old is not websocket:
            try:
                await old.close(code=4000, reason="Connected from another place")
            except RuntimeError:
                pass
        self._connections[user_id] = websocket

    def disconnect(self, user_id: uuid.UUID, websocket: WebSocket) -> None:
        if self._connections.get(user_id) is websocket:
            del self._connections[user_id]

    def is_online(self, user_id: uuid.UUID) -> bool:
        return user_id in self._connections

    async def send_to(self, user_id: uuid.UUID, data: dict) -> bool:
        websocket = self._connections.get(user_id)
        if websocket is None:
            return False
        try:
            await websocket.send_json(data)
            return True
        except (RuntimeError, OSError):
            self.disconnect(user_id, websocket)
            return False


manager = ConnectionManager()
