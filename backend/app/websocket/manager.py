"""WebSocket connection manager for real-time events."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import WebSocket
from starlette.websockets import WebSocketDisconnect


EVENT_TYPES = {
    "new_traffic",
    "traffic_created",
    "alerts",
    "alert_created",
    "alert_status_changes",
    "risk_changes",
    "risk_updated",
    "chain_updates",
    "attack_chain_updated",
    "blocks",
    "block_created",
    "block_updated",
    "response_actions",
    "response_action_created",
    "settings_updated",
    "notification_read",
    "model_status",
    "system_health",
}


class WebSocketManager:
    """Manage real-time dashboard WebSocket clients."""

    def __init__(self) -> None:
        self.active_connections: set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        """Accept and track a WebSocket."""
        await websocket.accept()
        self.active_connections.add(websocket)
        await websocket.send_json(
            {
                "type": "system_health",
                "timestamp": datetime.utcnow().isoformat(),
                "data": {"status": "connected"},
            }
        )

    def disconnect(self, websocket: WebSocket) -> None:
        """Remove a WebSocket."""
        self.active_connections.discard(websocket)

    async def broadcast(self, event_type: str, data: dict[str, Any]) -> None:
        """Broadcast an event to all active clients."""
        if event_type not in EVENT_TYPES:
            event_type = "system_health"
        dead = []
        payload = {"type": event_type, "timestamp": datetime.utcnow().isoformat(), "data": data}
        for websocket in list(self.active_connections):
            try:
                await websocket.send_json(payload)
            except Exception:
                dead.append(websocket)
        for websocket in dead:
            self.disconnect(websocket)

    async def handle_client(self, websocket: WebSocket) -> None:
        """Handle heartbeat and malformed client messages."""
        await self.connect(websocket)
        try:
            while True:
                try:
                    message = await websocket.receive_json()
                except ValueError:
                    await websocket.send_json(
                        {
                            "type": "system_health",
                            "timestamp": datetime.utcnow().isoformat(),
                            "data": {"error": "malformed_message"},
                        }
                    )
                    continue
                if message.get("type") in {"ping", "heartbeat"}:
                    await websocket.send_json(
                        {
                            "type": "system_health",
                            "timestamp": datetime.utcnow().isoformat(),
                            "data": {"status": "pong"},
                        }
                    )
                else:
                    await websocket.send_json(
                        {
                            "type": "system_health",
                            "timestamp": datetime.utcnow().isoformat(),
                            "data": {"status": "ignored"},
                        }
                    )
        except WebSocketDisconnect:
            self.disconnect(websocket)


websocket_manager = WebSocketManager()
