from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from typing import List
import asyncio
import logging
import redis.asyncio as aioredis
from app.core.config import settings

logger = logging.getLogger("aegis.websocket")

router = APIRouter(prefix="/websockets", tags=["Real-time SOC WebSocket Feed"])

class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"SOC Analyst WebSocket connected. Active clients: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info(f"SOC Analyst WebSocket disconnected. Active clients: {len(self.active_connections)}")

    async def broadcast(self, message: str):
        for connection in list(self.active_connections):
            try:
                await connection.send_text(message)
            except Exception:
                self.disconnect(connection)

manager = ConnectionManager()

async def redis_pubsub_listener():
    """
    Background worker listening to Redis channel 'siem:websocket_feed' and broadcasting to all WebSocket clients.
    """
    try:
        from app.core.database import get_redis
        redis = await get_redis()
        pubsub = redis.pubsub()
        await pubsub.subscribe("siem:websocket_feed")
        logger.info("Subscribed to Redis/Standalone PubSub 'siem:websocket_feed' for WebSocket broadcasting.")

        async for message in pubsub.listen():
            if message["type"] == "message":
                data = message["data"]
                await manager.broadcast(data)
    except Exception as e:
        logger.error(f"Redis PubSub listener error: {e}")

@router.websocket("/live")
async def websocket_live_endpoint(websocket: WebSocket):
    """
    WebSocket endpoint for React SOC Command Center real-time live alert stream.
    """
    await manager.connect(websocket)
    try:
        while True:
            # Keepalive ping/pong check
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        manager.disconnect(websocket)
