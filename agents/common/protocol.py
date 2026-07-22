import httpx
import logging
from typing import Dict, Any, List, Optional
import json

logger = logging.getLogger("aegis.agent.protocol")

class AgentProtocolClient:
    """
    Handles secure mTLS/HTTPS communication between the cross-platform endpoint agent and the AEGIS AI backend.
    Insects Zero Trust headers (X-Aegis-Agent-Token and X-Endpoint-UUID) on every payload.
    """
    def __init__(self, backend_url: str, agent_token: str, endpoint_uuid: Optional[str] = None):
        self.backend_url = backend_url.rstrip("/")
        self.agent_token = agent_token
        self.endpoint_uuid = endpoint_uuid
        self.client = httpx.AsyncClient(timeout=10.0)

    def _get_headers(self) -> Dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "X-Aegis-Agent-Token": self.agent_token,
            "Authorization": f"Bearer {self.agent_token}"
        }
        if self.endpoint_uuid:
            headers["X-Endpoint-UUID"] = self.endpoint_uuid
        return headers

    async def register_endpoint(self, registration_data: Dict[str, Any]) -> Dict[str, Any]:
        url = f"{self.backend_url}/endpoints/register"
        response = await self.client.post(url, json=registration_data, headers=self._get_headers())
        response.raise_for_status()
        data = response.json()
        self.endpoint_uuid = str(data["id"])
        logger.info(f"Endpoint registered with Zero Trust identity UUID: {self.endpoint_uuid}")
        return data

    async def send_heartbeat(self) -> Dict[str, Any]:
        if not self.endpoint_uuid:
            raise ValueError("Cannot send heartbeat: endpoint UUID not registered.")
        url = f"{self.backend_url}/endpoints/heartbeat"
        response = await self.client.post(url, headers=self._get_headers())
        response.raise_for_status()
        return response.json()

    async def transmit_telemetry_batch(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        if not self.endpoint_uuid:
            raise ValueError("Cannot transmit telemetry: endpoint UUID not registered.")
        url = f"{self.backend_url}/endpoints/telemetry"
        payload = {
            "endpoint_id": self.endpoint_uuid,
            "events": events
        }
        response = await self.client.post(url, json=payload, headers=self._get_headers())
        response.raise_for_status()
        return response.json()

    async def close(self):
        await self.client.aclose()
