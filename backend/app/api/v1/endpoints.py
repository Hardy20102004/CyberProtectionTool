from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List, Dict, Any
import redis.asyncio as aioredis
import uuid

from app.core.database import get_db, get_redis
from app.core.zero_trust import verify_agent_zero_trust, require_soc_lead, require_analyst
from app.schemas.endpoint import EndpointCreate, EndpointResponse, EndpointStatusUpdate
from app.schemas.telemetry import TelemetryBatchRequest
from app.services.ingest_service import IngestService
from app.models.endpoint import Endpoint

router = APIRouter(prefix="/endpoints", tags=["Multi-OS Endpoints & Telemetry Ingestion"])

@router.post("/register", response_model=EndpointResponse, status_code=status.HTTP_201_CREATED)
async def register_endpoint(
    endpoint_in: EndpointCreate,
    db: AsyncSession = Depends(get_db)
):
    """
    Register a new multi-OS endpoint (Linux, Windows, macOS) under mTLS verification.
    Returns the endpoint record with assigned UUID.
    """
    return await IngestService.register_endpoint(db, endpoint_in)

@router.post("/heartbeat")
async def endpoint_heartbeat(
    agent_identity: dict = Depends(verify_agent_zero_trust),
    db: AsyncSession = Depends(get_db),
    redis: aioredis.Redis = Depends(get_redis)
):
    """
    Agent keepalive check. Returns pending SOAR remote containment commands.
    """
    return await IngestService.process_heartbeat(db, redis, agent_identity["endpoint_id"])

@router.post("/telemetry")
async def ingest_telemetry(
    batch: TelemetryBatchRequest,
    agent_identity: dict = Depends(verify_agent_zero_trust),
    db: AsyncSession = Depends(get_db),
    redis: aioredis.Redis = Depends(get_redis)
):
    """
    High-throughput telemetry ingestion endpoint for multi-OS agents.
    Validates batch payload, writes to TimescaleDB hyperblock, and pushes live anomalies to SIEM stream.
    """
    # Ensure endpoint_id in batch matches the authenticated mTLS X-Endpoint-UUID header
    if str(batch.endpoint_id) != agent_identity["endpoint_id"]:
        raise HTTPException(status_code=403, detail="Zero Trust violation: Batch endpoint UUID does not match mTLS identity header.")

    count = await IngestService.ingest_telemetry_batch(db, redis, batch)
    return {"status": "INGESTED", "count": count}

@router.get("/", response_model=List[EndpointResponse])
async def list_endpoints(
    db: AsyncSession = Depends(get_db),
    payload: dict = Depends(require_analyst)
):
    """
    List all monitored endpoints across Linux, Windows, and macOS fleets.
    """
    result = await db.execute(select(Endpoint).order_by(Endpoint.last_heartbeat.desc()))
    return result.scalars().all()

@router.post("/{endpoint_id}/isolate", response_model=EndpointResponse)
async def isolate_endpoint_host(
    endpoint_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    redis: aioredis.Redis = Depends(get_redis),
    payload: dict = Depends(require_soc_lead)
):
    """
    SOC Command Center manual host isolation trigger.
    Queues emergency isolation command in Redis for immediate execution on next agent check/heartbeat.
    """
    result = await db.execute(select(Endpoint).where(Endpoint.id == endpoint_id))
    endpoint = result.scalar_one_or_none()
    if not endpoint:
        raise HTTPException(status_code=404, detail="Endpoint not found.")

    endpoint.isolation_status = "ISOLATED"
    endpoint.status = "ISOLATED"
    await db.commit()
    await db.refresh(endpoint)

    # Push SOAR command to agent queue
    import json
    cmd_payload = json.dumps({
        "command_id": str(uuid.uuid4()),
        "action": "ISOLATE_HOST",
        "parameters": {"reason": "Manual SOC Lead isolation order via command center"}
    })
    await redis.rpush(f"soar:commands:{str(endpoint_id)}", cmd_payload)

    return endpoint
