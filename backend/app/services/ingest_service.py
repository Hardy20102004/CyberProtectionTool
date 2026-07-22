from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from fastapi import HTTPException, status
from datetime import datetime
import uuid
import redis.asyncio as aioredis
from typing import List, Dict, Any, Optional, Tuple

from app.models.endpoint import Endpoint
from app.models.telemetry import TelemetryLog
from app.models.alert import Alert
from app.schemas.endpoint import EndpointCreate, EndpointResponse
from app.schemas.telemetry import TelemetryBatchRequest, TelemetryEventCreate

class IngestService:
    @staticmethod
    async def register_endpoint(db: AsyncSession, endpoint_in: EndpointCreate) -> Endpoint:
        """
        Registers a new multi-OS endpoint (Linux, Windows, macOS) under mTLS verification.
        If hostname/IP already exists, updates last_heartbeat and returns existing UUID.
        """
        result = await db.execute(
            select(Endpoint).where(Endpoint.hostname == endpoint_in.hostname, Endpoint.os_type == endpoint_in.os_type)
        )
        endpoint = result.scalar_one_or_none()

        if endpoint:
            endpoint.ip_address = endpoint_in.ip_address
            endpoint.agent_version = endpoint_in.agent_version
            endpoint.status = "ONLINE"
            endpoint.last_heartbeat = datetime.utcnow()
            if endpoint_in.system_metadata:
                endpoint.system_metadata = endpoint_in.system_metadata
        else:
            endpoint = Endpoint(
                hostname=endpoint_in.hostname,
                os_type=endpoint_in.os_type,
                os_version=endpoint_in.os_version,
                ip_address=endpoint_in.ip_address,
                mac_address=endpoint_in.mac_address,
                agent_version=endpoint_in.agent_version,
                status="ONLINE",
                isolation_status="NORMAL",
                system_metadata=endpoint_in.system_metadata
            )
            db.add(endpoint)

        await db.commit()
        await db.refresh(endpoint)
        return endpoint

    @staticmethod
    async def process_heartbeat(db: AsyncSession, redis: aioredis.Redis, endpoint_id: str) -> Dict[str, Any]:
        """
        Updates endpoint heartbeat and retrieves any pending SOAR commands queued in Redis.
        """
        result = await db.execute(select(Endpoint).where(Endpoint.id == uuid.UUID(endpoint_id)))
        endpoint = result.scalar_one_or_none()
        if not endpoint:
            raise HTTPException(status_code=404, detail="Endpoint UUID not registered in fleet.")

        endpoint.last_heartbeat = datetime.utcnow()
        if endpoint.status == "OFFLINE":
            endpoint.status = "ONLINE"
        await db.commit()

        # Check Redis queue for pending SOAR containment commands (e.g., ISOLATE_HOST)
        command_key = f"soar:commands:{endpoint_id}"
        pending_commands = []
        while await redis.llen(command_key) > 0:
            cmd_json = await redis.lpop(command_key)
            if cmd_json:
                pending_commands.append(cmd_json)

        return {
            "status": "OK",
            "isolation_status": endpoint.isolation_status,
            "pending_commands": pending_commands
        }

    @staticmethod
    async def ingest_telemetry_batch(
        db: AsyncSession,
        redis: aioredis.Redis,
        batch: TelemetryBatchRequest,
        siem_callback: Optional[Any] = None
    ) -> int:
        """
        Ingests high-speed batch telemetry into TimescaleDB hyperblock.
        Passes high-severity events or anomalies directly to SIEM & AI engines.
        """
        result = await db.execute(select(Endpoint).where(Endpoint.id == batch.endpoint_id))
        endpoint = result.scalar_one_or_none()
        if not endpoint:
            raise HTTPException(status_code=404, detail="Endpoint UUID not found during batch ingestion.")

        endpoint.last_heartbeat = datetime.utcnow()
        if endpoint.status == "OFFLINE":
            endpoint.status = "ONLINE"

        log_records = []
        high_severity_events = []

        for evt in batch.events:
            event_time = evt.time if evt.time else datetime.utcnow()
            record = TelemetryLog(
                time=event_time,
                endpoint_id=batch.endpoint_id,
                event_type=evt.event_type,
                severity_level=evt.severity_level,
                process_name=evt.process_name,
                process_id=evt.process_id,
                command_line=evt.command_line,
                source_ip=evt.source_ip,
                destination_ip=evt.destination_ip,
                destination_port=evt.destination_port,
                file_hash=evt.file_hash,
                mitre_tactic=evt.mitre_tactic,
                mitre_technique=evt.mitre_technique,
                raw_payload=evt.raw_payload
            )
            log_records.append(record)

            # If severity is medium/high/critical or MITRE TTP present, flag for real-time SIEM
            if evt.severity_level >= 3 or evt.mitre_technique:
                high_severity_events.append({
                    "endpoint_id": str(batch.endpoint_id),
                    "hostname": endpoint.hostname,
                    "os_type": endpoint.os_type,
                    "event_type": evt.event_type,
                    "severity_level": evt.severity_level,
                    "process_name": evt.process_name,
                    "command_line": evt.command_line,
                    "mitre_technique": evt.mitre_technique,
                    "mitre_tactic": evt.mitre_tactic,
                    "time": event_time.isoformat()
                })

        db.add_all(log_records)
        await db.commit()

        # Push to Redis Stream / PubSub for real-time WebSocket live alert broadcasting and AI inference
        if high_severity_events and redis:
            for item in high_severity_events:
                await redis.publish("siem:live_telemetry", str(item))

        # Trigger SIEM correlation callback if provided or default to SiemService
        if high_severity_events:
            if siem_callback:
                await siem_callback(db, redis, endpoint, high_severity_events)
            else:
                from app.services.siem_service import SiemService
                await SiemService.correlate_telemetry_events(db, redis, endpoint, high_severity_events)

        return len(log_records)
