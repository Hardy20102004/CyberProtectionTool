from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
import uuid

class TelemetryEventCreate(BaseModel):
    event_type: str = Field(..., description="e.g., 'PROCESS_SPAWN', 'NETWORK_CONNECT', 'FILE_MODIFY'")
    severity_level: int = Field(default=1, ge=1, le=5)
    process_name: Optional[str] = None
    process_id: Optional[int] = None
    command_line: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    file_hash: Optional[str] = None
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    raw_payload: Dict[str, Any] = {}
    time: Optional[datetime] = None

class TelemetryBatchRequest(BaseModel):
    endpoint_id: uuid.UUID
    events: List[TelemetryEventCreate]

class TelemetryResponse(BaseModel):
    id: int
    time: datetime
    endpoint_id: uuid.UUID
    event_type: str
    severity_level: int
    process_name: Optional[str]
    process_id: Optional[int]
    command_line: Optional[str]
    destination_ip: Optional[str]
    destination_port: Optional[int]
    file_hash: Optional[str]
    mitre_tactic: Optional[str]
    mitre_technique: Optional[str]
    raw_payload: Dict[str, Any]

    class Config:
        from_attributes = True
