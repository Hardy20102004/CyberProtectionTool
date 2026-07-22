from pydantic import BaseModel, Field
from typing import Optional, Dict, Any
from datetime import datetime
import uuid

class EndpointCreate(BaseModel):
    hostname: str
    os_type: str = Field(..., description="Must be 'Linux', 'Windows', or 'macOS'")
    os_version: Optional[str] = None
    ip_address: str
    mac_address: Optional[str] = None
    agent_version: str = "1.4.0-Enterprise"
    system_metadata: Dict[str, Any] = {}

class EndpointStatusUpdate(BaseModel):
    status: str # 'ONLINE', 'OFFLINE', 'ISOLATED', 'COMPROMISED'
    isolation_status: Optional[str] = None
    system_metadata: Optional[Dict[str, Any]] = None

class EndpointResponse(BaseModel):
    id: uuid.UUID
    hostname: str
    os_type: str
    os_version: Optional[str]
    ip_address: str
    mac_address: Optional[str]
    agent_version: str
    status: str
    isolation_status: str
    system_metadata: Dict[str, Any]
    last_heartbeat: datetime
    created_at: datetime

    class Config:
        from_attributes = True

class AgentCommand(BaseModel):
    command_id: str
    action: str # 'HEARTBEAT_ACK', 'ISOLATE_HOST', 'RESTORE_HOST', 'TERMINATE_PID', 'QUARANTINE_FILE'
    parameters: Dict[str, Any] = {}
