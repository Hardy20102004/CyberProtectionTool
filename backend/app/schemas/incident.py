from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
import uuid

class IncidentCreate(BaseModel):
    title: str
    description: Optional[str] = None
    severity: str = "High" # 'Low', 'Medium', 'High', 'Critical'
    assigned_user_id: Optional[uuid.UUID] = None
    associated_alert_ids: List[str] = []

class IncidentResponse(BaseModel):
    id: uuid.UUID
    incident_code: str
    title: str
    description: Optional[str]
    status: str
    severity: str
    assigned_user_id: Optional[uuid.UUID]
    created_at: datetime
    resolved_at: Optional[datetime]
    ai_root_cause_analysis: Dict[str, Any]
    associated_alert_ids: List[str]

    class Config:
        from_attributes = True

class SoarTriggerRequest(BaseModel):
    incident_id: uuid.UUID
    playbook_name: str = Field(..., description="'Host-Isolation-Zero-Day', 'Terminate-Process-Remote', 'Block-C2-IP'")
    action_type: str
    target_endpoint_id: str
    parameters: Dict[str, Any] = {}

class SoarExecutionResponse(BaseModel):
    id: uuid.UUID
    incident_id: uuid.UUID
    playbook_name: str
    action_type: str
    target_endpoint_id: Optional[str]
    status: str
    execution_logs: List[Any]
    executed_at: datetime

    class Config:
        from_attributes = True
