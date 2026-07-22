from pydantic import BaseModel
from typing import Optional, Dict, Any
from datetime import datetime
import uuid

class AlertResponse(BaseModel):
    id: uuid.UUID
    created_at: datetime
    endpoint_id: uuid.UUID
    title: str
    description: Optional[str]
    severity: str
    ai_anomaly_score: float
    mitre_technique_id: Optional[str]
    mitre_tactic: Optional[str]
    status: str
    evidence_data: Dict[str, Any]

    class Config:
        from_attributes = True

class AlertStatusUpdate(BaseModel):
    status: str # 'INVESTIGATING', 'CONTAINED', 'FALSE_POSITIVE'
    escalate_to_incident: bool = False
