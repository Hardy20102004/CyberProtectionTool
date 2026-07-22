import uuid
from datetime import datetime
from sqlalchemy import Column, String, DateTime, ForeignKey, Text, JSON as JSONB, Uuid as UUID
from sqlalchemy.orm import relationship
from app.core.database import Base

class Incident(Base):
    __tablename__ = "incidents"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_code = Column(String(50), unique=True, index=True, nullable=False) # e.g. INC-8921
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(50), default="ACTIVE") # 'ACTIVE', 'CONTAINED', 'RESOLVED', 'ARCHIVED'
    severity = Column(String(50), index=True, default="High") # 'Low', 'Medium', 'High', 'Critical'
    assigned_user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    resolved_at = Column(DateTime, nullable=True)
    ai_root_cause_analysis = Column(JSONB, default={})
    associated_alert_ids = Column(JSONB, default=[])

    assigned_user = relationship("User", back_populates="incidents")
    forensic_artifacts = relationship("ForensicArtifact", back_populates="incident", cascade="all, delete-orphan")
    soar_executions = relationship("SoarExecution", back_populates="incident", cascade="all, delete-orphan")

class SoarExecution(Base):
    __tablename__ = "soar_executions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id = Column(UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    playbook_name = Column(String(100), nullable=False) # e.g. 'Host-Isolation-Zero-Day', 'Quarantine-SHA256'
    action_type = Column(String(100), nullable=False) # 'ISOLATE_HOST', 'TERMINATE_PID', 'BLOCK_IP', 'YARA_SCAN'
    target_endpoint_id = Column(String(100), nullable=True)
    status = Column(String(50), default="PENDING") # 'PENDING', 'RUNNING', 'SUCCESS', 'FAILED'
    execution_logs = Column(JSONB, default=[])
    executed_at = Column(DateTime, default=datetime.utcnow)

    incident = relationship("Incident", back_populates="soar_executions")
