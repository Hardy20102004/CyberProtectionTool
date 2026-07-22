import uuid
from datetime import datetime
from sqlalchemy import Column, String, Boolean, DateTime, JSON as JSONB, Uuid as UUID
from sqlalchemy.orm import relationship
from app.core.database import Base

class Endpoint(Base):
    __tablename__ = "endpoints"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    hostname = Column(String(150), index=True, nullable=False)
    os_type = Column(String(50), nullable=False) # 'Linux', 'Windows', 'macOS'
    os_version = Column(String(100), nullable=True)
    ip_address = Column(String(50), index=True, nullable=False)
    mac_address = Column(String(50), nullable=True)
    agent_version = Column(String(50), default="1.4.0-Enterprise")
    status = Column(String(50), default="ONLINE") # 'ONLINE', 'OFFLINE', 'ISOLATED', 'COMPROMISED'
    isolation_status = Column(String(50), default="NORMAL") # 'NORMAL', 'ISOLATED', 'QUARANTINED'
    system_metadata = Column(JSONB, default={})
    last_heartbeat = Column(DateTime, default=datetime.utcnow)
    created_at = Column(DateTime, default=datetime.utcnow)

    telemetry_logs = relationship("TelemetryLog", back_populates="endpoint", cascade="all, delete-orphan")
    alerts = relationship("Alert", back_populates="endpoint", cascade="all, delete-orphan")
