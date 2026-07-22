from datetime import datetime
from sqlalchemy import Column, BigInteger, String, Integer, Float, DateTime, ForeignKey, JSON as JSONB, Uuid as UUID
from sqlalchemy.orm import relationship
from app.core.database import Base

class TelemetryLog(Base):
    """
    High-speed telemetry log entry. In TimescaleDB, this table is converted into a hyperblock
    partitioned across the 'time' column for microsecond queries and horizontal scaling.
    """
    __tablename__ = "telemetry_logs"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    time = Column(DateTime, default=datetime.utcnow, index=True, nullable=False)
    endpoint_id = Column(UUID(as_uuid=True), ForeignKey("endpoints.id", ondelete="CASCADE"), index=True, nullable=False)
    event_type = Column(String(100), index=True, nullable=False) # 'PROCESS_SPAWN', 'NETWORK_CONNECT', 'FILE_MODIFY', 'REGISTRY_WRITE', 'SYSCALL_ANOMALY'
    severity_level = Column(Integer, default=1) # 1=Info, 2=Low, 3=Medium, 4=High, 5=Critical
    process_name = Column(String(255), index=True, nullable=True)
    process_id = Column(Integer, nullable=True)
    command_line = Column(String(2048), nullable=True)
    source_ip = Column(String(50), nullable=True)
    destination_ip = Column(String(50), index=True, nullable=True)
    destination_port = Column(Integer, nullable=True)
    file_hash = Column(String(128), index=True, nullable=True) # SHA256 / MD5
    mitre_tactic = Column(String(100), index=True, nullable=True) # e.g. 'Credential Access'
    mitre_technique = Column(String(50), index=True, nullable=True) # e.g. 'T1003'
    raw_payload = Column(JSONB, default={})

    endpoint = relationship("Endpoint", back_populates="telemetry_logs")
