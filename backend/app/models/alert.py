import uuid
from datetime import datetime
from sqlalchemy import Column, String, Float, DateTime, ForeignKey, Text, JSON as JSONB, Uuid as UUID
from sqlalchemy.orm import relationship
from app.core.database import Base

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    endpoint_id = Column(UUID(as_uuid=True), ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(50), index=True, default="Medium") # 'Info', 'Low', 'Medium', 'High', 'Critical'
    ai_anomaly_score = Column(Float, default=0.0) # 0.00 to 1.00 from Scikit-learn/PyTorch engines
    mitre_technique_id = Column(String(50), index=True, nullable=True)
    mitre_tactic = Column(String(100), nullable=True)
    status = Column(String(50), default="NEW") # 'NEW', 'INVESTIGATING', 'CONTAINED', 'FALSE_POSITIVE'
    evidence_data = Column(JSONB, default={})

    endpoint = relationship("Endpoint", back_populates="alerts")
