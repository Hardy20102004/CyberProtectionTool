import uuid
from datetime import datetime
from sqlalchemy import Column, String, DateTime, ForeignKey, Text, JSON as JSONB, Uuid as UUID
from sqlalchemy.orm import relationship
from app.core.database import Base

class ForensicArtifact(Base):
    __tablename__ = "forensic_artifacts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id = Column(UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True)
    artifact_type = Column(String(100), nullable=False) # 'MEMORY_DUMP', 'PCAP_CAPTURE', 'MALWARE_BINARY', 'REGISTRY_HIVE'
    file_name = Column(String(255), nullable=False)
    file_hash_sha256 = Column(String(128), index=True, nullable=False)
    file_hash_md5 = Column(String(64), nullable=True)
    storage_bucket_path = Column(String(500), nullable=False)
    yara_match_result = Column(String(255), nullable=True, default="CLEAN") # e.g. 'Trojan.LSASS.Dump', 'Ransomware.Enc'
    extracted_strings = Column(JSONB, default=[])
    network_iocs = Column(JSONB, default=[])
    uploaded_at = Column(DateTime, default=datetime.utcnow)
    custodian_id = Column(String(32), nullable=True)
    custody_transfer_at = Column(DateTime, nullable=True)
    certificate_status = Column(String(50), default="not_started")
    party_certificate_signed_by = Column(String(32), nullable=True)
    expert_certificate_signed_by = Column(String(32), nullable=True)

    incident = relationship("Incident", back_populates="forensic_artifacts")
