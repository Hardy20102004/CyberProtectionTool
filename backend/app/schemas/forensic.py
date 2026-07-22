from pydantic import BaseModel
from typing import Optional, List, Dict, Any
from datetime import datetime
import uuid

class ForensicArtifactResponse(BaseModel):
    id: uuid.UUID
    incident_id: Optional[uuid.UUID]
    artifact_type: str
    file_name: str
    file_hash_sha256: str
    file_hash_md5: Optional[str]
    storage_bucket_path: str
    yara_match_result: Optional[str]
    extracted_strings: List[str]
    network_iocs: List[Dict[str, Any]]
    uploaded_at: datetime

    class Config:
        from_attributes = True

class YaraScanRequest(BaseModel):
    artifact_id: uuid.UUID
    custom_yara_rule: Optional[str] = None
