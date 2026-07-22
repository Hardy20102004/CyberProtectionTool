from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from fastapi import HTTPException, UploadFile
import hashlib
from datetime import datetime
import uuid
import os
from typing import Optional, List, Dict, Any

from app.models.forensic import ForensicArtifact
from app.models.incident import Incident
from app.utils.yara_scanner import YaraScanner
from app.utils.pcap_analyzer import PcapAnalyzer
from app.core.config import settings

class ForensicService:
    @staticmethod
    async def upload_and_analyze_artifact(
        db: AsyncSession,
        file: UploadFile,
        incident_id: Optional[str] = None,
        artifact_type: str = "MEMORY_DUMP"
    ) -> ForensicArtifact:
        """
        Reads evidence file, computes SHA256 and MD5 cryptographic hashes,
        runs real-time YARA rule evaluation & PCAP analysis, and logs chain-of-custody metadata.
        """
        content = await file.read()
        
        sha256_hash = hashlib.sha256(content).hexdigest()
        md5_hash = hashlib.md5(content).hexdigest()

        # Run YARA scanning & string extraction (always — on all artifact types)
        yara_match, extracted_strings = YaraScanner.scan_content(content)

        # Run PCAP deep packet analysis ONLY on network captures (.pcap / .pcapng)
        # Memory dumps (.dmp) use YARA only — running PCAP parser on dumps gives garbage
        network_iocs = []
        is_pcap = (
            artifact_type == "PCAP_CAPTURE" or
            file.filename.lower().endswith(".pcap") or
            file.filename.lower().endswith(".pcapng")
        )
        if is_pcap:
            network_iocs = PcapAnalyzer.analyze_pcap_bytes(content)

        # Persistent forensics storage — configurable, survives server restarts
        # Bug fix: /tmp is wiped on reboot; use settings.FORENSICS_STORAGE_PATH instead
        storage_dir = os.path.abspath(
            os.environ.get("FORENSICS_STORAGE_PATH", settings.FORENSICS_STORAGE_PATH)
        )
        os.makedirs(storage_dir, exist_ok=True)
        file_path = os.path.join(storage_dir, f"{sha256_hash}_{file.filename}")
        with open(file_path, "wb") as f:
            f.write(content)

        inc_uuid = uuid.UUID(incident_id) if incident_id else None

        artifact = ForensicArtifact(
            incident_id=inc_uuid,
            artifact_type=artifact_type,
            file_name=file.filename,
            file_hash_sha256=sha256_hash,
            file_hash_md5=md5_hash,
            storage_bucket_path=f"minio://{settings.MINIO_BUCKET_FORENSICS}/{sha256_hash}_{file.filename}",
            yara_match_result=yara_match,
            extracted_strings=extracted_strings,
            network_iocs=network_iocs,
            uploaded_at=datetime.utcnow()
        )
        db.add(artifact)
        await db.commit()
        await db.refresh(artifact)
        return artifact
