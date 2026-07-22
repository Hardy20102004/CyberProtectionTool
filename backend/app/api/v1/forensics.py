from fastapi import APIRouter, Depends, HTTPException, status, UploadFile, File, Form, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List, Optional
import uuid

from app.core.database import get_db
from app.core.zero_trust import require_analyst, require_soc_lead
from app.models.forensic import ForensicArtifact
from app.schemas.forensic import ForensicArtifactResponse, YaraScanRequest
from app.services.forensic_service import ForensicService

router = APIRouter(prefix="/forensics", tags=["Digital Forensics & IOC Investigation Workbench"])

@router.post("/upload", response_model=ForensicArtifactResponse, status_code=status.HTTP_201_CREATED)
async def upload_evidence_artifact(
    file: UploadFile = File(...),
    incident_id: Optional[str] = Form(None),
    artifact_type: str = Form("MEMORY_DUMP"),
    db: AsyncSession = Depends(get_db),
    payload: dict = Depends(require_soc_lead)
):
    """
    Secure evidence upload dropzone.
    Automatically calculates SHA256/MD5 hashes, executes real-time YARA rule scanning,
    extracts readable strings, and reconstructs PCAP network IOCs.
    """
    return await ForensicService.upload_and_analyze_artifact(db, file, incident_id, artifact_type)

@router.get("/artifacts", response_model=List[ForensicArtifactResponse])
async def list_artifacts(
    db: AsyncSession = Depends(get_db),
    payload: dict = Depends(require_analyst),
    incident_id: Optional[uuid.UUID] = Query(None)
):
    """
    Retrieve stored digital forensics artifacts with optional incident correlation filter.
    """
    query = select(ForensicArtifact).order_by(ForensicArtifact.uploaded_at.desc())
    if incident_id:
        query = query.where(ForensicArtifact.incident_id == incident_id)
    result = await db.execute(query)
    return result.scalars().all()

@router.get("/artifacts/{artifact_id}/analysis", response_model=ForensicArtifactResponse)
async def get_artifact_analysis(
    artifact_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    payload: dict = Depends(require_analyst)
):
    """
    Retrieve extracted strings, YARA match evaluation, and network IOCs for a specific artifact.
    """
    result = await db.execute(select(ForensicArtifact).where(ForensicArtifact.id == artifact_id))
    artifact = result.scalar_one_or_none()
    if not artifact:
        raise HTTPException(status_code=404, detail="Forensic artifact not found.")
    return artifact
