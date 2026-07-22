from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List, Dict, Any, Optional
import redis.asyncio as aioredis
import uuid

from app.core.database import get_db, get_redis
from app.core.zero_trust import require_analyst, require_soc_lead
from app.models.alert import Alert
from app.models.incident import Incident
from app.schemas.alert import AlertResponse, AlertStatusUpdate
from app.schemas.incident import IncidentResponse
from app.services.siem_service import SiemService
from app.utils.mitre_mapper import MitreMapper
from app.ai_engines import get_ai_manager

router = APIRouter(prefix="/siem", tags=["SIEM Correlation & SOC Command Center"])

@router.get("/alerts", response_model=List[AlertResponse])
async def list_alerts(
    db: AsyncSession = Depends(get_db),
    payload: dict = Depends(require_analyst),
    severity: Optional[str] = Query(None, description="Filter by severity: Info, Low, Medium, High, Critical"),
    status: Optional[str] = Query(None, description="Filter by status: NEW, INVESTIGATING, CONTAINED"),
    limit: int = Query(50, le=200)
):
    """
    Retrieve paginated real-time SIEM alerts with optional severity and status filtering.
    """
    query = select(Alert).order_by(Alert.created_at.desc()).limit(limit)
    if severity:
        query = query.where(Alert.severity == severity)
    if status:
        query = query.where(Alert.status == status)

    result = await db.execute(query)
    return result.scalars().all()

@router.get("/stats")
async def get_stats(
    db: AsyncSession = Depends(get_db),
    payload: dict = Depends(require_analyst)
):
    """
    Get aggregate KPIs for SOC Command Center Topbar & Stat Cards.
    """
    return await SiemService.get_dashboard_stats(db)

@router.get("/mitre/matrix")
async def get_mitre_matrix(
    payload: dict = Depends(require_analyst)
):
    """
    Get the integrated MITRE ATT&CK TTP heatmap matrix.
    """
    return MitreMapper.get_full_matrix()

@router.post("/alerts/{alert_id}/escalate", response_model=IncidentResponse)
async def escalate_alert(
    alert_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    redis: aioredis.Redis = Depends(get_redis),
    payload: dict = Depends(require_soc_lead)
):
    """
    Convert an alert into an active security incident with automated AI Copilot root cause analysis.
    """
    return await SiemService.escalate_alert_to_incident(db, redis, str(alert_id), auto=False)

@router.post("/ai/query")
async def query_ai_copilot(
    prompt: dict,
    payload: dict = Depends(require_analyst)
):
    """
    Natural language interactive AI query engine for SOC analysts.
    """
    query_text = prompt.get("query", "")
    ai_mgr = get_ai_manager()
    answer = ai_mgr.copilot.query_copilot(query_text)
    return {"query": query_text, "response": answer, "copilot_model": "Transformer/NLP Engine v2"}
