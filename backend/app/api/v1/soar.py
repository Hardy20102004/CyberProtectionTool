from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List
import redis.asyncio as aioredis
import uuid

from app.core.database import get_db, get_redis
from app.core.zero_trust import require_soc_lead, require_analyst, get_current_user_id
from app.models.incident import SoarExecution
from app.schemas.incident import SoarTriggerRequest, SoarExecutionResponse
from app.services.soar_service import SoarService

router = APIRouter(prefix="/soar", tags=["Security Orchestration, Automation, & Response (SOAR)"])

@router.post("/playbooks/execute", response_model=SoarExecutionResponse)
async def trigger_soar_playbook(
    trigger: SoarTriggerRequest,
    db: AsyncSession = Depends(get_db),
    redis: aioredis.Redis = Depends(get_redis),
    user_id: str = Depends(get_current_user_id),
    payload: dict = Depends(require_soc_lead)
):
    """
    Execute an automated or manual SOAR containment playbook against a targeted endpoint or firewall.
    Requires SOC Lead or SuperAdmin privileges under Zero Trust policy.
    """
    return await SoarService.execute_playbook(db, redis, trigger, user_id=user_id)

@router.get("/executions/{execution_id}", response_model=SoarExecutionResponse)
async def get_soar_execution_logs(
    execution_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    payload: dict = Depends(require_analyst)
):
    """
    Retrieve real-time audit logs and status of an executed SOAR containment action.
    """
    result = await db.execute(select(SoarExecution).where(SoarExecution.id == execution_id))
    execution = result.scalar_one_or_none()
    if not execution:
        raise HTTPException(status_code=404, detail="SOAR Execution record not found.")
    return execution
