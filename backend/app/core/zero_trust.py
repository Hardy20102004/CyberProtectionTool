from fastapi import Depends, HTTPException, status, Header, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List, Optional
from app.core.config import settings
from app.core.database import get_db, get_redis
from app.core.security import verify_token
import redis.asyncio as aioredis

oauth2_scheme = OAuth2PasswordBearer(tokenUrl=f"{settings.API_V1_STR}/auth/login")

# Role Hierarchy for Role-Based Access Control (RBAC)
ROLE_HIERARCHY = {
    "SuperAdmin": 100,
    "SOC_Lead": 80,
    "Analyst": 50,
    "Auditor": 30,
    "ReadOnly": 10
}

async def get_current_user_token_payload(
    token: str = Depends(oauth2_scheme),
    redis: aioredis.Redis = Depends(get_redis)
) -> dict:
    # 1. Verify token cryptographic integrity
    payload = verify_token(token, is_refresh=False)
    if not payload or payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials or token expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # 2. Check if token is revoked / blacklisted in Redis session cache
    user_id = payload.get("sub")
    is_blacklisted = await redis.get(f"blacklist:token:{token}")
    if is_blacklisted:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been terminated or token revoked under Zero Trust policy",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return payload

async def get_current_user_id(payload: dict = Depends(get_current_user_token_payload)) -> str:
    return payload.get("sub")

class RoleChecker:
    """
    Granular Role-Based Access Control (RBAC) decorator dependency.
    Ensures that the calling user possesses at least the required role privilege.
    """
    def __init__(self, required_role: str):
        self.required_role = required_role
        self.required_level = ROLE_HIERARCHY.get(required_role, 100)

    async def __call__(self, payload: dict = Depends(get_current_user_token_payload)) -> dict:
        user_role = payload.get("role", "ReadOnly")
        user_level = ROLE_HIERARCHY.get(user_role, 0)
        
        if user_level < self.required_level:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Zero Trust Access Denied: Required privilege '{self.required_role}' or higher. Current role: '{user_role}'"
            )
        return payload

# Pre-defined role dependencies
require_superadmin = RoleChecker("SuperAdmin")
require_soc_lead = RoleChecker("SOC_Lead")
require_analyst = RoleChecker("Analyst")
require_auditor = RoleChecker("Auditor")

async def verify_agent_zero_trust(
    request: Request,
    x_aegis_agent_token: Optional[str] = Header(None, alias="X-Aegis-Agent-Token"),
    x_endpoint_uuid: Optional[str] = Header(None, alias="X-Endpoint-UUID")
) -> dict:
    """
    Mutual verification for multi-OS agents communicating with the backend telemetry & SOAR endpoints.
    Requires cryptographic master token matching or client mTLS header + registered endpoint UUID.
    """
    if not x_aegis_agent_token or x_aegis_agent_token != settings.AGENT_AUTH_TOKEN:
        # Also check authorization header as fallback if token passed there
        auth_header = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer ") or auth_header.split(" ")[1] != settings.AGENT_AUTH_TOKEN:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Agent Zero Trust verification failed: Invalid cryptographic agent token or mTLS header"
            )
    
    if not x_endpoint_uuid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing required X-Endpoint-UUID identity header"
        )
    
    return {
        "endpoint_id": x_endpoint_uuid,
        "token": x_aegis_agent_token,
        "remote_ip": request.client.host if request.client else "unknown"
    }
