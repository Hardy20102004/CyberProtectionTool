from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.ext.asyncio import AsyncSession
import redis.asyncio as aioredis
from datetime import datetime, timezone
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.core.database import get_db, get_redis
from app.core.zero_trust import get_current_user_token_payload, require_superadmin
from app.schemas.auth import UserCreate, UserLogin, Token, UserResponse, MfaSetupResponse
from app.services.auth_service import AuthService
from slowapi import Limiter
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address)

router = APIRouter(prefix="/auth", tags=["Authentication & Identity (Zero Trust)"])
limiter = Limiter(key_func=get_remote_address)

@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("3/hour")   # Anti-spam: max 3 registrations per IP per hour
async def register_user(
    request: Request,
    user_in: UserCreate,
    db: AsyncSession = Depends(get_db),
):
    return await AuthService.register_user(db, user_in)

@router.post("/login", response_model=Token)
@limiter.limit("5/minute")
async def login(
    request: Request,
    login_data: UserLogin,
    db: AsyncSession = Depends(get_db),
    redis: aioredis.Redis = Depends(get_redis)
):
    return await AuthService.authenticate(db, redis, login_data)

@router.post("/refresh", response_model=Token)
async def refresh_access_token(
    refresh_token: str,
    db: AsyncSession = Depends(get_db),
    redis: aioredis.Redis = Depends(get_redis)
):
    return await AuthService.refresh_tokens(db, redis, refresh_token)

@router.post("/mfa/setup", response_model=MfaSetupResponse)
async def setup_mfa_totp(
    payload: dict = Depends(get_current_user_token_payload),
    db: AsyncSession = Depends(get_db)
):
    user_id = payload.get("sub")
    return await AuthService.setup_mfa(db, user_id)

@router.post("/logout", status_code=status.HTTP_200_OK)
async def logout(
    request: Request,
    payload: dict = Depends(get_current_user_token_payload),
    redis: aioredis.Redis = Depends(get_redis)
):
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        token = auth_header.split(" ")[1]
        from datetime import datetime, timezone
        exp_unix = payload.get("exp", 0)
        ttl = max(1, int(exp_unix - datetime.now(timezone.utc).timestamp()))
        await redis.setex(f"blacklist:token:{token}", ttl, "revoked")
    return {"message": "Zero Trust session terminated successfully."}
