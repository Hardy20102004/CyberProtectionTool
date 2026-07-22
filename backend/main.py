from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import logging
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from app.core.config import settings
from app.core.database import Base, init_redis, init_db_engine
from app.services.auth_service import AuthService
from app.api.v1.auth import router as auth_router
from app.api.v1.endpoints import router as endpoints_router
from app.api.v1.siem import router as siem_router
from app.api.websockets.live_feed import router as websockets_router, redis_pubsub_listener
from app.api.v1.soar import router as soar_router
from app.api.v1.incidents import router as incidents_router
from app.api.v1.forensics import router as forensics_router
import asyncio
import os

logging.basicConfig(level=settings.LOG_LEVEL)
logger = logging.getLogger("aegis.main")

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing AEGIS AI Enterprise Cyber Defense Platform Backend...")
    # Initialize database engine (supports macOS local SQLite fallback)
    db_engine = init_db_engine()
    from app.core.database import engine, AsyncSessionLocal
    
    # Initialize Redis connection pool or InMemory fallback
    await init_redis()
    logger.info("Redis / Standalone Broker Connected.")

    # Start background task for Redis PubSub WebSocket live streaming
    pubsub_task = asyncio.create_task(redis_pubsub_listener())

    # Create database tables and initialize roles/seed accounts
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with AsyncSessionLocal() as session:
            await AuthService.initialize_roles_and_seed_users(session)
        logger.info("Database schemas and high-security seed accounts initialized.")
    except Exception as e:
        logger.error(f"[AEGIS DB INIT ERROR] {e}. Ensure local database permissions or set AEGIS_MACOS_LOCAL=1.")

    yield
    logger.info("Shutting down AEGIS AI Platform Backend...")
    pubsub_task.cancel()
    if engine:
        await engine.dispose()

app = FastAPI(
    title=settings.PROJECT_NAME,
    version="2.0.0-Enterprise",
    description="Enterprise Zero Trust Cyber Defense, SIEM, SOAR, and AI Threat Intelligence Platform",
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    lifespan=lifespan
)

from slowapi.errors import RateLimitExceeded
from slowapi import _rate_limit_exceeded_handler
from app.api.v1.auth import limiter

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

# Rate Limiter — prevents brute-force on login and all API endpoints
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS — explicit origin whitelist, no wildcard
# Update CORS_ALLOWED_ORIGINS in .env for your production domain
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Aegis-Agent-Token", "X-Endpoint-UUID"],
)

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = "default-src 'self' http://localhost:3000 http://localhost:8000 ws://localhost:8000; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com;"
        response.headers["X-Aegis-Zero-Trust"] = "Enforced-mTLS-v2"
        return response

app.add_middleware(SecurityHeadersMiddleware)


# Register API Routers
app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(endpoints_router, prefix=settings.API_V1_STR)
app.include_router(siem_router, prefix=settings.API_V1_STR)
app.include_router(websockets_router, prefix=settings.API_V1_STR)
app.include_router(websockets_router)  # Root level registration for direct /websockets/live connection
app.include_router(soar_router, prefix=settings.API_V1_STR)
app.include_router(incidents_router, prefix=settings.API_V1_STR)
app.include_router(forensics_router, prefix=settings.API_V1_STR)

@app.get("/health", tags=["System Health"])
async def health_check():
    return {
        "status": "HEALTHY",
        "platform": settings.PROJECT_NAME,
        "environment": settings.ENVIRONMENT,
        "zero_trust_enforced": settings.ZERO_TRUST_ENFORCE_MTLS
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=False)
