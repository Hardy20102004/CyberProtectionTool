from pydantic import BaseModel, EmailStr, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
import uuid

class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    role: str
    mfa_required: bool = False

class TokenPayload(BaseModel):
    sub: Optional[str] = None
    role: Optional[str] = None
    type: Optional[str] = None
    exp: Optional[int] = None

class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=12, description="Must be at least 12 characters per OWASP password guidelines")
    full_name: str
    role_name: str = "Analyst"

class UserLogin(BaseModel):
    email: EmailStr
    password: str
    mfa_code: Optional[str] = None

class UserResponse(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    role_name: Optional[str] = None
    is_active: bool
    mfa_enabled: bool
    created_at: datetime

    class Config:
        from_attributes = True

class MfaSetupResponse(BaseModel):
    secret: str
    qr_code_uri: str
