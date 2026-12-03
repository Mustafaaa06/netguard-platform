from pydantic import BaseModel, EmailStr, ConfigDict
from typing import Optional, List
from datetime import datetime


class UserCreate(BaseModel):
    full_name: str
    email: EmailStr
    password: str


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class UserOut(BaseModel):
    id: int
    full_name: str
    email: str
    role: str
    is_active: bool

    model_config = ConfigDict(from_attributes=True)


class RoleUpdate(BaseModel):
    role: str  # super_admin, analyst, user


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class TargetCreate(BaseModel):
    domain_or_ip: str
    label: Optional[str] = None
    is_monitored: bool = False
    scan_interval_minutes: int = 60


class ScanRequest(BaseModel):
    target: str
    workspace_id: Optional[int] = 1