import uuid
from pydantic import BaseModel, EmailStr, Field


class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=255)
    password: str = Field(min_length=10, max_length=128)
    organization_name: str = Field(min_length=2, max_length=255)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    mfa_code: str | None = None


class EmailOtpRequest(BaseModel):
    email: EmailStr
    password: str


class EmailOtpResponse(BaseModel):
    sent: bool
    delivery_mode: str  # "smtp" or "dev_preview"
    message: str
    dev_code: str | None = None


class UserResponse(BaseModel):
    id: uuid.UUID
    email: EmailStr
    full_name: str
    is_active: bool
    is_verified: bool
    mfa_enabled: bool

    model_config = {"from_attributes": True}


class OrganizationBrief(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    role: str


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse
    organizations: list[OrganizationBrief]


class MfaSetupResponse(BaseModel):
    secret: str
    provisioning_uri: str


class MfaEnableRequest(BaseModel):
    code: str = Field(min_length=6, max_length=8)
