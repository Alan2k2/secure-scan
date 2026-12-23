from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import get_db
from app.modules.authentication.dependencies import get_current_user
from app.modules.authentication.schemas import (
    AuthResponse,
    EmailOtpRequest,
    EmailOtpResponse,
    LoginRequest,
    MfaEnableRequest,
    MfaSetupResponse,
    OrganizationBrief,
    RegisterRequest,
    UserResponse,
)
from app.modules.authentication.service import AuthService
from app.modules.users.models import User

router = APIRouter(prefix="/auth", tags=["authentication"])


def _set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key="securescan_access",
        value=access_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=settings.access_token_expire_minutes * 60,
    )
    response.set_cookie(
        key="securescan_refresh",
        value=refresh_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=settings.refresh_token_expire_days * 86400,
    )


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
async def register(
    payload: RegisterRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    service = AuthService(db)
    user, orgs, access, refresh = await service.register(payload)
    _set_auth_cookies(response, access, refresh)
    return AuthResponse(
        access_token=access,
        user=UserResponse.model_validate(user),
        organizations=[
            OrganizationBrief(id=o.id, name=o.name, slug=o.slug, role=role)
            for o, role in orgs
        ],
    )


@router.post("/mfa/email/send", response_model=EmailOtpResponse)
async def send_email_mfa_code(
    payload: EmailOtpRequest,
    db: AsyncSession = Depends(get_db),
):
    service = AuthService(db)
    delivered_smtp, message, dev_code = await service.send_email_otp(payload)
    return EmailOtpResponse(
        sent=True,
        delivery_mode="smtp" if delivered_smtp else "dev_preview",
        message=message,
        dev_code=dev_code,
    )


@router.post("/login", response_model=AuthResponse)
async def login(
    payload: LoginRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    service = AuthService(db)
    user, orgs, access, refresh = await service.login(payload)
    _set_auth_cookies(response, access, refresh)
    return AuthResponse(
        access_token=access,
        user=UserResponse.model_validate(user),
        organizations=[
            OrganizationBrief(id=o.id, name=o.name, slug=o.slug, role=role)
            for o, role in orgs
        ],
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(response: Response):
    response.delete_cookie("securescan_access")
    response.delete_cookie("securescan_refresh")


@router.get("/me", response_model=AuthResponse)
async def me(current_user: User = Depends(get_current_user)):
    orgs = [
        OrganizationBrief(
            id=m.organization.id,
            name=m.organization.name,
            slug=m.organization.slug,
            role=m.role.name,
        )
        for m in current_user.memberships
    ]
    return AuthResponse(
        access_token="",
        user=UserResponse.model_validate(current_user),
        organizations=orgs,
    )


@router.post("/mfa/setup", response_model=MfaSetupResponse)
async def mfa_setup(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    service = AuthService(db)
    secret, uri = await service.setup_mfa(current_user)
    return MfaSetupResponse(secret=secret, provisioning_uri=uri)


@router.post("/mfa/enable", response_model=UserResponse)
async def mfa_enable(
    payload: MfaEnableRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    service = AuthService(db)
    user = await service.enable_mfa(current_user, payload.code)
    return UserResponse.model_validate(user)
