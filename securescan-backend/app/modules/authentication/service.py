from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import re
import secrets
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import get_settings
from app.core.exceptions import ConflictError, UnauthorizedError
from app.core.mailer import send_mfa_email
from app.core.security import (
    create_access_token,
    create_refresh_token,
    generate_mfa_secret,
    get_mfa_provisioning_uri,
    hash_password,
    verify_mfa_code,
    verify_password,
)
from app.modules.authentication.schemas import EmailOtpRequest, LoginRequest, RegisterRequest
from app.modules.organizations.models import Organization, OrganizationMember, Role
from app.modules.reports.models import AuditLog
from app.modules.users.models import User


DEFAULT_ROLES = [
    ("owner", "Full organization administration, billing, RBAC, and scan authorization"),
    ("security_admin", "Manage assets, connections, scan scopes, and triage findings"),
    ("developer", "View assigned findings, update remediation status, trigger targeted rescans"),
    ("viewer", "Read-only access to dashboards and reports"),
]


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base}-{uuid.uuid4().hex[:6]}"


def _hash_otp(user_id: uuid.UUID, code: str) -> str:
    settings = get_settings()
    msg = f"{user_id}:{code.strip()}".encode()
    return hmac.new(settings.secret_key.encode(), msg, hashlib.sha256).hexdigest()


class AuthService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def _ensure_default_roles(self) -> dict[str, Role]:
        result = await self.db.execute(select(Role))
        existing = {r.name: r for r in result.scalars().all()}
        for name, desc in DEFAULT_ROLES:
            if name not in existing:
                role = Role(name=name, description=desc)
                self.db.add(role)
                existing[name] = role
        await self.db.flush()
        return existing

    async def register(self, payload: RegisterRequest) -> tuple[User, list[tuple[Organization, str]], str, str]:
        existing = await self.db.execute(select(User).where(User.email == payload.email.lower()))
        if existing.scalar_one_or_none():
            raise ConflictError("An account with this email already exists")

        roles = await self._ensure_default_roles()

        user = User(
            email=payload.email.lower(),
            full_name=payload.full_name,
            password_hash=hash_password(payload.password),
            is_active=True,
            is_verified=False,
        )
        self.db.add(user)

        org = Organization(
            name=payload.organization_name,
            slug=_slugify(payload.organization_name),
            plan_tier="mvp",
        )
        self.db.add(org)
        await self.db.flush()

        membership = OrganizationMember(
            organization_id=org.id,
            user_id=user.id,
            role_id=roles["owner"].id,
        )
        self.db.add(membership)

        self.db.add(
            AuditLog(
                organization_id=org.id,
                actor_user_id=user.id,
                action="auth.register",
                resource_type="user",
                resource_id=str(user.id),
                details_redacted="User registered and default workspace created",
            )
        )
        await self.db.commit()

        access = create_access_token(subject=str(user.id), org_id=str(org.id))
        refresh = create_refresh_token(subject=str(user.id))
        return user, [(org, "owner")], access, refresh

    async def send_email_otp(self, payload: EmailOtpRequest) -> tuple[bool, str, str | None]:
        result = await self.db.execute(select(User).where(User.email == payload.email.lower()))
        user = result.scalar_one_or_none()
        if not user or not verify_password(payload.password, user.password_hash):
            raise UnauthorizedError("Invalid email or password")
        if not user.is_active:
            raise UnauthorizedError("Account is disabled")

        code = f"{secrets.randbelow(1_000_000):06d}"
        user.email_otp_hash = _hash_otp(user.id, code)
        user.email_otp_expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)
        await self.db.commit()

        delivered_smtp, message = await send_mfa_email(user.email, code, expires_minutes=5)
        settings = get_settings()
        dev_code = code if (not delivered_smtp and settings.app_env == "development") else None
        return delivered_smtp, message, dev_code

    def _verify_email_otp(self, user: User, code: str) -> bool:
        if not user.email_otp_hash or not user.email_otp_expires_at:
            return False
        exp = user.email_otp_expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) > exp:
            return False
        expected = _hash_otp(user.id, code)
        return hmac.compare_digest(user.email_otp_hash, expected)

    async def login(self, payload: LoginRequest) -> tuple[User, list[tuple[Organization, str]], str, str]:
        stmt = (
            select(User)
            .where(User.email == payload.email.lower())
            .options(
                selectinload(User.memberships).selectinload(OrganizationMember.organization),
                selectinload(User.memberships).selectinload(OrganizationMember.role),
            )
        )
        result = await self.db.execute(stmt)
        user = result.scalar_one_or_none()
        if not user or not verify_password(payload.password, user.password_hash):
            raise UnauthorizedError("Invalid email or password")

        if not user.is_active:
            raise UnauthorizedError("Account is disabled")

        if user.mfa_enabled:
            code = (payload.mfa_code or "").strip()
            if not code:
                raise UnauthorizedError("MFA code is required. Click 'Send MFA Code to Email' to receive your 6-digit code.")

            totp_ok = bool(user.mfa_secret and verify_mfa_code(user.mfa_secret, code))
            email_otp_ok = self._verify_email_otp(user, code)
            if not (totp_ok or email_otp_ok):
                raise UnauthorizedError("Invalid or expired MFA verification code")

            if email_otp_ok:
                # Single-use OTP: clear immediately after verification
                user.email_otp_hash = None
                user.email_otp_expires_at = None

        orgs = [(m.organization, m.role.name) for m in user.memberships]
        default_org_id = str(orgs[0][0].id) if orgs else None

        self.db.add(
            AuditLog(
                organization_id=orgs[0][0].id if orgs else None,
                actor_user_id=user.id,
                action="auth.login",
                resource_type="user",
                resource_id=str(user.id),
                details_redacted="User authenticated with MFA" if user.mfa_enabled else "User authenticated",
            )
        )
        await self.db.commit()

        access = create_access_token(subject=str(user.id), org_id=default_org_id)
        refresh = create_refresh_token(subject=str(user.id))
        return user, orgs, access, refresh

    async def setup_mfa(self, user: User) -> tuple[str, str]:
        secret = generate_mfa_secret()
        user.mfa_secret = secret
        await self.db.commit()
        uri = get_mfa_provisioning_uri(secret=secret, email=user.email)
        return secret, uri

    async def enable_mfa(self, user: User, code: str) -> User:
        if not user.mfa_secret or not verify_mfa_code(user.mfa_secret, code):
            raise UnauthorizedError("Invalid MFA code")
        user.mfa_enabled = True
        await self.db.commit()
        return user
