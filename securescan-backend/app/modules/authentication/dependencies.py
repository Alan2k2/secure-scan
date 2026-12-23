import uuid

from fastapi import Cookie, Depends, Header
import jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.database import get_db
from app.core.exceptions import ForbiddenError, UnauthorizedError
from app.core.security import decode_token
from app.modules.organizations.models import OrganizationMember
from app.modules.users.models import User


async def get_current_user(
    db: AsyncSession = Depends(get_db),
    authorization: str | None = Header(default=None),
    access_token_cookie: str | None = Cookie(default=None, alias="securescan_access"),
) -> User:
    token: str | None = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    elif access_token_cookie:
        token = access_token_cookie

    if not token:
        raise UnauthorizedError("Missing authentication credentials")

    try:
        payload = decode_token(token)
        if payload.get("type") != "access":
            raise UnauthorizedError("Invalid token type")
        user_id = uuid.UUID(payload["sub"])
    except (jwt.PyJWTError, KeyError, ValueError) as exc:
        raise UnauthorizedError("Invalid or expired authentication token") from exc

    stmt = (
        select(User)
        .where(User.id == user_id)
        .options(
            selectinload(User.memberships).selectinload(OrganizationMember.organization),
            selectinload(User.memberships).selectinload(OrganizationMember.role),
        )
    )
    result = await db.execute(stmt)
    user = result.scalar_one_or_none()
    if not user or not user.is_active:
        raise UnauthorizedError("User not found or inactive")
    return user


def require_org_role(*allowed_roles: str):
    """Tenant-isolation & RBAC dependency enforcing organization membership and role."""

    async def _checker(
        org_id: uuid.UUID,
        current_user: User = Depends(get_current_user),
    ) -> OrganizationMember:
        for membership in current_user.memberships:
            if membership.organization_id == org_id:
                if not allowed_roles or membership.role.name in allowed_roles:
                    return membership
                raise ForbiddenError(
                    f"Role '{membership.role.name}' does not have permission for this action"
                )
        raise ForbiddenError("You do not have access to this organization")

    return _checker
