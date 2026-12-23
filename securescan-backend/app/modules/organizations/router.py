import uuid

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.database import get_db
from app.core.exceptions import ConflictError
from app.core.security import hash_password
from app.modules.authentication.dependencies import get_current_user, require_org_role
from app.modules.authentication.service import AuthService, _slugify
from app.modules.organizations.models import Organization, OrganizationMember
from app.modules.reports.models import AuditLog
from app.modules.users.models import User

router = APIRouter(prefix="/organizations", tags=["organizations"])


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=255)


class OrganizationResponse(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    plan_tier: str

    model_config = {"from_attributes": True}


class MemberResponse(BaseModel):
    user_id: uuid.UUID
    email: str
    full_name: str
    role: str


@router.get("", response_model=list[OrganizationResponse])
async def list_organizations(current_user: User = Depends(get_current_user)):
    return [OrganizationResponse.model_validate(m.organization) for m in current_user.memberships]


@router.post("", response_model=OrganizationResponse, status_code=status.HTTP_201_CREATED)
async def create_organization(
    payload: OrganizationCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    roles = await AuthService(db)._ensure_default_roles()
    org = Organization(name=payload.name, slug=_slugify(payload.name), plan_tier="mvp")
    db.add(org)
    await db.flush()
    db.add(
        OrganizationMember(
            organization_id=org.id,
            user_id=current_user.id,
            role_id=roles["owner"].id,
        )
    )
    await db.commit()
    await db.refresh(org)
    return OrganizationResponse.model_validate(org)


class MemberInviteRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=255)
    password: str = Field(min_length=10, max_length=128)
    role: str = Field(default="security_admin")  # owner, security_admin, developer, viewer


@router.post("/{org_id}/members", response_model=MemberResponse, status_code=status.HTTP_201_CREATED)
async def add_organization_member(
    org_id: uuid.UUID,
    payload: MemberInviteRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    roles = await AuthService(db)._ensure_default_roles()
    role_obj = roles.get(payload.role) or roles["viewer"]

    user = (
        await db.execute(select(User).where(User.email == payload.email.lower()))
    ).scalar_one_or_none()
    if not user:
        user = User(
            email=payload.email.lower(),
            full_name=payload.full_name.strip(),
            password_hash=hash_password(payload.password),
            is_active=True,
            is_verified=True,
        )
        db.add(user)
        await db.flush()

    existing_mem = (
        await db.execute(
            select(OrganizationMember).where(
                OrganizationMember.organization_id == org_id,
                OrganizationMember.user_id == user.id,
            )
        )
    ).scalar_one_or_none()
    if existing_mem:
        raise ConflictError("User is already a member of this organization")

    db.add(OrganizationMember(organization_id=org_id, user_id=user.id, role_id=role_obj.id))
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="member.add",
            resource_type="user",
            resource_id=str(user.id),
            details_redacted=f"Added {user.email} with role '{role_obj.name}'",
        )
    )
    await db.commit()
    return MemberResponse(
        user_id=user.id, email=user.email, full_name=user.full_name, role=role_obj.name
    )


@router.get("/{org_id}/members", response_model=list[MemberResponse])
async def list_members(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    stmt = (
        select(OrganizationMember)
        .where(OrganizationMember.organization_id == org_id)
        .options(
            selectinload(OrganizationMember.user),
            selectinload(OrganizationMember.role),
        )
    )
    result = await db.execute(stmt)
    members = result.scalars().all()
    return [
        MemberResponse(
            user_id=m.user.id,
            email=m.user.email,
            full_name=m.user.full_name,
            role=m.role.name,
        )
        for m in members
    ]
