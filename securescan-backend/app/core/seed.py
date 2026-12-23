from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.modules.authentication.service import DEFAULT_ROLES
from app.modules.organizations.models import Organization, OrganizationMember, Role
from app.modules.users.models import User


async def seed_demo_workspace(db: AsyncSession) -> None:
    """
    Initializes default RBAC roles and the primary admin account when the database is empty.
    No demo websites, servers, findings, components, or events are seeded.
    """
    user_count = (await db.execute(select(func.count(User.id)))).scalar_one()
    if user_count > 0:
        return

    roles: dict[str, Role] = {}
    for name, desc in DEFAULT_ROLES:
        role = Role(name=name, description=desc)
        db.add(role)
        roles[name] = role
    await db.flush()

    admin = User(
        email="alan.nubicus@gmail.com",
        full_name="Alan Shaju (Nubicus Admin)",
        password_hash=hash_password("Alanshaju26@#"),
        is_active=True,
        is_verified=True,
        mfa_enabled=True,
    )
    db.add(admin)

    org = Organization(
        name="Nubicus Security Workspace",
        slug="nubicus-security",
        plan_tier="mvp",
    )
    db.add(org)
    await db.flush()

    db.add(
        OrganizationMember(
            organization_id=org.id,
            user_id=admin.id,
            role_id=roles["owner"].id,
        )
    )
    await db.commit()
