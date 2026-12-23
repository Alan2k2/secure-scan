import uuid

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.exceptions import NotFoundError
from app.modules.authentication.dependencies import require_org_role
from app.modules.organizations.models import OrganizationMember
from app.modules.reports.models import AuditLog
from app.modules.vulnerabilities.models import Finding, SoftwareComponent

router = APIRouter(prefix="/organizations/{org_id}", tags=["vulnerabilities"])

ALLOWED_FINDING_STATUSES = {
    "open",
    "acknowledged",
    "in_progress",
    "fixed",
    "verified",
    "false_positive",
    "accepted_risk",
    "reopened",
}

# Built-in MVP advisory sample catalog (Algorithm 2: distinguish outdated vs verified vulnerable)
KNOWN_ADVISORIES: dict[str, tuple[str, str]] = {
    "wordpress": ("6.7.1", "CVE-2024-WP-CORE"),
    "woocommerce": ("9.4.2", "CVE-2024-WC-SQLI"),
    "elementor": ("3.25.0", "CVE-2024-EL-XSS"),
    "laravel/framework": ("11.31.0", "GHSA-LARAVEL-AUTH"),
    "symfony/http-foundation": ("7.1.6", "CVE-2024-SYMF-HDR"),
}


class FindingResponse(BaseModel):
    id: uuid.UUID
    website_id: uuid.UUID | None
    title: str
    category: str
    cwe_id: str | None
    detection_method: str
    location: str | None
    cvss_score: float | None
    cvss_vector: str | None
    priority_score: float
    severity: str
    confidence: float
    status: str
    sanitized_evidence: str | None
    remediation: str | None
    limitations: str | None

    model_config = {"from_attributes": True}


class FindingStatusUpdate(BaseModel):
    status: str = Field(min_length=2, max_length=32)


class ComponentCreate(BaseModel):
    component_type: str = Field(default="plugin", max_length=64)
    name: str = Field(min_length=2, max_length=255)
    installed_version: str = Field(min_length=1, max_length=64)
    website_id: uuid.UUID | None = None


class ComponentResponse(BaseModel):
    id: uuid.UUID
    website_id: uuid.UUID | None
    component_type: str
    name: str
    installed_version: str
    patched_version: str | None
    is_vulnerable: bool
    advisory_ref: str | None

    model_config = {"from_attributes": True}


@router.get("/findings", response_model=list[FindingResponse])
async def list_findings(
    org_id: uuid.UUID,
    severity: str | None = Query(default=None),
    finding_status: str | None = Query(default=None, alias="status"),
    detection_method: str | None = Query(default=None),
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Finding).where(Finding.organization_id == org_id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if finding_status:
        stmt = stmt.where(Finding.status == finding_status)
    if detection_method:
        stmt = stmt.where(Finding.detection_method == detection_method)
    stmt = stmt.order_by(Finding.priority_score.desc(), Finding.created_at.desc())
    result = await db.execute(stmt)
    return [FindingResponse.model_validate(f) for f in result.scalars().all()]


@router.patch("/findings/{finding_id}", response_model=FindingResponse)
async def update_finding_status(
    org_id: uuid.UUID,
    finding_id: uuid.UUID,
    payload: FindingStatusUpdate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer")),
    db: AsyncSession = Depends(get_db),
):
    if payload.status not in ALLOWED_FINDING_STATUSES:
        raise NotFoundError(f"Unsupported finding status: {payload.status}")

    finding = (
        await db.execute(
            select(Finding).where(Finding.id == finding_id, Finding.organization_id == org_id)
        )
    ).scalar_one_or_none()
    if not finding:
        raise NotFoundError("Finding not found")

    old_status = finding.status
    finding.status = payload.status
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="finding.status_change",
            resource_type="finding",
            resource_id=str(finding.id),
            details_redacted=f"Finding '{finding.title}' changed from {old_status} to {payload.status}",
        )
    )
    await db.commit()
    await db.refresh(finding)
    return FindingResponse.model_validate(finding)


@router.get("/components", response_model=list[ComponentResponse])
async def list_components(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(SoftwareComponent)
        .where(SoftwareComponent.organization_id == org_id)
        .order_by(SoftwareComponent.is_vulnerable.desc(), SoftwareComponent.name.asc())
    )
    return [ComponentResponse.model_validate(c) for c in result.scalars().all()]


@router.post("/components", response_model=ComponentResponse, status_code=status.HTTP_201_CREATED)
async def add_component(
    org_id: uuid.UUID,
    payload: ComponentCreate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer")),
    db: AsyncSession = Depends(get_db),
):
    key = payload.name.lower().strip()
    patched, advisory = KNOWN_ADVISORIES.get(key, (None, None))
    is_vuln = bool(patched and payload.installed_version.strip() < patched)

    comp = SoftwareComponent(
        organization_id=org_id,
        website_id=payload.website_id,
        component_type=payload.component_type,
        name=payload.name.strip(),
        installed_version=payload.installed_version.strip(),
        patched_version=patched,
        is_vulnerable=is_vuln,
        advisory_ref=advisory if is_vuln else None,
    )
    db.add(comp)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="component.inventory_add",
            resource_type="software_component",
            resource_id=str(comp.id),
            details_redacted=f"Inventoried {comp.name} {comp.installed_version} (vulnerable={is_vuln})",
        )
    )
    await db.commit()
    await db.refresh(comp)
    return ComponentResponse.model_validate(comp)
