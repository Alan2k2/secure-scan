from datetime import datetime
import uuid

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.modules.authentication.dependencies import require_org_role
from app.modules.organizations.models import OrganizationMember
from app.modules.reports.models import AuditLog, SecurityEvent
from app.modules.scans.models import ScanRun
from app.modules.servers.models import Server
from app.modules.vulnerabilities.models import Finding, SoftwareComponent
from app.modules.websites.models import Website

router = APIRouter(prefix="/organizations/{org_id}", tags=["dashboard-and-reports"])


class SeverityCounts(BaseModel):
    critical: int
    high: int
    medium: int
    low: int


class DashboardOverviewResponse(BaseModel):
    websites_count: int
    verified_websites_count: int
    servers_count: int
    priority_score: int
    findings_by_severity: SeverityCounts


class SecurityEventCreate(BaseModel):
    event_type: str = Field(default="anomaly", max_length=100)
    severity: str = Field(default="high", max_length=32)
    summary: str = Field(min_length=4, max_length=512)
    redacted_payload: str | None = None


class SecurityEventResponse(BaseModel):
    id: uuid.UUID
    event_type: str
    severity: str
    summary: str
    redacted_payload: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class AuditLogResponse(BaseModel):
    id: uuid.UUID
    action: str
    resource_type: str
    resource_id: str | None
    details_redacted: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class ExecutiveReportResponse(BaseModel):
    generated_at: datetime
    overview: DashboardOverviewResponse
    total_scans: int
    vulnerable_components: int
    open_findings: int
    remediated_findings: int
    recent_events_count: int


@router.get("/dashboard/overview", response_model=DashboardOverviewResponse)
async def get_dashboard_overview(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    websites_count = (
        await db.execute(select(func.count(Website.id)).where(Website.organization_id == org_id))
    ).scalar_one()
    verified_count = (
        await db.execute(
            select(func.count(Website.id)).where(
                Website.organization_id == org_id,
                Website.verification_status == "verified",
            )
        )
    ).scalar_one()
    servers_count = (
        await db.execute(select(func.count(Server.id)).where(Server.organization_id == org_id))
    ).scalar_one()

    sev_rows = (
        await db.execute(
            select(Finding.severity, func.count(Finding.id))
            .where(
                Finding.organization_id == org_id,
                Finding.status.in_(["open", "acknowledged", "in_progress", "reopened"]),
            )
            .group_by(Finding.severity)
        )
    ).all()
    counts = {row[0]: row[1] for row in sev_rows}

    critical = counts.get("critical", 0)
    high = counts.get("high", 0)
    medium = counts.get("medium", 0)
    low = counts.get("low", 0)

    penalty = min(100, critical * 15 + high * 7 + medium * 3 + low * 1)
    priority_score = max(0, 100 - penalty)

    return DashboardOverviewResponse(
        websites_count=websites_count,
        verified_websites_count=verified_count,
        servers_count=servers_count,
        priority_score=priority_score,
        findings_by_severity=SeverityCounts(
            critical=critical,
            high=high,
            medium=medium,
            low=low,
        ),
    )


@router.get("/events", response_model=list[SecurityEventResponse])
async def list_security_events(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(SecurityEvent)
        .where(SecurityEvent.organization_id == org_id)
        .order_by(SecurityEvent.created_at.desc())
        .limit(50)
    )
    return [SecurityEventResponse.model_validate(e) for e in result.scalars().all()]


@router.post("/events", response_model=SecurityEventResponse, status_code=status.HTTP_201_CREATED)
async def create_security_event(
    org_id: uuid.UUID,
    payload: SecurityEventCreate,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    ev = SecurityEvent(
        organization_id=org_id,
        event_type=payload.event_type,
        severity=payload.severity,
        summary=payload.summary,
        redacted_payload=payload.redacted_payload,
    )
    db.add(ev)
    await db.commit()
    await db.refresh(ev)
    return SecurityEventResponse.model_validate(ev)


@router.get("/audit-logs", response_model=list[AuditLogResponse])
async def list_audit_logs(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(AuditLog)
        .where(AuditLog.organization_id == org_id)
        .order_by(AuditLog.created_at.desc())
        .limit(50)
    )
    return [AuditLogResponse.model_validate(a) for a in result.scalars().all()]


@router.get("/reports/summary", response_model=ExecutiveReportResponse)
async def get_executive_report(
    org_id: uuid.UUID,
    membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    overview = await get_dashboard_overview(org_id=org_id, _membership=membership, db=db)
    total_scans = (
        await db.execute(select(func.count(ScanRun.id)).where(ScanRun.organization_id == org_id))
    ).scalar_one()
    vuln_components = (
        await db.execute(
            select(func.count(SoftwareComponent.id)).where(
                SoftwareComponent.organization_id == org_id,
                SoftwareComponent.is_vulnerable.is_(True),
            )
        )
    ).scalar_one()
    open_findings = (
        await db.execute(
            select(func.count(Finding.id)).where(
                Finding.organization_id == org_id,
                Finding.status.in_(["open", "acknowledged", "in_progress", "reopened"]),
            )
        )
    ).scalar_one()
    remediated_findings = (
        await db.execute(
            select(func.count(Finding.id)).where(
                Finding.organization_id == org_id,
                Finding.status.in_(["fixed", "verified"]),
            )
        )
    ).scalar_one()
    events_count = (
        await db.execute(
            select(func.count(SecurityEvent.id)).where(SecurityEvent.organization_id == org_id)
        )
    ).scalar_one()

    return ExecutiveReportResponse(
        generated_at=datetime.utcnow(),
        overview=overview,
        total_scans=total_scans,
        vulnerable_components=vuln_components,
        open_findings=open_findings,
        remediated_findings=remediated_findings,
        recent_events_count=events_count,
    )
