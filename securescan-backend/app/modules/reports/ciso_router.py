from datetime import datetime, timedelta, timezone
import uuid

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.exceptions import NotFoundError
from app.modules.authentication.dependencies import require_org_role
from app.modules.organizations.models import Organization, OrganizationMember
from app.modules.reports.ciso_models import (
    OfficerChecklistItem,
    RiskException,
    RiskRegisterItem,
    SecurityPolicy,
    VendorAssessment,
)
from app.modules.reports.models import AuditLog, SecurityEvent
from app.modules.reports.secops_models import SecurityIncident
from app.modules.servers.models import Server
from app.modules.users.models import User
from app.modules.vulnerabilities.models import Finding
from app.modules.websites.models import Website

router = APIRouter(prefix="/organizations/{org_id}/ciso", tags=["ciso-officer-suite"])

SLA_DAYS = {"critical": 1, "high": 7, "medium": 30, "low": 90}

STANDARD_OFFICER_CHECKLIST = [
    ("Review Critical & High Vulnerability Queue and assign remediation owners", "Vulnerability Mgmt", "daily", "critical"),
    ("Inspect active Security Incidents, WAF triggers, and suspicious auth logs", "SOC Operations", "daily", "critical"),
    ("Verify SSH access logs, privileged root sessions, and newly discovered hosts", "Infrastructure", "daily", "high"),
    ("Check SSL/TLS certificate expiry (<30 days) and DNS/DMARC health", "Attack Surface", "weekly", "high"),
    ("Audit MFA enforcement and RBAC permissions across all workspace members", "Identity & Access", "weekly", "high"),
    ("Run File Integrity Monitoring (FIM) & YARA malware baseline verification", "Threat Defense", "weekly", "high"),
    ("Review expiring Security Exceptions/Waivers and compensating controls", "GRC & Risk", "weekly", "medium"),
    ("Conduct Third-Party Vendor security posture & SOC 2 / DPA review", "Vendor Risk", "monthly", "medium"),
    ("Review Corporate Security Policies & execute Executive Board Security Brief", "Governance", "monthly", "medium"),
]

STANDARD_POLICIES = [
    (
        "POL-001",
        "Information Security Governance Policy",
        "Governance",
        "ISO 27001, SOC 2, NIST CSF",
        "1.0",
        "Establishes the overarching information security management system (ISMS), executive accountability, asset ownership, least-privilege access principles, and annual risk assessment mandates across all cloud, web, and server assets.",
    ),
    (
        "POL-002",
        "Vulnerability Management & Remediation SLA Policy",
        "AppSec & VulnMgmt",
        "ISO 27001, PCI-DSS, NIST CSF",
        "1.0",
        "Defines mandatory remediation SLAs for verified security findings: Critical <= 24 hours, High <= 7 days, Medium <= 30 days, Low <= 90 days. Any exception requires documented compensating controls and CISO sign-off.",
    ),
    (
        "POL-003",
        "Incident Response & Breach Notification Plan",
        "Incident Response",
        "ISO 27001, SOC 2, GDPR",
        "1.0",
        "Outlines 6-phase NIST SP 800-61 incident handling (Preparation, Identification, Containment, Eradication, Recovery, Lessons Learned), escalation trees, forensic preservation, and 72-hour regulatory breach notification rules.",
    ),
    (
        "POL-004",
        "Identity, Access Control & MFA Policy",
        "Identity & Access",
        "ISO 27001, SOC 2, PCI-DSS",
        "1.0",
        "Mandates Multi-Factor Authentication (MFA) for all administrative, SSH, database, and cloud control-plane accounts; enforces Argon2id/strong credential hygiene, quarterly access reviews, and immediate offboarding revocation.",
    ),
    (
        "POL-005",
        "Secure SDLC & Source Code Security Policy",
        "AppSec",
        "OWASP ASVS, SOC 2, NIST SSDF",
        "1.0",
        "Requires automated SAST, secret scanning, and dependency SCA prior to production deployment. Prohibits hardcoded credentials, unparameterized SQL queries, and unreviewed third-party packages.",
    ),
    (
        "POL-006",
        "Third-Party Vendor Security & TPRM Policy",
        "Vendor Risk",
        "ISO 27001, SOC 2, GDPR",
        "1.0",
        "Requires security due diligence, Data Processing Agreements (DPA), and SOC 2 Type II / ISO 27001 verification prior to onboarding critical or confidential-data vendors, with annual re-assessment.",
    ),
]


def _serialize_checklist(item: OfficerChecklistItem) -> dict:
    return {
        "id": str(item.id),
        "title": item.title,
        "category": item.category,
        "cadence": item.cadence,
        "priority": item.priority,
        "status": item.status,
        "owner": item.owner,
        "evidence_notes": item.evidence_notes or "",
        "completed_at": item.completed_at.isoformat() if item.completed_at else None,
        "created_at": item.created_at.isoformat() if item.created_at else None,
    }


def _serialize_risk(item: RiskRegisterItem) -> dict:
    inherent = item.likelihood * item.impact
    residual = item.residual_likelihood * item.residual_impact
    return {
        "id": str(item.id),
        "risk_code": item.risk_code,
        "title": item.title,
        "category": item.category,
        "asset_ref": item.asset_ref or "",
        "likelihood": item.likelihood,
        "impact": item.impact,
        "inherent_score": inherent,
        "residual_likelihood": item.residual_likelihood,
        "residual_impact": item.residual_impact,
        "residual_score": residual,
        "risk_level": "critical" if residual >= 15 else "high" if residual >= 10 else "medium" if residual >= 5 else "low",
        "treatment": item.treatment,
        "status": item.status,
        "owner": item.owner,
        "due_date": item.due_date or "",
        "mitigation_plan": item.mitigation_plan or "",
        "created_at": item.created_at.isoformat() if item.created_at else None,
    }


def _serialize_exception(item: RiskException) -> dict:
    return {
        "id": str(item.id),
        "title": item.title,
        "control_ref": item.control_ref,
        "justification": item.justification,
        "compensating_controls": item.compensating_controls,
        "requester": item.requester,
        "approver": item.approver or "",
        "status": item.status,
        "expires_at": item.expires_at,
        "created_at": item.created_at.isoformat() if item.created_at else None,
    }


def _serialize_policy(item: SecurityPolicy) -> dict:
    return {
        "id": str(item.id),
        "policy_code": item.policy_code,
        "title": item.title,
        "category": item.category,
        "frameworks": item.frameworks,
        "version": item.version,
        "status": item.status,
        "owner": item.owner,
        "review_cycle_days": item.review_cycle_days,
        "content": item.content,
        "acknowledgments": item.acknowledgments,
        "approved_at": item.approved_at.isoformat() if item.approved_at else None,
        "updated_at": item.updated_at.isoformat() if item.updated_at else None,
    }


def _compute_vendor_risk_score(
    criticality: str, data_classification: str, soc2: bool, iso27001: bool, dpa: bool
) -> int:
    base = {"critical": 85, "high": 65, "medium": 45, "low": 25}.get(criticality, 50)
    data_adj = {"restricted": 15, "confidential": 10, "internal": 0, "public": -10}.get(data_classification, 0)
    score = base + data_adj
    if soc2:
        score -= 20
    if iso27001:
        score -= 15
    if dpa:
        score -= 10
    return max(5, min(100, score))


def _serialize_vendor(item: VendorAssessment) -> dict:
    return {
        "id": str(item.id),
        "vendor_name": item.vendor_name,
        "service_category": item.service_category,
        "criticality": item.criticality,
        "data_classification": item.data_classification,
        "soc2_certified": item.soc2_certified,
        "iso27001_certified": item.iso27001_certified,
        "dpa_signed": item.dpa_signed,
        "risk_score": item.risk_score,
        "risk_tier": "critical" if item.risk_score >= 75 else "high" if item.risk_score >= 55 else "medium" if item.risk_score >= 30 else "low",
        "status": item.status,
        "owner": item.owner,
        "notes": item.notes or "",
        "last_assessed_at": item.last_assessed_at.isoformat() if item.last_assessed_at else None,
    }


# ---------- 1. CISO Daily Executive Briefing & SLA Telemetry ----------
@router.get("/briefing")
async def get_ciso_briefing(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    org = (await db.execute(select(Organization).where(Organization.id == org_id))).scalar_one_or_none()
    findings = (await db.execute(select(Finding).where(Finding.organization_id == org_id))).scalars().all()
    open_findings = [f for f in findings if f.status in ("open", "in_progress")]

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    sla_breaches = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in open_findings:
        s = f.severity.lower()
        if s in sev_counts:
            sev_counts[s] += 1
            created = f.created_at
            if created:
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                age_days = (now - created).total_seconds() / 86400.0
                if age_days > SLA_DAYS[s]:
                    sla_breaches[s] += 1

    total_breaches = sum(sla_breaches.values())
    sla_compliance_pct = (
        100
        if not open_findings
        else max(0, round(((len(open_findings) - total_breaches) / len(open_findings)) * 100))
    )

    websites_count = len((await db.execute(select(Website).where(Website.organization_id == org_id))).scalars().all())
    servers_count = len((await db.execute(select(Server).where(Server.organization_id == org_id))).scalars().all())
    incidents = (await db.execute(select(SecurityIncident).where(SecurityIncident.organization_id == org_id))).scalars().all()
    open_incidents = [i for i in incidents if i.status not in ("closed", "resolved")]

    checklists = (await db.execute(select(OfficerChecklistItem).where(OfficerChecklistItem.organization_id == org_id))).scalars().all()
    completed_checklists = sum(1 for c in checklists if c.status == "completed")

    risks = (await db.execute(select(RiskRegisterItem).where(RiskRegisterItem.organization_id == org_id))).scalars().all()
    open_risks = [r for r in risks if r.status != "closed"]
    high_risks = [r for r in open_risks if (r.residual_likelihood * r.residual_impact) >= 10]

    exceptions = (await db.execute(select(RiskException).where(RiskException.organization_id == org_id))).scalars().all()
    pending_exceptions = [e for e in exceptions if e.status == "pending"]

    policies = (await db.execute(select(SecurityPolicy).where(SecurityPolicy.organization_id == org_id))).scalars().all()
    published_policies = [p for p in policies if p.status == "published"]

    vendors = (await db.execute(select(VendorAssessment).where(VendorAssessment.organization_id == org_id))).scalars().all()
    high_risk_vendors = [v for v in vendors if v.risk_score >= 55]

    members = (await db.execute(select(OrganizationMember).where(OrganizationMember.organization_id == org_id))).scalars().all()
    user_ids = [m.user_id for m in members]
    users = (await db.execute(select(User).where(User.id.in_(user_ids)))).scalars().all() if user_ids else []
    mfa_enabled_count = sum(1 for u in users if u.mfa_enabled)
    mfa_pct = round((mfa_enabled_count / len(users)) * 100) if users else 100

    # Dynamic Officer Action Priorities
    priorities: list[dict] = []
    if sev_counts["critical"] > 0:
        priorities.append({
            "severity": "critical",
            "title": f"Remediate {sev_counts['critical']} Critical vulnerability finding(s)",
            "detail": f"{sla_breaches['critical']} breached 24h SLA. Assign engineering owners immediately.",
            "module": "threats",
        })
    if open_incidents:
        priorities.append({
            "severity": "critical",
            "title": f"Lead {len(open_incidents)} active Security Incident(s)",
            "detail": "Coordinate containment playbooks and executive stakeholder updates.",
            "module": "incidents",
        })
    if pending_exceptions:
        priorities.append({
            "severity": "high",
            "title": f"Review {len(pending_exceptions)} pending Security Waiver/Exception request(s)",
            "detail": "Verify compensating controls before granting formal risk acceptance.",
            "module": "risk_register",
        })
    if len(published_policies) < 4:
        priorities.append({
            "severity": "medium",
            "title": "Publish foundational ISO 27001 / SOC 2 Security Policies",
            "detail": f"Currently {len(published_policies)} published policy(ies). Bootstrap & publish core standards.",
            "module": "policy_governance",
        })
    if high_risk_vendors:
        priorities.append({
            "severity": "high",
            "title": f"Assess {len(high_risk_vendors)} high-risk third-party vendor(s)",
            "detail": "Confirm SOC 2 Type II reports and signed DPAs for confidential data processors.",
            "module": "vendor_compliance",
        })
    if not checklists:
        priorities.append({
            "severity": "medium",
            "title": "Initialize Daily Security Officer Operational Checklist",
            "detail": "Bootstrap daily/weekly/monthly SOC & governance verification routines.",
            "module": "ciso_desk",
        })

    return {
        "organization_name": org.name if org else "Security Workspace",
        "generated_at": now.isoformat(),
        "assets": {"websites": websites_count, "servers": servers_count},
        "findings": {
            "open_total": len(open_findings),
            "by_severity": sev_counts,
            "sla_breaches": sla_breaches,
            "sla_breaches_total": total_breaches,
            "sla_compliance_pct": sla_compliance_pct,
            "sla_targets_days": SLA_DAYS,
        },
        "governance": {
            "open_incidents": len(open_incidents),
            "open_risks": len(open_risks),
            "high_critical_risks": len(high_risks),
            "pending_exceptions": len(pending_exceptions),
            "published_policies": len(published_policies),
            "total_policies": len(policies),
            "vendors_tracked": len(vendors),
            "high_risk_vendors": len(high_risk_vendors),
            "mfa_adoption_pct": mfa_pct,
            "checklist_completed": completed_checklists,
            "checklist_total": len(checklists),
        },
        "priorities": priorities[:6],
    }


# ---------- 2. Daily / Weekly / Monthly Officer Checklists ----------
class ChecklistCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    category: str = Field(default="SOC Operations", max_length=64)
    cadence: str = Field(default="daily", max_length=32)
    priority: str = Field(default="high", max_length=32)
    owner: str = Field(default="Security Officer", max_length=120)
    evidence_notes: str | None = None


class ChecklistUpdate(BaseModel):
    status: str | None = None
    evidence_notes: str | None = None
    owner: str | None = None


@router.get("/checklists")
async def list_checklists(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(
            select(OfficerChecklistItem)
            .where(OfficerChecklistItem.organization_id == org_id)
            .order_by(OfficerChecklistItem.created_at.desc())
        )
    ).scalars().all()
    return {"items": [_serialize_checklist(r) for r in rows]}


@router.post("/checklists", status_code=status.HTTP_201_CREATED)
async def create_checklist(
    org_id: uuid.UUID,
    payload: ChecklistCreate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    item = OfficerChecklistItem(
        organization_id=org_id,
        title=payload.title.strip(),
        category=payload.category,
        cadence=payload.cadence,
        priority=payload.priority,
        owner=payload.owner.strip() or "Security Officer",
        evidence_notes=payload.evidence_notes,
    )
    db.add(item)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="ciso.checklist.create",
            resource_type="officer_checklist",
            resource_id=str(item.id),
            details_redacted=f"cadence={payload.cadence}",
        )
    )
    await db.commit()
    await db.refresh(item)
    return _serialize_checklist(item)


@router.post("/checklists/bootstrap")
async def bootstrap_checklists(
    org_id: uuid.UUID,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    existing = (
        await db.execute(select(OfficerChecklistItem).where(OfficerChecklistItem.organization_id == org_id))
    ).scalars().all()
    existing_titles = {e.title.lower() for e in existing}
    created = 0
    for title, category, cadence, priority in STANDARD_OFFICER_CHECKLIST:
        if title.lower() not in existing_titles:
            db.add(
                OfficerChecklistItem(
                    organization_id=org_id,
                    title=title,
                    category=category,
                    cadence=cadence,
                    priority=priority,
                    owner="Chief Security Officer",
                )
            )
            created += 1
    if created:
        db.add(
            AuditLog(
                organization_id=org_id,
                actor_user_id=membership.user_id,
                action="ciso.checklist.bootstrap",
                resource_type="officer_checklist",
                details_redacted=f"created={created}",
            )
        )
        await db.commit()
    rows = (
        await db.execute(
            select(OfficerChecklistItem)
            .where(OfficerChecklistItem.organization_id == org_id)
            .order_by(OfficerChecklistItem.created_at.desc())
        )
    ).scalars().all()
    return {"created": created, "items": [_serialize_checklist(r) for r in rows]}


@router.patch("/checklists/{item_id}")
async def update_checklist(
    org_id: uuid.UUID,
    item_id: uuid.UUID,
    payload: ChecklistUpdate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    item = (
        await db.execute(
            select(OfficerChecklistItem).where(
                OfficerChecklistItem.id == item_id,
                OfficerChecklistItem.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if not item:
        raise NotFoundError("Checklist item not found")
    if payload.status is not None:
        item.status = payload.status
        item.completed_at = datetime.now(timezone.utc) if payload.status == "completed" else None
    if payload.evidence_notes is not None:
        item.evidence_notes = payload.evidence_notes
    if payload.owner is not None:
        item.owner = payload.owner
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="ciso.checklist.update",
            resource_type="officer_checklist",
            resource_id=str(item.id),
            details_redacted=f"status={item.status}",
        )
    )
    await db.commit()
    await db.refresh(item)
    return _serialize_checklist(item)


@router.delete("/checklists/{item_id}")
async def delete_checklist(
    org_id: uuid.UUID,
    item_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    item = (
        await db.execute(
            select(OfficerChecklistItem).where(
                OfficerChecklistItem.id == item_id,
                OfficerChecklistItem.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if not item:
        raise NotFoundError("Checklist item not found")
    await db.delete(item)
    await db.commit()
    return {"deleted": True}


# ---------- 3. Enterprise Risk Register & 5x5 Matrix ----------
class RiskCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    category: str = Field(default="Application Security", max_length=64)
    asset_ref: str | None = None
    likelihood: int = Field(default=3, ge=1, le=5)
    impact: int = Field(default=4, ge=1, le=5)
    residual_likelihood: int = Field(default=2, ge=1, le=5)
    residual_impact: int = Field(default=3, ge=1, le=5)
    treatment: str = Field(default="mitigate", max_length=32)
    owner: str = Field(default="CISO", max_length=120)
    due_date: str | None = None
    mitigation_plan: str | None = None


class RiskUpdate(BaseModel):
    status: str | None = None
    treatment: str | None = None
    residual_likelihood: int | None = Field(default=None, ge=1, le=5)
    residual_impact: int | None = Field(default=None, ge=1, le=5)
    mitigation_plan: str | None = None
    owner: str | None = None


@router.get("/risks")
async def list_risks(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(
            select(RiskRegisterItem)
            .where(RiskRegisterItem.organization_id == org_id)
            .order_by(RiskRegisterItem.created_at.desc())
        )
    ).scalars().all()
    matrix = [[0 for _ in range(5)] for _ in range(5)]
    for r in rows:
        if r.status != "closed":
            l_idx = max(0, min(4, r.residual_likelihood - 1))
            i_idx = max(0, min(4, r.residual_impact - 1))
            matrix[l_idx][i_idx] += 1
    return {"items": [_serialize_risk(r) for r in rows], "matrix_5x5": matrix}


@router.post("/risks", status_code=status.HTTP_201_CREATED)
async def create_risk(
    org_id: uuid.UUID,
    payload: RiskCreate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    existing_count = len(
        (await db.execute(select(RiskRegisterItem).where(RiskRegisterItem.organization_id == org_id))).scalars().all()
    )
    risk = RiskRegisterItem(
        organization_id=org_id,
        risk_code=f"RSK-{existing_count + 1:03d}",
        title=payload.title.strip(),
        category=payload.category,
        asset_ref=payload.asset_ref,
        likelihood=payload.likelihood,
        impact=payload.impact,
        residual_likelihood=payload.residual_likelihood,
        residual_impact=payload.residual_impact,
        treatment=payload.treatment,
        owner=payload.owner.strip() or "CISO",
        due_date=payload.due_date or (datetime.now(timezone.utc) + timedelta(days=30)).strftime("%Y-%m-%d"),
        mitigation_plan=payload.mitigation_plan,
    )
    db.add(risk)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="ciso.risk.create",
            resource_type="risk_register",
            resource_id=risk.risk_code,
            details_redacted=f"inherent={risk.likelihood * risk.impact}",
        )
    )
    await db.commit()
    await db.refresh(risk)
    return _serialize_risk(risk)


@router.post("/risks/import-findings")
async def import_findings_to_risks(
    org_id: uuid.UUID,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    findings = (
        await db.execute(
            select(Finding).where(
                Finding.organization_id == org_id,
                Finding.status.in_(["open", "in_progress"]),
                Finding.severity.in_(["critical", "high"]),
            )
        )
    ).scalars().all()
    existing = (
        await db.execute(select(RiskRegisterItem).where(RiskRegisterItem.organization_id == org_id))
    ).scalars().all()
    existing_titles = {r.title.lower() for r in existing}
    idx = len(existing)
    imported = 0
    for f in findings[:12]:
        if f.title.lower() in existing_titles:
            continue
        idx += 1
        is_crit = f.severity == "critical"
        db.add(
            RiskRegisterItem(
                organization_id=org_id,
                risk_code=f"RSK-{idx:03d}",
                title=f.title[:250],
                category=f.category or "Vulnerability",
                asset_ref=f.location or "Tracked Asset",
                likelihood=5 if is_crit else 4,
                impact=5 if is_crit else 4,
                residual_likelihood=3 if is_crit else 2,
                residual_impact=4 if is_crit else 3,
                treatment="mitigate",
                status="open",
                owner="Security Officer",
                due_date=(datetime.now(timezone.utc) + timedelta(days=1 if is_crit else 7)).strftime("%Y-%m-%d"),
                mitigation_plan=f.remediation or "Remediate finding per SLA.",
            )
        )
        existing_titles.add(f.title.lower())
        imported += 1
    if imported:
        db.add(
            AuditLog(
                organization_id=org_id,
                actor_user_id=membership.user_id,
                action="ciso.risk.import_findings",
                resource_type="risk_register",
                details_redacted=f"imported={imported}",
            )
        )
        await db.commit()
    return {"imported": imported}


@router.patch("/risks/{risk_id}")
async def update_risk(
    org_id: uuid.UUID,
    risk_id: uuid.UUID,
    payload: RiskUpdate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    risk = (
        await db.execute(
            select(RiskRegisterItem).where(
                RiskRegisterItem.id == risk_id,
                RiskRegisterItem.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if not risk:
        raise NotFoundError("Risk item not found")
    if payload.status is not None:
        risk.status = payload.status
    if payload.treatment is not None:
        risk.treatment = payload.treatment
    if payload.residual_likelihood is not None:
        risk.residual_likelihood = payload.residual_likelihood
    if payload.residual_impact is not None:
        risk.residual_impact = payload.residual_impact
    if payload.mitigation_plan is not None:
        risk.mitigation_plan = payload.mitigation_plan
    if payload.owner is not None:
        risk.owner = payload.owner
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="ciso.risk.update",
            resource_type="risk_register",
            resource_id=risk.risk_code,
            details_redacted=f"status={risk.status}",
        )
    )
    await db.commit()
    await db.refresh(risk)
    return _serialize_risk(risk)


@router.delete("/risks/{risk_id}")
async def delete_risk(
    org_id: uuid.UUID,
    risk_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    risk = (
        await db.execute(
            select(RiskRegisterItem).where(
                RiskRegisterItem.id == risk_id,
                RiskRegisterItem.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if not risk:
        raise NotFoundError("Risk item not found")
    await db.delete(risk)
    await db.commit()
    return {"deleted": True}


# ---------- 4. Security Exceptions & Waivers ----------
class ExceptionCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    control_ref: str = Field(min_length=2, max_length=120)
    justification: str = Field(min_length=5)
    compensating_controls: str = Field(min_length=5)
    requester: str = Field(default="Engineering Lead", max_length=120)
    expires_at: str = Field(min_length=8, max_length=32)


class ExceptionDecision(BaseModel):
    status: str = Field(pattern="^(approved|rejected|expired|pending)$")
    approver: str = Field(default="Chief Security Officer", max_length=120)


@router.get("/exceptions")
async def list_exceptions(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(
            select(RiskException)
            .where(RiskException.organization_id == org_id)
            .order_by(RiskException.created_at.desc())
        )
    ).scalars().all()
    return {"items": [_serialize_exception(r) for r in rows]}


@router.post("/exceptions", status_code=status.HTTP_201_CREATED)
async def create_exception(
    org_id: uuid.UUID,
    payload: ExceptionCreate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    exc = RiskException(
        organization_id=org_id,
        title=payload.title.strip(),
        control_ref=payload.control_ref.strip(),
        justification=payload.justification.strip(),
        compensating_controls=payload.compensating_controls.strip(),
        requester=payload.requester.strip(),
        expires_at=payload.expires_at.strip(),
        status="pending",
    )
    db.add(exc)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="ciso.exception.request",
            resource_type="risk_exception",
            details_redacted=f"control={exc.control_ref}; expires={exc.expires_at}",
        )
    )
    await db.commit()
    await db.refresh(exc)
    return _serialize_exception(exc)


@router.patch("/exceptions/{exc_id}")
async def decide_exception(
    org_id: uuid.UUID,
    exc_id: uuid.UUID,
    payload: ExceptionDecision,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    exc = (
        await db.execute(
            select(RiskException).where(
                RiskException.id == exc_id,
                RiskException.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if not exc:
        raise NotFoundError("Risk exception not found")
    exc.status = payload.status
    exc.approver = payload.approver
    db.add(
        SecurityEvent(
            organization_id=org_id,
            event_type="risk_exception_decision",
            severity="medium" if payload.status == "approved" else "low",
            summary=f"Security waiver '{exc.title}' marked {payload.status} by {payload.approver}",
            redacted_payload=f"control={exc.control_ref}; expires={exc.expires_at}",
        )
    )
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action=f"ciso.exception.{payload.status}",
            resource_type="risk_exception",
            resource_id=str(exc.id),
        )
    )
    await db.commit()
    await db.refresh(exc)
    return _serialize_exception(exc)


@router.delete("/exceptions/{exc_id}")
async def delete_exception(
    org_id: uuid.UUID,
    exc_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    exc = (
        await db.execute(
            select(RiskException).where(
                RiskException.id == exc_id,
                RiskException.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if not exc:
        raise NotFoundError("Risk exception not found")
    await db.delete(exc)
    await db.commit()
    return {"deleted": True}


# ---------- 5. Security Policies & Governance Library ----------
class PolicyCreate(BaseModel):
    policy_code: str = Field(min_length=2, max_length=32)
    title: str = Field(min_length=3, max_length=255)
    category: str = Field(default="Governance", max_length=64)
    frameworks: str = Field(default="ISO 27001, SOC 2, NIST CSF", max_length=255)
    version: str = Field(default="1.0", max_length=32)
    owner: str = Field(default="CISO", max_length=120)
    content: str = Field(min_length=10)


class PolicyUpdate(BaseModel):
    status: str | None = None
    version: str | None = None
    content: str | None = None
    increment_ack: bool = False


@router.get("/policies")
async def list_policies(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(
            select(SecurityPolicy)
            .where(SecurityPolicy.organization_id == org_id)
            .order_by(SecurityPolicy.policy_code.asc())
        )
    ).scalars().all()
    return {"items": [_serialize_policy(r) for r in rows]}


@router.post("/policies", status_code=status.HTTP_201_CREATED)
async def create_policy(
    org_id: uuid.UUID,
    payload: PolicyCreate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    pol = SecurityPolicy(
        organization_id=org_id,
        policy_code=payload.policy_code.strip().upper(),
        title=payload.title.strip(),
        category=payload.category,
        frameworks=payload.frameworks,
        version=payload.version,
        owner=payload.owner,
        content=payload.content.strip(),
        status="draft",
    )
    db.add(pol)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="ciso.policy.create",
            resource_type="security_policy",
            resource_id=pol.policy_code,
        )
    )
    await db.commit()
    await db.refresh(pol)
    return _serialize_policy(pol)


@router.post("/policies/bootstrap")
async def bootstrap_policies(
    org_id: uuid.UUID,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    existing = (
        await db.execute(select(SecurityPolicy).where(SecurityPolicy.organization_id == org_id))
    ).scalars().all()
    existing_codes = {p.policy_code.upper() for p in existing}
    created = 0
    for code, title, category, frameworks, version, content in STANDARD_POLICIES:
        if code not in existing_codes:
            db.add(
                SecurityPolicy(
                    organization_id=org_id,
                    policy_code=code,
                    title=title,
                    category=category,
                    frameworks=frameworks,
                    version=version,
                    owner="Chief Security Officer",
                    status="published",
                    approved_at=datetime.now(timezone.utc),
                    content=content,
                    acknowledgments=1,
                )
            )
            created += 1
    if created:
        db.add(
            AuditLog(
                organization_id=org_id,
                actor_user_id=membership.user_id,
                action="ciso.policy.bootstrap",
                resource_type="security_policy",
                details_redacted=f"created={created}",
            )
        )
        await db.commit()
    rows = (
        await db.execute(
            select(SecurityPolicy)
            .where(SecurityPolicy.organization_id == org_id)
            .order_by(SecurityPolicy.policy_code.asc())
        )
    ).scalars().all()
    return {"created": created, "items": [_serialize_policy(r) for r in rows]}


@router.patch("/policies/{policy_id}")
async def update_policy(
    org_id: uuid.UUID,
    policy_id: uuid.UUID,
    payload: PolicyUpdate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    pol = (
        await db.execute(
            select(SecurityPolicy).where(
                SecurityPolicy.id == policy_id,
                SecurityPolicy.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if not pol:
        raise NotFoundError("Security policy not found")
    if payload.status is not None:
        pol.status = payload.status
        if payload.status == "published":
            pol.approved_at = datetime.now(timezone.utc)
    if payload.version is not None:
        pol.version = payload.version
    if payload.content is not None:
        pol.content = payload.content
    if payload.increment_ack:
        pol.acknowledgments += 1
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="ciso.policy.update",
            resource_type="security_policy",
            resource_id=pol.policy_code,
            details_redacted=f"status={pol.status}; acks={pol.acknowledgments}",
        )
    )
    await db.commit()
    await db.refresh(pol)
    return _serialize_policy(pol)


@router.delete("/policies/{policy_id}")
async def delete_policy(
    org_id: uuid.UUID,
    policy_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    pol = (
        await db.execute(
            select(SecurityPolicy).where(
                SecurityPolicy.id == policy_id,
                SecurityPolicy.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if not pol:
        raise NotFoundError("Security policy not found")
    await db.delete(pol)
    await db.commit()
    return {"deleted": True}


# ---------- 6. Third-Party Vendor Risk Management (TPRM) ----------
class VendorCreate(BaseModel):
    vendor_name: str = Field(min_length=2, max_length=180)
    service_category: str = Field(default="Cloud / SaaS", max_length=80)
    criticality: str = Field(default="high", max_length=32)
    data_classification: str = Field(default="confidential", max_length=32)
    soc2_certified: bool = False
    iso27001_certified: bool = False
    dpa_signed: bool = False
    owner: str = Field(default="Security Officer", max_length=120)
    notes: str | None = None


class VendorUpdate(BaseModel):
    status: str | None = None
    soc2_certified: bool | None = None
    iso27001_certified: bool | None = None
    dpa_signed: bool | None = None
    notes: str | None = None


@router.get("/vendors")
async def list_vendors(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(
            select(VendorAssessment)
            .where(VendorAssessment.organization_id == org_id)
            .order_by(VendorAssessment.risk_score.desc())
        )
    ).scalars().all()
    return {"items": [_serialize_vendor(r) for r in rows]}


@router.post("/vendors", status_code=status.HTTP_201_CREATED)
async def create_vendor(
    org_id: uuid.UUID,
    payload: VendorCreate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    risk_score = _compute_vendor_risk_score(
        payload.criticality,
        payload.data_classification,
        payload.soc2_certified,
        payload.iso27001_certified,
        payload.dpa_signed,
    )
    auto_status = "approved" if risk_score < 40 else "conditional" if risk_score < 65 else "under_review"
    v = VendorAssessment(
        organization_id=org_id,
        vendor_name=payload.vendor_name.strip(),
        service_category=payload.service_category,
        criticality=payload.criticality,
        data_classification=payload.data_classification,
        soc2_certified=payload.soc2_certified,
        iso27001_certified=payload.iso27001_certified,
        dpa_signed=payload.dpa_signed,
        risk_score=risk_score,
        status=auto_status,
        owner=payload.owner,
        notes=payload.notes,
    )
    db.add(v)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="ciso.vendor.create",
            resource_type="vendor_assessment",
            resource_id=v.vendor_name,
            details_redacted=f"risk_score={risk_score}",
        )
    )
    await db.commit()
    await db.refresh(v)
    return _serialize_vendor(v)


@router.patch("/vendors/{vendor_id}")
async def update_vendor(
    org_id: uuid.UUID,
    vendor_id: uuid.UUID,
    payload: VendorUpdate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    v = (
        await db.execute(
            select(VendorAssessment).where(
                VendorAssessment.id == vendor_id,
                VendorAssessment.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if not v:
        raise NotFoundError("Vendor assessment not found")
    if payload.soc2_certified is not None:
        v.soc2_certified = payload.soc2_certified
    if payload.iso27001_certified is not None:
        v.iso27001_certified = payload.iso27001_certified
    if payload.dpa_signed is not None:
        v.dpa_signed = payload.dpa_signed
    if payload.notes is not None:
        v.notes = payload.notes
    v.risk_score = _compute_vendor_risk_score(
        v.criticality, v.data_classification, v.soc2_certified, v.iso27001_certified, v.dpa_signed
    )
    if payload.status is not None:
        v.status = payload.status
    v.last_assessed_at = datetime.now(timezone.utc)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="ciso.vendor.update",
            resource_type="vendor_assessment",
            resource_id=v.vendor_name,
            details_redacted=f"status={v.status}; risk_score={v.risk_score}",
        )
    )
    await db.commit()
    await db.refresh(v)
    return _serialize_vendor(v)


@router.delete("/vendors/{vendor_id}")
async def delete_vendor(
    org_id: uuid.UUID,
    vendor_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    v = (
        await db.execute(
            select(VendorAssessment).where(
                VendorAssessment.id == vendor_id,
                VendorAssessment.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if not v:
        raise NotFoundError("Vendor assessment not found")
    await db.delete(v)
    await db.commit()
    return {"deleted": True}


# ---------- 7. Multi-Framework Audit Readiness & Board Report ----------
@router.get("/frameworks")
async def get_multi_framework_readiness(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    findings = (
        await db.execute(
            select(Finding).where(
                Finding.organization_id == org_id,
                Finding.status.in_(["open", "in_progress"]),
            )
        )
    ).scalars().all()
    policies = (await db.execute(select(SecurityPolicy).where(SecurityPolicy.organization_id == org_id))).scalars().all()
    published_policies = [p for p in policies if p.status == "published"]
    risks = (await db.execute(select(RiskRegisterItem).where(RiskRegisterItem.organization_id == org_id))).scalars().all()
    vendors = (await db.execute(select(VendorAssessment).where(VendorAssessment.organization_id == org_id))).scalars().all()
    checklists = (await db.execute(select(OfficerChecklistItem).where(OfficerChecklistItem.organization_id == org_id))).scalars().all()

    crit_count = sum(1 for f in findings if f.severity == "critical")
    high_count = sum(1 for f in findings if f.severity == "high")
    vuln_penalty = min(45, crit_count * 8 + high_count * 2)
    policy_bonus = min(30, len(published_policies) * 6)
    risk_bonus = 15 if risks else 0
    vendor_bonus = 10 if vendors else 0
    ops_bonus = 10 if any(c.status == "completed" for c in checklists) else 0

    def _build_fw(code: str, name: str, domain_focus: str, extra_penalty: int = 0) -> dict:
        score = max(15, min(100, 35 + policy_bonus + risk_bonus + vendor_bonus + ops_bonus - vuln_penalty - extra_penalty))
        gaps = []
        if crit_count > 0:
            gaps.append(f"{crit_count} open Critical vulnerability(ies) blocking certification")
        if high_count > 5:
            gaps.append(f"{high_count} open High severity finding(s) require triage")
        if len(published_policies) < 4:
            gaps.append("Publish at least 4 core corporate security policies")
        if not risks:
            gaps.append("Populate Enterprise Risk Register with treatment plans")
        if not vendors:
            gaps.append("Complete Third-Party Vendor Security Assessments")
        return {
            "code": code,
            "name": name,
            "domain_focus": domain_focus,
            "readiness_pct": score,
            "status": "Audit Ready" if score >= 80 else "In Progress" if score >= 55 else "Needs Remediation",
            "gaps": gaps,
        }

    return {
        "frameworks": [
            _build_fw("ISO-27001", "ISO/IEC 27001:2022", "ISMS, Risk Treatment, Annex A Technical Controls"),
            _build_fw("SOC2-T2", "SOC 2 Type II", "Security, Availability, Confidentiality Trust Criteria"),
            _build_fw("NIST-CSF", "NIST CSF 2.0", "Govern, Identify, Protect, Detect, Respond, Recover"),
            _build_fw("PCI-DSS", "PCI-DSS v4.0", "Secure Systems, Vulnerability Scanning, Access Control", extra_penalty=5 if crit_count else 0),
            _build_fw("GDPR-32", "GDPR Art. 32 Technical Controls", "Encryption, Breach Readiness, Vendor DPAs", extra_penalty=5 if any(not v.dpa_signed for v in vendors) else 0),
        ]
    }


@router.get("/board-report")
async def get_executive_board_report(
    org_id: uuid.UUID,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer", "viewer")),
    db: AsyncSession = Depends(get_db),
):
    briefing = await get_ciso_briefing(org_id=org_id, _membership=membership, db=db)
    fw = await get_multi_framework_readiness(org_id=org_id, _membership=membership, db=db)
    f = briefing["findings"]
    g = briefing["governance"]

    lines = [
        f"# Executive Board Cyber Security Brief — {briefing['organization_name']}",
        f"**Generated:** {briefing['generated_at']} UTC  ",
        "**Prepared by:** Office of the Chief Information Security Officer (SecureScan Command Center)",
        "",
        "## 1. Executive Risk & Exposure Summary",
        f"- **Tracked Assets:** {briefing['assets']['websites']} Websites | {briefing['assets']['servers']} Audited Servers",
        f"- **Open Vulnerabilities:** {f['open_total']} total (`Critical: {f['by_severity']['critical']}`, `High: {f['by_severity']['high']}`, `Medium: {f['by_severity']['medium']}`, `Low: {f['by_severity']['low']}`)",
        f"- **Remediation SLA Compliance:** **{f['sla_compliance_pct']}%** ({f['sla_breaches_total']} SLA breach(es))",
        f"- **Active Security Incidents:** {g['open_incidents']}",
        f"- **Workspace MFA Adoption:** {g['mfa_adoption_pct']}%",
        "",
        "## 2. Governance, Risk & Compliance (GRC) Posture",
        f"- **Enterprise Risk Register:** {g['open_risks']} open risk(s) ({g['high_critical_risks']} High/Critical residual risk)",
        f"- **Security Waivers / Exceptions:** {g['pending_exceptions']} pending CISO decision",
        f"- **Corporate Policies:** {g['published_policies']} / {g['total_policies']} published",
        f"- **Third-Party Vendors Assessed:** {g['vendors_tracked']} ({g['high_risk_vendors']} high-risk)",
        f"- **Officer Operational Checklist:** {g['checklist_completed']} / {g['checklist_total']} verified",
        "",
        "## 3. Multi-Framework Audit Readiness",
    ]
    for item in fw["frameworks"]:
        lines.append(f"- **{item['name']} ({item['code']}):** {item['readiness_pct']}% — *{item['status']}*")
    lines.append("")
    lines.append("## 4. Top CISO Action Priorities")
    for idx, p in enumerate(briefing["priorities"], 1):
        lines.append(f"{idx}. **[{p['severity'].upper()}] {p['title']}** — {p['detail']}")
    if not briefing["priorities"]:
        lines.append("- No critical executive escalations pending. Maintain routine SOC monitoring cadence.")

    return {"markdown": "\n".join(lines), "generated_at": briefing["generated_at"]}
