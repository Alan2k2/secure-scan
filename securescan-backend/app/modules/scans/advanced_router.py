from datetime import datetime, timezone
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
import re
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.exceptions import ConflictError, NotFoundError
from app.core.scoring import compute_business_priority
from app.engines.base.context import ScanContext
from app.engines.base.scanner import ScopePolicy
from app.engines.dast.api_scanner import audit_api_endpoint
from app.engines.infrastructure.ssl_dns_scanner import inspect_ssl_and_dns
from app.engines.malware.yara_fim_scanner import (
    add_custom_malware_rule,
    compute_ioc_hashes,
    compute_sha256,
    list_all_malware_rules,
    run_ssh_malware_fim_hunt,
    scan_malware_and_fim,
)
from app.modules.authentication.dependencies import require_org_role
from app.modules.organizations.models import OrganizationMember
from app.modules.reports.models import AuditLog, SecurityEvent
from app.modules.reports.secops_models import CustomMalwareRule, FimBaseline
from app.modules.scans.models import ScanJob, ScanRun, SecurityRule
from app.modules.scans.router import FindingOut, _persist_raw_findings

router = APIRouter(prefix="/organizations/{org_id}", tags=["advanced-scanners-and-automation"])

DEFAULT_SECURITY_RULES = [
    (
        "SAST-SQLI-CONCAT",
        "sast",
        "Injection",
        "CWE-89",
        "ASVS 5.3.4",
        "high",
        "Use parameterized queries / prepared statements instead of string concatenation.",
    ),
    (
        "SEC-AWS-KEY",
        "secrets",
        "Secrets Exposure",
        "CWE-798",
        "ASVS 2.10.4",
        "high",
        "Revoke exposed keys immediately and load credentials from Vault/KMS.",
    ),
    (
        "MAL-PHP-EVAL-B64",
        "malware",
        "Malware / Threat Indicator",
        "CWE-506",
        "ASVS 14.1.1",
        "critical",
        "Quarantine obfuscated webshell, inspect access logs, and restore clean backup.",
    ),
    (
        "TLS-CERT-EXPIRY",
        "ssl_dns",
        "Cryptography / Configuration",
        "CWE-298",
        "ASVS 9.1.1",
        "high",
        "Renew TLS certificate and automate ACME renewal.",
    ),
    (
        "DNS-NO-DMARC",
        "ssl_dns",
        "DNS & Infrastructure",
        "CWE-290",
        "ASVS 14.4.1",
        "medium",
        "Publish a DNS DMARC TXT policy at _dmarc.<domain>.",
    ),
    (
        "API-CORS-REFLECT-CREDS",
        "api_passive",
        "Browser and API",
        "CWE-942",
        "ASVS 14.5.3",
        "critical",
        "Validate Origin against a strict allowlist; never reflect arbitrary origins with credentials.",
    ),
    (
        "DB-EXCESSIVE-PRIVS",
        "database",
        "Database Security",
        "CWE-250",
        "ASVS 4.1.1",
        "high",
        "Apply least-privilege database grants scoped to required tables and app host IPs.",
    ),
]


# ---------- SSL / TLS & DNS ----------
class SslDnsRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=255)


class SslDnsResponse(BaseModel):
    domain: str
    tls_supported: bool
    tls_version: str | None
    cert_subject: str | None
    cert_issuer: str | None
    cert_expires_at: str | None
    days_until_expiry: int | None
    a_records: list[str]
    mx_records: list[str]
    spf_record: str | None
    dmarc_record: str | None
    caa_records: list[str]
    findings: list[FindingOut]
    error: str | None = None


@router.post("/scans/ssl-dns", response_model=SslDnsResponse)
async def run_ssl_dns_scan(
    org_id: uuid.UUID,
    payload: SslDnsRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    ctx = ScanContext(
        tenant_id=str(org_id),
        asset_id="ssl-dns",
        scope_policy_version="1.0",
        authorized_targets=(f"https://{payload.domain.strip()}",),
    )
    ScopePolicy().validate(ctx)

    report = await inspect_ssl_and_dns(payload.domain)
    now = datetime.now(timezone.utc)
    job = ScanJob(organization_id=org_id, profile="ssl_dns_audit", status="active")
    db.add(job)
    await db.flush()
    db.add(
        ScanRun(
            organization_id=org_id,
            scan_job_id=job.id,
            triggered_by_user_id=membership.user_id,
            correlation_id=f"ssl-{uuid.uuid4().hex[:10]}",
            status="completed",
            started_at=now,
            completed_at=datetime.now(timezone.utc),
            coverage_notes=f"SSL/TLS & DNS audit on {report.domain} ({len(report.findings)} finding(s))",
        )
    )
    persisted = await _persist_raw_findings(db=db, org_id=org_id, raw_findings=report.findings)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.ssl_dns",
            resource_type="domain",
            resource_id=report.domain,
            details_redacted=f"SSL/TLS & DNS inspection on {report.domain}: {len(persisted)} finding(s)",
        )
    )
    await db.commit()

    return SslDnsResponse(
        domain=report.domain,
        tls_supported=report.tls_supported,
        tls_version=report.tls_version,
        cert_subject=report.cert_subject,
        cert_issuer=report.cert_issuer,
        cert_expires_at=report.cert_expires_at,
        days_until_expiry=report.days_until_expiry,
        a_records=report.a_records,
        mx_records=report.mx_records,
        spf_record=report.spf_record,
        dmarc_record=report.dmarc_record,
        caa_records=report.caa_records,
        findings=[FindingOut.model_validate(f) for f in persisted],
        error=report.error,
    )


# ---------- Malware & FIM ----------
class MalwareFimRequest(BaseModel):
    filename: str = Field(default="uploads/index.php", max_length=255)
    content: str = Field(min_length=1, max_length=150_000)
    expected_sha256: str | None = None


# In-memory FIM Baseline store per organization
_FIM_BASELINES: dict[str, list[dict]] = {}


class MalwareFimResponse(BaseModel):
    filename: str
    computed_sha256: str
    ioc_hashes: dict[str, str] = {}
    risk_score: int = 0
    integrity_mismatch: bool
    findings: list[FindingOut]


@router.post("/scans/malware-fim", response_model=MalwareFimResponse)
async def run_malware_fim_scan(
    org_id: uuid.UUID,
    payload: MalwareFimRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer")),
    db: AsyncSession = Depends(get_db),
):
    computed_hash, mismatch, raw_findings = scan_malware_and_fim(
        filename=payload.filename,
        content=payload.content,
        expected_sha256=payload.expected_sha256,
        org_id=str(org_id),
    )
    ioc_hashes = compute_ioc_hashes(payload.content)
    risk_score = min(
        100,
        sum(35 if f.severity == "critical" else 20 if f.severity == "high" else 10 for f in raw_findings),
    )
    persisted = await _persist_raw_findings(db=db, org_id=org_id, raw_findings=raw_findings)

    if mismatch or raw_findings:
        db.add(
            SecurityEvent(
                organization_id=org_id,
                event_type="fim" if mismatch else "yara_malware",
                severity="critical" if any(f.severity == "critical" for f in raw_findings) else "high",
                summary=f"Malware/FIM alert on {payload.filename}: {len(raw_findings)} indicator(s) detected",
                redacted_payload=f"sha256={computed_hash[:24]}...; mismatch={mismatch}; risk={risk_score}",
            )
        )

    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.malware_fim",
            resource_type="file",
            resource_id=payload.filename,
            details_redacted=f"Malware/FIM check on {payload.filename} (sha256={computed_hash[:12]}...): {len(persisted)} finding(s)",
        )
    )
    await db.commit()

    return MalwareFimResponse(
        filename=payload.filename,
        computed_sha256=computed_hash,
        ioc_hashes=ioc_hashes,
        risk_score=risk_score,
        integrity_mismatch=mismatch,
        findings=[FindingOut.model_validate(f) for f in persisted],
    )


class SshMalwareHuntRequest(BaseModel):
    ssh_target: str = Field(min_length=3, max_length=255)
    auth_method: str = Field(default="password")
    password: str | None = None
    private_key: str | None = None
    authorized_directories: list[str] = Field(default_factory=lambda: ["/var/www/html", "/var/www"])


@router.post("/scans/malware-ssh")
async def run_remote_ssh_malware_hunt(
    org_id: uuid.UUID,
    payload: SshMalwareHuntRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    hunt = await run_ssh_malware_fim_hunt(
        ssh_target=payload.ssh_target,
        auth_method=payload.auth_method,
        password=payload.password,
        private_key=payload.private_key,
        authorized_directories=payload.authorized_directories,
    )
    if not hunt.connected:
        return {"connected": False, "error": hunt.error}

    persisted = await _persist_raw_findings(db=db, org_id=org_id, raw_findings=hunt.findings)
    if hunt.findings:
        db.add(
            SecurityEvent(
                organization_id=org_id,
                event_type="yara_malware",
                severity="critical" if any(f.severity == "critical" for f in hunt.findings) else "high",
                summary=f"SSH Malware/FIM Hunt on {hunt.hostname}: {len(hunt.findings)} indicator(s) found",
                redacted_payload=f"uploads_php={len(hunt.php_in_uploads)}; webshells={len(hunt.webshell_hits)}; ww_dirs={len(hunt.world_writable_dirs)}",
            )
        )
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.ssh_malware_hunt",
            resource_type="server",
            resource_id=hunt.hostname,
            details_redacted=f"SSH malware hunt on {hunt.hostname}: {len(persisted)} finding(s), {len(hunt.fim_snapshots)} FIM hashes",
        )
    )
    await db.commit()

    return {
        "connected": True,
        "hostname": hunt.hostname,
        "php_in_uploads": hunt.php_in_uploads,
        "webshell_hits": hunt.webshell_hits,
        "recently_modified_php": hunt.recently_modified_php,
        "world_writable_dirs": hunt.world_writable_dirs,
        "fim_snapshots": hunt.fim_snapshots,
        "findings": [FindingOut.model_validate(f) for f in persisted],
    }


# ---------- Persistent FIM Baselines ----------
class FimBaselineCreate(BaseModel):
    filepath: str = Field(min_length=2, max_length=512)
    sha256: str = Field(min_length=32, max_length=128)
    notes: str | None = None


class FimVerifyRequest(BaseModel):
    current_content: str | None = None
    current_sha256: str | None = None


@router.get("/fim/baselines")
async def list_fim_baselines(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(
            select(FimBaseline)
            .where(FimBaseline.organization_id == org_id)
            .order_by(FimBaseline.created_at.desc())
        )
    ).scalars().all()
    return [
        {
            "id": str(r.id),
            "filepath": r.filepath,
            "sha256": r.sha256,
            "status": r.status,
            "notes": r.notes or "",
            "last_checked_at": r.last_checked_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/fim/baselines", status_code=status.HTTP_201_CREATED)
async def create_fim_baseline(
    org_id: uuid.UUID,
    payload: FimBaselineCreate,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    entry = FimBaseline(
        organization_id=org_id,
        filepath=payload.filepath.strip(),
        sha256=payload.sha256.strip().lower(),
        status="verified",
        notes=payload.notes or "",
        last_checked_at=datetime.now(timezone.utc),
    )
    db.add(entry)
    await db.commit()
    await db.refresh(entry)
    return {
        "id": str(entry.id),
        "filepath": entry.filepath,
        "sha256": entry.sha256,
        "status": entry.status,
        "notes": entry.notes or "",
        "last_checked_at": entry.last_checked_at.isoformat(),
    }


@router.post("/fim/baselines/{baseline_id}/verify")
async def verify_fim_baseline(
    org_id: uuid.UUID,
    baseline_id: uuid.UUID,
    payload: FimVerifyRequest,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    entry = (
        await db.execute(
            select(FimBaseline).where(
                FimBaseline.id == baseline_id, FimBaseline.organization_id == org_id
            )
        )
    ).scalar_one_or_none()
    if not entry:
        raise NotFoundError("FIM baseline not found")

    observed = (
        payload.current_sha256.strip().lower()
        if payload.current_sha256
        else compute_sha256(payload.current_content or "")
    )
    matched = observed == entry.sha256
    entry.status = "verified" if matched else "tampered"
    entry.last_checked_at = datetime.now(timezone.utc)

    if not matched:
        db.add(
            SecurityEvent(
                organization_id=org_id,
                event_type="fim",
                severity="critical",
                summary=f"FIM Baseline Tampering Alert on {entry.filepath}",
                redacted_payload=f"expected={entry.sha256[:16]}...; observed={observed[:16]}...",
            )
        )
    await db.commit()

    return {
        "matched": matched,
        "observed_sha256": observed,
        "baseline": {
            "id": str(entry.id),
            "filepath": entry.filepath,
            "sha256": entry.sha256,
            "status": entry.status,
            "last_checked_at": entry.last_checked_at.isoformat(),
        },
    }


@router.delete("/fim/baselines/{baseline_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_fim_baseline(
    org_id: uuid.UUID,
    baseline_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    entry = (
        await db.execute(
            select(FimBaseline).where(
                FimBaseline.id == baseline_id, FimBaseline.organization_id == org_id
            )
        )
    ).scalar_one_or_none()
    if entry:
        await db.delete(entry)
        await db.commit()


# ---------- Custom YARA-Style Malware Rules ----------
class CustomMalwareRuleCreate(BaseModel):
    rule_code: str = Field(min_length=3, max_length=64)
    category: str = Field(default="Webshell", max_length=64)
    title: str = Field(min_length=3, max_length=255)
    severity: str = Field(default="high")
    pattern: str = Field(min_length=2, max_length=500)
    remediation: str = Field(min_length=5, max_length=500)


@router.get("/malware/rules")
async def get_malware_rules(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    built_in = [r for r in list_all_malware_rules(str(org_id)) if r.get("built_in")]
    custom_rows = (
        await db.execute(
            select(CustomMalwareRule)
            .where(CustomMalwareRule.organization_id == org_id)
            .order_by(CustomMalwareRule.created_at.desc())
        )
    ).scalars().all()
    custom = [
        {
            "rule_code": r.rule_code,
            "category": r.category,
            "title": r.title,
            "severity": r.severity,
            "pattern": r.pattern,
            "remediation": r.remediation,
            "built_in": False,
        }
        for r in custom_rows
    ]
    return built_in + custom


@router.post("/malware/rules", status_code=status.HTTP_201_CREATED)
async def create_custom_malware_rule(
    org_id: uuid.UUID,
    payload: CustomMalwareRuleCreate,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    try:
        re.compile(payload.pattern)
    except re.error as exc:
        raise HTTPException(status_code=400, detail=f"Invalid regex pattern: {exc}") from exc

    row = CustomMalwareRule(
        organization_id=org_id,
        rule_code=payload.rule_code.strip().upper(),
        category=payload.category.strip(),
        title=payload.title.strip(),
        severity=payload.severity,
        pattern=payload.pattern,
        remediation=payload.remediation.strip(),
    )
    db.add(row)
    await db.commit()
    # Keep in-memory rule cache synced for immediate scan execution
    add_custom_malware_rule(
        str(org_id),
        rule_code=row.rule_code,
        category=row.category,
        title=row.title,
        severity=row.severity,
        pattern=row.pattern,
        remediation=row.remediation,
    )
    return {
        "rule_code": row.rule_code,
        "category": row.category,
        "title": row.title,
        "severity": row.severity,
        "pattern": row.pattern,
        "remediation": row.remediation,
        "built_in": False,
    }


# ---------- Passive API Security ----------
class ApiAuditRequest(BaseModel):
    endpoint_url: str = Field(min_length=8, max_length=512)


class ApiAuditResponse(BaseModel):
    endpoint_url: str
    status_code: int | None
    allowed_methods: str | None
    cors_origin: str | None
    cors_credentials: str | None
    cache_control: str | None
    findings: list[FindingOut]
    error: str | None = None


@router.post("/scans/api-audit", response_model=ApiAuditResponse)
async def run_api_security_audit(
    org_id: uuid.UUID,
    payload: ApiAuditRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    ctx = ScanContext(
        tenant_id=str(org_id),
        asset_id="api-audit",
        scope_policy_version="1.0",
        authorized_targets=(payload.endpoint_url.strip(),),
    )
    ScopePolicy().validate(ctx)

    res = await audit_api_endpoint(payload.endpoint_url.strip())
    persisted = await _persist_raw_findings(db=db, org_id=org_id, raw_findings=res.findings)

    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.api_passive",
            resource_type="api_endpoint",
            resource_id=payload.endpoint_url[:120],
            details_redacted=f"Passive API audit on {payload.endpoint_url}: {len(persisted)} finding(s)",
        )
    )
    await db.commit()

    return ApiAuditResponse(
        endpoint_url=res.endpoint_url,
        status_code=res.status_code,
        allowed_methods=res.allowed_methods,
        cors_origin=res.cors_origin,
        cors_credentials=res.cors_credentials,
        cache_control=res.cache_control,
        findings=[FindingOut.model_validate(f) for f in persisted],
        error=res.error,
    )


# ---------- Scan Scheduler ----------
class ScheduleCreate(BaseModel):
    profile: str = Field(default="passive_web", max_length=64)
    schedule_cron: str = Field(default="0 2 * * *", max_length=100)
    website_id: uuid.UUID | None = None


class ScheduleResponse(BaseModel):
    id: uuid.UUID
    website_id: uuid.UUID | None
    profile: str
    schedule_cron: str | None
    status: str

    model_config = {"from_attributes": True}


class ScheduleToggle(BaseModel):
    status: str = Field(pattern="^(active|paused)$")


@router.get("/schedules", response_model=list[ScheduleResponse])
async def list_schedules(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ScanJob)
        .where(ScanJob.organization_id == org_id, ScanJob.schedule_cron.is_not(None))
        .order_by(ScanJob.created_at.desc())
    )
    return [ScheduleResponse.model_validate(j) for j in result.scalars().all()]


@router.post("/schedules", response_model=ScheduleResponse, status_code=status.HTTP_201_CREATED)
async def create_schedule(
    org_id: uuid.UUID,
    payload: ScheduleCreate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    job = ScanJob(
        organization_id=org_id,
        website_id=payload.website_id,
        profile=payload.profile,
        schedule_cron=payload.schedule_cron.strip(),
        status="active",
    )
    db.add(job)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="schedule.create",
            resource_type="scan_job",
            resource_id=str(job.id),
            details_redacted=f"Scheduled {payload.profile} with cron '{payload.schedule_cron}'",
        )
    )
    await db.commit()
    await db.refresh(job)
    return ScheduleResponse.model_validate(job)


@router.patch("/schedules/{schedule_id}", response_model=ScheduleResponse)
async def toggle_schedule(
    org_id: uuid.UUID,
    schedule_id: uuid.UUID,
    payload: ScheduleToggle,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    job = (
        await db.execute(
            select(ScanJob).where(ScanJob.id == schedule_id, ScanJob.organization_id == org_id)
        )
    ).scalar_one_or_none()
    if not job:
        raise NotFoundError("Schedule not found")
    job.status = payload.status
    await db.commit()
    await db.refresh(job)
    return ScheduleResponse.model_validate(job)


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_schedule(
    org_id: uuid.UUID,
    schedule_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    job = (
        await db.execute(
            select(ScanJob).where(ScanJob.id == schedule_id, ScanJob.organization_id == org_id)
        )
    ).scalar_one_or_none()
    if not job:
        raise NotFoundError("Schedule not found")
    await db.delete(job)
    await db.commit()


# ---------- Security Rules Catalog & Priority Calculator ----------
class SecurityRuleCreate(BaseModel):
    rule_code: str = Field(min_length=3, max_length=128)
    engine: str = Field(default="sast", max_length=64)
    category: str = Field(min_length=2, max_length=128)
    cwe_id: str | None = None
    asvs_control: str | None = None
    default_severity: str = Field(default="medium", max_length=32)
    remediation_guidance: str = Field(min_length=5)


class SecurityRuleResponse(BaseModel):
    id: uuid.UUID
    rule_code: str
    engine: str
    engine_version: str
    category: str
    cwe_id: str | None
    asvs_control: str | None
    default_severity: str
    remediation_guidance: str

    model_config = {"from_attributes": True}


class PriorityCalcRequest(BaseModel):
    vulnerability_severity: float = Field(ge=0.0, le=10.0)
    asset_exposure: float = Field(ge=0.0, le=10.0)
    business_criticality: float = Field(ge=0.0, le=10.0)
    detection_confidence: float = Field(ge=0.0, le=10.0)


@router.get("/rules", response_model=list[SecurityRuleResponse])
async def list_security_rules(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(SecurityRule).order_by(SecurityRule.rule_code.asc()))
    rules = result.scalars().all()
    if not rules:
        for code, engine, cat, cwe, asvs, sev, rem in DEFAULT_SECURITY_RULES:
            db.add(
                SecurityRule(
                    rule_code=code,
                    engine=engine,
                    category=cat,
                    cwe_id=cwe,
                    asvs_control=asvs,
                    default_severity=sev,
                    remediation_guidance=rem,
                )
            )
        await db.commit()
        result = await db.execute(select(SecurityRule).order_by(SecurityRule.rule_code.asc()))
        rules = result.scalars().all()
    return [SecurityRuleResponse.model_validate(r) for r in rules]


@router.post("/rules", response_model=SecurityRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_security_rule(
    org_id: uuid.UUID,
    payload: SecurityRuleCreate,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    code = payload.rule_code.strip().upper()
    existing = (await db.execute(select(SecurityRule).where(SecurityRule.rule_code == code))).scalar_one_or_none()
    if existing:
        raise ConflictError(f"Security rule '{code}' already exists")
    rule = SecurityRule(
        rule_code=code,
        engine=payload.engine,
        category=payload.category,
        cwe_id=payload.cwe_id,
        asvs_control=payload.asvs_control,
        default_severity=payload.default_severity,
        remediation_guidance=payload.remediation_guidance,
    )
    db.add(rule)
    await db.commit()
    await db.refresh(rule)
    return SecurityRuleResponse.model_validate(rule)


@router.post("/rules/calculate-priority")
async def calculate_priority(
    org_id: uuid.UUID,
    payload: PriorityCalcRequest,
    _membership: OrganizationMember = Depends(require_org_role()),
):
    res = compute_business_priority(
        vulnerability_severity=payload.vulnerability_severity,
        asset_exposure=payload.asset_exposure,
        business_criticality=payload.business_criticality,
        detection_confidence=payload.detection_confidence,
    )
    return {"score": res.score, "tier": res.tier.value}
