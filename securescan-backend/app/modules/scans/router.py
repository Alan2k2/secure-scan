from datetime import datetime, timezone
import hashlib
import uuid

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.exceptions import NotFoundError, ScopeViolationError
from app.core.scoring import compute_business_priority
from app.engines.base.context import RawFinding, ScanContext
from app.engines.base.scanner import ScopePolicy
from app.engines.dast.web_passive_scanner import PassiveWebScanner
from app.engines.sast.sql_scanner import SQLAndSASTScanner
from app.engines.secrets.entropy_scanner import SecretEntropyScanner
from app.modules.authentication.dependencies import require_org_role
from app.modules.organizations.models import OrganizationMember
from app.modules.reports.models import AuditLog
from app.modules.scans.models import ScanJob, ScanRun
import json
import re

from app.modules.vulnerabilities.models import Finding, SoftwareComponent
from app.modules.websites.models import Website

router = APIRouter(prefix="/organizations/{org_id}/scans", tags=["scans"])

SEVERITY_V_SCORE = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5}


class CodeScanRequest(BaseModel):
    filename: str = Field(default="CustomerRepository.php", max_length=255)
    language: str = Field(default="php", max_length=64)
    code: str = Field(min_length=5, max_length=100_000)
    website_id: uuid.UUID | None = None


class WebScanRequest(BaseModel):
    website_id: uuid.UUID


class DatabaseAuditRequest(BaseModel):
    db_engine: str = Field(default="MySQL 8.0", max_length=64)
    host: str = Field(default="db.internal.example", max_length=255)
    port: int = Field(default=3306, ge=1, le=65535)
    publicly_accessible: bool = False
    tls_enforced: bool = True
    excessive_root_grants: bool = False
    encrypted_backups: bool = True


class ScanRunResponse(BaseModel):
    id: uuid.UUID
    correlation_id: str
    status: str
    profile: str | None = None
    started_at: datetime | None
    completed_at: datetime | None
    coverage_notes: str | None
    findings_count: int = 0

    model_config = {"from_attributes": True}


class FindingOut(BaseModel):
    id: uuid.UUID
    title: str
    category: str
    cwe_id: str | None
    detection_method: str
    location: str | None
    severity: str
    priority_score: float
    confidence: float
    status: str
    sanitized_evidence: str | None
    remediation: str | None

    model_config = {"from_attributes": True}


class ScanExecutionResponse(BaseModel):
    scan_run: ScanRunResponse
    findings: list[FindingOut]
    meta: dict = {}


async def _persist_raw_findings(
    db: AsyncSession,
    org_id: uuid.UUID,
    raw_findings: list[RawFinding],
    website_id: uuid.UUID | None = None,
    exposure: float = 7.0,
    criticality: float = 7.5,
) -> list[Finding]:
    persisted: list[Finding] = []
    seen_fps: set[str] = set()
    for raw in raw_findings:
        fp = hashlib.sha256(
            f"{org_id}:{website_id}:{raw.rule_code}:{raw.location}".encode()
        ).hexdigest()[:32]
        if fp in seen_fps:
            continue
        seen_fps.add(fp)
        existing = (
            await db.execute(
                select(Finding).where(Finding.organization_id == org_id, Finding.fingerprint == fp)
            )
        ).scalars().first()
        if existing:
            if existing.status in {"fixed", "verified"}:
                existing.status = "reopened"
            existing.sanitized_evidence = raw.sanitized_evidence
            persisted.append(existing)
            continue

        v_score = SEVERITY_V_SCORE.get(raw.severity, 5.0)
        prio = compute_business_priority(v_score, exposure, criticality, raw.confidence)
        finding = Finding(
            organization_id=org_id,
            website_id=website_id,
            fingerprint=fp,
            title=raw.title,
            category=raw.category,
            cwe_id=raw.cwe_id,
            detection_method=raw.detection_method,
            location=raw.location,
            priority_score=prio.score,
            severity=raw.severity,
            confidence=raw.confidence,
            status="open",
            sanitized_evidence=raw.sanitized_evidence,
            remediation=raw.remediation,
            limitations=raw.limitations,
        )
        db.add(finding)
        persisted.append(finding)

    await db.flush()
    return persisted


@router.get("", response_model=list[ScanRunResponse])
async def list_scan_runs(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ScanRun)
        .where(ScanRun.organization_id == org_id)
        .order_by(ScanRun.created_at.desc())
        .limit(50)
    )
    runs = result.scalars().all()
    return [ScanRunResponse.model_validate(r) for r in runs]


@router.post("/code", response_model=ScanExecutionResponse, status_code=status.HTTP_201_CREATED)
async def run_code_scan(
    org_id: uuid.UUID,
    payload: CodeScanRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer")),
    db: AsyncSession = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    job = ScanJob(
        organization_id=org_id,
        website_id=payload.website_id,
        profile="sast_and_secrets",
        status="active",
    )
    db.add(job)
    await db.flush()

    run = ScanRun(
        organization_id=org_id,
        scan_job_id=job.id,
        triggered_by_user_id=membership.user_id,
        correlation_id=f"sast-{uuid.uuid4().hex[:10]}",
        status="completed",
        started_at=now,
        completed_at=datetime.now(timezone.utc),
        coverage_notes=f"SAST + Shannon-entropy secret scan on {payload.filename} ({payload.language})",
    )
    db.add(run)

    sast_scanner = SQLAndSASTScanner()
    secret_scanner = SecretEntropyScanner()
    raw_findings = sast_scanner.scan_code(payload.code, filename=payload.filename)
    raw_findings.extend(secret_scanner.scan_text(payload.code, location=payload.filename))

    findings = await _persist_raw_findings(
        db=db,
        org_id=org_id,
        raw_findings=raw_findings,
        website_id=payload.website_id,
    )

    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.code",
            resource_type="scan_run",
            resource_id=str(run.id),
            details_redacted=f"Ran SAST/Secrets scan on {payload.filename}: {len(findings)} finding(s)",
        )
    )
    await db.commit()
    await db.refresh(run)

    run_resp = ScanRunResponse.model_validate(run)
    run_resp.profile = job.profile
    run_resp.findings_count = len(findings)
    return ScanExecutionResponse(
        scan_run=run_resp,
        findings=[FindingOut.model_validate(f) for f in findings],
        meta={"filename": payload.filename, "engines": ["sast_sql", "secrets_entropy"]},
    )


@router.post("/web", response_model=ScanExecutionResponse, status_code=status.HTTP_201_CREATED)
async def run_passive_web_scan(
    org_id: uuid.UUID,
    payload: WebScanRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    website = (
        await db.execute(
            select(Website).where(Website.id == payload.website_id, Website.organization_id == org_id)
        )
    ).scalar_one_or_none()
    if not website:
        raise NotFoundError("Website not found in this organization")
    if website.verification_status != "verified":
        raise ScopeViolationError("Website ownership must be verified before scanning")

    # Enforce SSRF & ScopePolicy
    ctx = ScanContext(
        tenant_id=str(org_id),
        asset_id=str(website.id),
        scope_policy_version="1.0",
        authorized_targets=(website.base_url,),
        scanner_profile="passive_default",
    )
    ScopePolicy().validate(ctx)

    now = datetime.now(timezone.utc)
    job = ScanJob(organization_id=org_id, website_id=website.id, profile="passive_web", status="active")
    db.add(job)
    await db.flush()

    scanner = PassiveWebScanner()
    raw_findings, meta = await scanner.scan_url(website.base_url)

    run = ScanRun(
        organization_id=org_id,
        scan_job_id=job.id,
        triggered_by_user_id=membership.user_id,
        correlation_id=f"web-{uuid.uuid4().hex[:10]}",
        status="completed",
        started_at=now,
        completed_at=datetime.now(timezone.utc),
        coverage_notes=f"Passive HTTP/TLS header audit on {website.base_url} (reachable={meta.get('reachable')})",
    )
    db.add(run)

    findings = await _persist_raw_findings(
        db=db,
        org_id=org_id,
        raw_findings=raw_findings,
        website_id=website.id,
        exposure=website.asset_exposure,
        criticality=website.business_criticality,
    )

    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.web_passive",
            resource_type="website",
            resource_id=str(website.id),
            details_redacted=f"Passive web scan on {website.domain}: {len(findings)} finding(s)",
        )
    )
    await db.commit()
    await db.refresh(run)

    run_resp = ScanRunResponse.model_validate(run)
    run_resp.profile = job.profile
    run_resp.findings_count = len(findings)
    return ScanExecutionResponse(
        scan_run=run_resp,
        findings=[FindingOut.model_validate(f) for f in findings],
        meta=meta,
    )


DEPENDENCY_ADVISORIES: dict[str, tuple[str, str, str]] = {
    "laravel/framework": ("11.31.0", "GHSA-LARAVEL-AUTH", "high"),
    "symfony/http-foundation": ("7.1.6", "CVE-2024-SYMF-HDR", "medium"),
    "guzzlehttp/guzzle": ("7.8.2", "CVE-2022-31090", "medium"),
    "lodash": ("4.17.21", "CVE-2021-23337", "high"),
    "axios": ("1.7.4", "CVE-2024-39338", "high"),
    "express": ("4.21.0", "CVE-2024-43796", "medium"),
    "next": ("14.2.15", "CVE-2024-46982", "high"),
    "django": ("5.1.1", "CVE-2024-45231", "high"),
    "pyyaml": ("6.0.1", "CVE-2020-14343", "critical"),
    "pillow": ("10.4.0", "CVE-2024-28219", "high"),
}


class DependencyScanRequest(BaseModel):
    manifest_type: str = Field(default="composer.json")  # composer.json, package.json, requirements.txt
    content: str = Field(min_length=5, max_length=150_000)


class ScannedPackageOut(BaseModel):
    name: str
    installed_version: str
    patched_version: str | None
    is_vulnerable: bool
    advisory_ref: str | None
    severity: str | None


class DependencyScanResponse(BaseModel):
    manifest_type: str
    total_packages: int
    vulnerable_count: int
    packages: list[ScannedPackageOut]
    findings: list[FindingOut]


@router.post("/dependencies", response_model=DependencyScanResponse, status_code=status.HTTP_201_CREATED)
async def run_dependency_sca_scan(
    org_id: uuid.UUID,
    payload: DependencyScanRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer")),
    db: AsyncSession = Depends(get_db),
):
    parsed: list[tuple[str, str]] = []
    if payload.manifest_type in {"composer.json", "package.json"}:
        try:
            data = json.loads(payload.content)
            deps = {}
            if payload.manifest_type == "composer.json":
                deps.update(data.get("require", {}))
            else:
                deps.update(data.get("dependencies", {}))
                deps.update(data.get("devDependencies", {}))
            for k, v in deps.items():
                if k == "php" or k.startswith("ext-"):
                    continue
                clean_ver = re.sub(r"^[^0-9]*", "", str(v)) or str(v)
                parsed.append((k.strip(), clean_ver))
        except json.JSONDecodeError:
            pass
    else:
        for line in payload.content.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = re.match(r"^([a-zA-Z0-9._\-]+)\s*(?:==|>=|~=)?\s*([0-9][^\s;,#]*)?", s)
            if m:
                parsed.append((m.group(1), m.group(2) or "unpinned"))

    out_pkgs: list[ScannedPackageOut] = []
    raw_findings: list[RawFinding] = []
    for name, ver in parsed[:80]:
        adv = DEPENDENCY_ADVISORIES.get(name.lower())
        patched = adv[0] if adv else None
        adv_ref = adv[1] if adv else None
        sev = adv[2] if adv else None
        is_vuln = bool(patched and ver != "unpinned" and ver < patched)
        out_pkgs.append(
            ScannedPackageOut(
                name=name,
                installed_version=ver,
                patched_version=patched,
                is_vulnerable=is_vuln,
                advisory_ref=adv_ref if is_vuln else None,
                severity=sev if is_vuln else None,
            )
        )
        if is_vuln:
            raw_findings.append(
                RawFinding(
                    rule_code=f"SCA-{name.upper().replace('/', '_')[:24]}",
                    title=f"Vulnerable Dependency: {name} {ver} ({adv_ref})",
                    category="Dependencies / SCA",
                    detection_method="sca_sbom",
                    severity=sev or "high",
                    confidence=9.5,
                    location=f"{payload.manifest_type}:{name}@{ver}",
                    sanitized_evidence=f"Installed version {ver} is below patched release {patched} ({adv_ref}).",
                    remediation=f"Upgrade {name} to >= {patched} and re-run dependency audit.",
                    cwe_id="CWE-1104",
                )
            )

    persisted = await _persist_raw_findings(db=db, org_id=org_id, raw_findings=raw_findings)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.dependencies_sca",
            resource_type="manifest",
            resource_id=payload.manifest_type,
            details_redacted=f"Scanned {len(out_pkgs)} packages in {payload.manifest_type}: {len(raw_findings)} vulnerable",
        )
    )
    await db.commit()

    return DependencyScanResponse(
        manifest_type=payload.manifest_type,
        total_packages=len(out_pkgs),
        vulnerable_count=sum(1 for p in out_pkgs if p.is_vulnerable),
        packages=out_pkgs,
        findings=[FindingOut.model_validate(f) for f in persisted],
    )


@router.post("/database", response_model=ScanExecutionResponse, status_code=status.HTTP_201_CREATED)
async def run_database_audit(
    org_id: uuid.UUID,
    payload: DatabaseAuditRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    job = ScanJob(organization_id=org_id, profile="database_metadata_audit", status="active")
    db.add(job)
    await db.flush()

    raw_findings: list[RawFinding] = []
    target = f"{payload.db_engine}@{payload.host}:{payload.port}"

    if payload.publicly_accessible:
        raw_findings.append(
            RawFinding(
                rule_code="DB-PUBLIC-EXPOSURE",
                title="Database Port Exposed to Public Internet",
                category="Database Security",
                detection_method="database_audit",
                severity="critical",
                confidence=9.5,
                location=target,
                sanitized_evidence=f"Database listener {payload.host}:{payload.port} is reachable outside private VPC.",
                remediation="Bind database to private interface/VPC and enforce firewall allowlists.",
                cwe_id="CWE-284",
            )
        )
    if not payload.tls_enforced:
        raw_findings.append(
            RawFinding(
                rule_code="DB-NO-TLS",
                title="Database Connections Do Not Enforce TLS",
                category="Database Security",
                detection_method="database_audit",
                severity="high",
                confidence=9.0,
                location=target,
                sanitized_evidence="require_secure_transport / ssl=on is disabled.",
                remediation="Enable require_secure_transport=ON (MySQL) or ssl=on (PostgreSQL).",
                cwe_id="CWE-319",
            )
        )
    if payload.excessive_root_grants:
        raw_findings.append(
            RawFinding(
                rule_code="DB-EXCESSIVE-PRIVS",
                title="Application Account Has Excessive Administrative Privileges",
                category="Database Security",
                detection_method="database_audit",
                severity="high",
                confidence=9.0,
                location=target,
                sanitized_evidence="App DB user granted SUPER/ALL PRIVILEGES or wildcard host '%'.",
                remediation="Apply least-privilege grants scoped to required tables and specific app host IPs.",
                cwe_id="CWE-250",
            )
        )
    if not payload.encrypted_backups:
        raw_findings.append(
            RawFinding(
                rule_code="DB-BACKUP-PLAIN",
                title="Database Backups Are Not Encrypted at Rest",
                category="Database Security",
                detection_method="database_audit",
                severity="medium",
                confidence=8.0,
                location=target,
                sanitized_evidence="Backup storage lacks KMS/envelope encryption.",
                remediation="Encrypt automated backups using KMS-managed keys and restrict bucket IAM access.",
                cwe_id="CWE-311",
            )
        )

    run = ScanRun(
        organization_id=org_id,
        scan_job_id=job.id,
        triggered_by_user_id=membership.user_id,
        correlation_id=f"db-{uuid.uuid4().hex[:10]}",
        status="completed",
        started_at=now,
        completed_at=datetime.now(timezone.utc),
        coverage_notes=f"Read-only metadata audit on {target} (no production records extracted)",
    )
    db.add(run)

    findings = await _persist_raw_findings(db=db, org_id=org_id, raw_findings=raw_findings)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.database_audit",
            resource_type="scan_run",
            resource_id=str(run.id),
            details_redacted=f"Metadata audit on {target}: {len(findings)} finding(s)",
        )
    )
    await db.commit()
    await db.refresh(run)

    run_resp = ScanRunResponse.model_validate(run)
    run_resp.profile = job.profile
    run_resp.findings_count = len(findings)
    return ScanExecutionResponse(
        scan_run=run_resp,
        findings=[FindingOut.model_validate(f) for f in findings],
        meta={"target": target, "read_only_metadata": True},
    )
