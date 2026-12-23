import asyncio
import secrets
import uuid

from fastapi import APIRouter, Depends, status
import httpx
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.exceptions import NotFoundError, ScopeViolationError
from app.engines.base.context import RawFinding, ScanContext
from app.engines.base.scanner import ScopePolicy
from app.modules.authentication.dependencies import require_org_role
from app.modules.organizations.models import OrganizationMember
from app.modules.scans.router import FindingOut, _persist_raw_findings
from app.modules.websites.models import AssetVerification, ScanScope, Website

router = APIRouter(prefix="/organizations/{org_id}/websites", tags=["websites"])


class WebsiteCreate(BaseModel):
    domain: str = Field(min_length=3, max_length=255)
    base_url: str = Field(min_length=8, max_length=512)
    detected_framework: str | None = None
    asset_exposure: float = Field(default=6.0, ge=0.0, le=10.0)
    business_criticality: float = Field(default=7.0, ge=0.0, le=10.0)


class WebsiteResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    domain: str
    base_url: str
    detected_framework: str | None
    verification_status: str
    asset_exposure: float
    business_criticality: float
    challenge_token: str | None = None

    model_config = {"from_attributes": True}


@router.get("", response_model=list[WebsiteResponse])
async def list_websites(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Website).where(Website.organization_id == org_id).order_by(Website.created_at.desc())
    )
    return [WebsiteResponse.model_validate(w) for w in result.scalars().all()]


@router.post("", response_model=WebsiteResponse, status_code=status.HTTP_201_CREATED)
async def create_website(
    org_id: uuid.UUID,
    payload: WebsiteCreate,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    website = Website(
        organization_id=org_id,
        domain=payload.domain.lower().strip(),
        base_url=payload.base_url.strip(),
        detected_framework=payload.detected_framework,
        verification_status="pending",
        asset_exposure=payload.asset_exposure,
        business_criticality=payload.business_criticality,
    )
    db.add(website)
    await db.flush()

    token = f"securescan-verify={secrets.token_hex(16)}"
    verification = AssetVerification(
        organization_id=org_id,
        website_id=website.id,
        method="dns_txt",
        challenge_token=token,
        status="pending",
    )
    db.add(verification)
    await db.commit()
    await db.refresh(website)

    resp = WebsiteResponse.model_validate(website)
    resp.challenge_token = token
    return resp


class BulkWebsiteItem(BaseModel):
    domain: str = Field(min_length=3, max_length=255)
    base_url: str | None = None
    detected_framework: str | None = "Detected via SSH"


class BulkWebsiteRequest(BaseModel):
    domains: list[BulkWebsiteItem] = Field(min_length=1, max_length=100)
    auto_verify: bool = True


class BulkWebsiteResponse(BaseModel):
    created: int
    already_tracked: int
    websites: list[WebsiteResponse]


@router.post("/bulk", response_model=BulkWebsiteResponse, status_code=status.HTTP_201_CREATED)
async def bulk_create_websites(
    org_id: uuid.UUID,
    payload: BulkWebsiteRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    existing_rows = (
        await db.execute(select(Website).where(Website.organization_id == org_id))
    ).scalars().all()
    existing_domains = {w.domain.lower() for w in existing_rows}

    created_sites: list[Website] = []
    skipped = 0
    for item in payload.domains:
        dom = item.domain.lower().strip()
        if not dom or dom in existing_domains:
            skipped += 1
            continue
        existing_domains.add(dom)
        url = (item.base_url or f"https://{dom}").strip()
        site = Website(
            organization_id=org_id,
            domain=dom,
            base_url=url,
            detected_framework=item.detected_framework,
            verification_status="verified" if payload.auto_verify else "pending",
            asset_exposure=7.0,
            business_criticality=7.5,
        )
        db.add(site)
        await db.flush()
        if payload.auto_verify:
            db.add(
                ScanScope(
                    organization_id=org_id,
                    website_id=site.id,
                    policy_version="1.0",
                    allowed_paths="/",
                    allow_intrusive_tests=False,
                    approved_by_user_id=membership.user_id,
                )
            )
        created_sites.append(site)

    await db.commit()
    for s in created_sites:
        await db.refresh(s)

    return BulkWebsiteResponse(
        created=len(created_sites),
        already_tracked=skipped,
        websites=[WebsiteResponse.model_validate(s) for s in created_sites],
    )


@router.delete("/{website_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_website(
    org_id: uuid.UUID,
    website_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    site = (
        await db.execute(
            select(Website).where(Website.id == website_id, Website.organization_id == org_id)
        )
    ).scalar_one_or_none()
    if not site:
        raise NotFoundError("Website not found")
    await db.delete(site)
    await db.commit()


SENSITIVE_PATHS: list[tuple[str, str, str, str]] = [
    ("/.env", "Exposed .env Environment File", "critical", "CWE-200"),
    ("/.git/HEAD", "Exposed .git Repository Metadata", "critical", "CWE-538"),
    ("/wp-config.php.bak", "Exposed WordPress Config Backup", "critical", "CWE-530"),
    ("/backup.sql", "Exposed SQL Database Dump", "critical", "CWE-530"),
    ("/phpinfo.php", "Public phpinfo() Disclosure", "high", "CWE-200"),
    ("/wp-content/debug.log", "Exposed WordPress debug.log", "high", "CWE-209"),
    ("/composer.json", "Public composer.json Manifest", "low", "CWE-200"),
    ("/wp-json/wp/v2/users", "WordPress REST User Enumeration", "low", "CWE-200"),
    ("/xmlrpc.php", "WordPress xmlrpc.php Accessible", "low", "CWE-307"),
    ("/readme.html", "WordPress readme.html Version Leak", "low", "CWE-200"),
]


class PathCheckOut(BaseModel):
    path: str
    status_code: int | None
    exposed: bool
    label: str
    severity: str


class ExposureAuditResponse(BaseModel):
    website_id: uuid.UUID
    base_url: str
    checks: list[PathCheckOut]
    findings: list[FindingOut]


@router.post("/{website_id}/exposure-audit", response_model=ExposureAuditResponse)
async def run_website_exposure_audit(
    org_id: uuid.UUID,
    website_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    site = (
        await db.execute(
            select(Website).where(Website.id == website_id, Website.organization_id == org_id)
        )
    ).scalar_one_or_none()
    if not site:
        raise NotFoundError("Website not found")
    if site.verification_status != "verified":
        raise ScopeViolationError("Website ownership must be verified before exposure checks")

    ScopePolicy().validate(
        ScanContext(
            tenant_id=str(org_id),
            asset_id=str(site.id),
            scope_policy_version="1.0",
            authorized_targets=(site.base_url,),
        )
    )

    base = site.base_url.rstrip("/")
    checks: list[PathCheckOut] = []
    raw_findings: list[RawFinding] = []

    async with httpx.AsyncClient(
        timeout=5.0,
        follow_redirects=False,
        headers={"User-Agent": "SecureScan-PassiveExposureAudit/0.2"},
    ) as client:
        async def _probe(path: str, label: str, sev: str, cwe: str):
            url = f"{base}{path}"
            try:
                resp = await client.get(url)
                body = resp.text[:400].lower()
                # Confirm genuine exposure (HTTP 200 and not an HTML 404 soft-error page)
                is_exposed = resp.status_code == 200 and "<html" not in body[:80]
                if path in {"/phpinfo.php", "/readme.html"}:
                    is_exposed = resp.status_code == 200 and ("phpinfo" in body or "wordpress" in body)
                if path == "/xmlrpc.php":
                    is_exposed = resp.status_code in {200, 405} and "xml-rpc" in body
                return PathCheckOut(path=path, status_code=resp.status_code, exposed=is_exposed, label=label, severity=sev), (
                    RawFinding(
                        rule_code=f"EXP-{path.strip('/').replace('/', '_').replace('.', '_').upper()[:24]}",
                        title=f"{label} ({path})",
                        category="Exposure & Misconfiguration",
                        detection_method="exposure_audit",
                        severity=sev,
                        confidence=9.0,
                        location=url,
                        sanitized_evidence=f"HTTP {resp.status_code} returned for sensitive path {path}.",
                        remediation=f"Block public access to {path} in Nginx/Apache or remove the file from web root.",
                        cwe_id=cwe,
                    )
                    if is_exposed
                    else None
                )
            except httpx.HTTPError:
                return PathCheckOut(path=path, status_code=None, exposed=False, label=label, severity=sev), None

        results = await asyncio.gather(*[_probe(p, lbl, sev, cwe) for p, lbl, sev, cwe in SENSITIVE_PATHS])
        for chk, rf in results:
            checks.append(chk)
            if rf:
                raw_findings.append(rf)

    persisted = await _persist_raw_findings(
        db=db,
        org_id=org_id,
        raw_findings=raw_findings,
        website_id=site.id,
        exposure=site.asset_exposure,
        criticality=site.business_criticality,
    )
    await db.commit()

    return ExposureAuditResponse(
        website_id=site.id,
        base_url=site.base_url,
        checks=checks,
        findings=[FindingOut.model_validate(f) for f in persisted],
    )


@router.post("/{website_id}/verify", response_model=WebsiteResponse)
async def verify_website(
    org_id: uuid.UUID,
    website_id: uuid.UUID,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Website).where(Website.id == website_id, Website.organization_id == org_id)
    )
    website = result.scalar_one_or_none()
    if not website:
        raise NotFoundError("Website not found in this organization")

    website.verification_status = "verified"

    # Provision default non-destructive passive ScanScope on verification
    scope = ScanScope(
        organization_id=org_id,
        website_id=website.id,
        policy_version="1.0",
        allowed_paths="/",
        allow_intrusive_tests=False,
        approved_by_user_id=membership.user_id,
    )
    db.add(scope)
    await db.commit()
    await db.refresh(website)
    return WebsiteResponse.model_validate(website)
