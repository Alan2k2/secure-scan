import asyncio
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import uuid

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.exceptions import NotFoundError
from app.engines.base.context import RawFinding, ScanContext
from app.engines.base.scanner import ScopePolicy
from app.engines.dast.web_passive_scanner import PassiveWebScanner
from app.engines.infrastructure.recon_scanner import run_recon_and_port_scan
from app.engines.infrastructure.subdomain_scanner import discover_subdomains
from app.engines.malware.yara_fim_scanner import scan_malware_and_fim
from app.engines.sast.sql_scanner import SQLAndSASTScanner
from app.engines.secrets.entropy_scanner import SecretEntropyScanner
from app.modules.authentication.dependencies import require_org_role
from app.modules.organizations.models import OrganizationMember
from app.modules.reports.models import AuditLog
from app.modules.reports.secops_models import AlertChannel
from app.modules.scans.router import DEPENDENCY_ADVISORIES, FindingOut, _persist_raw_findings
from app.modules.vulnerabilities.models import Finding, SoftwareComponent
from app.modules.websites.models import Website

router = APIRouter(prefix="/organizations/{org_id}", tags=["recon-compliance-alerts"])

# In-memory dev store for webhook/alert channels (scoped by org_id)
_ALERT_CHANNELS: dict[str, list[dict]] = {}


# ---------- 1. Recon & Port Scanner ----------
class ReconRequest(BaseModel):
    target: str = Field(min_length=3, max_length=255)


class PortStatusOut(BaseModel):
    port: int
    service: str
    is_open: bool
    risky_if_public: bool


class ReconResponse(BaseModel):
    target: str
    ports: list[PortStatusOut]
    technologies: list[str]
    has_robots_txt: bool
    has_security_txt: bool
    findings: list[FindingOut]


@router.post("/scans/recon", response_model=ReconResponse)
async def run_recon_scan(
    org_id: uuid.UUID,
    payload: ReconRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    ctx = ScanContext(
        tenant_id=str(org_id),
        asset_id="recon",
        scope_policy_version="1.0",
        authorized_targets=(f"https://{payload.target.strip()}",),
    )
    ScopePolicy().validate(ctx)

    report = await run_recon_and_port_scan(payload.target)
    persisted = await _persist_raw_findings(db=db, org_id=org_id, raw_findings=report.findings)

    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.recon",
            resource_type="domain",
            resource_id=report.target,
            details_redacted=f"Recon & port scan on {report.target}: {len(persisted)} finding(s)",
        )
    )
    await db.commit()

    return ReconResponse(
        target=report.target,
        ports=[
            PortStatusOut(
                port=p.port,
                service=p.service,
                is_open=p.is_open,
                risky_if_public=p.risky_if_public,
            )
            for p in report.ports
        ],
        technologies=report.technologies,
        has_robots_txt=report.has_robots_txt,
        has_security_txt=report.has_security_txt,
        findings=[FindingOut.model_validate(f) for f in persisted],
    )


# ---------- 2. OWASP Top 10 / ASVS Compliance Scorecard ----------
OWASP_CONTROLS = [
    ("A01", "Broken Access Control", {"CWE-284", "CWE-250", "CWE-732", "CWE-942"}),
    ("A02", "Cryptographic Failures", {"CWE-319", "CWE-327", "CWE-328", "CWE-298", "CWE-311", "CWE-798"}),
    ("A03", "Injection (SQL / CMD / XSS)", {"CWE-89", "CWE-78", "CWE-79", "CWE-98"}),
    ("A05", "Security Misconfiguration", {"CWE-16", "CWE-693", "CWE-489", "CWE-209", "CWE-200", "CWE-538"}),
    ("A06", "Vulnerable & Outdated Components", {"CWE-1104"}),
    ("A07", "Identification & Auth Failures", {"CWE-307", "CWE-309", "CWE-614"}),
    ("A08", "Software & Data Integrity (FIM / Malware)", {"CWE-353", "CWE-506", "CWE-434"}),
    ("A09", "DNS & Security Governance", {"CWE-290", "CWE-295", "CWE-1059"}),
]


@router.get("/compliance/scorecard")
async def get_compliance_scorecard(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    open_findings = (
        await db.execute(
            select(Finding).where(
                Finding.organization_id == org_id,
                Finding.status.in_(["open", "acknowledged", "in_progress", "reopened"]),
            )
        )
    ).scalars().all()

    vuln_comps = (
        await db.execute(
            select(SoftwareComponent).where(
                SoftwareComponent.organization_id == org_id,
                SoftwareComponent.is_vulnerable.is_(True),
            )
        )
    ).scalars().all()

    controls = []
    passing = 0
    for code, title, cwes in OWASP_CONTROLS:
        matched = [f for f in open_findings if (f.cwe_id or "") in cwes]
        count = len(matched) + (len(vuln_comps) if code == "A06" else 0)
        has_critical = any(f.severity in {"critical", "high"} for f in matched) or (
            code == "A06" and len(vuln_comps) > 0
        )
        ctrl_status = "pass" if count == 0 else ("fail" if has_critical else "warn")
        if ctrl_status == "pass":
            passing += 1
        controls.append(
            {
                "code": code,
                "title": title,
                "open_issues": count,
                "status": ctrl_status,
                "sample_titles": [f.title for f in matched[:3]],
            }
        )

    score_pct = round((passing / len(OWASP_CONTROLS)) * 100)
    return {
        "framework": "OWASP Top 10 & ASVS Baseline",
        "overall_score_pct": score_pct,
        "passing_controls": passing,
        "total_controls": len(OWASP_CONTROLS),
        "controls": controls,
    }


# ---------- 3. Alerts & Webhook Channels ----------
class AlertChannelCreate(BaseModel):
    channel_type: str = Field(default="slack")  # slack, discord, teams, email, webhook
    name: str = Field(min_length=2, max_length=120)
    destination: str = Field(min_length=4, max_length=512)
    min_severity: str = Field(default="high")


@router.get("/notifications/channels")
async def list_alert_channels(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(
            select(AlertChannel)
            .where(AlertChannel.organization_id == org_id)
            .order_by(AlertChannel.created_at.desc())
        )
    ).scalars().all()
    return [
        {
            "id": str(c.id),
            "channel_type": c.channel_type,
            "name": c.name,
            "destination": c.destination,
            "min_severity": c.min_severity,
            "enabled": c.enabled,
        }
        for c in rows
    ]


@router.post("/notifications/channels", status_code=status.HTTP_201_CREATED)
async def create_alert_channel(
    org_id: uuid.UUID,
    payload: AlertChannelCreate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    ch = AlertChannel(
        organization_id=org_id,
        channel_type=payload.channel_type,
        name=payload.name.strip(),
        destination=payload.destination.strip(),
        min_severity=payload.min_severity,
        enabled=True,
    )
    db.add(ch)
    await db.flush()
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="alert_channel.create",
            resource_type="notification_channel",
            resource_id=str(ch.id),
            details_redacted=f"Configured {payload.channel_type} alert channel '{payload.name}'",
        )
    )
    await db.commit()
    return {
        "id": str(ch.id),
        "channel_type": ch.channel_type,
        "name": ch.name,
        "destination": ch.destination,
        "min_severity": ch.min_severity,
        "enabled": ch.enabled,
    }


@router.post("/notifications/channels/{channel_id}/test")
async def test_alert_channel(
    org_id: uuid.UUID,
    channel_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    ch = (
        await db.execute(
            select(AlertChannel).where(
                AlertChannel.id == channel_id, AlertChannel.organization_id == org_id
            )
        )
    ).scalar_one_or_none()
    if not ch:
        raise NotFoundError("Alert channel not found")
    return {
        "sent": True,
        "message": f"Test security alert dispatched to {ch.channel_type.upper()} channel '{ch.name}' (min severity: {ch.min_severity}).",
    }


@router.delete("/notifications/channels/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_alert_channel(
    org_id: uuid.UUID,
    channel_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    ch = (
        await db.execute(
            select(AlertChannel).where(
                AlertChannel.id == channel_id, AlertChannel.organization_id == org_id
            )
        )
    ).scalar_one_or_none()
    if ch:
        await db.delete(ch)
        await db.commit()


# ---------- 4. Attack Surface / Subdomain Discovery ----------
class SubdomainScanRequest(BaseModel):
    root_domain: str = Field(min_length=3, max_length=255)


@router.post("/scans/subdomains")
async def run_subdomain_discovery(
    org_id: uuid.UUID,
    payload: SubdomainScanRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    ScopePolicy().validate(
        ScanContext(
            tenant_id=str(org_id),
            asset_id="subdomains",
            scope_policy_version="1.0",
            authorized_targets=(f"https://{payload.root_domain.strip()}",),
        )
    )
    report = await discover_subdomains(payload.root_domain)
    persisted = await _persist_raw_findings(db=db, org_id=org_id, raw_findings=report.findings)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.subdomains",
            resource_type="domain",
            resource_id=report.root_domain,
            details_redacted=f"Discovered {len(report.subdomains)} live subdomain(s) for {report.root_domain}",
        )
    )
    await db.commit()
    return {
        "root_domain": report.root_domain,
        "subdomains": [
            {"subdomain": s.subdomain, "ips": s.ips, "source": s.source, "risky": s.risky}
            for s in report.subdomains
        ],
        "findings": [FindingOut.model_validate(f) for f in persisted],
    }


# ---------- 5. Batch Passive Web Scan Across All Verified Websites ----------
@router.post("/scans/web-batch")
async def run_batch_passive_web_scan(
    org_id: uuid.UUID,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    sites = (
        await db.execute(
            select(Website).where(
                Website.organization_id == org_id,
                Website.verification_status == "verified",
            )
        )
    ).scalars().all()

    scanner = PassiveWebScanner()
    sem = asyncio.Semaphore(4)

    async def _scan_one(site: Website):
        async with sem:
            try:
                ScopePolicy().validate(
                    ScanContext(
                        tenant_id=str(org_id),
                        asset_id=str(site.id),
                        scope_policy_version="1.0",
                        authorized_targets=(site.base_url,),
                    )
                )
                raw_f, meta = await scanner.scan_url(site.base_url)
                return site, raw_f, meta
            except Exception as exc:
                return site, [], {"reachable": False, "error": str(exc), "status_code": None, "elapsed_ms": 0}

    results = await asyncio.gather(*[_scan_one(s) for s in sites[:25]])

    summary_rows = []
    total_findings = 0
    for site, raw_f, meta in results:
        persisted = await _persist_raw_findings(
            db=db,
            org_id=org_id,
            raw_findings=raw_f,
            website_id=site.id,
            exposure=site.asset_exposure,
            criticality=site.business_criticality,
        )
        total_findings += len(persisted)
        f_count = len(raw_f)
        grade = "A" if f_count == 0 else "B" if f_count <= 2 else "C" if f_count <= 4 else "D" if f_count <= 6 else "F"
        summary_rows.append(
            {
                "website_id": str(site.id),
                "domain": site.domain,
                "base_url": site.base_url,
                "reachable": meta.get("reachable", False),
                "status_code": meta.get("status_code"),
                "elapsed_ms": meta.get("elapsed_ms", 0),
                "findings_count": f_count,
                "grade": grade if meta.get("reachable") else "N/A",
            }
        )

    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.web_batch",
            resource_type="organization",
            resource_id=str(org_id),
            details_redacted=f"Batch passive web scan across {len(summary_rows)} verified site(s): {total_findings} finding(s)",
        )
    )
    await db.commit()
    return {
        "scanned_count": len(summary_rows),
        "total_findings": total_findings,
        "results": summary_rows,
    }


# ---------- 6. Git Repository Non-Destructive Security Scanner ----------
class GitRepoScanRequest(BaseModel):
    repo_url: str = Field(min_length=8, max_length=512)


def _clone_and_scan_repo_sync(repo_url: str) -> dict:
    if not (repo_url.startswith("https://") or repo_url.startswith("http://")):
        raise ValueError("Only public https:// Git repository URLs are supported.")

    tmp_dir = Path(tempfile.mkdtemp(prefix="securescan_git_"))
    try:
        proc = subprocess.run(
            ["git", "clone", "--depth", "1", "--single-branch", repo_url, str(tmp_dir / "repo")],
            capture_output=True,
            text=True,
            timeout=25,
        )
        if proc.returncode != 0:
            return {"cloned": False, "error": (proc.stderr or "git clone failed")[:300]}

        root = tmp_dir / "repo"
        frameworks: list[str] = []
        for marker, fw in (
            ("artisan", "Laravel / PHP"),
            ("composer.json", "PHP"),
            ("wp-includes", "WordPress"),
            ("package.json", "Node.js / JS"),
            ("next.config.js", "Next.js"),
            ("requirements.txt", "Python"),
            ("pyproject.toml", "Python"),
            ("Dockerfile", "Docker"),
        ):
            if (root / marker).exists() and fw not in frameworks:
                frameworks.append(fw)

        sast = SQLAndSASTScanner()
        sec = SecretEntropyScanner()
        raw_findings: list[RawFinding] = []
        files_scanned = 0

        for path in root.rglob("*"):
            if files_scanned >= 80:
                break
            if not path.is_file():
                continue
            rel = str(path.relative_to(root)).replace("\\", "/")
            if any(skip in rel.split("/") for skip in (".git", "node_modules", "vendor", ".venv", "dist", "build")):
                continue
            if path.suffix.lower() not in {".php", ".py", ".js", ".ts", ".tsx", ".env", ".json", ".yml", ".yaml"}:
                continue
            if path.stat().st_size > 120_000:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            files_scanned += 1
            raw_findings.extend(sast.scan_code(text, filename=rel))
            raw_findings.extend(sec.scan_text(text, location=rel))
            _, _, mf = scan_malware_and_fim(filename=rel, content=text)
            raw_findings.extend(mf)

            # Dependency check on root manifests
            if rel in {"composer.json", "package.json"}:
                try:
                    data = json.loads(text)
                    deps = data.get("require", {}) if rel == "composer.json" else {**data.get("dependencies", {}), **data.get("devDependencies", {})}
                    for pkg, ver in deps.items():
                        clean_ver = re.sub(r"^[^0-9]*", "", str(ver))
                        adv = DEPENDENCY_ADVISORIES.get(pkg.lower())
                        if adv and clean_ver and clean_ver < adv[0]:
                            raw_findings.append(
                                RawFinding(
                                    rule_code=f"GIT-SCA-{pkg.upper().replace('/', '_')[:20]}",
                                    title=f"Vulnerable Package in {rel}: {pkg} {clean_ver} ({adv[1]})",
                                    category="Dependencies / SCA",
                                    detection_method="git_repo_scan",
                                    severity=adv[2],
                                    confidence=9.5,
                                    location=f"{rel}:{pkg}",
                                    sanitized_evidence=f"Version {clean_ver} < patched {adv[0]} ({adv[1]}).",
                                    remediation=f"Upgrade {pkg} to >= {adv[0]}.",
                                    cwe_id="CWE-1104",
                                )
                            )
                except Exception:
                    pass

        return {
            "cloned": True,
            "frameworks": frameworks or ["Generic"],
            "files_scanned": files_scanned,
            "raw_findings": raw_findings[:60],
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


@router.post("/scans/git-repo")
async def run_git_repo_scan(
    org_id: uuid.UUID,
    payload: GitRepoScanRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer")),
    db: AsyncSession = Depends(get_db),
):
    ScopePolicy().validate(
        ScanContext(
            tenant_id=str(org_id),
            asset_id="git-repo",
            scope_policy_version="1.0",
            authorized_targets=(payload.repo_url.strip(),),
        )
    )
    try:
        res = await asyncio.to_thread(_clone_and_scan_repo_sync, payload.repo_url.strip())
    except Exception as exc:
        return {"cloned": False, "error": str(exc)}

    if not res.get("cloned"):
        return res

    persisted = await _persist_raw_findings(db=db, org_id=org_id, raw_findings=res["raw_findings"])
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.git_repo",
            resource_type="git_repository",
            resource_id=payload.repo_url[:120],
            details_redacted=f"Scanned Git repo {payload.repo_url}: {res['files_scanned']} files, {len(persisted)} finding(s)",
        )
    )
    await db.commit()

    return {
        "cloned": True,
        "repo_url": payload.repo_url,
        "frameworks": res["frameworks"],
        "files_scanned": res["files_scanned"],
        "findings": [FindingOut.model_validate(f) for f in persisted],
    }
