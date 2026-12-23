import asyncio
import re
import uuid

import dns.resolver
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.engines.base.context import RawFinding, ScanContext
from app.engines.base.scanner import ScopePolicy
from app.modules.authentication.dependencies import require_org_role
from app.modules.organizations.models import OrganizationMember
from app.modules.reports.models import AuditLog
from app.modules.scans.router import FindingOut, _persist_raw_findings
from app.modules.vulnerabilities.models import Finding

router = APIRouter(prefix="/organizations/{org_id}", tags=["cloud-email-remediation-cicd"])


# ---------- 1. Docker & Container Security Auditor ----------
class DockerAuditRequest(BaseModel):
    filename: str = Field(default="Dockerfile", max_length=128)
    content: str = Field(min_length=5, max_length=150_000)


@router.post("/scans/dockerfile-audit")
async def run_dockerfile_audit(
    org_id: uuid.UUID,
    payload: DockerAuditRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin", "developer")),
    db: AsyncSession = Depends(get_db),
):
    text = payload.content
    fname = payload.filename.strip() or "Dockerfile"
    is_compose = "compose" in fname.lower() or "services:" in text
    raw_findings: list[RawFinding] = []
    checks: list[dict] = []

    def _add(code: str, title: str, sev: str, cwe: str, ev: str, rem: str):
        raw_findings.append(
            RawFinding(
                rule_code=code,
                title=title,
                category="Container & Cloud Security",
                detection_method="docker_audit",
                severity=sev,
                confidence=9.0,
                location=fname,
                sanitized_evidence=ev,
                remediation=rem,
                cwe_id=cwe,
            )
        )

    # Check 1: Unpinned :latest image
    has_latest = bool(re.search(r"(?im)(?:^FROM\s+\S+:latest\b|image:\s*\S+:latest\b)", text))
    checks.append({"name": "Pinned Base Image Tags", "passed": not has_latest})
    if has_latest:
        _add(
            "DOCKER-LATEST-TAG",
            "Unpinned ':latest' Container Image Tag Used",
            "medium",
            "CWE-1104",
            "Container uses mutable ':latest' tag instead of a pinned version or SHA-256 digest.",
            "Pin base images to an explicit minor version or digest (e.g. python:3.12.7-slim).",
        )

    # Check 2: Running as root (Dockerfile missing USER)
    if not is_compose:
        has_user = bool(re.search(r"(?im)^\s*USER\s+(?!root\b|0\b)\S+", text))
        checks.append({"name": "Non-Root Container User", "passed": has_user})
        if not has_user:
            _add(
                "DOCKER-ROOT-USER",
                "Dockerfile Runs Container as Root User",
                "high",
                "CWE-250",
                "No non-root 'USER' directive found in Dockerfile.",
                "Create a dedicated unprivileged user (adduser --disabled-password appuser) and set 'USER appuser'.",
            )

    # Check 3: Privileged mode or Docker socket mount
    has_priv = bool(re.search(r"(?im)privileged\s*:\s*true", text))
    checks.append({"name": "No Privileged Containers", "passed": not has_priv})
    if has_priv:
        _add(
            "DOCKER-PRIVILEGED",
            "Container Configured with privileged: true (Host Escape Risk)",
            "critical",
            "CWE-250",
            "'privileged: true' grants full root capabilities on the Docker host.",
            "Remove 'privileged: true' and grant only minimal Linux capabilities via cap_add if needed.",
        )

    has_sock = "/var/run/docker.sock" in text
    checks.append({"name": "Docker Socket Not Mounted", "passed": not has_sock})
    if has_sock:
        _add(
            "DOCKER-SOCKET-MOUNT",
            "Host Docker Socket (/var/run/docker.sock) Mounted Inside Container",
            "critical",
            "CWE-269",
            "Mounting /var/run/docker.sock gives the container root-equivalent control over the host.",
            "Remove the docker.sock bind mount or isolate behind a read-only socket proxy.",
        )

    # Check 4: Hardcoded secrets in ENV / environment
    has_secret = bool(
        re.search(
            r"(?im)(?:ENV|PASSWORD|SECRET|API_KEY|PRIVATE_KEY|TOKEN)\s*[:=]\s*['\"]?[A-Za-z0-9_\-!@#$%^&*]{10,}",
            text,
        )
    )
    checks.append({"name": "No Hardcoded Secrets in Image/Compose", "passed": not has_secret})
    if has_secret:
        _add(
            "DOCKER-HARDCODED-SECRET",
            "Potential Hardcoded Secret in Container Config",
            "high",
            "CWE-798",
            "Sensitive credential assignment detected in Dockerfile ENV or compose environment block.",
            "Inject secrets at runtime via Docker Secrets, Vault, or external KMS — never bake into images.",
        )

    # Check 5: curl | sh
    has_pipe = bool(re.search(r"(?i)(?:curl|wget)[^\n|]+\|\s*(?:sh|bash)", text))
    checks.append({"name": "No Unverified curl|sh Installers", "passed": not has_pipe})
    if has_pipe:
        _add(
            "DOCKER-CURL-PIPE-SH",
            "Unverified Remote Script Piped Directly to Shell (curl | sh)",
            "high",
            "CWE-829",
            "RUN instruction pipes remote script directly into sh/bash without checksum verification.",
            "Download artifacts, verify SHA-256 checksums, or install via signed OS package repositories.",
        )

    # Check 6: Host network mode
    has_host_net = bool(re.search(r"(?im)network_mode\s*:\s*['\"]?host", text))
    checks.append({"name": "Isolated Container Networking", "passed": not has_host_net})
    if has_host_net:
        _add(
            "DOCKER-HOST-NET",
            "Container Uses network_mode: host",
            "medium",
            "CWE-284",
            "Container shares the host network namespace.",
            "Use an isolated bridge network and publish only required ports.",
        )

    persisted = await _persist_raw_findings(db=db, org_id=org_id, raw_findings=raw_findings)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.docker_audit",
            resource_type="container_config",
            resource_id=fname,
            details_redacted=f"Audited {fname}: {len(persisted)} finding(s)",
        )
    )
    await db.commit()

    return {
        "filename": fname,
        "checks": checks,
        "findings": [FindingOut.model_validate(f) for f in persisted],
    }


# ---------- 2. Deep Email Security & Spoofing Auditor (SPF / DMARC / DKIM / MTA-STS) ----------
class EmailSecurityRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=255)


def _dns_txt(name: str) -> list[str]:
    try:
        ans = dns.resolver.resolve(name, "TXT", lifetime=3.0)
        return ["".join(p.decode("utf-8", errors="ignore") for p in r.strings) for r in ans]
    except Exception:
        return []


def _dns_mx(name: str) -> list[str]:
    try:
        ans = dns.resolver.resolve(name, "MX", lifetime=3.0)
        return [str(r).strip() for r in ans]
    except Exception:
        return []


@router.post("/scans/email-security")
async def run_email_security_audit(
    org_id: uuid.UUID,
    payload: EmailSecurityRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    dom = (
        payload.domain.strip()
        .lower()
        .removeprefix("https://")
        .removeprefix("http://")
        .removeprefix("www.")
        .split("/")[0]
    )
    ScopePolicy().validate(
        ScanContext(
            tenant_id=str(org_id),
            asset_id="email-security",
            scope_policy_version="1.0",
            authorized_targets=(f"https://{dom}",),
        )
    )

    dkim_selectors = ["default", "google", "selector1", "selector2", "k1", "mail", "dkim"]
    results = await asyncio.gather(
        asyncio.to_thread(_dns_mx, dom),
        asyncio.to_thread(_dns_txt, dom),
        asyncio.to_thread(_dns_txt, f"_dmarc.{dom}"),
        asyncio.to_thread(_dns_txt, f"_mta-sts.{dom}"),
        *[asyncio.to_thread(_dns_txt, f"{sel}._domainkey.{dom}") for sel in dkim_selectors],
    )
    mx_records = results[0]
    root_txt = results[1]
    dmarc_txt = results[2]
    mta_sts_txt = results[3]
    dkim_found = []
    for sel, recs in zip(dkim_selectors, results[4:]):
        if any("v=dkim1" in r.lower() or "p=" in r.lower() for r in recs):
            dkim_found.append(sel)

    spf = next((t for t in root_txt if t.lower().startswith("v=spf1")), None)
    dmarc = next((t for t in dmarc_txt if t.lower().startswith("v=dmarc1")), None)
    mta_sts = next((t for t in mta_sts_txt if "v=stsv1" in t.lower()), None)

    score = 100
    raw_findings: list[RawFinding] = []
    if not spf:
        score -= 30
        raw_findings.append(
            RawFinding(
                rule_code="EMAIL-NO-SPF",
                title=f"Missing SPF Record on {dom}",
                category="Email Security",
                detection_method="email_security_audit",
                severity="high",
                confidence=9.5,
                location=f"DNS TXT {dom}",
                sanitized_evidence="No v=spf1 record published; attackers can spoof emails from this domain.",
                remediation="Publish an SPF TXT record listing authorized mail servers and ending with '-all' or '~all'.",
                cwe_id="CWE-290",
            )
        )
    elif "+all" in spf.lower():
        score -= 30
        raw_findings.append(
            RawFinding(
                rule_code="EMAIL-SPF-PLUS-ALL",
                title=f"Permissive SPF '+all' Allows Anyone to Spoof {dom}",
                category="Email Security",
                detection_method="email_security_audit",
                severity="critical",
                confidence=10.0,
                location=f"DNS TXT {dom}",
                sanitized_evidence=f"SPF record uses '+all': {spf[:160]}",
                remediation="Replace '+all' with '-all' (hard fail) or '~all' (soft fail).",
                cwe_id="CWE-290",
            )
        )

    if not dmarc:
        score -= 35
        raw_findings.append(
            RawFinding(
                rule_code="EMAIL-NO-DMARC",
                title=f"Missing DMARC Policy on _dmarc.{dom}",
                category="Email Security",
                detection_method="email_security_audit",
                severity="high",
                confidence=9.5,
                location=f"DNS TXT _dmarc.{dom}",
                sanitized_evidence="No v=DMARC1 record found.",
                remediation="Publish 'v=DMARC1; p=quarantine; rua=mailto:dmarc@domain' and progress to p=reject.",
                cwe_id="CWE-290",
            )
        )
    elif "p=none" in dmarc.lower():
        score -= 15
        raw_findings.append(
            RawFinding(
                rule_code="EMAIL-DMARC-NONE",
                title=f"DMARC Policy Set to Monitor-Only (p=none) on {dom}",
                category="Email Security",
                detection_method="email_security_audit",
                severity="medium",
                confidence=9.0,
                location=f"DNS TXT _dmarc.{dom}",
                sanitized_evidence=f"DMARC policy is p=none: {dmarc[:160]}",
                remediation="Upgrade DMARC policy from p=none to p=quarantine or p=reject once legitimate senders align.",
                cwe_id="CWE-290",
            )
        )

    if not dkim_found:
        score -= 15
    if not mta_sts:
        score -= 10

    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 55 else "D" if score >= 40 else "F"
    persisted = await _persist_raw_findings(db=db, org_id=org_id, raw_findings=raw_findings)
    await db.commit()

    return {
        "domain": dom,
        "score": max(0, score),
        "grade": grade,
        "mx_records": mx_records,
        "spf_record": spf,
        "dmarc_record": dmarc,
        "dkim_selectors_found": dkim_found,
        "mta_sts_record": mta_sts,
        "findings": [FindingOut.model_validate(f) for f in persisted],
    }


# ---------- 3. Prioritized Remediation Hub with Before/After Code Fixes ----------
FIX_TEMPLATES: dict[str, dict] = {
    "CWE-89": {
        "before": '$rows = DB::raw("SELECT * FROM users WHERE email = \'$email\'");',
        "after": '$rows = DB::select("SELECT * FROM users WHERE email = ?", [$email]);',
    },
    "CWE-798": {
        "before": '$aws_key = "AKIAZ9X8W7V6U5T4S3R2";',
        "after": '$aws_key = env("AWS_ACCESS_KEY_ID"); // Loaded from Vault / KMS',
    },
    "CWE-693": {
        "before": "# Missing security headers in Nginx",
        "after": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\nadd_header X-Frame-Options "DENY" always;\nadd_header X-Content-Type-Options "nosniff" always;',
    },
    "CWE-732": {
        "before": "chmod 644 /var/www/html/.env",
        "after": "chmod 640 /var/www/html/.env && chown www-data:www-data /var/www/html/.env",
    },
    "CWE-434": {
        "before": "# PHP executed inside /wp-content/uploads/",
        "after": "location ~* /(?:uploads|files)/.*\\.php$ { deny all; }",
    },
    "CWE-284": {
        "before": "bind-address = 0.0.0.0",
        "after": "bind-address = 127.0.0.1\n# + sudo ufw deny 3306/tcp",
    },
}


@router.get("/remediation/plan")
async def get_remediation_plan(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(
            select(Finding)
            .where(
                Finding.organization_id == org_id,
                Finding.status.in_(["open", "acknowledged", "in_progress", "reopened"]),
            )
            .order_by(Finding.priority_score.desc())
            .limit(30)
        )
    ).scalars().all()

    items = []
    for f in rows:
        tpl = FIX_TEMPLATES.get(f.cwe_id or "")
        items.append(
            {
                "id": str(f.id),
                "title": f.title,
                "severity": f.severity,
                "priority_score": f.priority_score,
                "cwe_id": f.cwe_id,
                "location": f.location,
                "status": f.status,
                "remediation": f.remediation,
                "code_fix": tpl,
            }
        )
    return {"total_open": len(items), "items": items}


# ---------- 4. CI/CD Deployment Security Gate & Pipeline Generator ----------
class CicdGateRequest(BaseModel):
    max_critical: int = Field(default=0, ge=0, le=50)
    max_high: int = Field(default=3, ge=0, le=100)
    provider: str = Field(default="github")  # github or gitlab


@router.post("/security/cicd-gate")
async def evaluate_cicd_gate(
    org_id: uuid.UUID,
    payload: CicdGateRequest,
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

    crit = sum(1 for f in open_findings if f.severity == "critical")
    high = sum(1 for f in open_findings if f.severity == "high")
    passed = crit <= payload.max_critical and high <= payload.max_high

    if payload.provider == "gitlab":
        yaml_snippet = (
            "securescan_gate:\n"
            "  stage: test\n"
            "  image: curlimages/curl:latest\n"
            "  script:\n"
            f"    - 'curl -sf -X POST \"$SECURESCAN_API/organizations/{org_id}/security/cicd-gate\" \\\n"
            "        -H \"Authorization: Bearer $SECURESCAN_TOKEN\" \\\n"
            "        -H \"Content-Type: application/json\" \\\n"
            f"        -d \"{{\\\"max_critical\\\":{payload.max_critical},\\\"max_high\\\":{payload.max_high}}}\" | grep -q \"\\\"passed\\\":true\"'\n"
        )
    else:
        yaml_snippet = (
            "name: SecureScan Security Gate\n"
            "on: [push, pull_request]\n"
            "jobs:\n"
            "  security-gate:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - name: Check SecureScan Deployment Policy\n"
            "        run: |\n"
            f"          RESP=$(curl -sf -X POST \"${{{{ secrets.SECURESCAN_API }}}}/organizations/{org_id}/security/cicd-gate\" \\\n"
            "            -H \"Authorization: Bearer ${{ secrets.SECURESCAN_TOKEN }}\" \\\n"
            "            -H \"Content-Type: application/json\" \\\n"
            f"            -d '{{\"max_critical\": {payload.max_critical}, \"max_high\": {payload.max_high}}}')\n"
            "          echo \"$RESP\" | grep -q '\"passed\":true'\n"
        )

    return {
        "passed": passed,
        "verdict": "PASS — Safe to Deploy" if passed else "BLOCKED — Policy Threshold Exceeded",
        "open_critical": crit,
        "open_high": high,
        "max_critical": payload.max_critical,
        "max_high": payload.max_high,
        "pipeline_yaml": yaml_snippet,
    }
