import base64
from datetime import datetime, timezone
import json
import math
import uuid

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.exceptions import NotFoundError
from app.engines.malware.log_anomaly_scanner import analyze_security_logs
from app.engines.secrets.entropy_scanner import shannon_entropy
from app.modules.authentication.dependencies import require_org_role
from app.modules.organizations.models import OrganizationMember
from app.modules.reports.models import AuditLog, SecurityEvent
from app.modules.reports.secops_models import SecurityIncident
from app.modules.scans.router import FindingOut, _persist_raw_findings

router = APIRouter(prefix="/organizations/{org_id}", tags=["secops-waf-crypto-ir"])

# In-memory Incident Response store per organization
_INCIDENTS: dict[str, list[dict]] = {}


# ---------- 1. Log Anomaly & Threat Intel Analyzer ----------
class LogAnalysisRequest(BaseModel):
    source_name: str = Field(default="nginx_access.log", max_length=120)
    log_content: str = Field(min_length=5, max_length=300_000)


@router.post("/scans/log-analysis")
async def run_log_anomaly_analysis(
    org_id: uuid.UUID,
    payload: LogAnalysisRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    res = analyze_security_logs(payload.log_content, source_name=payload.source_name)
    persisted = await _persist_raw_findings(db=db, org_id=org_id, raw_findings=res.findings)

    if res.findings:
        db.add(
            SecurityEvent(
                organization_id=org_id,
                event_type="log_anomaly",
                severity="high" if any(f.severity == "high" for f in res.findings) else "medium",
                summary=f"Log analysis on {payload.source_name}: {len(res.findings)} threat indicator(s) detected",
                redacted_payload=f"lines={res.total_lines}; attacks={res.attack_counts}",
            )
        )

    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="scan.log_analysis",
            resource_type="log_file",
            resource_id=payload.source_name,
            details_redacted=f"Analyzed {res.total_lines} lines in {payload.source_name}: {len(persisted)} finding(s)",
        )
    )
    await db.commit()

    return {
        "source_name": payload.source_name,
        "total_lines": res.total_lines,
        "top_source_ips": res.top_source_ips,
        "attack_counts": res.attack_counts,
        "suspicious_lines": res.suspicious_lines,
        "recommended_blocks": res.recommended_blocks,
        "findings": [FindingOut.model_validate(f) for f in persisted],
    }


# ---------- 2. WAF, Nginx, Apache, UFW & Fail2ban Hardening Rule Generator ----------
class WafGeneratorRequest(BaseModel):
    target_stack: str = Field(default="nginx")  # nginx, apache, ufw, fail2ban, csp
    domain: str = Field(default="example.com")
    block_ips: list[str] = Field(default_factory=list)
    wordpress_mode: bool = True


@router.post("/security/waf-generator")
async def generate_waf_and_firewall_rules(
    org_id: uuid.UUID,
    payload: WafGeneratorRequest,
    _membership: OrganizationMember = Depends(require_org_role()),
):
    ips = [ip.strip() for ip in payload.block_ips if ip.strip()]
    stack = payload.target_stack.lower()

    if stack == "nginx":
        deny_lines = "\n".join(f"deny {ip};" for ip in ips)
        wp_block = (
            "\n# Disable PHP execution inside WordPress uploads & block xmlrpc\n"
            "location ~* /(?:uploads|files)/.*\\.php$ { deny all; }\n"
            "location = /xmlrpc.php { deny all; }\n"
            if payload.wordpress_mode
            else ""
        )
        config = (
            f"# SecureScan Hardened Nginx Security Block for {payload.domain}\n"
            "server_tokens off;\n"
            "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n"
            "add_header X-Frame-Options \"DENY\" always;\n"
            "add_header X-Content-Type-Options \"nosniff\" always;\n"
            "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
            "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'none';\" always;\n\n"
            "# Block sensitive files (.env, .git, backups)\n"
            "location ~ /\\.(env|git|htaccess) { deny all; return 404; }\n"
            "location ~* \\.(bak|sql|swp|log)$ { deny all; return 404; }\n"
            f"{wp_block}\n"
            f"{('# Blocked abusive IPs\n' + deny_lines) if deny_lines else '# No custom IP blocks specified'}\n"
        )
    elif stack == "apache":
        deny_lines = "\n".join(f"Require not ip {ip}" for ip in ips)
        config = (
            f"# SecureScan Hardened Apache .htaccess for {payload.domain}\n"
            "ServerSignature Off\n"
            "<IfModule mod_headers.c>\n"
            "  Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\n"
            "  Header always set X-Frame-Options \"DENY\"\n"
            "  Header always set X-Content-Type-Options \"nosniff\"\n"
            "  Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n"
            "</IfModule>\n\n"
            "<FilesMatch \"^(\\.env|\\.git|wp-config\\.php|xmlrpc\\.php|readme\\.html|.*\\.sql|.*\\.bak)$\">\n"
            "  Require all denied\n"
            "</FilesMatch>\n"
            f"{('<RequireAll>\n  Require all granted\n  ' + deny_lines + '\n</RequireAll>') if deny_lines else ''}\n"
        )
    elif stack == "ufw":
        deny_lines = "\n".join(f"sudo ufw insert 1 deny from {ip} to any" for ip in ips)
        config = (
            "# SecureScan UFW Firewall Hardening Script\n"
            "sudo ufw default deny incoming\n"
            "sudo ufw default allow outgoing\n"
            "sudo ufw limit 22/tcp comment 'Rate-limited SSH'\n"
            "sudo ufw allow 80/tcp\n"
            "sudo ufw allow 443/tcp\n"
            "# Ensure MySQL (3306) and Redis (6379) stay private\n"
            "sudo ufw deny 3306/tcp\n"
            "sudo ufw deny 6379/tcp\n"
            f"{(deny_lines + '\n') if deny_lines else ''}"
            "sudo ufw enable && sudo ufw status verbose\n"
        )
    elif stack == "fail2ban":
        config = (
            "# /etc/fail2ban/jail.local — SecureScan SSH & Web Brute-Force Protection\n"
            "[DEFAULT]\n"
            "bantime = 1h\n"
            "findtime = 10m\n"
            "maxretry = 5\n\n"
            "[sshd]\n"
            "enabled = true\n"
            "port = ssh\n"
            "mode = aggressive\n\n"
            "[nginx-http-auth]\n"
            "enabled = true\n"
        )
    else:
        config = (
            f"# Recommended Content-Security-Policy for {payload.domain}\n"
            "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: https:; font-src 'self' data:; connect-src 'self' https:; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests;\n"
        )

    return {"target_stack": stack, "domain": payload.domain, "config": config}


# ---------- 3. Crypto & Auth Security Lab (JWT Inspector + Password Entropy Auditor) ----------
class JwtInspectRequest(BaseModel):
    token: str = Field(min_length=10, max_length=10_000)


def _b64url_decode(segment: str) -> dict:
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode()).decode("utf-8"))


@router.post("/security/jwt-inspect")
async def inspect_jwt_security(
    org_id: uuid.UUID,
    payload: JwtInspectRequest,
    _membership: OrganizationMember = Depends(require_org_role()),
):
    parts = payload.token.strip().split(".")
    if len(parts) != 3:
        return {"valid_structure": False, "issues": ["Invalid JWT format: expected 3 dot-separated segments."]}
    try:
        header = _b64url_decode(parts[0])
        claims = _b64url_decode(parts[1])
    except Exception as exc:
        return {"valid_structure": False, "issues": [f"Could not decode JWT JSON: {exc}"]}

    issues: list[dict] = []
    alg = str(header.get("alg", "")).lower()
    if alg in {"none", ""}:
        issues.append({"severity": "critical", "cwe": "CWE-327", "detail": "JWT uses 'alg: none' — signature bypass vulnerability!"})
    elif alg == "hs256":
        issues.append({"severity": "low", "cwe": "CWE-326", "detail": "Symmetric HS256 detected; ensure a >=256-bit secret or prefer RS256/EdDSA."})

    if "exp" not in claims:
        issues.append({"severity": "high", "cwe": "CWE-613", "detail": "JWT has no 'exp' (expiration) claim — stolen tokens remain valid forever."})
    else:
        try:
            exp_dt = datetime.fromtimestamp(int(claims["exp"]), tz=timezone.utc)
            if exp_dt < datetime.now(timezone.utc):
                issues.append({"severity": "medium", "cwe": "CWE-613", "detail": f"Token is already expired ({exp_dt.isoformat()})."})
        except Exception:
            pass

    for sensitive_key in ("password", "secret", "ssn", "credit_card", "private_key"):
        if any(sensitive_key in str(k).lower() for k in claims.keys()):
            issues.append({"severity": "high", "cwe": "CWE-200", "detail": f"Sensitive key '{sensitive_key}' found inside unencrypted JWT payload!"})

    return {
        "valid_structure": True,
        "header": header,
        "claims": claims,
        "issues": issues,
    }


class PasswordAuditRequest(BaseModel):
    password: str = Field(min_length=1, max_length=256)


@router.post("/security/password-audit")
async def audit_password_strength(
    org_id: uuid.UUID,
    payload: PasswordAuditRequest,
    _membership: OrganizationMember = Depends(require_org_role()),
):
    pw = payload.password
    entropy_per_char = shannon_entropy(pw)
    total_bits = round(entropy_per_char * len(pw), 1)

    charset = 0
    if any(c.islower() for c in pw):
        charset += 26
    if any(c.isupper() for c in pw):
        charset += 26
    if any(c.isdigit() for c in pw):
        charset += 10
    if any(not c.isalnum() for c in pw):
        charset += 32
    pool_bits = round(len(pw) * math.log2(max(1, charset)), 1)

    recommendations: list[str] = []
    if len(pw) < 12:
        recommendations.append("Use at least 12–16 characters.")
    if not any(c.isupper() for c in pw) or not any(c.islower() for c in pw):
        recommendations.append("Mix uppercase and lowercase characters.")
    if not any(c.isdigit() for c in pw):
        recommendations.append("Include numeric digits.")
    if not any(not c.isalnum() for c in pw):
        recommendations.append("Include special symbols.")

    rating = "Strong" if pool_bits >= 75 and len(pw) >= 12 else ("Moderate" if pool_bits >= 50 else "Weak")
    return {
        "length": len(pw),
        "shannon_entropy_bits": total_bits,
        "pool_entropy_bits": pool_bits,
        "rating": rating,
        "recommended_hash": "Argon2id (memory_cost=65536, time_cost=3, parallelism=2)",
        "recommendations": recommendations,
    }


# ---------- 4. Incident Response & Playbooks ----------
IR_PLAYBOOKS = [
    {
        "id": "pb-wp-webshell",
        "title": "WordPress Webshell / Malware Compromise",
        "severity": "critical",
        "steps": [
            "Place site in maintenance mode or isolate affected server via UFW.",
            "Quarantine unauthorized PHP files in wp-content/uploads/ and capture SHA-256 hashes.",
            "Rotate WordPress salts, MySQL DB credentials, and all admin/SSH passwords.",
            "Reinstall WordPress core and update all plugins/themes from trusted sources.",
            "Review /var/log/nginx/access.log for initial upload/RCE vector and re-run SSH Malware Audit.",
        ],
    },
    {
        "id": "pb-sqli-breach",
        "title": "SQL Injection Vulnerability & Data Exposure",
        "severity": "critical",
        "steps": [
            "Deploy immediate WAF rule blocking SQLi payloads on the affected route.",
            "Replace raw SQL concatenation / DB::raw / unprepared $wpdb queries with parameterized bindings.",
            "Audit MySQL user grants and revoke SUPER / wildcard '%' host privileges.",
            "Inspect database audit logs for unauthorized SELECT/DUMP activity.",
            "Verify fix with targeted SAST rescan and mark finding Verified.",
        ],
    },
    {
        "id": "pb-env-leak",
        "title": "Exposed .env / Secret Credential Leak",
        "severity": "high",
        "steps": [
            "Block /.env and /.git in Nginx/Apache immediately and fix permissions (chmod 640).",
            "Revoke and rotate every leaked API key, AWS key, Stripe key, and DB password.",
            "Move secrets into HashiCorp Vault / managed KMS and scrub git history if committed.",
            "Monitor cloud/provider audit logs for unauthorized key usage.",
        ],
    },
]


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    severity: str = Field(default="high")
    playbook_id: str | None = None
    notes: str | None = None


class IncidentStatusPatch(BaseModel):
    status: str = Field(pattern="^(open|investigating|contained|eradicated|closed)$")


@router.get("/incidents")
async def list_incidents_and_playbooks(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(
            select(SecurityIncident)
            .where(SecurityIncident.organization_id == org_id)
            .order_by(SecurityIncident.created_at.desc())
        )
    ).scalars().all()
    return {
        "incidents": [
            {
                "id": str(i.id),
                "title": i.title,
                "severity": i.severity,
                "status": i.status,
                "playbook_id": i.playbook_id,
                "notes": i.notes or "",
                "created_at": i.created_at.isoformat(),
            }
            for i in rows
        ],
        "playbooks": IR_PLAYBOOKS,
    }


@router.post("/incidents", status_code=status.HTTP_201_CREATED)
async def create_incident(
    org_id: uuid.UUID,
    payload: IncidentCreate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    inc = SecurityIncident(
        organization_id=org_id,
        title=payload.title.strip(),
        severity=payload.severity,
        status="open",
        playbook_id=payload.playbook_id,
        notes=payload.notes or "",
    )
    db.add(inc)
    await db.flush()
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="incident.create",
            resource_type="incident",
            resource_id=str(inc.id),
            details_redacted=f"Opened {payload.severity} incident: {payload.title}",
        )
    )
    await db.commit()
    await db.refresh(inc)
    return {
        "id": str(inc.id),
        "title": inc.title,
        "severity": inc.severity,
        "status": inc.status,
        "playbook_id": inc.playbook_id,
        "notes": inc.notes or "",
        "created_at": inc.created_at.isoformat(),
    }


@router.patch("/incidents/{incident_id}")
async def update_incident_status(
    org_id: uuid.UUID,
    incident_id: uuid.UUID,
    payload: IncidentStatusPatch,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    inc = (
        await db.execute(
            select(SecurityIncident).where(
                SecurityIncident.id == incident_id, SecurityIncident.organization_id == org_id
            )
        )
    ).scalar_one_or_none()
    if not inc:
        raise NotFoundError("Incident not found")
    inc.status = payload.status
    await db.commit()
    return {
        "id": str(inc.id),
        "title": inc.title,
        "severity": inc.severity,
        "status": inc.status,
        "playbook_id": inc.playbook_id,
        "notes": inc.notes or "",
        "created_at": inc.created_at.isoformat(),
    }
