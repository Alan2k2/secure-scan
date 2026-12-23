from datetime import datetime, timezone
import hashlib
import uuid

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.ssh.client import AsyncSSHConnector, parse_ssh_target
from app.core.database import get_db
from app.core.exceptions import NotFoundError
from app.core.scoring import compute_business_priority
from app.modules.authentication.dependencies import require_org_role
from app.modules.connections.models import Connection
from app.modules.organizations.models import OrganizationMember
from app.modules.reports.models import AuditLog
from app.modules.scans.models import ScanJob, ScanRun
from app.modules.servers.models import Server
from app.modules.vulnerabilities.models import Finding, SoftwareComponent
from app.modules.vulnerabilities.router import KNOWN_ADVISORIES

router = APIRouter(prefix="/organizations/{org_id}/servers", tags=["servers"])


class ServerCreate(BaseModel):
    name: str = Field(min_length=2, max_length=255)
    hostname: str = Field(min_length=3, max_length=255)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    os_family: str | None = Field(default="Ubuntu 24.04 LTS")
    web_server: str | None = Field(default="Nginx")


class ServerResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    hostname: str
    ssh_port: int
    os_family: str | None
    web_server: str | None
    status: str

    model_config = {"from_attributes": True}


class ServerAuditRequest(BaseModel):
    root_ssh_enabled: bool = False
    password_auth_enabled: bool = True
    firewall_active: bool = True
    unattended_upgrades: bool = True


class ServerAuditResponse(BaseModel):
    server_id: uuid.UUID
    status: str
    findings_created: int
    summary: str


@router.get("", response_model=list[ServerResponse])
async def list_servers(
    org_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role()),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Server).where(Server.organization_id == org_id).order_by(Server.created_at.desc())
    )
    return [ServerResponse.model_validate(s) for s in result.scalars().all()]


@router.post("", response_model=ServerResponse, status_code=status.HTTP_201_CREATED)
async def create_server(
    org_id: uuid.UUID,
    payload: ServerCreate,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    server = Server(
        organization_id=org_id,
        name=payload.name.strip(),
        hostname=payload.hostname.strip(),
        ssh_port=payload.ssh_port,
        os_family=payload.os_family,
        web_server=payload.web_server,
        status="connected",
    )
    db.add(server)
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="server.create",
            resource_type="server",
            resource_id=str(server.id),
            details_redacted=f"Registered server {payload.name} ({payload.hostname}:{payload.ssh_port})",
        )
    )
    await db.commit()
    await db.refresh(server)
    return ServerResponse.model_validate(server)


@router.post("/{server_id}/audit", response_model=ServerAuditResponse)
async def run_server_hardening_audit(
    org_id: uuid.UUID,
    server_id: uuid.UUID,
    payload: ServerAuditRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Server).where(Server.id == server_id, Server.organization_id == org_id)
    )
    server = result.scalar_one_or_none()
    if not server:
        raise NotFoundError("Server not found")

    checks: list[tuple[bool, str, str, str, float, str, str]] = [
        (
            payload.root_ssh_enabled,
            "SRV-SSH-ROOT",
            "SSH Direct Root Login Permitted",
            "high",
            8.5,
            "PermitRootLogin is enabled in sshd_config.",
            "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and use a dedicated least-privilege account.",
        ),
        (
            payload.password_auth_enabled,
            "SRV-SSH-PASS",
            "SSH Password Authentication Enabled",
            "medium",
            6.5,
            "PasswordAuthentication is enabled; key-based SSH is recommended.",
            "Set 'PasswordAuthentication no' and enforce ED25519 SSH keys.",
        ),
        (
            not payload.firewall_active,
            "SRV-FW-OFF",
            "Host Firewall Inactive",
            "high",
            8.0,
            "No active UFW/nftables host firewall policy detected.",
            "Enable UFW/nftables and restrict inbound ports to 80, 443, and allowlisted SSH.",
        ),
        (
            not payload.unattended_upgrades,
            "SRV-PATCH-AUTO",
            "Automatic Security Updates Disabled",
            "low",
            3.5,
            "Unattended security updates are not enabled on the host.",
            "Enable unattended-upgrades for OS security patches.",
        ),
    ]

    created = 0
    for triggered, code, title, sev, v_score, evidence, remediation in checks:
        if not triggered:
            continue
        fp = hashlib.sha256(f"{org_id}:{server.id}:{code}".encode()).hexdigest()[:32]
        existing = (
            await db.execute(
                select(Finding).where(Finding.organization_id == org_id, Finding.fingerprint == fp)
            )
        ).scalar_one_or_none()
        if existing:
            continue
        prio = compute_business_priority(v_score, 7.0, 7.5, 9.0)
        db.add(
            Finding(
                organization_id=org_id,
                fingerprint=fp,
                title=title,
                category="Server Hardening",
                cwe_id="CWE-16",
                detection_method="configuration_audit",
                location=f"{server.hostname}:{server.ssh_port}",
                priority_score=prio.score,
                severity=sev,
                confidence=9.0,
                status="open",
                sanitized_evidence=evidence,
                remediation=remediation,
            )
        )
        created += 1

    server.status = "audited"
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="server.audit",
            resource_type="server",
            resource_id=str(server.id),
            details_redacted=f"Server hardening audit completed ({created} new findings)",
        )
    )
    await db.commit()

    return ServerAuditResponse(
        server_id=server.id,
        status=server.status,
        findings_created=created,
        summary=f"Hardening audit completed on {server.name} with {created} new finding(s).",
    )


class SshAuditRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    auth_method: str = Field(default="key")  # "key" or "password"
    private_key: str | None = None
    password: str | None = None
    authorized_directories: list[str] = Field(default_factory=lambda: ["/var/www/html"])
    expected_host_fingerprint: str | None = None


class CodebaseSecurityCheckOut(BaseModel):
    name: str
    passed: bool
    detail: str


class WordPressPluginOut(BaseModel):
    name: str
    version: str
    directory: str


class DiscoveredAppOut(BaseModel):
    directory: str
    domains: list[str] = []
    frameworks: list[str]
    sensitive_files: list[str]
    source_files_scanned: int = 0
    file_summary: str = ""
    wp_version: str | None = None
    wp_plugins: list[WordPressPluginOut] = []
    plugin_error_lines: list[str] = []
    security_checks: list[CodebaseSecurityCheckOut] = []


class SshFindingOut(BaseModel):
    title: str
    category: str
    cwe_id: str | None
    severity: str
    priority_score: float
    location: str
    sanitized_evidence: str
    remediation: str


class SshAuditResponse(BaseModel):
    connected: bool
    host_key_fingerprint: str | None = None
    ssh_user: str | None = None
    is_root: bool = False
    os_info: str | None = None
    web_server_detected: str | None = None
    open_ports: list[str] = []
    discovered_domains: list[str] = []
    discovered_apps: list[DiscoveredAppOut] = []
    vhosts: list[str] = []
    findings: list[SshFindingOut] = []
    category_summary: dict[str, int] = {}
    logs: list[str] = []
    findings_persisted: int = 0
    connection_disposed: bool = True
    error: str | None = None


SEVERITY_V = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5}


class SshQuickAuditRequest(BaseModel):
    ssh_target: str = Field(min_length=3, max_length=255)  # e.g. "ssh root@187.127.139.27"
    auth_method: str = Field(default="password")  # "password" or "key"
    password: str | None = None
    private_key: str | None = None
    authorized_directories: list[str] = Field(default_factory=lambda: ["/var/www/html", "/var/www"])
    expected_host_fingerprint: str | None = None


class SshLogCheckRequest(BaseModel):
    ssh_target: str = Field(min_length=3, max_length=255)
    auth_method: str = Field(default="password")
    password: str | None = None
    private_key: str | None = None


class SshLogCheckResponse(BaseModel):
    connected: bool
    hostname: str | None = None
    uptime_health: str | None = None
    disk_usage: list[str] = []
    failed_ssh_logins: list[str] = []
    cron_jobs: list[str] = []
    running_services: list[str] = []
    error: str | None = None


@router.post("/ssh-log-check", response_model=SshLogCheckResponse)
async def run_ssh_log_and_health_check(
    org_id: uuid.UUID,
    payload: SshLogCheckRequest,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
):
    import asyncssh

    try:
        username, hostname, port = parse_ssh_target(payload.ssh_target)
    except ValueError as exc:
        return SshLogCheckResponse(connected=False, error=str(exc))

    kwargs: dict = {"host": hostname, "port": port, "username": username, "known_hosts": None, "connect_timeout": 15}
    if payload.auth_method == "key" and payload.private_key:
        kwargs["client_keys"] = [asyncssh.import_private_key(payload.private_key.strip())]
    elif payload.password:
        kwargs["password"] = payload.password
    else:
        return SshLogCheckResponse(connected=False, error="Provide SSH password or private key.")

    try:
        async with asyncssh.connect(**kwargs) as conn:
            uptime = (await conn.run("uptime && free -h | awk 'NR<=2'", check=False)).stdout.strip()
            disk = [
                l.strip()
                for l in ((await conn.run("df -h --output=target,size,used,avail,pcent | head -n 10", check=False)).stdout or "").splitlines()
                if l.strip()
            ]
            failed_ssh = [
                l.strip()
                for l in (
                    (
                        await conn.run(
                            "grep -iE 'Failed password|Invalid user' /var/log/auth.log /var/log/secure 2>/dev/null | tail -n 15 || true",
                            check=False,
                        )
                    ).stdout
                    or ""
                ).splitlines()
                if l.strip()
            ]
            crons = [
                l.strip()
                for l in (
                    (
                        await conn.run(
                            "grep -vhE '^\\s*(#|$)' /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* 2>/dev/null | head -n 25 || true",
                            check=False,
                        )
                    ).stdout
                    or ""
                ).splitlines()
                if l.strip()
            ]
            services = [
                l.strip()
                for l in (
                    (
                        await conn.run(
                            "ps -eo pid,user,pcpu,pmem,comm --sort=-pmem | grep -iE 'nginx|apache|httpd|mysql|mariadb|postgres|redis|php|node|python|docker' | head -n 20 || true",
                            check=False,
                        )
                    ).stdout
                    or ""
                ).splitlines()
                if l.strip()
            ]
            return SshLogCheckResponse(
                connected=True,
                hostname=hostname,
                uptime_health=uptime,
                disk_usage=disk,
                failed_ssh_logins=failed_ssh,
                cron_jobs=crons,
                running_services=services,
            )
    except Exception as exc:
        return SshLogCheckResponse(connected=False, error=f"SSH log check failed: {exc}")


@router.delete("/{server_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_server(
    org_id: uuid.UUID,
    server_id: uuid.UUID,
    _membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    server = (
        await db.execute(select(Server).where(Server.id == server_id, Server.organization_id == org_id))
    ).scalar_one_or_none()
    if not server:
        raise NotFoundError("Server not found")
    await db.delete(server)
    await db.commit()


@router.post("/ssh-quick-audit", response_model=SshAuditResponse)
async def run_quick_ssh_audit(
    org_id: uuid.UUID,
    payload: SshQuickAuditRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    try:
        username, hostname, port = parse_ssh_target(payload.ssh_target)
    except ValueError as exc:
        return SshAuditResponse(connected=False, error=str(exc))

    # Find or auto-register the server in this organization
    server = (
        await db.execute(
            select(Server).where(
                Server.organization_id == org_id,
                Server.hostname == hostname,
                Server.ssh_port == port,
            )
        )
    ).scalar_one_or_none()
    if not server:
        server = Server(
            organization_id=org_id,
            name=hostname,
            hostname=hostname,
            ssh_port=port,
            os_family="Linux",
            web_server="Auto-detect",
            status="connecting",
        )
        db.add(server)
        await db.commit()
        await db.refresh(server)

    return await run_live_ssh_audit(
        org_id=org_id,
        server_id=server.id,
        payload=SshAuditRequest(
            username=username,
            auth_method=payload.auth_method,
            password=payload.password,
            private_key=payload.private_key,
            authorized_directories=payload.authorized_directories,
            expected_host_fingerprint=payload.expected_host_fingerprint,
        ),
        membership=membership,
        db=db,
    )


@router.post("/{server_id}/ssh-audit", response_model=SshAuditResponse)
async def run_live_ssh_audit(
    org_id: uuid.UUID,
    server_id: uuid.UUID,
    payload: SshAuditRequest,
    membership: OrganizationMember = Depends(require_org_role("owner", "security_admin")),
    db: AsyncSession = Depends(get_db),
):
    server = (
        await db.execute(
            select(Server).where(Server.id == server_id, Server.organization_id == org_id)
        )
    ).scalar_one_or_none()
    if not server:
        raise NotFoundError("Server not found in this organization")

    connector = AsyncSSHConnector()
    try:
        result = await connector.run_audit(
            hostname=server.hostname,
            port=server.ssh_port,
            username=payload.username.strip(),
            private_key=payload.private_key if payload.auth_method == "key" else None,
            password=payload.password if payload.auth_method == "password" else None,
            authorized_directories=payload.authorized_directories,
            expected_host_fingerprint=payload.expected_host_fingerprint,
        )
    except ValueError as exc:
        return SshAuditResponse(connected=False, error=str(exc))

    if not result.connected:
        db.add(
            AuditLog(
                organization_id=org_id,
                actor_user_id=membership.user_id,
                action="server.ssh_audit_failed",
                resource_type="server",
                resource_id=str(server.id),
                details_redacted=f"SSH audit failed on {server.hostname}:{server.ssh_port}: {result.error}",
            )
        )
        await db.commit()
        return SshAuditResponse(
            connected=False,
            host_key_fingerprint=result.host_key_fingerprint,
            error=result.error,
        )

    # Record non-secret connection metadata (NEVER store raw SSH key/password in DB)
    db.add(
        Connection(
            organization_id=org_id,
            server_id=server.id,
            connection_type="ssh",
            label=f"SSH {payload.username}@{server.hostname}:{server.ssh_port}",
            vault_ref="ephemeral://disposed-after-scan",
            authorized_directories=",".join(payload.authorized_directories),
            host_key_fingerprint=result.host_key_fingerprint,
            status="verified",
        )
    )

    now = datetime.now(timezone.utc)
    job = ScanJob(organization_id=org_id, server_id=server.id, profile="ssh_live_audit", status="active")
    db.add(job)
    await db.flush()

    db.add(
        ScanRun(
            organization_id=org_id,
            scan_job_id=job.id,
            triggered_by_user_id=membership.user_id,
            correlation_id=f"ssh-{uuid.uuid4().hex[:10]}",
            status="completed",
            started_at=now,
            completed_at=datetime.now(timezone.utc),
            coverage_notes=f"Live AsyncSSH audit on {server.hostname}:{server.ssh_port} ({len(result.findings)} finding(s))",
        )
    )

    out_findings: list[SshFindingOut] = []
    persisted_count = 0
    seen_fps: set[str] = set()
    for raw in result.findings:
        v_score = SEVERITY_V.get(raw.severity, 5.0)
        prio = compute_business_priority(v_score, 7.5, 8.0, raw.confidence)
        fp = hashlib.sha256(f"{org_id}:{server.id}:{raw.rule_code}:{raw.location}".encode()).hexdigest()[:32]
        if fp not in seen_fps:
            seen_fps.add(fp)
            existing = (
                await db.execute(
                    select(Finding).where(Finding.organization_id == org_id, Finding.fingerprint == fp)
                )
            ).scalars().first()
            if not existing:
                db.add(
                    Finding(
                        organization_id=org_id,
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
                    )
                )
                persisted_count += 1

        out_findings.append(
            SshFindingOut(
                title=raw.title,
                category=raw.category,
                cwe_id=raw.cwe_id,
                severity=raw.severity,
                priority_score=prio.score,
                location=raw.location,
                sanitized_evidence=raw.sanitized_evidence,
                remediation=raw.remediation,
            )
        )

    # Auto-persist discovered WordPress core & plugins to SoftwareComponent inventory (deduplicated)
    existing_comps = (
        await db.execute(
            select(SoftwareComponent).where(SoftwareComponent.organization_id == org_id)
        )
    ).scalars().all()
    seen_comps = {(c.name.lower(), c.installed_version) for c in existing_comps}

    for app in result.discovered_apps:
        if app.wp_version and ("wordpress", app.wp_version) not in seen_comps:
            seen_comps.add(("wordpress", app.wp_version))
            patched, adv = KNOWN_ADVISORIES.get("wordpress", (None, None))
            is_vuln = bool(patched and app.wp_version < patched)
            db.add(
                SoftwareComponent(
                    organization_id=org_id,
                    component_type="cms_core",
                    name="WordPress",
                    installed_version=app.wp_version,
                    patched_version=patched,
                    is_vulnerable=is_vuln,
                    advisory_ref=adv if is_vuln else None,
                )
            )
        for plug in app.wp_plugins[:25]:
            key = (plug.name.lower(), plug.version)
            if key in seen_comps:
                continue
            seen_comps.add(key)
            patched, adv = KNOWN_ADVISORIES.get(plug.name.lower(), (None, None))
            is_vuln = bool(patched and plug.version != "unknown" and plug.version < patched)
            db.add(
                SoftwareComponent(
                    organization_id=org_id,
                    component_type="plugin",
                    name=plug.name,
                    installed_version=plug.version,
                    patched_version=patched,
                    is_vulnerable=is_vuln,
                    advisory_ref=adv if is_vuln else None,
                )
            )

    server.os_family = result.os_info or server.os_family
    if result.web_server_detected and result.web_server_detected != "Unknown":
        server.web_server = result.web_server_detected[:60]
    server.status = "audited"
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=membership.user_id,
            action="server.ssh_audit_completed",
            resource_type="server",
            resource_id=str(server.id),
            details_redacted=f"Live SSH audit on {server.hostname} (user={result.ssh_user}): {len(out_findings)} finding(s)",
        )
    )
    await db.commit()

    return SshAuditResponse(
        connected=True,
        host_key_fingerprint=result.host_key_fingerprint,
        ssh_user=result.ssh_user,
        is_root=result.is_root,
        os_info=result.os_info,
        web_server_detected=result.web_server_detected,
        open_ports=result.open_ports,
        discovered_domains=result.discovered_domains,
        discovered_apps=[
            DiscoveredAppOut(
                directory=a.directory,
                domains=a.domains,
                frameworks=a.frameworks,
                sensitive_files=a.sensitive_files,
                source_files_scanned=a.source_files_scanned,
                file_summary=a.file_summary,
                wp_version=a.wp_version,
                wp_plugins=[
                    WordPressPluginOut(name=p.name, version=p.version, directory=p.directory)
                    for p in a.wp_plugins
                ],
                plugin_error_lines=a.plugin_error_lines,
                security_checks=[
                    CodebaseSecurityCheckOut(name=c.name, passed=c.passed, detail=c.detail)
                    for c in a.security_checks
                ],
            )
            for a in result.discovered_apps
        ],
        vhosts=result.vhosts,
        findings=out_findings,
        category_summary=result.category_summary,
        logs=result.logs,
        findings_persisted=persisted_count,
        connection_disposed=True,
    )
