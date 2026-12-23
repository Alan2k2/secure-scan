import asyncio
from dataclasses import dataclass, field
import re

import httpx

from app.engines.base.context import RawFinding

COMMON_PORTS: list[tuple[int, str, bool]] = [
    (21, "FTP", True),
    (22, "SSH", False),
    (25, "SMTP", False),
    (80, "HTTP", False),
    (443, "HTTPS", False),
    (3306, "MySQL", True),
    (5432, "PostgreSQL", True),
    (6379, "Redis", True),
    (8080, "HTTP-Alt", False),
    (8443, "HTTPS-Alt", False),
]


@dataclass
class PortStatus:
    port: int
    service: str
    is_open: bool
    risky_if_public: bool


@dataclass
class ReconReport:
    target: str
    ports: list[PortStatus] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)
    has_robots_txt: bool = False
    has_security_txt: bool = False
    findings: list[RawFinding] = field(default_factory=list)


async def _check_port(host: str, port: int, service: str, risky: bool) -> PortStatus:
    try:
        conn = asyncio.open_connection(host, port)
        _, writer = await asyncio.wait_for(conn, timeout=1.8)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return PortStatus(port=port, service=service, is_open=True, risky_if_public=risky)
    except Exception:
        return PortStatus(port=port, service=service, is_open=False, risky_if_public=risky)


async def run_recon_and_port_scan(target: str) -> ReconReport:
    host = (
        target.strip()
        .lower()
        .removeprefix("https://")
        .removeprefix("http://")
        .split("/")[0]
        .split(":")[0]
    )
    report = ReconReport(target=host)

    # 1. Parallel safe TCP port checks
    port_results = await asyncio.gather(
        *[_check_port(host, p, svc, risky) for p, svc, risky in COMMON_PORTS]
    )
    report.ports = list(port_results)

    for ps in report.ports:
        if ps.is_open and ps.risky_if_public:
            report.findings.append(
                RawFinding(
                    rule_code=f"RECON-EXPOSED-PORT-{ps.port}",
                    title=f"Sensitive Service Port {ps.port} ({ps.service}) Exposed Publicly",
                    category="Network & Infrastructure",
                    detection_method="recon_port_scan",
                    severity="critical" if ps.port in {3306, 5432, 6379} else "high",
                    confidence=9.5,
                    location=f"{host}:{ps.port}",
                    sanitized_evidence=f"TCP handshake succeeded on public port {ps.port} ({ps.service}).",
                    remediation=f"Close port {ps.port} on the public firewall and restrict {ps.service} to private VPN/VPC.",
                    cwe_id="CWE-284",
                )
            )

    # 2. Technology & CMS Fingerprinting + robots.txt / security.txt
    techs: list[str] = []
    try:
        async with httpx.AsyncClient(
            timeout=6.0,
            follow_redirects=True,
            headers={"User-Agent": "SecureScan-Recon/0.2"},
        ) as client:
            resp = await client.get(f"https://{host}")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.text[:25000]

            if "wp-content" in body or "wp-includes" in body:
                techs.append("WordPress")
            if "woocommerce" in body.lower():
                techs.append("WooCommerce")
            if "laravel_session" in hdrs.get("set-cookie", "").lower() or "csrf-token" in body.lower():
                techs.append("Laravel / PHP")
            if "_next/static" in body:
                techs.append("Next.js / React")
            if "cf-ray" in hdrs:
                techs.append("Cloudflare CDN")
            if hdrs.get("server"):
                techs.append(f"Server: {hdrs['server'][:40]}")
            if hdrs.get("x-powered-by"):
                techs.append(f"Runtime: {hdrs['x-powered-by'][:40]}")
            m_gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', body, re.I)
            if m_gen:
                techs.append(f"Generator: {m_gen.group(1)[:50]}")

            rob = await client.get(f"https://{host}/robots.txt")
            report.has_robots_txt = rob.status_code == 200 and len(rob.text) > 5

            sec = await client.get(f"https://{host}/.well-known/security.txt")
            report.has_security_txt = sec.status_code == 200 and "contact:" in sec.text.lower()
            if not report.has_security_txt:
                report.findings.append(
                    RawFinding(
                        rule_code="RECON-NO-SECURITY-TXT",
                        title="Missing /.well-known/security.txt Disclosure Policy",
                        category="Governance & Disclosure",
                        detection_method="recon_port_scan",
                        severity="low",
                        confidence=8.5,
                        location=f"https://{host}/.well-known/security.txt",
                        sanitized_evidence="RFC 9116 security.txt file not found.",
                        remediation="Publish /.well-known/security.txt with a security contact and PGP key.",
                        cwe_id="CWE-1059",
                    )
                )
    except httpx.HTTPError:
        pass

    report.technologies = techs or ["Unidentified / Firewall-Protected"]
    return report
