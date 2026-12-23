import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
import socket
import ssl

import dns.resolver

from app.engines.base.context import RawFinding


@dataclass
class SslDnsReport:
    domain: str
    tls_supported: bool = False
    tls_version: str | None = None
    cert_subject: str | None = None
    cert_issuer: str | None = None
    cert_expires_at: str | None = None
    days_until_expiry: int | None = None
    a_records: list[str] = field(default_factory=list)
    mx_records: list[str] = field(default_factory=list)
    spf_record: str | None = None
    dmarc_record: str | None = None
    caa_records: list[str] = field(default_factory=list)
    findings: list[RawFinding] = field(default_factory=list)
    error: str | None = None


def _inspect_tls_sync(domain: str, port: int = 443) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((domain, port), timeout=6) as sock:
        with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
            cert = ssock.getpeercert()
            tls_ver = ssock.version()
            subject = dict(x[0] for x in cert.get("subject", ())).get("commonName")
            issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName")
            not_after = cert.get("notAfter")
            exp_dt = None
            days_left = None
            if not_after:
                exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc
                )
                days_left = (exp_dt - datetime.now(timezone.utc)).days
            return {
                "tls_version": tls_ver,
                "subject": subject,
                "issuer": issuer,
                "expires_at": exp_dt.isoformat() if exp_dt else not_after,
                "days_left": days_left,
            }


def _resolve_txt(name: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=5.0)
        return ["".join(part.decode("utf-8", errors="ignore") for part in r.strings) for r in answers]
    except Exception:
        return []


def _resolve_simple(name: str, rtype: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(name, rtype, lifetime=5.0)
        return [str(r).strip() for r in answers]
    except Exception:
        return []


async def inspect_ssl_and_dns(domain: str) -> SslDnsReport:
    clean_domain = domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0].split(":")[0]
    report = SslDnsReport(domain=clean_domain)

    # 1. TLS certificate inspection
    try:
        tls_info = await asyncio.to_thread(_inspect_tls_sync, clean_domain, 443)
        report.tls_supported = True
        report.tls_version = tls_info["tls_version"]
        report.cert_subject = tls_info["subject"]
        report.cert_issuer = tls_info["issuer"]
        report.cert_expires_at = tls_info["expires_at"]
        report.days_until_expiry = tls_info["days_left"]

        if tls_info["tls_version"] in {"TLSv1", "TLSv1.1", "SSLv3"}:
            report.findings.append(
                RawFinding(
                    rule_code="TLS-WEAK-PROTO",
                    title=f"Deprecated TLS Protocol Negotiated ({tls_info['tls_version']})",
                    category="Cryptography / Configuration",
                    detection_method="ssl_dns_audit",
                    severity="high",
                    confidence=9.5,
                    location=f"https://{clean_domain}:443",
                    sanitized_evidence=f"Server negotiated deprecated protocol {tls_info['tls_version']}.",
                    remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2 and TLS 1.3.",
                    cwe_id="CWE-327",
                )
            )
        if tls_info["days_left"] is not None and tls_info["days_left"] < 30:
            sev = "critical" if tls_info["days_left"] <= 0 else "high"
            report.findings.append(
                RawFinding(
                    rule_code="TLS-CERT-EXPIRY",
                    title="SSL/TLS Certificate Expired or Expiring Soon",
                    category="Cryptography / Configuration",
                    detection_method="ssl_dns_audit",
                    severity=sev,
                    confidence=10.0,
                    location=f"https://{clean_domain}:443",
                    sanitized_evidence=f"Certificate expires in {tls_info['days_left']} day(s) ({tls_info['expires_at']}).",
                    remediation="Renew the TLS certificate immediately and configure automated ACME/Let's Encrypt renewal.",
                    cwe_id="CWE-298",
                )
            )
    except Exception as exc:
        report.error = f"TLS check error: {exc}"
        report.findings.append(
            RawFinding(
                rule_code="TLS-UNAVAILABLE",
                title="HTTPS / TLS Handshake Failed or Unavailable",
                category="Cryptography / Configuration",
                detection_method="ssl_dns_audit",
                severity="high",
                confidence=8.0,
                location=f"https://{clean_domain}:443",
                sanitized_evidence=f"Could not establish verified TLS connection: {str(exc)[:160]}",
                remediation="Install a valid CA-signed TLS certificate on port 443.",
                cwe_id="CWE-319",
            )
        )

    # 2. DNS security records (A, MX, SPF, DMARC, CAA)
    a_recs, mx_recs, txt_recs, dmarc_recs, caa_recs = await asyncio.gather(
        asyncio.to_thread(_resolve_simple, clean_domain, "A"),
        asyncio.to_thread(_resolve_simple, clean_domain, "MX"),
        asyncio.to_thread(_resolve_txt, clean_domain),
        asyncio.to_thread(_resolve_txt, f"_dmarc.{clean_domain}"),
        asyncio.to_thread(_resolve_simple, clean_domain, "CAA"),
    )
    report.a_records = a_recs
    report.mx_records = mx_recs
    report.caa_records = caa_recs
    report.spf_record = next((t for t in txt_recs if t.lower().startswith("v=spf1")), None)
    report.dmarc_record = next((t for t in dmarc_recs if t.lower().startswith("v=dmarc1")), None)

    if not report.spf_record:
        report.findings.append(
            RawFinding(
                rule_code="DNS-NO-SPF",
                title="Missing DNS SPF Record (Email Spoofing Risk)",
                category="DNS & Infrastructure",
                detection_method="ssl_dns_audit",
                severity="medium",
                confidence=9.0,
                location=f"DNS TXT {clean_domain}",
                sanitized_evidence="No TXT record starting with 'v=spf1' found.",
                remediation="Publish an SPF TXT record restricting authorized mail senders (e.g. 'v=spf1 -all' if no mail is sent).",
                cwe_id="CWE-290",
            )
        )
    if not report.dmarc_record:
        report.findings.append(
            RawFinding(
                rule_code="DNS-NO-DMARC",
                title="Missing DNS DMARC Policy Record",
                category="DNS & Infrastructure",
                detection_method="ssl_dns_audit",
                severity="medium",
                confidence=9.0,
                location=f"DNS TXT _dmarc.{clean_domain}",
                sanitized_evidence="No DMARC policy found at _dmarc subdomain.",
                remediation="Publish a DMARC TXT record (e.g. 'v=DMARC1; p=quarantine; rua=mailto:security@domain').",
                cwe_id="CWE-290",
            )
        )
    if not report.caa_records:
        report.findings.append(
            RawFinding(
                rule_code="DNS-NO-CAA",
                title="Missing DNS CAA Record",
                category="DNS & Infrastructure",
                detection_method="ssl_dns_audit",
                severity="low",
                confidence=8.5,
                location=f"DNS CAA {clean_domain}",
                sanitized_evidence="No Certificate Authority Authorization (CAA) record configured.",
                remediation="Add a CAA record restricting which Certificate Authorities may issue certificates for this domain.",
                cwe_id="CWE-295",
            )
        )

    return report
