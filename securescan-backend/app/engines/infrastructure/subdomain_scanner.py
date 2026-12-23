import asyncio
from dataclasses import dataclass, field

import dns.resolver
import httpx

from app.engines.base.context import RawFinding

COMMON_SUBDOMAINS = [
    "www", "api", "app", "admin", "crm", "portal", "shop", "mail",
    "dev", "staging", "stage", "test", "beta", "vpn", "git", "db", "cdn", "docs",
]

RISKY_PREFIXES = ("dev.", "staging.", "stage.", "test.", "beta.", "admin.", "db.", "git.", "phpmyadmin.")


@dataclass
class DiscoveredSubdomain:
    subdomain: str
    ips: list[str]
    source: str
    risky: bool


@dataclass
class SubdomainReport:
    root_domain: str
    subdomains: list[DiscoveredSubdomain] = field(default_factory=list)
    findings: list[RawFinding] = field(default_factory=list)


def _resolve_a(host: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(host, "A", lifetime=2.5)
        return [str(r).strip() for r in answers]
    except Exception:
        return []


async def discover_subdomains(root_domain: str) -> SubdomainReport:
    root = (
        root_domain.strip()
        .lower()
        .removeprefix("https://")
        .removeprefix("http://")
        .removeprefix("www.")
        .split("/")[0]
        .split(":")[0]
    )
    report = SubdomainReport(root_domain=root)
    candidates: dict[str, str] = {f"{sub}.{root}": "dns_wordlist" for sub in COMMON_SUBDOMAINS}
    candidates[root] = "apex"

    # Passive Certificate Transparency lookup (crt.sh)
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.get(f"https://crt.sh/?q=%.{root}&output=json")
            if resp.status_code == 200:
                for row in resp.json()[:150]:
                    for name in str(row.get("name_value", "")).splitlines():
                        clean = name.strip().lower().lstrip("*.")
                        if clean.endswith(f".{root}") and clean not in candidates and len(candidates) < 60:
                            candidates[clean] = "crt.sh_ct"
    except Exception:
        pass

    async def _probe(host: str, src: str):
        ips = await asyncio.to_thread(_resolve_a, host)
        if not ips:
            return None
        risky = any(host.startswith(p) for p in RISKY_PREFIXES)
        return DiscoveredSubdomain(subdomain=host, ips=ips, source=src, risky=risky)

    resolved = await asyncio.gather(*[_probe(h, s) for h, s in candidates.items()])
    live = [item for item in resolved if item is not None]
    live.sort(key=lambda x: (not x.risky, x.subdomain))
    report.subdomains = live

    for sub in live:
        if sub.risky:
            report.findings.append(
                RawFinding(
                    rule_code=f"SURFACE-RISKY-{sub.subdomain.split('.')[0].upper()}",
                    title=f"Sensitive / Non-Production Subdomain Publicly Resolvable ({sub.subdomain})",
                    category="Attack Surface",
                    detection_method="subdomain_discovery",
                    severity="medium",
                    confidence=8.5,
                    location=sub.subdomain,
                    sanitized_evidence=f"Subdomain {sub.subdomain} resolves publicly to {', '.join(sub.ips)} (source: {sub.source}).",
                    remediation="Restrict non-production/admin subdomains behind VPN, Cloudflare Access, or IP allowlists.",
                    cwe_id="CWE-200",
                )
            )

    return report
