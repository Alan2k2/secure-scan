from datetime import datetime, timezone
import time
from urllib.parse import urlparse

import httpx

from app.engines.base.context import RawFinding, ScanContext
from app.engines.base.scanner import BaseScanner

REQUIRED_SECURITY_HEADERS: list[tuple[str, str, str, str, str]] = [
    (
        "DAST-HDR-HSTS",
        "strict-transport-security",
        "Missing Strict-Transport-Security (HSTS) Header",
        "medium",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on HTTPS responses.",
    ),
    (
        "DAST-HDR-CSP",
        "content-security-policy",
        "Missing Content-Security-Policy (CSP) Header",
        "medium",
        "Define a strict Content-Security-Policy to mitigate XSS and unauthorized script execution.",
    ),
    (
        "DAST-HDR-XFO",
        "x-frame-options",
        "Missing Clickjacking Protection (X-Frame-Options)",
        "low",
        "Set 'X-Frame-Options: DENY' or CSP 'frame-ancestors' to prevent clickjacking.",
    ),
    (
        "DAST-HDR-XCTO",
        "x-content-type-options",
        "Missing X-Content-Type-Options: nosniff Header",
        "low",
        "Set 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing attacks.",
    ),
    (
        "DAST-HDR-REFERRER",
        "referrer-policy",
        "Missing Referrer-Policy Header",
        "low",
        "Set 'Referrer-Policy: strict-origin-when-cross-origin' to minimize URL leakage.",
    ),
]


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S UTC")


class PassiveWebScanner(BaseScanner):
    """
    Algorithm 4 (securescan.pdf p. 11): Non-destructive passive HTTPS/TLS, header, cookie & CORS check
    with step-by-step execution logs and HTTP response telemetry.
    """

    name = "dast_passive"

    async def scan_url(self, url: str) -> tuple[list[RawFinding], dict]:
        findings: list[RawFinding] = []
        logs: list[str] = []
        t0 = time.perf_counter()

        logs.append(f"[{_ts()}] [INIT] Starting passive non-destructive web scan for {url}")
        meta: dict = {
            "url": url,
            "final_url": url,
            "reachable": False,
            "status_code": None,
            "elapsed_ms": 0,
            "headers_checked": [],
            "response_headers": {},
            "logs": logs,
        }

        if url.startswith("http://"):
            logs.append(f"[{_ts()}] [WARN] Plaintext http:// scheme detected on {url}")
            findings.append(
                RawFinding(
                    rule_code="DAST-NO-HTTPS",
                    title="Website Accessed Over Unencrypted HTTP",
                    category="Cryptography / Configuration",
                    detection_method="dast_passive",
                    severity="high",
                    confidence=9.5,
                    location=url,
                    sanitized_evidence="Target URL uses plaintext http:// scheme.",
                    remediation="Enforce HTTPS with TLS 1.2+ and redirect all HTTP traffic to HTTPS.",
                    cwe_id="CWE-319",
                )
            )

        orig_host = (urlparse(url).hostname or "").lower().removeprefix("www.")

        try:
            async with httpx.AsyncClient(
                timeout=10.0,
                follow_redirects=False,
                headers={"User-Agent": "SecureScan-PassiveAuditor/0.2"},
            ) as client:
                logs.append(f"[{_ts()}] [HTTP] GET {url}")
                resp = await client.get(url)

                # Follow up to 2 safe same-domain redirects (e.g. apex -> www or http -> https)
                hops = 0
                while resp.is_redirect and hops < 2:
                    loc = resp.headers.get("location")
                    if not loc:
                        break
                    next_url = str(resp.url.join(loc))
                    next_host = (urlparse(next_url).hostname or "").lower().removeprefix("www.")
                    if next_host != orig_host:
                        logs.append(f"[{_ts()}] [SCOPE] Stopped redirect to external host: {next_url}")
                        break
                    logs.append(f"[{_ts()}] [HTTP] Redirect {resp.status_code} -> GET {next_url}")
                    resp = await client.get(next_url)
                    hops += 1

                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                meta["reachable"] = True
                meta["status_code"] = resp.status_code
                meta["final_url"] = str(resp.url)
                meta["elapsed_ms"] = elapsed_ms
                logs.append(
                    f"[{_ts()}] [HTTP] Final response: HTTP {resp.status_code} ({elapsed_ms} ms) at {resp.url}"
                )

                lower_headers = {k.lower(): v for k, v in resp.headers.items()}
                meta["headers_checked"] = sorted(lower_headers.keys())
                # Sanitize cookie values out of displayed headers
                meta["response_headers"] = {
                    k: ("<redacted>" if k.lower() == "set-cookie" else v[:200])
                    for k, v in resp.headers.items()
                }
                logs.append(
                    f"[{_ts()}] [CHECK] Inspecting {len(lower_headers)} HTTP response headers..."
                )

                for rule_code, header_name, title, severity, remediation in REQUIRED_SECURITY_HEADERS:
                    if header_name not in lower_headers:
                        logs.append(f"[{_ts()}] [FINDING] Missing header: {header_name} ({severity})")
                        findings.append(
                            RawFinding(
                                rule_code=rule_code,
                                title=title,
                                category="Browser and API",
                                detection_method="dast_passive",
                                severity=severity,
                                confidence=9.0,
                                location=str(resp.url),
                                sanitized_evidence=f"HTTP {resp.status_code} response omitted '{header_name}' header.",
                                remediation=remediation,
                                cwe_id="CWE-693",
                            )
                        )
                    else:
                        logs.append(f"[{_ts()}] [PASS] Header present: {header_name}")

                # Cookie security flags check
                set_cookies = resp.headers.get_list("set-cookie")
                if set_cookies:
                    logs.append(f"[{_ts()}] [CHECK] Inspecting {len(set_cookies)} Set-Cookie header(s)...")
                    for raw_cookie in set_cookies:
                        cookie_name = raw_cookie.split("=", 1)[0].strip()
                        low = raw_cookie.lower()
                        missing_flags = []
                        if "secure" not in low:
                            missing_flags.append("Secure")
                        if "httponly" not in low:
                            missing_flags.append("HttpOnly")
                        if "samesite" not in low:
                            missing_flags.append("SameSite")
                        if missing_flags:
                            logs.append(
                                f"[{_ts()}] [FINDING] Cookie '{cookie_name}' missing flags: {', '.join(missing_flags)}"
                            )
                            findings.append(
                                RawFinding(
                                    rule_code=f"DAST-COOKIE-{cookie_name[:24].upper()}",
                                    title=f"Cookie '{cookie_name}' Missing Security Attributes",
                                    category="Authentication / Authorization",
                                    detection_method="dast_passive",
                                    severity="medium",
                                    confidence=8.5,
                                    location=str(resp.url),
                                    sanitized_evidence=f"Set-Cookie '{cookie_name}' omitted: {', '.join(missing_flags)}.",
                                    remediation="Set Secure, HttpOnly, and SameSite=Lax/Strict flags on session and auth cookies.",
                                    cwe_id="CWE-614",
                                )
                            )

                # CORS check
                cors = lower_headers.get("access-control-allow-origin")
                if cors == "*":
                    logs.append(f"[{_ts()}] [FINDING] Wildcard CORS detected (Access-Control-Allow-Origin: *)")
                    findings.append(
                        RawFinding(
                            rule_code="DAST-CORS-WILDCARD",
                            title="Permissive Wildcard CORS Policy",
                            category="Browser and API",
                            detection_method="dast_passive",
                            severity="medium",
                            confidence=8.5,
                            location=str(resp.url),
                            sanitized_evidence="Access-Control-Allow-Origin: * detected.",
                            remediation="Restrict Access-Control-Allow-Origin to explicitly trusted origins.",
                            cwe_id="CWE-942",
                        )
                    )

                # Server / Powered-By version banner check
                server_banner = lower_headers.get("server") or lower_headers.get("x-powered-by")
                if server_banner:
                    logs.append(f"[{_ts()}] [FINDING] Technology banner exposed: {server_banner[:80]}")
                    findings.append(
                        RawFinding(
                            rule_code="DAST-SERVER-BANNER",
                            title="Server / Technology Version Banner Exposed",
                            category="Cryptography / Configuration",
                            detection_method="dast_passive",
                            severity="low",
                            confidence=8.0,
                            location=str(resp.url),
                            sanitized_evidence=f"Exposed header value: {server_banner[:80]}",
                            remediation="Suppress Server and X-Powered-By version headers in Nginx/Apache/PHP.",
                            cwe_id="CWE-200",
                        )
                    )

                logs.append(
                    f"[{_ts()}] [DONE] Passive web scan complete: {len(findings)} finding(s) recorded."
                )
        except httpx.HTTPError as exc:
            meta["elapsed_ms"] = int((time.perf_counter() - t0) * 1000)
            meta["error"] = str(exc)
            logs.append(f"[{_ts()}] [ERROR] HTTP request failed: {exc}")

        return findings, meta

    async def scan(self, context: ScanContext) -> list[RawFinding]:
        results: list[RawFinding] = []
        for target in context.authorized_targets:
            findings, _ = await self.scan_url(target)
            results.extend(findings)
        return results
