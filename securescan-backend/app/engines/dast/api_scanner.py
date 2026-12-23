from dataclasses import dataclass, field
import httpx

from app.engines.base.context import RawFinding


@dataclass
class ApiAuditResult:
    endpoint_url: str
    status_code: int | None = None
    allowed_methods: str | None = None
    cors_origin: str | None = None
    cors_credentials: str | None = None
    cache_control: str | None = None
    findings: list[RawFinding] = field(default_factory=list)
    error: str | None = None


async def audit_api_endpoint(endpoint_url: str) -> ApiAuditResult:
    """
    Non-destructive passive API security assessment (securescan.pdf p. 8 & 11):
    Checks CORS misconfiguration, credentialed wildcard reflection, cache headers, and stack trace leaks.
    """
    result = ApiAuditResult(endpoint_url=endpoint_url)
    test_origin = "https://untrusted-audit-check.example"

    try:
        async with httpx.AsyncClient(
            timeout=8.0,
            follow_redirects=False,
            headers={
                "User-Agent": "SecureScan-PassiveAPIAuditor/0.1",
                "Origin": test_origin,
                "Accept": "application/json",
            },
        ) as client:
            resp = await client.get(endpoint_url)
            result.status_code = resp.status_code
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            result.cors_origin = hdrs.get("access-control-allow-origin")
            result.cors_credentials = hdrs.get("access-control-allow-credentials")
            result.cache_control = hdrs.get("cache-control")
            result.allowed_methods = hdrs.get("allow") or hdrs.get("access-control-allow-methods")

            # 1. Dangerous CORS origin reflection with credentials
            if result.cors_origin == test_origin and (result.cors_credentials or "").lower() == "true":
                result.findings.append(
                    RawFinding(
                        rule_code="API-CORS-REFLECT-CREDS",
                        title="Arbitrary CORS Origin Reflection With Credentials Enabled",
                        category="Browser and API",
                        detection_method="api_passive",
                        severity="critical",
                        confidence=9.5,
                        location=endpoint_url,
                        sanitized_evidence=f"Reflected Origin '{test_origin}' with Access-Control-Allow-Credentials: true.",
                        remediation="Validate Origin against a strict server-side allowlist; never reflect arbitrary origins with credentials.",
                        cwe_id="CWE-942",
                    )
                )
            elif result.cors_origin == "*":
                result.findings.append(
                    RawFinding(
                        rule_code="API-CORS-WILDCARD",
                        title="Permissive Wildcard CORS on API Endpoint",
                        category="Browser and API",
                        detection_method="api_passive",
                        severity="medium",
                        confidence=8.5,
                        location=endpoint_url,
                        sanitized_evidence="Access-Control-Allow-Origin: * returned on API response.",
                        remediation="Restrict Access-Control-Allow-Origin to explicit trusted frontend origins.",
                        cwe_id="CWE-942",
                    )
                )

            # 2. Missing Cache-Control: no-store on JSON API
            ctype = hdrs.get("content-type", "")
            if "application/json" in ctype.lower() and "no-store" not in (result.cache_control or "").lower():
                result.findings.append(
                    RawFinding(
                        rule_code="API-CACHE-CONTROL",
                        title="API JSON Response Missing 'Cache-Control: no-store'",
                        category="Browser and API",
                        detection_method="api_passive",
                        severity="low",
                        confidence=8.0,
                        location=endpoint_url,
                        sanitized_evidence=f"Cache-Control header was '{result.cache_control or 'missing'}'.",
                        remediation="Set 'Cache-Control: no-store' on authenticated or sensitive API responses.",
                        cwe_id="CWE-524",
                    )
                )

            # 3. Verbose stack trace / framework debug leak check
            body_preview = resp.text[:4000]
            for marker in ("Traceback (most recent call last)", "SQLSTATE[", "Stack trace:", "Illuminate\\Database\\QueryException"):
                if marker in body_preview:
                    result.findings.append(
                        RawFinding(
                            rule_code="API-VERBOSE-ERROR",
                            title="Verbose Application Stack Trace / SQL Error Disclosed",
                            category="Cryptography / Configuration",
                            detection_method="api_passive",
                            severity="high",
                            confidence=9.0,
                            location=endpoint_url,
                            sanitized_evidence=f"HTTP {resp.status_code} response body contained error marker '{marker}'.",
                            remediation="Disable debug error rendering in production and return sanitized JSON error codes.",
                            cwe_id="CWE-209",
                        )
                    )
                    break
    except httpx.HTTPError as exc:
        result.error = f"HTTP request failed: {exc}"

    return result
