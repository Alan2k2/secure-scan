from collections import Counter
import math
import re

from app.engines.base.context import RawFinding, ScanContext
from app.engines.base.scanner import BaseScanner

PLACEHOLDER_MARKERS = ("example", "changeme", "your_", "dummy", "placeholder", "xxxx", "test_")

CREDENTIAL_PATTERNS = [
    ("SEC-AWS-KEY", "AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SEC-PRIVATE-KEY", "Exposed Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("SEC-GENERIC-TOKEN", "Hardcoded API/Secret Assignment", re.compile(r"(?i)(?:api_key|secret_key|password|token)\s*[:=]\s*['\"]([^'\"]{16,})['\"]")),
]


def shannon_entropy(data: str) -> float:
    """Algorithm 3 (securescan.pdf p. 10): H(X) = -sum p(i) log2 p(i)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def mask_secret(value: str) -> str:
    """Privacy requirement (p. 10): mask secret values in all reports and telemetry."""
    if len(value) <= 8:
        return "***REDACTED***"
    return f"{value[:4]}...{value[-4:]}"


def is_placeholder(value: str) -> bool:
    lower = value.lower()
    return any(marker in lower for marker in PLACEHOLDER_MARKERS)


class SecretEntropyScanner(BaseScanner):
    name = "secrets_entropy"

    def scan_text(self, content: str, location: str) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for rule_code, title, pattern in CREDENTIAL_PATTERNS:
            for match in pattern.finditer(content):
                raw_value = match.group(1) if match.lastindex else match.group(0)
                if is_placeholder(raw_value):
                    continue
                entropy = shannon_entropy(raw_value)
                # Entropy is a contextual signal, not sole proof
                if rule_code == "SEC-GENERIC-TOKEN" and entropy < 3.5:
                    continue
                findings.append(
                    RawFinding(
                        rule_code=rule_code,
                        title=title,
                        category="Secrets Exposure",
                        detection_method="secrets_scanning",
                        severity="high",
                        confidence=8.5 if entropy >= 4.0 else 6.5,
                        location=location,
                        sanitized_evidence=f"Matched pattern with masked value: {mask_secret(raw_value)} (H={entropy:.2f})",
                        remediation="Revoke and rotate the credential immediately; load secrets from Vault/KMS or environment variables.",
                        cwe_id="CWE-798",
                    )
                )
        return findings

    async def scan(self, context: ScanContext) -> list[RawFinding]:
        sample = context.metadata.get("inline_content", "")
        if not sample:
            return []
        return self.scan_text(sample, location=context.metadata.get("location", "inline"))
