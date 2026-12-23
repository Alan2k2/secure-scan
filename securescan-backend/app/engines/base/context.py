from dataclasses import dataclass, field


@dataclass(frozen=True)
class ScanContext:
    """
    Scan context contract (securescan.pdf p. 14).
    Carries opaque Vault references rather than raw credentials.
    """

    tenant_id: str
    asset_id: str
    scope_policy_version: str
    authorized_targets: tuple[str, ...]
    scanner_profile: str = "passive_default"
    timeout_seconds: int = 300
    rule_version: str = "1.0.0"
    vault_ref: str | None = None
    correlation_id: str = ""
    retention_days: int = 90
    allow_intrusive: bool = False
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class RawFinding:
    rule_code: str
    title: str
    category: str
    detection_method: str
    severity: str
    confidence: float
    location: str
    sanitized_evidence: str
    remediation: str
    cwe_id: str | None = None
    limitations: str | None = None
