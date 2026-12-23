from abc import ABC, abstractmethod
from ipaddress import ip_address
from urllib.parse import urlparse

from app.core.exceptions import ScopeViolationError
from app.engines.base.context import RawFinding, ScanContext


class ScopePolicy:
    """
    Enforces authorized scan boundaries and SSRF defenses (securescan.pdf p. 14, 17).
    """

    def validate(self, context: ScanContext) -> None:
        if not context.tenant_id or not context.asset_id:
            raise ScopeViolationError("Tenant and asset identity are required")
        if not context.authorized_targets:
            raise ScopeViolationError("No verified authorized targets in scan context")
        for target in context.authorized_targets:
            self._validate_target_ssrf(target)

    @staticmethod
    def assert_url_allowed(target: str) -> None:
        ScopePolicy._validate_target_ssrf(target)

    @staticmethod
    def _validate_target_ssrf(target: str) -> None:
        parsed = urlparse(target if "://" in target else f"https://{target}")
        host = parsed.hostname
        if not host:
            raise ScopeViolationError(f"Invalid scan target: {target}")
        if host in {"localhost", "127.0.0.1", "0.0.0.0", "::1", "169.254.169.254"}:
            raise ScopeViolationError(f"Blocked internal/metadata target: {host}")
        try:
            ip = ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                raise ScopeViolationError(f"Blocked non-public IP target: {host}")
        except ValueError:
            pass  # Hostname, not raw IP; DNS resolution check occurs in worker network guard


class BaseScanner(ABC):
    name: str = "base"

    @abstractmethod
    async def scan(self, context: ScanContext) -> list[RawFinding]:
        """Run a scoped, non-destructive scan and return sanitized findings."""


class ScanOrchestrator:
    def __init__(self, scanners: list[BaseScanner], scope_policy: ScopePolicy | None = None):
        self.scanners = scanners
        self.scope_policy = scope_policy or ScopePolicy()

    async def execute(self, context: ScanContext) -> list[RawFinding]:
        self.scope_policy.validate(context)
        results: list[RawFinding] = []
        for scanner in self.scanners:
            findings = await scanner.scan(context)
            results.extend(findings)
        return results
