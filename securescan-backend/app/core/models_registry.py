"""Central import registry so Alembic and tests discover all 18+ ORM tables."""

from app.modules.connections.models import Connection
from app.modules.organizations.models import (
    Organization,
    OrganizationMember,
    Permission,
    Role,
    role_permissions,
)
from app.modules.reports.ciso_models import (
    OfficerChecklistItem,
    RiskException,
    RiskRegisterItem,
    SecurityPolicy,
    VendorAssessment,
)
from app.modules.reports.models import AuditLog, SecurityEvent
from app.modules.reports.pentest_models import PentestEngagement, WstgTestCase
from app.modules.reports.secops_models import (
    AlertChannel,
    CustomMalwareRule,
    FimBaseline,
    SecurityIncident,
)
from app.modules.scans.models import ScanJob, ScanRun, ScanTask, SecurityRule
from app.modules.servers.models import Server
from app.modules.users.models import User
from app.modules.vulnerabilities.models import (
    Finding,
    FindingObservation,
    RemediationTask,
    SoftwareComponent,
)
from app.modules.websites.models import AssetVerification, ScanScope, Website

__all__ = [
    "AlertChannel",
    "AuditLog",
    "AssetVerification",
    "Connection",
    "CustomMalwareRule",
    "FimBaseline",
    "Finding",
    "FindingObservation",
    "Organization",
    "OrganizationMember",
    "Permission",
    "RemediationTask",
    "Role",
    "ScanJob",
    "ScanRun",
    "ScanScope",
    "ScanTask",
    "SecurityEvent",
    "SecurityIncident",
    "SecurityRule",
    "Server",
    "SoftwareComponent",
    "User",
    "Website",
    "role_permissions",
]
