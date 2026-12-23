import uuid

from sqlalchemy import Float, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base, GUID, TimestampMixin


class Finding(Base, TimestampMixin):
    """
    Deduplicated vulnerability finding.
    Lifecycle (p. 16): open -> acknowledged -> in_progress -> fixed -> verified
    Also supports: false_positive, accepted_risk, reopened.
    """

    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_org_status_asset", "organization_id", "status", "website_id"),
        Index("ix_findings_org_fingerprint", "organization_id", "fingerprint"),
    )

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    website_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("websites.id", ondelete="SET NULL"), nullable=True
    )
    rule_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("security_rules.id", ondelete="SET NULL"), nullable=True
    )
    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(100), nullable=False)
    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    detection_method: Mapped[str] = mapped_column(String(64), nullable=False)
    location: Mapped[str | None] = mapped_column(String(512), nullable=True)

    # CVSS 4.0 and internal business priority stored separately (p. 12)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(255), nullable=True)
    priority_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="medium", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)

    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False)
    sanitized_evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    limitations: Mapped[str | None] = mapped_column(Text, nullable=True)

    observations = relationship("FindingObservation", back_populates="finding", lazy="raise")
    remediation_tasks = relationship("RemediationTask", back_populates="finding", lazy="raise")


class FindingObservation(Base, TimestampMixin):
    __tablename__ = "finding_observations"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    engine_version: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_version: Mapped[str] = mapped_column(String(32), nullable=False)
    sanitized_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)

    finding = relationship("Finding", back_populates="observations", lazy="raise")


class RemediationTask(Base, TimestampMixin):
    __tablename__ = "remediation_tasks"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    assigned_to_user_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(32), default="assigned", nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    finding = relationship("Finding", back_populates="remediation_tasks", lazy="raise")


class SoftwareComponent(Base, TimestampMixin):
    __tablename__ = "software_components"
    __table_args__ = (
        Index("ix_components_org_website", "organization_id", "website_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    website_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("websites.id", ondelete="SET NULL"), nullable=True
    )
    component_type: Mapped[str] = mapped_column(String(64), nullable=False)  # cms_core, plugin, theme, package
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    installed_version: Mapped[str] = mapped_column(String(64), nullable=False)
    patched_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_vulnerable: Mapped[bool] = mapped_column(default=False, nullable=False)
    advisory_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
