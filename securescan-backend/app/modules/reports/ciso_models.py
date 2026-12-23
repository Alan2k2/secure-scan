from datetime import datetime, timezone
import uuid

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base, GUID, TimestampMixin


class OfficerChecklistItem(Base, TimestampMixin):
    __tablename__ = "officer_checklist_items"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), default="SOC Operations", nullable=False)
    cadence: Mapped[str] = mapped_column(String(32), default="daily", nullable=False)
    priority: Mapped[str] = mapped_column(String(32), default="high", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    owner: Mapped[str] = mapped_column(String(120), default="Security Officer", nullable=False)
    evidence_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RiskRegisterItem(Base, TimestampMixin):
    __tablename__ = "risk_register_items"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    risk_code: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), default="Application Security", nullable=False)
    asset_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    likelihood: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    impact: Mapped[int] = mapped_column(Integer, default=4, nullable=False)
    residual_likelihood: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    residual_impact: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    treatment: Mapped[str] = mapped_column(String(32), default="mitigate", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False)
    owner: Mapped[str] = mapped_column(String(120), default="CISO", nullable=False)
    due_date: Mapped[str | None] = mapped_column(String(32), nullable=True)
    mitigation_plan: Mapped[str | None] = mapped_column(Text, nullable=True)


class RiskException(Base, TimestampMixin):
    __tablename__ = "risk_exceptions"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    control_ref: Mapped[str] = mapped_column(String(120), nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    compensating_controls: Mapped[str] = mapped_column(Text, nullable=False)
    requester: Mapped[str] = mapped_column(String(120), nullable=False)
    approver: Mapped[str | None] = mapped_column(String(120), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    expires_at: Mapped[str] = mapped_column(String(32), nullable=False)


class SecurityPolicy(Base, TimestampMixin):
    __tablename__ = "security_policies"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    policy_code: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), default="Governance", nullable=False)
    frameworks: Mapped[str] = mapped_column(String(255), default="ISO 27001, SOC 2, NIST CSF", nullable=False)
    version: Mapped[str] = mapped_column(String(32), default="1.0", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="draft", nullable=False)
    owner: Mapped[str] = mapped_column(String(120), default="CISO", nullable=False)
    review_cycle_days: Mapped[int] = mapped_column(Integer, default=365, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    acknowledgments: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class VendorAssessment(Base, TimestampMixin):
    __tablename__ = "vendor_assessments"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    vendor_name: Mapped[str] = mapped_column(String(180), nullable=False)
    service_category: Mapped[str] = mapped_column(String(80), default="Cloud / SaaS", nullable=False)
    criticality: Mapped[str] = mapped_column(String(32), default="high", nullable=False)
    data_classification: Mapped[str] = mapped_column(String(32), default="confidential", nullable=False)
    soc2_certified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    iso27001_certified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    dpa_signed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=50, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="under_review", nullable=False)
    owner: Mapped[str] = mapped_column(String(120), default="Security Officer", nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
