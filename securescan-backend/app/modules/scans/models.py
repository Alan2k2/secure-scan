from datetime import datetime
import uuid

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base, GUID, TimestampMixin


class SecurityRule(Base, TimestampMixin):
    __tablename__ = "security_rules"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    rule_code: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    engine: Mapped[str] = mapped_column(String(64), nullable=False)  # sast, dast, secrets, cms, db
    engine_version: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    category: Mapped[str] = mapped_column(String(128), nullable=False)
    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    asvs_control: Mapped[str | None] = mapped_column(String(64), nullable=True)
    default_severity: Mapped[str] = mapped_column(String(32), default="medium", nullable=False)
    remediation_guidance: Mapped[str] = mapped_column(Text, nullable=False)


class ScanJob(Base, TimestampMixin):
    __tablename__ = "scan_jobs"
    __table_args__ = (
        Index("ix_scan_jobs_org_status", "organization_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    website_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("websites.id", ondelete="SET NULL"), nullable=True
    )
    server_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("servers.id", ondelete="SET NULL"), nullable=True
    )
    profile: Mapped[str] = mapped_column(String(64), default="passive_default", nullable=False)
    schedule_cron: Mapped[str | None] = mapped_column(String(100), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)

    runs = relationship("ScanRun", back_populates="job", lazy="raise")


class ScanRun(Base, TimestampMixin):
    """
    Scan lifecycle states (p. 16):
    requested -> queued -> discovering -> analyzing -> normalizing -> completed / failed / cancelled -> verifying
    """

    __tablename__ = "scan_runs"
    __table_args__ = (
        Index("ix_scan_runs_org_status", "organization_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    triggered_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    correlation_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="requested", nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    coverage_notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    job = relationship("ScanJob", back_populates="runs", lazy="raise")
    tasks = relationship("ScanTask", back_populates="run", lazy="raise")


class ScanTask(Base, TimestampMixin):
    __tablename__ = "scan_tasks"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scanner_name: Mapped[str] = mapped_column(String(64), nullable=False)
    celery_task_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=300, nullable=False)
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)

    run = relationship("ScanRun", back_populates="tasks", lazy="raise")
