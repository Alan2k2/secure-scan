import uuid

from sqlalchemy import Boolean, Float, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base, GUID, TimestampMixin


class Website(Base, TimestampMixin):
    __tablename__ = "websites"
    __table_args__ = (
        Index("ix_websites_org_status", "organization_id", "verification_status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    detected_framework: Mapped[str | None] = mapped_column(String(100), nullable=True)
    verification_status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    asset_exposure: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)
    business_criticality: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)

    organization = relationship("Organization", back_populates="websites", lazy="raise")
    verifications = relationship("AssetVerification", back_populates="website", lazy="raise")
    scopes = relationship("ScanScope", back_populates="website", lazy="raise")


class AssetVerification(Base, TimestampMixin):
    __tablename__ = "asset_verifications"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    website_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True
    )
    method: Mapped[str] = mapped_column(String(32), nullable=False)  # dns_txt, http_file, ssh_host
    challenge_token: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)

    website = relationship("Website", back_populates="verifications", lazy="raise")


class ScanScope(Base, TimestampMixin):
    __tablename__ = "scan_scopes"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    website_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True
    )
    policy_version: Mapped[str] = mapped_column(String(32), default="1.0", nullable=False)
    allowed_paths: Mapped[str] = mapped_column(Text, default="/", nullable=False)
    excluded_paths: Mapped[str | None] = mapped_column(Text, nullable=True)
    allow_intrusive_tests: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    approved_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    website = relationship("Website", back_populates="scopes", lazy="raise")
