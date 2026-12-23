import uuid

from sqlalchemy import ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base, GUID, TimestampMixin


class Connection(Base, TimestampMixin):
    """
    Authorized connection metadata (domain_url, ssh, git, mysql_audit, agent).
    Raw credentials are NEVER stored in PostgreSQL; only an opaque Vault/KMS reference is stored.
    """

    __tablename__ = "connections"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    server_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("servers.id", ondelete="SET NULL"), nullable=True
    )
    website_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("websites.id", ondelete="SET NULL"), nullable=True
    )
    connection_type: Mapped[str] = mapped_column(String(32), nullable=False)  # ssh, git, mysql, agent, domain
    label: Mapped[str] = mapped_column(String(255), nullable=False)
    vault_ref: Mapped[str | None] = mapped_column(String(512), nullable=True)
    authorized_directories: Mapped[str | None] = mapped_column(Text, nullable=True)
    host_key_fingerprint: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
