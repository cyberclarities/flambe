"""Data model. See design doc section 5.

Three layers moving at different speeds: what we run (app, sbom_document, package,
sbom_package), what the world knows (vulnerability, vuln_affected, kev_entry), and
what we owe (finding, finding_event). EPSS, latest versions and notifications arrive
in later phases; their tables are created now so the schema does not churn.
"""

from __future__ import annotations

import enum
from datetime import date, datetime, timezone

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    Date,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Table,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


TS = DateTime(timezone=True)


# ---------------------------------------------------------------- access


class Role(str, enum.Enum):
    viewer = "viewer"
    developer = "developer"
    analyst = "analyst"
    admin = "admin"


ROLE_RANK = {Role.viewer: 0, Role.developer: 1, Role.analyst: 2, Role.admin: 3}


app_developer = Table(
    "app_developer",
    Base.metadata,
    Column("app_id", ForeignKey("app.id", ondelete="CASCADE"), primary_key=True),
    Column("user_id", ForeignKey("user_account.id", ondelete="CASCADE"), primary_key=True),
)


class User(Base):
    __tablename__ = "user_account"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(100), unique=True)
    email: Mapped[str | None] = mapped_column(String(255))
    display_name: Mapped[str | None] = mapped_column(String(200))
    role: Mapped[Role] = mapped_column(Enum(Role, name="role"), default=Role.viewer)
    # "local" now; "entra" once SSO is on. Roles stay in Flambe either way.
    auth_source: Mapped[str] = mapped_column(String(20), default="local")
    external_id: Mapped[str | None] = mapped_column(String(255), unique=True)
    password_hash: Mapped[str | None] = mapped_column(Text)
    totp_secret: Mapped[str | None] = mapped_column(String(64))
    totp_enrolled: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(TS)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    is_break_glass: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(TS)

    apps: Mapped[list[App]] = relationship(secondary=app_developer, back_populates="developers")

    def has_role(self, minimum: Role) -> bool:
        return self.is_active and ROLE_RANK[self.role] >= ROLE_RANK[minimum]


class WebSession(Base):
    __tablename__ = "web_session"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("user_account.id", ondelete="CASCADE"))
    csrf_token: Mapped[str] = mapped_column(String(64))
    mfa_passed: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(TS)
    source_ip: Mapped[str | None] = mapped_column(String(64))

    user: Mapped[User] = relationship()


class TokenKind(str, enum.Enum):
    personal = "personal"
    app_ingest = "app_ingest"
    service = "service"


class ApiToken(Base):
    __tablename__ = "api_token"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[TokenKind] = mapped_column(Enum(TokenKind, name="token_kind"))
    prefix: Mapped[str] = mapped_column(String(16), unique=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("user_account.id", ondelete="CASCADE"))
    app_id: Mapped[int | None] = mapped_column(ForeignKey("app.id", ondelete="CASCADE"))
    scopes: Mapped[list[str]] = mapped_column(ARRAY(String(50)), default=list)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(TS)
    revoked_at: Mapped[datetime | None] = mapped_column(TS)
    last_used_at: Mapped[datetime | None] = mapped_column(TS)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("user_account.id"))

    user: Mapped[User | None] = relationship(foreign_keys=[user_id])
    app: Mapped[App | None] = relationship()


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[datetime] = mapped_column(TS, default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(100), index=True)
    target: Mapped[str | None] = mapped_column(String(300))
    source_ip: Mapped[str | None] = mapped_column(String(64))
    detail: Mapped[dict] = mapped_column(JSONB, default=dict)


# ---------------------------------------------------------------- what we run


class AppSource(str, enum.Enum):
    github = "github"
    vendor = "vendor"
    scanner = "scanner"


class App(Base):
    __tablename__ = "app"

    id: Mapped[int] = mapped_column(primary_key=True)
    slug: Mapped[str] = mapped_column(String(100), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    owner_team: Mapped[str | None] = mapped_column(String(200))
    owner_email: Mapped[str | None] = mapped_column(String(255))
    criticality: Mapped[int] = mapped_column(Integer, default=3)
    internet_facing: Mapped[bool] = mapped_column(Boolean, default=False)
    source: Mapped[AppSource] = mapped_column(Enum(AppSource, name="app_source"))
    expected_refresh_days: Mapped[int] = mapped_column(Integer, default=7)
    last_sbom_at: Mapped[datetime | None] = mapped_column(TS)
    created_at: Mapped[datetime] = mapped_column(TS, default=utcnow)

    developers: Mapped[list[User]] = relationship(secondary=app_developer, back_populates="apps")


class SbomDocument(Base):
    """Every SBOM ever received. Never overwritten."""

    __tablename__ = "sbom_document"

    id: Mapped[int] = mapped_column(primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("app.id", ondelete="RESTRICT"), index=True)
    spdx_version: Mapped[str] = mapped_column(String(20))
    spdx_namespace: Mapped[str | None] = mapped_column(Text)
    doc_name: Mapped[str | None] = mapped_column(Text)
    creators: Mapped[list[str]] = mapped_column(JSONB, default=list)
    created_time: Mapped[datetime | None] = mapped_column(TS)
    received_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    last_confirmed_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    confirm_count: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer)
    supersedes_id: Mapped[int | None] = mapped_column(ForeignKey("sbom_document.id"))
    is_current: Mapped[bool] = mapped_column(Boolean, default=True)
    uploaded_by: Mapped[str | None] = mapped_column(String(200))
    package_count: Mapped[int] = mapped_column(Integer, default=0)
    unresolved_count: Mapped[int] = mapped_column(Integer, default=0)
    diff: Mapped[dict] = mapped_column(JSONB, default=dict)
    raw: Mapped[dict] = mapped_column(JSONB)
    # The exact bytes received, so we can show precisely what a vendor sent and when.
    raw_bytes: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)

    app: Mapped[App] = relationship()

    __table_args__ = (
        Index(
            "uq_sbom_one_current_per_app",
            "app_id",
            unique=True,
            postgresql_where=Column("is_current"),
        ),
    )


class Package(Base):
    """One row per unique purl and version."""

    __tablename__ = "package"

    id: Mapped[int] = mapped_column(primary_key=True)
    purl: Mapped[str] = mapped_column(Text, unique=True)
    purl_type: Mapped[str | None] = mapped_column(String(50))
    ecosystem: Mapped[str | None] = mapped_column(String(50), index=True)  # OSV ecosystem name
    name: Mapped[str] = mapped_column(Text)  # OSV-style package name, normalised
    version: Mapped[str | None] = mapped_column(Text)
    unresolved: Mapped[bool] = mapped_column(Boolean, default=False)

    __table_args__ = (Index("ix_package_eco_name", "ecosystem", "name"),)


class SbomPackage(Base):
    __tablename__ = "sbom_package"

    sbom_id: Mapped[int] = mapped_column(
        ForeignKey("sbom_document.id", ondelete="CASCADE"), primary_key=True
    )
    package_id: Mapped[int] = mapped_column(ForeignKey("package.id"), primary_key=True, index=True)
    spdx_id: Mapped[str | None] = mapped_column(Text)
    direct: Mapped[bool | None] = mapped_column(Boolean)
    license_declared: Mapped[str | None] = mapped_column(Text)

    package: Mapped[Package] = relationship()


# ---------------------------------------------------------------- what the world knows


class Vulnerability(Base):
    __tablename__ = "vulnerability"

    id: Mapped[str] = mapped_column(String(100), primary_key=True)  # GHSA-, PYSEC-, CVE-, ...
    aliases: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    cve_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    summary: Mapped[str | None] = mapped_column(Text)
    details: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[list] = mapped_column(JSONB, default=list)
    cvss_vector: Mapped[str | None] = mapped_column(Text)
    cvss_score: Mapped[float | None] = mapped_column(Float)
    published: Mapped[datetime | None] = mapped_column(TS)
    modified: Mapped[datetime | None] = mapped_column(TS)
    withdrawn: Mapped[datetime | None] = mapped_column(TS)
    source: Mapped[str] = mapped_column(String(20), default="osv")
    fetched_at: Mapped[datetime] = mapped_column(TS, default=utcnow)

    affected: Mapped[list[VulnAffected]] = relationship(
        back_populates="vulnerability", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_vuln_cve_ids", "cve_ids", postgresql_using="gin"),
        Index("ix_vuln_aliases", "aliases", postgresql_using="gin"),
    )


class VulnAffected(Base):
    __tablename__ = "vuln_affected"

    id: Mapped[int] = mapped_column(primary_key=True)
    vulnerability_id: Mapped[str] = mapped_column(
        ForeignKey("vulnerability.id", ondelete="CASCADE"), index=True
    )
    ecosystem: Mapped[str] = mapped_column(String(50))
    package_name: Mapped[str] = mapped_column(Text)
    ranges: Mapped[list] = mapped_column(JSONB, default=list)
    versions: Mapped[list[str]] = mapped_column(JSONB, default=list)
    fixed_versions: Mapped[list[str]] = mapped_column(JSONB, default=list)

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="affected")

    __table_args__ = (Index("ix_vuln_affected_eco_name", "ecosystem", "package_name"),)


class KevEntry(Base):
    __tablename__ = "kev_entry"

    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    vendor: Mapped[str | None] = mapped_column(Text)
    product: Mapped[str | None] = mapped_column(Text)
    name: Mapped[str | None] = mapped_column(Text)
    date_added: Mapped[date | None] = mapped_column(Date)
    due_date: Mapped[date | None] = mapped_column(Date)
    known_ransomware: Mapped[bool] = mapped_column(Boolean, default=False)


class EpssScore(Base):
    """Phase 2."""

    __tablename__ = "epss_score"

    cve_id: Mapped[str] = mapped_column(String(30), primary_key=True)
    score_date: Mapped[date] = mapped_column(Date, primary_key=True)
    score: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)


class PackageLatest(Base):
    """Phase 3."""

    __tablename__ = "package_latest"

    ecosystem: Mapped[str] = mapped_column(String(50), primary_key=True)
    name: Mapped[str] = mapped_column(Text, primary_key=True)
    latest_version: Mapped[str | None] = mapped_column(Text)
    release_date: Mapped[datetime | None] = mapped_column(TS)
    checked_at: Mapped[datetime] = mapped_column(TS, default=utcnow)


class FeedState(Base):
    """Bookkeeping for incremental feed pulls (e.g. last OSV modified time per ecosystem)."""

    __tablename__ = "feed_state"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[dict] = mapped_column(JSONB, default=dict)
    updated_at: Mapped[datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)


class Setting(Base):
    """Tunable thresholds, so the team can change them without a release."""

    __tablename__ = "setting"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[dict | list | int | float | str | bool] = mapped_column(JSONB)
    updated_at: Mapped[datetime] = mapped_column(TS, default=utcnow, onupdate=utcnow)


# ---------------------------------------------------------------- what we owe


class FindingType(str, enum.Enum):
    vulnerable = "vulnerable"
    outdated = "outdated"


class FindingStatus(str, enum.Enum):
    open = "open"
    risk_accepted = "risk_accepted"
    false_positive = "false_positive"
    closed = "closed"


class CloseReason(str, enum.Enum):
    fixed_in_new_sbom = "fixed_in_new_sbom"
    package_removed = "package_removed"
    advisory_withdrawn = "advisory_withdrawn"
    duplicate_alias = "duplicate_alias"  # same flaw under another advisory id (e.g. PYSEC vs GHSA)


class Finding(Base):
    """One problem for one app and one package. Never deleted; closes with a reason."""

    __tablename__ = "finding"

    id: Mapped[int] = mapped_column(primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("app.id"), index=True)
    type: Mapped[FindingType] = mapped_column(Enum(FindingType, name="finding_type"))
    ecosystem: Mapped[str] = mapped_column(String(50))
    package_name: Mapped[str] = mapped_column(Text)
    package_id: Mapped[int] = mapped_column(ForeignKey("package.id"))
    vulnerability_id: Mapped[str | None] = mapped_column(ForeignKey("vulnerability.id"))
    fixed_versions: Mapped[list[str]] = mapped_column(JSONB, default=list)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_due_date: Mapped[date | None] = mapped_column(Date)
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    priority: Mapped[int] = mapped_column(Integer, default=3)  # 1..4
    priority_reason: Mapped[str | None] = mapped_column(Text)
    status: Mapped[FindingStatus] = mapped_column(
        Enum(FindingStatus, name="finding_status"), default=FindingStatus.open
    )
    close_reason: Mapped[str | None] = mapped_column(String(50))
    accepted_until: Mapped[date | None] = mapped_column(Date)
    first_seen: Mapped[datetime] = mapped_column(TS, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(TS, default=utcnow)
    last_changed: Mapped[datetime] = mapped_column(TS, default=utcnow, index=True)
    service_desk_incident: Mapped[str | None] = mapped_column(String(100))
    skerry_record_id: Mapped[str | None] = mapped_column(String(100))

    app: Mapped[App] = relationship()
    package: Mapped[Package] = relationship()
    vulnerability: Mapped[Vulnerability | None] = relationship()
    events: Mapped[list[FindingEvent]] = relationship(
        back_populates="finding", order_by="FindingEvent.at"
    )

    __table_args__ = (
        UniqueConstraint(
            "app_id", "type", "ecosystem", "package_name", "vulnerability_id",
            name="uq_finding_identity", postgresql_nulls_not_distinct=True,
        ),
        Index("ix_finding_open_priority", "status", "priority"),
    )


class FindingEvent(Base):
    __tablename__ = "finding_event"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("finding.id"), index=True)
    old_status: Mapped[str | None] = mapped_column(String(30))
    new_status: Mapped[str | None] = mapped_column(String(30))
    actor: Mapped[str] = mapped_column(String(200))
    reason: Mapped[str | None] = mapped_column(Text)
    at: Mapped[datetime] = mapped_column(TS, default=utcnow)

    finding: Mapped[Finding] = relationship(back_populates="events")


class Notification(Base):
    """Phase 2: every email sent."""

    __tablename__ = "notification"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("finding.id"))
    recipient: Mapped[str] = mapped_column(String(255))
    subject: Mapped[str] = mapped_column(Text)
    sent_at: Mapped[datetime] = mapped_column(TS, default=utcnow)
    message_id: Mapped[str | None] = mapped_column(String(255))


# ---------------------------------------------------------------- work queue


class Job(Base):
    """Postgres-backed job queue. Claimed with FOR UPDATE SKIP LOCKED; no Redis."""

    __tablename__ = "job"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    kind: Mapped[str] = mapped_column(String(50))
    payload: Mapped[dict] = mapped_column(JSONB, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="queued")  # queued/running/done/failed
    run_after: Mapped[datetime] = mapped_column(TS, default=utcnow)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(TS)
    finished_at: Mapped[datetime | None] = mapped_column(TS)

    __table_args__ = (Index("ix_job_ready", "status", "run_after"),)


class Schedule(Base):
    __tablename__ = "schedule"

    name: Mapped[str] = mapped_column(String(50), primary_key=True)
    next_run_at: Mapped[datetime] = mapped_column(TS)
    last_run_at: Mapped[datetime | None] = mapped_column(TS)


