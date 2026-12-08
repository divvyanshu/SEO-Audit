"""SQLAlchemy models. Tenant-scoped from the first migration.

**Deviation from the build spec, deliberate.** The spec put only `site_id` on
child tables and wrote RLS policies as
``site_id in (select id from sites where org_id = ...)``. That subquery is
itself subject to RLS on `sites`, which is at best a wasted index lookup per
row and at worst a policy that is hard to reason about. So `org_id` is carried
on every tenant-owned table and policies compare it directly. The cost is one
denormalised column and the discipline of setting it on insert; the benefit is
a policy you can read in one line and a plain index to serve it.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


class Org(Base):
    __tablename__ = "orgs"

    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(Text, nullable=False)
    plan: Mapped[str] = mapped_column(Text, nullable=False, default="trial")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    sites: Mapped[list["Site"]] = relationship(back_populates="org")


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False
    )
    email: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    role: Mapped[str] = mapped_column(Text, nullable=False, default="owner")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Site(Base):
    __tablename__ = "sites"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False
    )
    origin: Mapped[str] = mapped_column(Text, nullable=False)
    # NULL means unverified. Nothing crawls an unverified site (spec §6).
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    verify_method: Mapped[Optional[str]] = mapped_column(Text)
    verify_token: Mapped[str] = mapped_column(Text, nullable=False)
    # When ownership was last CHECKED, successfully or not, as distinct from
    # `verified_at` which is when it last succeeded. Both are needed: a site
    # verified three weeks ago and re-checked unsuccessfully an hour ago is in
    # a different situation from one nobody has looked at since.
    verification_checked_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True)
    )
    # Why the last check failed, shown to the owner. Cleared on success.
    verification_error: Mapped[Optional[str]] = mapped_column(Text)
    vertical: Mapped[str] = mapped_column(Text, nullable=False, default="finance_in")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    org: Mapped[Org] = relationship(back_populates="sites")

    __table_args__ = (UniqueConstraint("org_id", "origin", name="uq_sites_org_origin"),)

    @property
    def is_verified(self) -> bool:
        return self.verified_at is not None


class Run(Base):
    __tablename__ = "runs"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    site_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sites.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="queued")
    trigger: Mapped[str] = mapped_column(Text, nullable=False, default="user")
    pages_crawled: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    pages_budget: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    error: Mapped[Optional[str]] = mapped_column(Text)

    __table_args__ = (Index("ix_runs_site", "site_id", "started_at"),)


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    site_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sites.id", ondelete="CASCADE"), nullable=False
    )
    run_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("runs.id", ondelete="CASCADE"), nullable=False
    )
    check_id: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(Text, nullable=False, default="engine")
    severity: Mapped[str] = mapped_column(Text, nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[Optional[dict]] = mapped_column(JSONB)
    count: Mapped[Optional[int]] = mapped_column(Integer)
    is_heuristic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    # The URL pattern this page stood for at the time of the run. A denormalised
    # snapshot on purpose: cluster membership shifts as a site grows, so storing
    # it per finding is what makes a past report reproducible. Deliberately NOT
    # part of the fingerprint - see app/urlpattern.py on why clusters are a
    # reporting layer and never an identity.
    url_pattern: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        Index("ix_findings_run", "site_id", "run_id"),
        Index("ix_findings_fingerprint", "site_id", "fingerprint"),
    )


class FindingState(Base):
    """Lifecycle of one fingerprint on one site, across runs.

    This is what makes drift, "what changed this week" and fix-verification one
    mechanism instead of three (spec §3).
    """

    __tablename__ = "finding_state"

    org_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    site_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("sites.id", ondelete="CASCADE"),
        primary_key=True,
    )
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    check_id: Mapped[str] = mapped_column(Text, nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="open")
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    fixed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    ignored_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    ignore_reason: Mapped[Optional[str]] = mapped_column(Text)

    __table_args__ = (Index("ix_state_site_status", "site_id", "status"),)


class UsageEvent(Base):
    """Per-org metering (spec §11). Money in integer micros, never floats."""

    __tablename__ = "usage_events"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    org_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    site_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sites.id", ondelete="SET NULL")
    )
    run_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("runs.id", ondelete="SET NULL")
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    quantity: Mapped[float] = mapped_column(Numeric, nullable=False)
    cost_micros: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (Index("ix_usage_org_time", "org_id", "occurred_at"),)


class UrlPattern(Base):
    """One URL shape observed on one run, with observed and audited counts.

    Both counts are stored because the product claim depends on telling them
    apart. "This affects 1,240 pages matching /stocks/{slug}" is an inference
    from however many of those 1,240 were actually fetched; `urls_audited`
    records that number so a report can hedge honestly. And when the run could
    not enumerate the whole site, `count_is_lower_bound` says that `urls_seen`
    is a floor rather than a total.
    """

    __tablename__ = "url_patterns"

    org_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    site_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("sites.id", ondelete="CASCADE"),
        primary_key=True,
    )
    run_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("runs.id", ondelete="CASCADE"),
        primary_key=True,
    )
    pattern: Mapped[str] = mapped_column(Text, primary_key=True)
    urls_seen: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    urls_audited: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    count_is_lower_bound: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    representative_url: Mapped[Optional[str]] = mapped_column(Text)

    __table_args__ = (Index("ix_url_patterns_site", "site_id", "urls_seen"),)

    @property
    def is_extrapolated(self) -> bool:
        return self.urls_audited < self.urls_seen


# Tables carrying tenant data. RLS is asserted over exactly this list, and the
# test that walks it is what stops a new table shipping without a policy.
#
# `orgs` and `users` are included although the spec's §4 example only showed
# child tables: an org row and a user row are tenant data as much as a finding
# is. Looking a user up by email before their org is known (login) is therefore
# an `admin_session` operation by necessity — which is the correct reading,
# since at that point there is no tenant to scope to yet.
TENANT_TABLES = (
    "orgs",
    "users",
    "sites",
    "runs",
    "findings",
    "finding_state",
    "url_patterns",
    "usage_events",
)

# How each table's rows are tied to an org, for the RLS policies and for the
# test that proves every tenant table has one.
TENANT_KEY = {
    "orgs": "id",
    "users": "org_id",
    "sites": "org_id",
    "runs": "org_id",
    "findings": "org_id",
    "finding_state": "org_id",
    "url_patterns": "org_id",
    "usage_events": "org_id",
}
