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
from typing import Any, Optional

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

    # Set when the customer closes the account. Closing is not deleting:
    # everything stops - schedules, credentials, sessions - and the rows stay,
    # so the export still works and an operator can undo a mistake. Deleting
    # for real is `provisioning.purge_org`, a separate and deliberate act.
    #
    # A self-serve button that irreversibly destroyed the audit trail would be
    # bad for both sides of the relationship: the customer loses the record of
    # what was done on their behalf, and so do we.
    closed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True)
    )

    @property
    def is_closed(self) -> bool:
        return self.closed_at is not None

    # `passive_deletes` so the ORM leaves deletion to the database. Without
    # it, deleting an org loads this collection and nulls each site's
    # `org_id`, which a NOT NULL column refuses - the `ON DELETE CASCADE`
    # never gets a turn. See `provisioning._delete_org`.
    sites: Mapped[list["Site"]] = relationship(
        back_populates="org", passive_deletes=True
    )


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False
    )
    email: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    role: Mapped[str] = mapped_column(Text, nullable=False, default="owner")

    # Set when this person asks to stop receiving the weekly digest. Nobody
    # here chose to be here: an owner invited them, which is reason enough for
    # the first email and not reason enough for every one after it.
    #
    # Only the digest. Mail about the account being broken - ownership that no
    # longer verifies, an allowance that has run out - goes to owners and is
    # not subscribable, because those are facts about the account rather than
    # a report somebody reads for interest.
    digest_unsubscribed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True)
    )

    @property
    def wants_digest(self) -> bool:
        return self.digest_unsubscribed_at is None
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
    # off | daily | weekly. `off` is a real choice, not an absence: a customer
    # who turned scheduling off should not have it silently resume because a
    # default changed.
    cadence: Mapped[str] = mapped_column(Text, nullable=False, default="weekly")
    # Set when an owner asks for a run instead of waiting for a slot, cleared
    # once the worker has had its attempt. Separate from `next_run_at` so that
    # "paused" and "asked for" can never be the same row state: see
    # `repository.claim_due_sites`.
    run_requested_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True)
    )
    # Monday is 0, matching `datetime.weekday()`. Only read for weekly.
    run_weekday: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # The hour (UTC) to run at, so a thousand sites do not all wake at midnight.
    run_hour: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    pages_budget: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    # When this site is next due. Authoritative: the scheduler reads and writes
    # only this, so cadence changes take effect through one recomputation
    # rather than being re-derived on every tick from a clock and a weekday.
    next_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    # Set when an owner retires a site. It stops being crawled and stops
    # counting against the plan's site cap, and everything it has already
    # produced stays: runs, findings and - the reason this is not a DELETE -
    # the usage events that say what the customer was charged for. Those
    # cascade or lose their site_id on a real delete, which would leave a
    # statement that cannot say which site a line came from.
    archived_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True)
    )

    @property
    def is_archived(self) -> bool:
        return self.archived_at is not None
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    # Consecutive scheduled failures. Backs off rather than hammering a site
    # that is down, and is the signal for telling the owner something is wrong.
    consecutive_failures: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )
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
    # Carried from the finding so a digest can label a hedge as a hedge. It is
    # a property of the check and therefore stable per fingerprint; without it
    # here, an email would flatten "this is a display heuristic, not a ranking
    # rule" into "problem", which launders a disclaimer that exists for a
    # reason.
    is_heuristic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    fixed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    # When a fixed finding came back. Needed because `fixed_at` is cleared on
    # regression, which would otherwise leave a weekly digest unable to say
    # "this came back on Tuesday" - and a regression is the single most
    # report-worthy transition there is.
    regressed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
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




class Notification(Base):
    """One email we have decided to send, and whether it went (spec SS6).

    A row per message, written before the send and updated after, so delivery
    is idempotent: the unique `dedupe_key` is what stops a retried tick, a
    crashed worker or two schedulers emailing a customer twice. Getting a
    weekly digest twice is the kind of bug that loses trust faster than
    sending none at all.

    `status` is pending | sent | failed | suppressed. `suppressed` is for a
    message we decided against after creating the row - an empty digest, say -
    and it is recorded rather than deleted so "why did I not get one?" has an
    answer.
    """

    __tablename__ = "notifications"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    site_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sites.id", ondelete="SET NULL")
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    # Scoped per org by the constraint below, so two tenants' identical keys
    # (same week, same kind) do not collide.
    dedupe_key: Mapped[str] = mapped_column(Text, nullable=False)
    recipient: Mapped[str] = mapped_column(Text, nullable=False)
    subject: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="pending")
    provider_message_id: Mapped[Optional[str]] = mapped_column(Text)
    error: Mapped[Optional[str]] = mapped_column(Text)
    # What the digest said, kept so a support question can be answered without
    # re-running an audit whose findings have since changed.
    payload: Mapped[Optional[dict]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        UniqueConstraint("org_id", "dedupe_key", name="uq_notifications_org_dedupe"),
        Index("ix_notifications_org_time", "org_id", "created_at"),
    )


class Proposal(Base):
    """One suggested change to one page, and what a human said about it.

    **Nothing in this system applies a proposal.** There is no write
    credential for a customer's site and no code path that would use one, so
    there is deliberately no `applied_at` that anybody could set by asserting
    it. `verified_fixed_at` is the only evidence we ever have that a change
    landed, and it is written by the fingerprint reconciliation when the
    finding this proposal answers stops appearing — observed, not claimed.

    `status` is draft | approved | rejected | superseded.

    Two columns carry most of the integrity:

    * `before_hash` is the identity of the page state this diff was generated
      against, and it is part of the unique key. An approval is an approval of
      a specific diff against a specific observed page; once the page changes,
      the old proposal cannot be approved into it, so a regenerated proposal
      is a new row and the stale one is superseded.
    * `diff` is frozen at creation and never recomputed. An export has to show
      what somebody actually said yes to, which a diff rendered fresh from
      today's page would not.

    Because `before_hash` is in the key, a rejection also sticks: regenerating
    against an unchanged page returns the existing rejected row rather than
    asking again. A customer who said no once should not be asked weekly.
    """

    __tablename__ = "proposals"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    site_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sites.id", ondelete="CASCADE"), nullable=False
    )
    # The run that generated it. SET NULL rather than CASCADE: a proposal
    # outlives the run that suggested it, and losing an approval because a run
    # was pruned would be absurd.
    run_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("runs.id", ondelete="SET NULL")
    )
    # The finding this answers, by fingerprint rather than by finding id, for
    # the same reason `finding_state` is keyed that way: the finding row is
    # per run, the problem is not.
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    check_id: Mapped[str] = mapped_column(Text, nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    locator: Mapped[str] = mapped_column(Text, nullable=False)
    before_text: Mapped[str] = mapped_column(Text, nullable=False, default="")
    after_text: Mapped[str] = mapped_column(Text, nullable=False)
    before_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    diff: Mapped[str] = mapped_column(Text, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # The `{{placeholders}}` the customer has to fill in. Stored so a UI can
    # refuse to show a one-click copy button for a diff that is not ready.
    placeholders: Mapped[Optional[list]] = mapped_column(JSONB)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="draft")
    decided_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    decided_note: Mapped[Optional[str]] = mapped_column(Text)
    # Why it was superseded: the page changed, or the finding went away. Said
    # rather than inferred, because those are different stories to tell.
    superseded_reason: Mapped[Optional[str]] = mapped_column(Text)
    verified_fixed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True)
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        UniqueConstraint(
            "site_id",
            "fingerprint",
            "before_hash",
            name="uq_proposals_site_fingerprint_before",
        ),
        Index("ix_proposals_site_status", "site_id", "status"),
    )

    @property
    def needs_input(self) -> bool:
        return bool(self.placeholders)

    @property
    def is_decided(self) -> bool:
        return self.status in {"approved", "rejected"}


class OAuthToken(Base):
    """A customer's Google credential, encrypted at rest (spec SS5).

    One row per (org, provider, Google account). Not per site: one Google
    account commonly owns several properties, and making the customer
    re-authorise for each site would be both annoying and a worse security
    story (more grants, more tokens).

    Nothing here holds a usable secret. The two token columns carry sealed
    envelopes from `app.crypto`, bound to this row's org and provider, so a
    leaked dump yields nothing and a ciphertext moved between rows fails to
    open. `key_id` is stored in the clear on purpose: a re-encryption pass
    needs to find rows on an old key without decrypting every one of them.

    The access token is cached rather than required. It is short-lived and
    always re-derivable from the refresh token, so losing it costs one HTTP
    round trip; the refresh token is the thing that actually matters.
    """

    __tablename__ = "oauth_tokens"

    id: Mapped[uuid.UUID] = _uuid_pk()
    org_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    provider: Mapped[str] = mapped_column(Text, nullable=False, default="google")
    # Which account the customer connected. Shown in the UI so they can tell
    # whether the right Google account is linked, and needed to detect that
    # someone reconnected with a different one.
    account_email: Mapped[str] = mapped_column(Text, nullable=False)
    refresh_token_sealed: Mapped[str] = mapped_column(Text, nullable=False)
    access_token_sealed: Mapped[Optional[str]] = mapped_column(Text)
    access_token_expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True)
    )
    scopes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    key_id: Mapped[str] = mapped_column(Text, nullable=False)
    # active | revoked | invalid. `invalid` is what a failed refresh leaves
    # behind: the token is gone at Google's end and the customer has to
    # reconnect, which is a different conversation from one they revoked.
    status: Mapped[str] = mapped_column(Text, nullable=False, default="active")
    status_detail: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        UniqueConstraint(
            "org_id", "provider", "account_email", name="uq_oauth_org_provider_account"
        ),
        Index("ix_oauth_org_provider", "org_id", "provider", "status"),
    )

    @property
    def is_active(self) -> bool:
        return self.status == "active"


class OAuthState(Base):
    """One in-flight OAuth authorisation, from redirect to callback.

    Short-lived server-side state, kept in the database rather than a cookie or
    in-process memory for three reasons: the callback can land on a different
    worker than the one that started the flow, `state` has to be verifiable
    exactly once to stop CSRF, and the PKCE verifier must never reach the
    browser.

    Rows are consumed on use and swept after they expire; see
    `app.repository.claim_oauth_state`.
    """

    __tablename__ = "oauth_states"

    # The opaque `state` parameter, which is also the primary key: looking the
    # row up IS the verification, so there is no path that checks it loosely.
    state: Mapped[str] = mapped_column(Text, primary_key=True)
    org_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    provider: Mapped[str] = mapped_column(Text, nullable=False, default="google")
    # PKCE. Sealed like any other secret: a leaked verifier plus an
    # intercepted code is an account takeover.
    code_verifier_sealed: Mapped[str] = mapped_column(Text, nullable=False)
    key_id: Mapped[str] = mapped_column(Text, nullable=False)
    redirect_uri: Mapped[str] = mapped_column(Text, nullable=False)
    site_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sites.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    __table_args__ = (Index("ix_oauth_states_expiry", "expires_at"),)



# ---------------------------------------------------------------------------
# Caller authentication (spec SS12).
# ---------------------------------------------------------------------------
#
# Three credentials, one storage rule: **what is stored is a hash, not the
# secret.** An OAuth refresh token is sealed with `app.crypto` because we have
# to replay it to Google; a login token, a session token and an API key are
# only ever compared against what a caller presented, so a hash is enough -
# and a hash cannot be stolen back out of the database and used.
#
# The hash is a plain SHA-256 rather than a password KDF. That is correct here
# and would be wrong for a password: these secrets are 256 bits from the
# system CSPRNG, so there is no guessable structure for a slow hash to defend.
# Using argon2 on them would be ritual, not security.
#
# Each row's primary key is the credential's PUBLIC half, which the caller
# sends alongside the secret. So a lookup is an indexed hit on one row and the
# comparison is constant-time against that row - not a scan, and not a hash
# used as a search key.


class LoginToken(Base):
    """One emailed sign-in link. Single use, minutes long.

    Deliberately not modelled on `OAuthState`, whose primary key *is* its
    secret. That is sound there: `state` is a CSRF nonce that authenticates a
    flow we started, not a caller. A login token is a bearer credential - it
    names a person to us - so it is stored hashed like the others.
    """

    __tablename__ = "login_tokens"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    secret_hash: Mapped[str] = mapped_column(Text, nullable=False)
    # The address as the request typed it, lowercased. Kept apart from
    # `users.email` so that "who asked for this link?" survives the user
    # later changing their address.
    requested_for: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        Index("ix_login_tokens_expiry", "expires_at"),
        Index("ix_login_tokens_requested_for", "requested_for"),
    )


class AuthSession(Base):
    """A signed-in user.

    Named `AuthSession` because `Session` in this codebase means a SQLAlchemy
    session, and a model that shadowed it would make every type annotation in
    `app/repository.py` a guessing game.

    `expires_at` is absolute and never extended. A sliding window would mean a
    stolen token stays valid for as long as the thief keeps using it, which is
    the opposite of what an expiry is for; `last_seen_at` is recorded for the
    audit trail, not to buy more time.
    """

    __tablename__ = "auth_sessions"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    secret_hash: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    __table_args__ = (Index("ix_auth_sessions_expiry", "expires_at"),)


class ApiKey(Base):
    """A machine credential. Names an org and no person.

    That absence is the point, and it is enforced rather than noted: there is
    no `user_id` column for a route to read a human out of. Work that has to be
    attributable to a named person - approving a diff that will change
    somebody's page - is refused to an API key, because a record naming a user
    who did not act would be worse than no record at all.
    """

    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False
    )
    label: Mapped[str] = mapped_column(Text, nullable=False, default="")
    secret_hash: Mapped[str] = mapped_column(Text, nullable=False)
    # Who minted it. SET NULL rather than CASCADE: deleting a person must not
    # silently delete the key their systems are still authenticating with.
    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


# Tables carrying tenant data. RLS is asserted over exactly this list, and the
# test that walks it is what stops a new table shipping without a policy.
#
# `orgs` and `users` are included although the spec's §4 example only showed
# child tables: an org row and a user row are tenant data as much as a finding
# is. Looking a user up by email before their org is known (login) is therefore
# an `admin_session` operation by necessity — which is the correct reading,
# since at that point there is no tenant to scope to yet.
class Activity(Base):
    """One consequential act, and who did it. Append-only.

    The three `*_by` columns elsewhere in this file - `finding_state.ignored_by`,
    `proposals.decided_by`, `api_keys.created_by` - each answer "who" for one
    act, and all three are `SET NULL` when the person leaves. That is right for
    them: those columns exist to show the current state of one row, and a
    departed colleague's id is no use there. It is wrong as a record of what
    happened, which is what this table is.

    So the actor is stored twice, deliberately. `actor_user_id` points at the
    row while it exists, for filtering by person; `actor_label` is the address
    or key label copied in at the time, which survives the row being deleted.
    A trail that forgets who did something as soon as they are removed is the
    trail you need precisely when somebody has been removed.

    `actor_kind` exists so a null `actor_user_id` is explained rather than
    ambiguous: an API key names an org and no person, and the scheduler acts
    with no credential at all.

    Nothing in this codebase updates or deletes a row here. `subject` and
    `detail` hold what was acted on and why - never a credential, since a
    reason is written by a person and a token is not a reason.
    """

    __tablename__ = "activity"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # Who. See the class docstring for why the label is copied rather than
    # joined: the user row may be gone by the time anybody reads this.
    actor_kind: Mapped[str] = mapped_column(Text, nullable=False)
    actor_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    actor_label: Mapped[str] = mapped_column(Text, nullable=False)

    # What. `action` is permanent, like a check id: it is stored, filtered on,
    # and will appear in exports, so renaming one rewrites history.
    action: Mapped[str] = mapped_column(Text, nullable=False)
    subject: Mapped[Optional[str]] = mapped_column(Text)
    detail: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict
    )

    # Which site, where one applies. SET NULL rather than CASCADE: a retired
    # site can be deleted one day, and "who archived it" outlives it. The
    # origin is copied in for the same reason as the actor label.
    site_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sites.id", ondelete="SET NULL")
    )
    site_origin: Mapped[Optional[str]] = mapped_column(Text)

    __table_args__ = (
        Index("ix_activity_org_created", "org_id", "created_at"),
        Index("ix_activity_org_action", "org_id", "action"),
    )


class BacklinkImport(Base):
    """One upload of a site's off-page link data, and where it came from.

    Milestone 21. Nothing in this product discovers who links to a customer:
    it cannot crawl the web, and nothing in this architecture should start.
    Search Console knows, but its API does not expose the Links report - that
    report is the web interface only, with a CSV export - so the data arrives
    the one authorised way it can, by the customer exporting it and uploading
    the file.

    `source` is stored rather than assumed because a paid backlink index
    (DataForSEO, Ahrefs, Majestic) may be added later and the two sources do
    not measure the same thing. A profile assembled from a mix, with no column
    saying which row came from where, would be a number nobody can check.

    `exported_at` is what the customer tells us the export covers, kept apart
    from `imported_at`, which is when we received it. A three-month-old export
    read as today's profile is the kind of quiet staleness this codebase
    labels everywhere else.
    """

    __tablename__ = "backlink_imports"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False
    )
    site_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sites.id", ondelete="CASCADE"), nullable=False
    )
    source: Mapped[str] = mapped_column(Text, nullable=False)
    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    exported_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    # What arrived, by kind, so a later reader can see that an upload of only
    # one of the three reports was only that.
    row_counts: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict
    )
    note: Mapped[Optional[str]] = mapped_column(Text)


class BacklinkRow(Base):
    """One line of an export, in the shape the export actually has.

    Search Console does not hand over a list of links. It hands over three
    aggregate reports - top linking sites, top linked pages, top linking text -
    each a key and a count. Modelling this as `(source_url -> target_url)`
    pairs would mean inventing rows the data does not contain, which is the
    same sin as a count taken from a truncated page (milestone 20).

    So `kind` says which report the row came from and `key` is that report's
    subject: a linking domain, one of our own URLs, or an anchor phrase.
    `links` is the count that report gives. `sites` is only ever set for a
    linked page, because only that report says how many distinct domains point
    at it; it is null elsewhere rather than zero, since zero would be a claim.
    """

    __tablename__ = "backlink_rows"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False
    )
    site_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sites.id", ondelete="CASCADE"), nullable=False
    )
    import_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("backlink_imports.id", ondelete="CASCADE"),
        nullable=False,
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    key: Mapped[str] = mapped_column(Text, nullable=False)
    links: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sites: Mapped[Optional[int]] = mapped_column(Integer)

    __table_args__ = (
        Index("ix_backlink_rows_site_kind", "site_id", "kind"),
        Index("ix_backlink_rows_import", "import_id"),
    )


class Invoice(Base):
    """What one org owes for one period, frozen at the moment it was issued.

    Computed from recorded usage and then written down, rather than left as a
    query over `usage_events`. Those two are not the same thing: a bill that
    recomputes itself changes when history changes, and history does change -
    a correction, a backfill, a deleted site. A customer who paid a figure in
    February must be able to see that figure in August.

    So an issued invoice is immutable. `status` moves forward only, and a
    mistake is corrected by voiding and issuing a credit, never by editing a
    row somebody has already paid.

    Amounts are integer micros like every other amount in this codebase. There
    is no currency column: `metering.CURRENCY` is the one currency, and a
    column would imply a conversion policy that does not exist.
    """

    __tablename__ = "invoices"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False
    )
    # The period this covers, as [start, end), matching `metering.period_bounds`.
    period_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    period_end: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    # The plan as it was when the invoice was issued, by name and by price.
    # Stored rather than looked up: the rate card is a living table, and a
    # bill that reprices itself when we change our prices is not a bill.
    plan: Mapped[str] = mapped_column(Text, nullable=False)
    plan_price_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    total_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    issued_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    paid_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    voided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    # Why it was voided, for the person reading it later. Never a secret.
    void_reason: Mapped[Optional[str]] = mapped_column(Text)

    __table_args__ = (
        # One invoice per org per period. This is what makes issuing
        # idempotent: a scheduler that runs twice cannot bill twice.
        UniqueConstraint("org_id", "period_start", name="uq_invoice_org_period"),
        Index("ix_invoices_org_period", "org_id", "period_start"),
        Index("ix_invoices_status", "status"),
    )


class InvoiceLine(Base):
    """One priced thing on an invoice, with the arithmetic on the row.

    `quantity`, `unit_micros` and `amount_micros` are all stored even though
    the third is the product of the first two. A line that only holds a total
    cannot be explained to a customer, and one that only holds inputs has to
    be recomputed to be read - and recomputing is the thing this table exists
    to avoid.
    """

    __tablename__ = "invoice_lines"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False
    )
    invoice_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("invoices.id", ondelete="CASCADE"),
        nullable=False,
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    quantity: Mapped[int] = mapped_column(BigInteger, nullable=False)
    unit_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    amount_micros: Mapped[int] = mapped_column(BigInteger, nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    __table_args__ = (Index("ix_invoice_lines_invoice", "invoice_id", "position"),)


class PendingSignup(Base):
    """Somebody asking for an account, before they have proved the address.

    The first table in this schema that belongs to no tenant, and it has to
    be: an org does not exist yet, which is the whole point. Writing the org
    first and verifying later would let anyone create unlimited tenants under
    other people's addresses, so the row that exists before verification is
    this one - cheap, expiring, and not a tenant.

    Stored hashed like every other bearer credential here, for the reason
    `LoginToken` gives: a code that names a person to us is a credential, not
    a nonce. `email` is deliberately NOT unique - two people may both try an
    address, and refusing the second would confirm the first.
    """

    __tablename__ = "pending_signups"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    email: Mapped[str] = mapped_column(Text, nullable=False)
    org_name: Mapped[str] = mapped_column(Text, nullable=False)
    secret_hash: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    __table_args__ = (Index("ix_pending_signups_email", "email"),)


TENANT_TABLES = (
    "orgs",
    "users",
    "sites",
    "runs",
    "findings",
    "finding_state",
    "url_patterns",
    "usage_events",
    "oauth_tokens",
    "oauth_states",
    "notifications",
    "proposals",
    "login_tokens",
    "auth_sessions",
    "api_keys",
    "activity",
    "backlink_imports",
    "backlink_rows",
    "invoices",
    "invoice_lines",
)

# How each table's rows are tied to an org, for the RLS policies and for the
# test that proves every tenant table has one.
TENANT_KEY = {
    "orgs": "id",
    "users": "org_id",
    "backlink_imports": "org_id",
    "backlink_rows": "org_id",
    "sites": "org_id",
    "runs": "org_id",
    "findings": "org_id",
    "finding_state": "org_id",
    "url_patterns": "org_id",
    "usage_events": "org_id",
    "oauth_tokens": "org_id",
    "oauth_states": "org_id",
    "notifications": "org_id",
    "proposals": "org_id",
    "login_tokens": "org_id",
    "auth_sessions": "org_id",
    "api_keys": "org_id",
    "activity": "org_id",
    "invoices": "org_id",
    "invoice_lines": "org_id",
}

# Tables that belong to nobody, and the reason each one is allowed to.
#
# A table here gets RLS enabled with no policy and no FORCE, which is not an
# omission but the protection: `tenant_session` does `SET LOCAL ROLE`, so a
# request-serving session has grants but no permissive policy and reads
# nothing, while `admin_session` stays the owner and bypasses RLS. Anything
# that serves a request therefore cannot read this table at all - which is
# what stops one customer enumerating the addresses of people mid-signup.
#
# Adding to this list is a tenancy decision, not a schema detail. A table
# only belongs here if it cannot have an org, not merely if giving it one
# would be inconvenient.
GLOBAL_TABLES = {
    "pending_signups": (
        "a signup has no org yet - creating one before the address is proved "
        "is how a stranger fills the tenant table with other people's emails"
    ),
}
