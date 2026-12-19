"""Persisting an audit, and the fingerprint state machine.

Every function here takes a Session that `tenant_session` already scoped. None
of them opens its own, and none takes an org_id to filter by — the database is
doing that. Passing an org_id in would reintroduce exactly the
forgot-a-WHERE-clause failure that RLS exists to prevent.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from sqlalchemy import and_, or_
from sqlalchemy import func as sa_func
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import billing, crypto, metering, oauth, proposals, verification
from app.findings import AuditResult
from app.db import current_org
from app.models import (
    ApiKey,
    BacklinkImport,
    BacklinkRow,
    Finding,
    Org,
    FindingState,
    Notification,
    OAuthState,
    OAuthToken,
    Proposal,
    Run,
    Site,
    UrlPattern,
    UsageEvent,
)


# Defined in app.verification, which owns the rule, and re-exported here
# because `start_run` is one of the two places that enforces it. One exception
# type for one condition: a caller catching it does not need to know whether it
# came from the database check or the capability check.
SiteNotVerified = verification.SiteNotVerified


@dataclass
class RunDelta:
    """What changed between this run and the last one for the same site.

    This is the weekly-digest payload and the fix-verification signal, derived
    from one fingerprint diff rather than three separate mechanisms.
    """

    run_id: uuid.UUID
    new: list[str] = field(default_factory=list)
    still_open: list[str] = field(default_factory=list)
    fixed: list[str] = field(default_factory=list)
    regressed: list[str] = field(default_factory=list)

    @property
    def is_first_run(self) -> bool:
        return not (self.still_open or self.fixed or self.regressed)

    def summary(self) -> dict[str, int]:
        return {
            "new": len(self.new),
            "still_open": len(self.still_open),
            "fixed": len(self.fixed),
            "regressed": len(self.regressed),
        }


def _now() -> datetime:
    return datetime.now(timezone.utc)


def get_site(session: Session, site_id: uuid.UUID) -> Site | None:
    """Fetch a site. Returns None for another org's site, because RLS hides it."""
    return session.get(Site, site_id)


def start_run(
    session: Session,
    *,
    site_id: uuid.UUID,
    kind: str = "page",
    trigger: str = "user",
    pages_budget: int = 1,
    now: datetime | None = None,
) -> Run:
    site = get_site(session, site_id)
    if site is None:
        # Indistinguishable from "belongs to another org", on purpose: a tenant
        # should not be able to probe for the existence of other tenants' ids.
        raise LookupError(f"site {site_id} not found")
    if not site.is_verified:
        raise SiteNotVerified(f"site {site.origin} has no verified ownership")

    run = Run(
        org_id=site.org_id,
        site_id=site.id,
        kind=kind,
        trigger=trigger,
        status="running",
        pages_budget=pages_budget,
        started_at=now or _now(),
    )
    session.add(run)
    session.flush()
    return run


def record_findings(
    session: Session,
    run: Run,
    result: AuditResult,
    *,
    url_pattern: str | None = None,
) -> None:
    """Write one page's findings against a run.

    `url_pattern` is the shape this page stood for, when the page was reached
    through a clustered site plan. It is stored per finding so an old report
    stays reproducible after the site grows and the clusters shift. It is
    deliberately absent from the fingerprint - see app/urlpattern.py.
    """
    for item in result.findings:
        session.add(
            Finding(
                org_id=run.org_id,
                site_id=run.site_id,
                run_id=run.id,
                check_id=item.check_id,
                source=item.source,
                severity=item.severity,
                url=item.url,
                message=item.message,
                evidence={"text": item.evidence} if item.evidence is not None else None,
                count=item.count,
                is_heuristic=item.is_heuristic,
                fingerprint=item.fingerprint,
                url_pattern=url_pattern,
            )
        )
    run.pages_crawled = (run.pages_crawled or 0) + 1
    session.flush()


def reconcile_state(
    session: Session,
    run: Run,
    *,
    covered: "set[str] | None" = None,
    now: datetime | None = None,
) -> RunDelta:
    """Diff this run's fingerprints against the site's known state.

    Transitions:
      unseen before            -> open       (new)
      open, seen again         -> open       (still_open)
      open, not seen this run  -> fixed      (fixed)
      fixed, seen again        -> regressed  (regressed)
      ignored                  -> ignored    (left alone; last_seen updated)

    `now` is an argument, not a reading of the wall clock, because the weekly
    digest derives its window from the scheduler's clock and then asks which
    findings were first seen inside it. A run that stamps its own timestamps
    from `datetime.now()` while the digest window comes from an injected `now`
    can write findings that fall outside the window of the very run that found
    them - so a week reports nothing, and the week after reports everything as
    new. One clock per pass, passed down.

    `ignored` deliberately survives both directions. A tenant who dismissed a
    finding has made a judgement, and silently reopening it on the next run
    would train them to ignore the whole report.

    `covered` limits which findings this run is allowed to close, and exists
    for runs that looked at part of a site. Without it, "not seen this run"
    means "fixed" across the whole site - which is right for a site run and
    wrong for a one-page one, where it would declare every finding on every
    other URL fixed because a single page did not mention them. That is
    inferring from what was not observed, and the inventory counts elsewhere
    in this file exist precisely to avoid it.

    A site run passes nothing, deliberately. Its reconciliation closes
    findings on pages the sample never revisited, which is the product
    decision that lets one template fix close a whole URL shape - see
    `test_fixing_the_template_clears_findings_for_the_whole_shape`. The
    difference is that a site run has an inventory and a sampling plan behind
    it, so it can speak for a shape; a page run speaks for one page.
    """
    moment = now or _now()
    delta = RunDelta(run_id=run.id)

    seen: dict[str, Finding] = {}
    for finding in session.scalars(
        select(Finding).where(Finding.run_id == run.id)
    ).all():
        # If one page emits the same fingerprint twice, the first wins; they are
        # by definition the same finding.
        seen.setdefault(finding.fingerprint, finding)

    existing = {
        state.fingerprint: state
        for state in session.scalars(
            select(FindingState).where(FindingState.site_id == run.site_id)
        ).all()
    }

    for fingerprint, finding in seen.items():
        state = existing.get(fingerprint)
        if state is None:
            session.add(
                FindingState(
                    org_id=run.org_id,
                    site_id=run.site_id,
                    fingerprint=fingerprint,
                    check_id=finding.check_id,
                    url=finding.url,
                    severity=finding.severity,
                    is_heuristic=finding.is_heuristic,
                    status="open",
                    first_seen_at=moment,
                    last_seen_at=moment,
                )
            )
            delta.new.append(fingerprint)
            continue

        state.last_seen_at = moment
        state.severity = finding.severity
        # Refreshed with severity: a vendor upgrade that promotes a heuristic
        # to a real rule should stop the email hedging about it.
        state.is_heuristic = finding.is_heuristic
        if state.status == "ignored":
            continue
        if state.status == "fixed":
            state.status = "regressed"
            state.fixed_at = None
            state.regressed_at = moment
            delta.regressed.append(fingerprint)
        else:
            state.status = "open"
            delta.still_open.append(fingerprint)

    for fingerprint, state in existing.items():
        if fingerprint in seen or state.status in {"fixed", "ignored"}:
            continue
        if covered is not None and state.url not in covered:
            # Nobody looked at this URL in this run, so this run has nothing
            # to say about it. It stays exactly as it was.
            continue
        state.status = "fixed"
        state.fixed_at = moment
        delta.fixed.append(fingerprint)

    if delta.fixed:
        _close_proposals_for_fixed(session, run, delta.fixed, moment)

    session.flush()
    return delta


def _close_proposals_for_fixed(
    session: Session, run: Run, fingerprints: list[str], moment: datetime
) -> None:
    """The one place a proposal is ever marked as having landed.

    An approved proposal whose finding has stopped appearing is the only
    evidence this system can have that a change was actually made: we hold no
    write access and take nobody's word for it. An undecided proposal for a
    finding that went away is superseded rather than left in a queue asking
    about a problem that no longer exists.
    """
    rows = session.scalars(
        select(Proposal)
        .where(Proposal.site_id == run.site_id)
        .where(Proposal.fingerprint.in_(fingerprints))
        .where(Proposal.status.in_(("approved", "draft")))
    ).all()
    for row in rows:
        if row.status == "approved":
            if row.verified_fixed_at is None:
                row.verified_fixed_at = moment
        else:
            row.status = "superseded"
            row.superseded_reason = "the finding this answered is no longer present"



def finish_run(
    session: Session, run: Run, *, error: str | None = None, now: datetime | None = None
) -> Run:
    run.status = "failed" if error else "done"
    run.error = error
    run.finished_at = now or _now()
    session.flush()
    return run


def persist_audit(
    session: Session,
    *,
    site_id: uuid.UUID,
    result: AuditResult,
    kind: str = "page",
    trigger: str = "user",
    now: datetime | None = None,
) -> RunDelta:
    """Start a run, record one page, reconcile, finish. One transaction.

    The reconciliation is scoped to the page this run actually fetched. A
    single-page run that closed findings site-wide would be claiming that
    everything it did not look at has been fixed.
    """
    run = start_run(session, site_id=site_id, kind=kind, trigger=trigger, now=now)
    record_findings(session, run, result)
    record_usage(session, kind="page_audited", quantity=1, run=run, now=now)
    record_proposals(session, run, proposals.propose_all(result), now=now)
    delta = reconcile_state(
        session,
        run,
        covered={u for u in (result.url, result.final_url) if u},
        now=now,
    )
    finish_run(session, run, now=now)
    return delta


def open_findings(session: Session, site_id: uuid.UUID) -> list[FindingState]:
    return list(
        session.scalars(
            select(FindingState)
            .where(FindingState.site_id == site_id)
            .where(FindingState.status.in_(("open", "regressed")))
            .order_by(FindingState.first_seen_at)
        ).all()
    )


def record_patterns(session: Session, run: Run, site_audit) -> list[UrlPattern]:
    """Store this run's URL clusters, with observed and audited counts.

    Only clusters that were actually sampled are stored. A cluster the budget
    never reached contributes no findings, so a row claiming it was examined
    would overstate the run's coverage.
    """
    rows: list[UrlPattern] = []
    lower_bound = not site_audit.plan.inventory.complete
    for cluster in site_audit.plan.clusters:
        if not cluster.sampled:
            continue
        row = UrlPattern(
            org_id=run.org_id,
            site_id=run.site_id,
            run_id=run.id,
            pattern=cluster.pattern,
            urls_seen=cluster.urls_seen,
            urls_audited=cluster.urls_audited,
            count_is_lower_bound=lower_bound,
            representative_url=cluster.representative(),
        )
        session.add(row)
        rows.append(row)
    session.flush()
    return rows


def persist_site_audit(
    session: Session,
    *,
    site_id: uuid.UUID,
    site_audit,
    trigger: str = "user",
    notes: tuple[str, ...] = (),
    now: datetime | None = None,
) -> RunDelta:
    """Persist a whole-site run: patterns, findings, state reconciliation.

    One transaction, so a crash leaves no half-written run for the scheduler to
    reason about.

    Pages that failed to audit are recorded on the run as a note rather than
    failing it. A site run that fetched 40 of 42 pages produced 40 pages of
    real findings, and throwing those away because two returned 500s would be
    the wrong trade. The run is only marked failed when nothing was audited at
    all, because then there is nothing to report and silence would read as a
    clean bill of health.

    `notes` are caller-supplied sentences kept on the finished run alongside
    any failure note - a run trimmed by a plan cap says so here, so a report
    never presents a short run as a complete one.
    """
    run = start_run(
        session,
        site_id=site_id,
        kind="site",
        trigger=trigger,
        pages_budget=site_audit.plan.budget,
        now=now,
    )
    record_patterns(session, run, site_audit)

    for outcome in site_audit.outcomes:
        if outcome.result is None:
            continue
        record_findings(session, run, outcome.result, url_pattern=outcome.pattern)
        # Generated here, while the page's own facts are in hand. A proposal
        # cannot be rebuilt later from the database: the finding is stored, the
        # page is not, and a proposal derived from a different reading of the
        # page than the finding it answers is exactly the thing `before_hash`
        # exists to make impossible.
        record_proposals(session, run, proposals.propose_all(outcome.result), now=now)

    delta = reconcile_state(session, run, now=now)
    # Metered from the outcomes, after the work and before the run closes: a
    # run that is about to be marked failed still fetched pages, and a meter
    # that only counts successes undercounts what the service actually did.
    record_run_usage(session, run, site_audit, now=now)

    failures = site_audit.failures
    if failures and not site_audit.results:
        finish_run(
            session,
            run,
            error="; ".join(
                list(notes)
                + [f"every audited page failed ({len(failures)} of {len(failures)})"]
            ),
            now=now,
        )
        return delta

    collected = list(notes)
    if failures:
        collected.append(
            f"{len(failures)} of {len(site_audit.outcomes)} audited page(s) failed: "
            + "; ".join(f"{o.url} ({o.error})" for o in failures[:5])
        )
    note = "; ".join(collected) if collected else None
    finish_run(session, run, now=now)
    if note:
        # Kept on the completed run: the digest has to be able to say the run
        # was partial, and "done with notes" is the truth here.
        run.error = note
        session.flush()
    return delta


def patterns_for_run(session: Session, run_id: uuid.UUID) -> list[UrlPattern]:
    return list(
        session.scalars(
            select(UrlPattern)
            .where(UrlPattern.run_id == run_id)
            .order_by(UrlPattern.urls_seen.desc(), UrlPattern.pattern)
        ).all()
    )


# ---------------------------------------------------------------------------
# Ownership verification bookkeeping (spec SS6).
# ---------------------------------------------------------------------------


def add_site(
    session: Session,
    *,
    org_id: uuid.UUID,
    origin: str,
    vertical: str = "finance_in",
) -> Site:
    """Register a site. Unverified, and therefore uncrawlable, by construction.

    `verified_at` is left NULL. There is no argument to set it, because a
    caller that could assert its own verification would make the whole check
    optional.

    Raises `metering.CapExceeded` when the org is already at its plan's site
    limit. Enforced here rather than in a route because this is the only way a
    site gets created: a cap that lives in one of two callers is a cap.

    Raises `DuplicateOrigin` when this org already has that origin. Two rows
    for one site are not a harmless duplicate: each gets its own verification
    token, its own runs and its own finding history, so the same problem is
    reported twice and fixing it closes one copy. The archived case is the one
    that made this reachable - retiring a site frees the slot, so adding it
    again looked like the obvious way back, and silently produced a second
    history instead of restoring the first.
    """
    decision = cap_for_new_site(session, org_id)
    if decision.refused:
        raise metering.CapExceeded(decision)

    normalised = origin.rstrip("/")
    existing = session.scalars(
        select(Site).where(Site.origin == normalised)
    ).first()
    if existing is not None:
        raise DuplicateOrigin(
            normalised, site_id=existing.id, archived=existing.is_archived
        )

    site = Site(
        org_id=org_id,
        origin=normalised,
        verify_token=verification.new_token(),
        vertical=vertical,
    )
    session.add(site)
    session.flush()
    return site


def archive_site(
    session: Session, site: Site, *, now: datetime | None = None
) -> Site:
    """Retire a site: stop crawling it, give the plan slot back, keep the past.

    Not a delete, and there is deliberately no delete. `runs`, `findings`,
    `finding_state` and `url_patterns` all cascade from `sites`, and
    `usage_events.site_id` is set null - so removing the row would destroy the
    audit history and leave a statement that still totals correctly but can no
    longer say which site a charge came from. A customer who wants their data
    actually erased is asking an operator a different question, and should get
    a person rather than a button.

    The schedule is cleared as well as flagged. `claim_due_sites` already
    refuses an archived site, but leaving a past `next_run_at` behind would
    mean a restore resumes by immediately looking overdue, and a pending
    `run_requested_at` would be honoured on restore though it was asked for
    before the site was retired.
    """
    moment = now or _now()
    site.archived_at = moment
    site.next_run_at = None
    site.run_requested_at = None
    session.flush()
    return site


def restore_site(
    session: Session, site: Site, *, now: datetime | None = None
) -> Site:
    """Bring a retired site back, if the plan still has room for it.

    The cap is re-checked here and not only at `add_site`, because archiving
    freed the slot: between retiring this one and restoring it the owner may
    have added another, and a restore that skipped the check would be a way
    round the plan limit.

    Ownership verification survives archiving, so a restored site does not
    have to prove itself again. The crawl does not resume on its own either:
    `next_run_at` stays null until the cadence is set, so coming back costs
    nothing until somebody asks for it.
    """
    if not site.is_archived:
        return site
    decision = cap_for_new_site(session, site.org_id, now=now)
    if decision.refused:
        raise metering.CapExceeded(decision)
    site.archived_at = None
    session.flush()
    return site


class NotClosable(Exception):
    """The confirmation did not match, or the account is already closed."""


def close_org(
    session: Session,
    *,
    confirm: str,
    now: Optional[datetime] = None,
) -> dict[str, int]:
    """Stop everything for this org and mark it closed. Returns what it stopped.

    Closing is not deleting. Every row stays, so the export still works
    afterwards and an operator can undo a mistake; `provisioning.purge_org`
    is the separate, deliberate act that destroys the data. A self-serve
    button that irreversibly erased the audit trail would be bad for both
    sides: the customer loses the record of what was done on their behalf,
    and so do we.

    What stopping means, concretely, is that nothing can run and nothing can
    be charged for. Each site is archived - which `claim_due_sites` already
    treats as overriding both ways of being due - and every live API key is
    revoked, because a key is how an automation keeps working after the
    person who set it up has stopped paying attention.

    Sessions are not touched here. Whoever just closed the account is holding
    one, and they still need the export.

    `confirm` must be the organisation's own name. A closure is the one act in
    this product that cannot be undone by the customer themselves, so it asks
    them to type something only somebody who meant it would type.
    """
    moment = now or _now()
    org = session.scalars(select(Org)).first()
    if org is None:  # pragma: no cover - RLS always yields the caller's org
        raise NotClosable("no organisation in this session")
    if org.is_closed:
        raise NotClosable("this account is already closed")
    if (confirm or "").strip() != org.name:
        raise NotClosable(
            "type the organisation's name exactly to confirm closing it"
        )

    sites = list(
        session.scalars(select(Site).where(Site.archived_at.is_(None))).all()
    )
    for site in sites:
        archive_site(session, site, now=moment)

    keys = list(
        session.scalars(select(ApiKey).where(ApiKey.revoked_at.is_(None))).all()
    )
    for key in keys:
        key.revoked_at = moment

    org.closed_at = moment
    session.flush()
    return {"sites_archived": len(sites), "keys_revoked": len(keys)}


def rotate_verify_token(session: Session, site: Site) -> Site:
    """Issue a fresh token, invalidating anything published for the old one.

    For when a token leaks, or an owner wants to start over. Deliberately does
    NOT clear `verified_at`: a site that is verified now stays crawlable until
    the next re-verification, which will fail against the old record and stop
    it then. Un-verifying immediately would punish the owner for rotating.
    """
    site.verify_token = verification.new_token()
    session.flush()
    return site


def record_verification(
    session: Session,
    site: Site,
    result: "verification.VerificationResult",
) -> Site:
    """Store the outcome of a verification attempt.

    On failure `verified_at` is cleared, which is what actually stops the
    crawling: the spec's rule is that a site failing re-verification stops being
    crawled, and domains do change hands. The error is kept so the owner can be
    told what went wrong rather than just that it did.
    """
    site.verification_checked_at = result.checked_at
    if result.ok:
        site.verified_at = result.checked_at
        site.verify_method = result.method
        site.verification_error = None
    else:
        site.verified_at = None
        site.verification_error = f"{result.method}: {result.detail}"
    session.flush()
    return site


def sites_due_for_reverification(
    session: Session, *, now: datetime | None = None
) -> list[Site]:
    """Verified sites whose proof is old enough to re-check.

    Only sites that are currently verified: one that already failed has nothing
    to re-check on a schedule, it is waiting on its owner.
    """
    moment = now or _now()
    cutoff = moment - verification.REVERIFY_AFTER
    return list(
        session.scalars(
            select(Site)
            .where(Site.verified_at.is_not(None))
            .where(Site.verified_at <= cutoff)
            .order_by(Site.verified_at)
        ).all()
    )


# ---------------------------------------------------------------------------
# The encrypted token store (spec SS5).
#
# Secrets are sealed by `app.crypto` before they are handed to SQLAlchemy, so
# no plaintext credential is ever bound to a statement, logged by the engine,
# or written to a WAL segment. Each value is bound to its own row's org and
# provider, which means a ciphertext copied into another tenant's row will not
# open - RLS stops the read, and the AAD stops the forgery.
# ---------------------------------------------------------------------------

# Default lifetime of a pending authorisation. Long enough for a customer to
# read a consent screen and pick an account, short enough that an abandoned
# flow is not a credential-shaped row sitting around for a day.
OAUTH_STATE_TTL = timedelta(minutes=15)


class OAuthStateInvalid(Exception):
    """A callback's `state` is unknown, expired, or already used.

    One exception for all three, because the response is the same and because
    telling a caller which of the three it was is free information for anyone
    probing the callback.
    """


def _oauth_aad(org_id: uuid.UUID | str, provider: str, purpose: str) -> bytes:
    """The authenticated context for a sealed value in this schema.

    Derived only from immutable row identity. If this ever grows a component
    that a request can influence, a ciphertext stops being bound to its row.
    """
    return crypto.aad_for(str(org_id), provider, purpose)


def create_oauth_state(
    session: Session,
    *,
    org_id: uuid.UUID,
    redirect_uri: str,
    verifier: str,
    provider: str = "google",
    site_id: uuid.UUID | None = None,
    ttl: timedelta = OAUTH_STATE_TTL,
    now: datetime | None = None,
) -> OAuthState:
    """Record one pending authorisation and return it, `state` included."""
    moment = now or _now()
    keyring = crypto.keyring_from_env()
    state = oauth.new_state(org_id)
    row = OAuthState(
        state=state,
        org_id=org_id,
        provider=provider,
        code_verifier_sealed=crypto.encrypt(
            verifier, aad=_oauth_aad(org_id, provider, "pkce"), keyring=keyring
        ),
        key_id=keyring.active_id,
        redirect_uri=redirect_uri,
        site_id=site_id,
        created_at=moment,
        expires_at=moment + ttl,
    )
    session.add(row)
    session.flush()
    return row


def claim_oauth_state(
    session: Session, state: str, *, now: datetime | None = None
) -> tuple[OAuthState, str]:
    """Consume a pending authorisation, returning it and the PKCE verifier.

    Single-use by construction: the row is marked consumed in the same
    transaction that reads it, so a replayed callback - the CSRF case this
    parameter exists for - finds a row it cannot use. The lookup is by primary
    key on a tenant-scoped session, so a state belonging to another org is
    simply not there.
    """
    moment = now or _now()
    row = session.get(OAuthState, state)
    if row is None:
        raise OAuthStateInvalid("unknown or expired authorisation state")
    if row.consumed_at is not None:
        raise OAuthStateInvalid("this authorisation state has already been used")
    expires_at = row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= moment:
        raise OAuthStateInvalid("this authorisation expired; start again")
    verifier = crypto.decrypt(
        row.code_verifier_sealed,
        aad=_oauth_aad(row.org_id, row.provider, "pkce"),
    )
    row.consumed_at = moment
    session.flush()
    return row, verifier


def sweep_oauth_states(session: Session, *, now: datetime | None = None) -> int:
    """Delete expired and consumed flows. Returns how many went."""
    moment = now or _now()
    rows = list(
        session.scalars(
            select(OAuthState).where(
                (OAuthState.expires_at <= moment) | (OAuthState.consumed_at.is_not(None))
            )
        ).all()
    )
    for row in rows:
        session.delete(row)
    session.flush()
    return len(rows)


def save_oauth_token(
    session: Session,
    *,
    org_id: uuid.UUID,
    account_email: str,
    refresh_token: str,
    access_token: str | None = None,
    expires_in: int | None = None,
    scopes: str = "",
    provider: str = "google",
    now: datetime | None = None,
) -> OAuthToken:
    """Store or replace a connection, sealing both tokens.

    Reconnecting the same Google account overwrites the row rather than adding
    one: the newest grant is the only one worth keeping, and two rows for one
    account is an invitation to refresh the dead one.
    """
    moment = now or _now()
    keyring = crypto.keyring_from_env()
    aad = _oauth_aad(org_id, provider, "refresh_token")
    row = session.scalars(
        select(OAuthToken)
        .where(OAuthToken.provider == provider)
        .where(OAuthToken.account_email == account_email)
    ).one_or_none()
    if row is None:
        row = OAuthToken(
            org_id=org_id,
            provider=provider,
            account_email=account_email,
            refresh_token_sealed="",
            key_id=keyring.active_id,
            created_at=moment,
        )
        session.add(row)
    row.refresh_token_sealed = crypto.encrypt(refresh_token, aad=aad, keyring=keyring)
    row.key_id = keyring.active_id
    row.scopes = scopes
    row.status = "active"
    row.status_detail = None
    row.updated_at = moment
    if access_token:
        _seal_access_token(row, access_token, expires_in, moment, keyring)
    else:
        row.access_token_sealed = None
        row.access_token_expires_at = None
    session.flush()
    return row


def _seal_access_token(
    row: OAuthToken,
    access_token: str,
    expires_in: int | None,
    moment: datetime,
    keyring: crypto.Keyring,
) -> None:
    row.access_token_sealed = crypto.encrypt(
        access_token,
        aad=_oauth_aad(row.org_id, row.provider, "access_token"),
        keyring=keyring,
    )
    row.access_token_expires_at = moment + timedelta(seconds=int(expires_in or 3600))


def get_oauth_token(
    session: Session, *, provider: str = "google", account_email: str | None = None
) -> OAuthToken | None:
    """The org's active connection, or None. RLS supplies the org."""
    query = (
        select(OAuthToken)
        .where(OAuthToken.provider == provider)
        .where(OAuthToken.status == "active")
        .order_by(OAuthToken.updated_at.desc())
    )
    if account_email is not None:
        query = query.where(OAuthToken.account_email == account_email)
    return session.scalars(query).first()


def oauth_refresh_token(session: Session, row: OAuthToken) -> str:
    """Unseal the refresh token. The only place it becomes plaintext."""
    return crypto.decrypt(
        row.refresh_token_sealed,
        aad=_oauth_aad(row.org_id, row.provider, "refresh_token"),
    )


def cached_access_token(
    session: Session, row: OAuthToken, *, now: datetime | None = None
) -> str | None:
    """A still-usable access token, or None if there is none to use.

    "Usable" leaves a safety margin: a token expiring in thirty seconds is one
    that will expire in the middle of the next crawl, so it does not count.
    """
    if not row.access_token_sealed or row.access_token_expires_at is None:
        return None
    moment = now or _now()
    expires_at = row.access_token_expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at - timedelta(seconds=oauth.ACCESS_TOKEN_SKEW_SECONDS) <= moment:
        return None
    return crypto.decrypt(
        row.access_token_sealed,
        aad=_oauth_aad(row.org_id, row.provider, "access_token"),
    )


def store_access_token(
    session: Session,
    row: OAuthToken,
    access_token: str,
    *,
    expires_in: int | None = None,
    now: datetime | None = None,
) -> OAuthToken:
    moment = now or _now()
    _seal_access_token(row, access_token, expires_in, moment, crypto.keyring_from_env())
    row.last_used_at = moment
    session.flush()
    return row


def mark_oauth_invalid(
    session: Session, row: OAuthToken, detail: str, *, now: datetime | None = None
) -> OAuthToken:
    """Record that Google has stopped honouring this grant.

    The sealed refresh token is kept rather than deleted. It is useless to an
    attacker and it is the evidence that lets support tell a customer which
    account stopped working, which "the row is gone" cannot.
    """
    row.status = "invalid"
    row.status_detail = detail
    row.access_token_sealed = None
    row.access_token_expires_at = None
    row.updated_at = now or _now()
    session.flush()
    return row


def delete_oauth_token(session: Session, row: OAuthToken) -> None:
    """Forget a connection entirely. For a customer who disconnects."""
    session.delete(row)
    session.flush()


def oauth_tokens_on_old_keys(
    session: Session, *, keyring: crypto.Keyring | None = None
) -> list[OAuthToken]:
    """Rows still sealed with a non-active key, for a re-encryption pass.

    Reads `key_id`, which is stored in the clear precisely so this sweep does
    not have to decrypt every row to find the few it needs to rewrite.
    """
    ring = keyring or crypto.keyring_from_env()
    active = ring.active_id
    return list(
        session.scalars(select(OAuthToken).where(OAuthToken.key_id != active)).all()
    )


def reseal_oauth_token(
    session: Session, row: OAuthToken, *, now: datetime | None = None
) -> OAuthToken:
    """Re-encrypt one row under the active key. Idempotent."""
    keyring = crypto.keyring_from_env()
    plaintext = oauth_refresh_token(session, row)
    row.refresh_token_sealed = crypto.encrypt(
        plaintext,
        aad=_oauth_aad(row.org_id, row.provider, "refresh_token"),
        keyring=keyring,
    )
    # The access token is cheap to re-derive, so it is dropped rather than
    # re-sealed: less code on a path that handles plaintext.
    row.access_token_sealed = None
    row.access_token_expires_at = None
    row.key_id = keyring.active_id
    row.updated_at = now or _now()
    session.flush()
    return row


# ---------------------------------------------------------------------------
# Scheduling and notifications (spec SS6).
# ---------------------------------------------------------------------------


def claim_due_sites(
    session: Session,
    *,
    now: datetime | None = None,
    limit: int = 20,
) -> list[Site]:
    """Lock and return the sites that are due, skipping any another worker holds.

    `FOR UPDATE SKIP LOCKED` is the whole concurrency design. Two schedulers
    running at once - a deploy overlap, a retried cron, a second region - must
    not both audit the same site and must not both email the same digest.
    Taking a row lock in the claiming transaction makes that structural
    instead of relying on there being exactly one worker, which is an
    assumption that holds right up until it does not.

    SKIP LOCKED rather than NOWAIT because a contended row is somebody else's
    job, not an error: the second worker should get on with other sites.

    Note the scope. RLS is active on this session, so this returns one org's
    due sites. A global scheduler therefore iterates orgs - deliberately,
    because the alternative is a cross-tenant query, and there should not be
    one of those anywhere in this codebase.
    """
    moment = now or _now()
    return list(
        session.scalars(
            select(Site)
            .where(
                # Two ways to be due, and they are deliberately separate facts.
                #
                # A schedule: a cadence that is on, and a slot that has come.
                # The cadence test is not redundant with the NULL test - it is
                # what stops a stale `next_run_at`, left behind by some future
                # bug that pauses a site without clearing it, resuming a crawl
                # of a site whose owner switched it off.
                #
                # Or somebody asked. That is `run_requested_at`, and it is its
                # own column rather than a timestamp written into
                # `next_run_at`, because overloading the schedule to mean "and
                # also, sometimes, a request" is what would have made the
                # paused case ambiguous.
                or_(
                    and_(
                        Site.cadence != "off",
                        Site.next_run_at.is_not(None),
                        Site.next_run_at <= moment,
                    ),
                    and_(
                        Site.run_requested_at.is_not(None),
                        Site.run_requested_at <= moment,
                    ),
                )
            )
            # And archived either way. This is a third condition rather than a
            # clause inside the `or_`, because being retired overrides both
            # ways of being due: a request made before a site was archived
            # must not be honoured after it.
            .where(Site.archived_at.is_(None))
            .order_by(Site.next_run_at)
            .limit(limit)
            .with_for_update(skip_locked=True)
        ).all()
    )


def record_schedule_outcome(
    session: Session,
    site: Site,
    *,
    next_run_at: datetime | None,
    succeeded: bool,
    now: datetime | None = None,
) -> Site:
    """Move a site's schedule forward after an attempt.

    Called for failures too, and with the next slot already computed, because
    a site that errors must still be rescheduled. Leaving `next_run_at` in the
    past would make the scheduler retry it on every tick, which is how a
    single broken site turns into a crawl loop against someone's server.
    """
    moment = now or _now()
    site.last_run_at = moment
    site.next_run_at = next_run_at
    # Clear any request, or the site stays due for ever and one impatient
    # click becomes a crawl loop against somebody's server. Cleared on failure
    # too: the request has been honoured, whatever the outcome.
    site.run_requested_at = None
    site.consecutive_failures = 0 if succeeded else (site.consecutive_failures or 0) + 1
    session.flush()
    return site


def findings_changed_since(
    session: Session, site_id: uuid.UUID, since: datetime
) -> dict[str, list[FindingState]]:
    """The week's transitions, derived from timestamps rather than a journal.

    No separate change log: `finding_state` already carries first_seen_at,
    fixed_at and regressed_at, and deriving the digest from those means the
    email can never disagree with the current state of the site. A journal
    would be a second source of truth about the same thing.

    `ignored` rows are left out entirely. A tenant who dismissed a finding has
    made a judgement, and re-raising it in an email would train them to ignore
    the email too.
    """
    rows = list(
        session.scalars(
            select(FindingState).where(FindingState.site_id == site_id)
        ).all()
    )
    buckets: dict[str, list[FindingState]] = {
        "new": [],
        "regressed": [],
        "fixed": [],
        "still_open": [],
    }
    for row in rows:
        if row.status == "ignored":
            continue
        if row.status == "fixed":
            if row.fixed_at is not None and row.fixed_at >= since:
                buckets["fixed"].append(row)
            continue
        if row.status == "regressed" and row.regressed_at is not None and row.regressed_at >= since:
            buckets["regressed"].append(row)
        elif row.first_seen_at >= since:
            buckets["new"].append(row)
        else:
            buckets["still_open"].append(row)
    return buckets


def last_run(session: Session, site_id: uuid.UUID) -> Run | None:
    return session.scalars(
        select(Run)
        .where(Run.site_id == site_id)
        .order_by(Run.started_at.desc())
        .limit(1)
    ).first()


def runs_since(session: Session, site_id: uuid.UUID, since: datetime) -> list[Run]:
    return list(
        session.scalars(
            select(Run)
            .where(Run.site_id == site_id)
            .where(Run.started_at >= since)
            .order_by(Run.started_at)
        ).all()
    )


def claim_notification(
    session: Session,
    *,
    org_id: uuid.UUID,
    kind: str,
    dedupe_key: str,
    recipient: str,
    subject: str,
    site_id: uuid.UUID | None = None,
    payload: dict | None = None,
) -> Notification | None:
    """Reserve the right to send one message, or return None if already taken.

    Written before the send, not after. The unique constraint on
    (org_id, dedupe_key) is what makes delivery at-most-once: a retried tick, a
    crashed worker or a second scheduler hits the constraint and gets None.
    Recording afterwards would make a crash between send and insert into a
    duplicate email, which is the failure that actually costs trust.

    A savepoint wraps the insert so the unique violation does not poison the
    surrounding transaction - the caller is usually mid-way through a run and
    has other work to commit.
    """
    try:
        with session.begin_nested():
            row = Notification(
                org_id=org_id,
                site_id=site_id,
                kind=kind,
                dedupe_key=dedupe_key,
                recipient=recipient,
                subject=subject,
                payload=payload,
                status="pending",
            )
            session.add(row)
            session.flush()
    except IntegrityError:
        return None
    return row


def mark_notification_sent(
    session: Session,
    row: Notification,
    *,
    provider_message_id: str | None = None,
    now: datetime | None = None,
) -> Notification:
    row.status = "sent"
    row.provider_message_id = provider_message_id
    row.sent_at = now or _now()
    row.error = None
    session.flush()
    return row


def mark_notification_failed(
    session: Session, row: Notification, error: str
) -> Notification:
    """Record a send failure, leaving the row in place.

    The row stays so the dedupe key stays taken. A failed digest is not worth
    retrying into a customer's inbox days later, and the next cycle has a new
    key; what matters is that the failure is visible rather than silent.
    """
    row.status = "failed"
    row.error = error[:2000]
    session.flush()
    return row


def mark_notification_suppressed(
    session: Session, row: Notification, reason: str
) -> Notification:
    row.status = "suppressed"
    row.error = reason[:2000]
    session.flush()
    return row


def notifications_for(
    session: Session, *, kind: str | None = None, limit: int = 50
) -> list[Notification]:
    query = select(Notification).order_by(Notification.created_at.desc()).limit(limit)
    if kind is not None:
        query = query.where(Notification.kind == kind)
    return list(session.scalars(query).all())


NOTIFICATION_KINDS = ("digest", "account")


def org_notification_recipients(session: Session, *, kind: str) -> list[str]:
    """Who gets this org's mail, for one kind of mail.

    `kind` has no default on purpose. This used to return every user for
    everything, with a docstring calling per-user preferences a later concern -
    which was true while an org had exactly one user, the owner who signed up.
    Invites made it false: adding a colleague enrolled them in a weekly email
    they had not asked for and could not stop.

    * `digest` - the weekly report, to everybody who has not unsubscribed.
    * `account` - ownership that no longer verifies, an allowance that has run
      out. Owners only, and not subscribable. These are not reading material;
      they are the account not working, and somebody has to be told. A member
      who reviews content cannot fix DNS or change the plan, so sending it to
      them is noise, and letting an owner mute it would hide the one class of
      mail they cannot afford to miss.

    The list still comes from the database under RLS rather than from a
    caller, so there is no path by which one tenant's mail is addressed to
    another's user.
    """
    from app.models import User

    if kind not in NOTIFICATION_KINDS:
        raise ValueError(f"kind must be one of {NOTIFICATION_KINDS}, not {kind!r}")

    query = select(User.email).order_by(User.email)
    if kind == "digest":
        query = query.where(User.digest_unsubscribed_at.is_(None))
    else:
        query = query.where(User.role == "owner")
    return list(session.scalars(query).all())


def set_digest_preference(
    session: Session,
    user_id: uuid.UUID,
    *,
    wants_digest: bool,
    now: datetime | None = None,
) -> bool:
    """Turn the weekly digest on or off for one person. Returns what it now is.

    Scoped to the caller's own row by the route, not by this function: nobody
    gets to change somebody else's mind about their own inbox, owner included.
    """
    from app.models import User

    user = session.get(User, user_id)
    if user is None:
        raise NoSuchMemberRow(str(user_id))
    user.digest_unsubscribed_at = None if wants_digest else (now or _now())
    session.flush()
    return user.wants_digest


class NoSuchMemberRow(Exception):
    """No user row with that id in this org."""


# ---------------------------------------------------------------------------
# Fix proposals and the approval record (milestone 8).
#
# Nothing in this section applies anything to a customer's site, and nothing
# here takes a claim that something was applied. `verified_fixed_at` is set by
# `reconcile_state`, from an audit that found the problem gone.
# ---------------------------------------------------------------------------


def record_proposals(
    session: Session,
    run: Run,
    candidates: "list",
    *,
    now: datetime | None = None,
) -> list[Proposal]:
    """Store this run's fix proposals, one per (finding, observed page state).

    Returns the rows that are now current for these candidates, whether this
    call created them or an earlier run did. A candidate identical to one
    already stored is NOT re-created: the unique key includes `before_hash`,
    so an unchanged page yields the row that already exists, decision and all.
    That is what makes a rejection stick instead of being re-asked weekly.

    When the page HAS changed, the candidate is a new row and any undecided
    proposal for the same fingerprint is superseded - an approval can only
    ever be an approval of the diff that was shown.
    """
    moment = now or _now()
    out: list[Proposal] = []
    for candidate in candidates:
        existing = session.scalars(
            select(Proposal)
            .where(Proposal.site_id == run.site_id)
            .where(Proposal.fingerprint == candidate.fingerprint)
            .where(Proposal.before_hash == candidate.before_hash)
        ).first()
        if existing is not None:
            out.append(existing)
            continue

        # The page moved on. Earlier undecided proposals for this finding
        # cannot be approved into the page as it now stands.
        for stale in session.scalars(
            select(Proposal)
            .where(Proposal.site_id == run.site_id)
            .where(Proposal.fingerprint == candidate.fingerprint)
            .where(Proposal.status == "draft")
        ).all():
            stale.status = "superseded"
            stale.superseded_reason = "the page changed after this was suggested"

        row = Proposal(
            org_id=run.org_id,
            site_id=run.site_id,
            run_id=run.id,
            fingerprint=candidate.fingerprint,
            check_id=candidate.check_id,
            url=candidate.url,
            kind=candidate.kind,
            locator=candidate.locator,
            before_text=candidate.before,
            after_text=candidate.after,
            before_hash=candidate.before_hash,
            diff=candidate.diff(),
            rationale=candidate.rationale,
            placeholders=list(candidate.placeholders),
            status="draft",
            created_at=moment,
        )
        session.add(row)
        out.append(row)
    session.flush()
    return out


def _proposal_query(site_id: uuid.UUID, status: str | tuple[str, ...] | None):
    """One place that decides which proposals a caller means.

    Shared by the page and its count so the two cannot drift: a `total` taken
    from a differently-filtered query is a worse lie than no total at all.
    """
    query = select(Proposal).where(Proposal.site_id == site_id)
    if status is not None:
        wanted = (status,) if isinstance(status, str) else status
        query = query.where(Proposal.status.in_(wanted))
    return query


def proposals_for_site(
    session: Session,
    site_id: uuid.UUID,
    *,
    status: str | tuple[str, ...] | None = None,
    limit: int | None = None,
) -> list[Proposal]:
    """One page of proposals; `limit=None` for every one.

    `None` rather than a number as the default because the approval flow reads
    these to act on them, not to show them, and a run that silently skipped
    the proposals past row 100 would approve part of a set it thought whole.
    The route passes a page; `app.proposals` does not.
    """
    query = _proposal_query(site_id, status).order_by(
        Proposal.url, Proposal.kind, Proposal.created_at
    )
    if limit is not None:
        query = query.limit(limit)
    return list(session.scalars(query).all())


def count_proposals_for_site(
    session: Session,
    site_id: uuid.UUID,
    *,
    status: str | tuple[str, ...] | None = None,
) -> int:
    return int(
        session.scalar(
            select(sa_func.count()).select_from(
                _proposal_query(site_id, status).subquery()
            )
        )
        or 0
    )


def get_proposal(session: Session, proposal_id: uuid.UUID) -> Proposal | None:
    return session.get(Proposal, proposal_id)


class ProposalAlreadyDecided(Exception):
    """A decided proposal cannot be decided again."""


def _decide(
    session: Session,
    row: Proposal,
    *,
    status: str,
    user_id: uuid.UUID | None,
    note: str | None,
    now: datetime | None,
) -> Proposal:
    if row.status != "draft":
        # Not idempotent on purpose. A second approval arriving for a decided
        # proposal means two people are looking at different states of the
        # same page, and silently accepting it would hide that.
        raise ProposalAlreadyDecided(
            f"proposal {row.id} is already {row.status}"
        )
    row.status = status
    row.decided_by = user_id
    row.decided_at = now or _now()
    row.decided_note = note
    session.flush()
    return row


def approve_proposal(
    session: Session,
    row: Proposal,
    *,
    user_id: uuid.UUID | None = None,
    note: str | None = None,
    now: datetime | None = None,
) -> Proposal:
    """Record that a human approved this exact diff.

    Approval changes nothing on the customer's site. It moves the diff into
    the changeset they can export and apply themselves, and it records who
    said so and when, so "why is this in the patch?" has an answer.
    """
    return _decide(
        session, row, status="approved", user_id=user_id, note=note, now=now
    )


def reject_proposal(
    session: Session,
    row: Proposal,
    *,
    user_id: uuid.UUID | None = None,
    note: str | None = None,
    now: datetime | None = None,
) -> Proposal:
    return _decide(
        session, row, status="rejected", user_id=user_id, note=note, now=now
    )


def approved_changeset(session: Session, site_id: uuid.UUID) -> list[Proposal]:
    """Everything approved and not yet observed as fixed.

    "Not yet observed as fixed" rather than "not yet applied": we cannot know
    what was applied, only what the next audit no longer finds.
    """
    return list(
        session.scalars(
            select(Proposal)
            .where(Proposal.site_id == site_id)
            .where(Proposal.status == "approved")
            .where(Proposal.verified_fixed_at.is_(None))
            .order_by(Proposal.url, Proposal.kind)
        ).all()
    )


# ---------------------------------------------------------------------------
# Metering, caps and statements (spec SS11).
# ---------------------------------------------------------------------------
#
# Everything in this section reads and writes under RLS like the rest of the
# module, which is what makes "this org's usage" a query rather than a filter
# somebody has to remember. The arithmetic itself lives in `app/metering.py`
# and is pure, so the rate card can be reasoned about without a database.


def org_row(session: Session, org_id: uuid.UUID) -> Org | None:
    """The org, or None if it is another tenant's - RLS hides it either way."""
    return session.get(Org, org_id)


def plan_for_org(session: Session, org_id: uuid.UUID) -> metering.Plan:
    """The rate-card row this org is on.

    Raises `metering.UnknownPlan` for a plan name that is not in the card. That
    is the loud failure on purpose: an org with a typo in its plan must not
    quietly become free, and must not quietly become unlimited.
    """
    org = org_row(session, org_id)
    if org is None:
        raise LookupError(f"org {org_id} not found")
    return metering.plan_for(org.plan)


def allowances_for_org(
    session: Session, org_id: uuid.UUID, *, now: datetime | None = None
) -> metering.Plan:
    """What this org may actually do right now, which is not always its plan.

    Separate from `plan_for_org` on purpose, and the distinction is not
    pedantic: `plan_for_org` answers "what did they subscribe to", which is
    what a page shows them and what an invoice is priced from, while this
    answers "what will the service do next", which is what a cap needs.

    They differ only when an invoice has gone unpaid past the grace period.
    Telling a late customer they are "on trial" would be false - they are on
    growth and behind on a bill - so only the caps read this one.
    """
    org = org_row(session, org_id)
    if org is None:
        raise LookupError(f"org {org_id} not found")
    return billing.effective_plan(session, org=org, now=now)


def set_org_plan(session: Session, org_id: uuid.UUID, plan_name: str) -> Org:
    """Move an org to another plan, validating the name against the rate card."""
    metering.plan_for(plan_name)
    org = org_row(session, org_id)
    if org is None:
        raise LookupError(f"org {org_id} not found")
    org.plan = plan_name
    session.flush()
    return org


def record_usage(
    session: Session,
    *,
    kind: str,
    quantity: int | float | Decimal,
    org_id: uuid.UUID | None = None,
    site_id: uuid.UUID | None = None,
    run: Run | None = None,
    cost_micros: int = 0,
    now: datetime | None = None,
) -> UsageEvent:
    """Record one metered quantity.

    `cost_micros` defaults to zero and is almost never passed: pricing happens
    when a statement is built, from the period's totals and the rate card in
    force. See the asymmetry note at the top of `app/metering.py` for why this
    differs from a proposal's frozen diff.

    The org comes from the run when there is one, then the site, and only then
    from `org_id` - which exists for the handful of events that belong to no
    site at all, such as an email to the org. RLS would reject a cross-tenant
    write anyway; this ordering means a caller cannot even try.
    """
    metering.check_kind(kind)
    amount = quantity if isinstance(quantity, Decimal) else Decimal(str(quantity))
    if amount < 0:
        raise ValueError("a metered quantity cannot be negative")

    resolved_site = run.site_id if run is not None else site_id
    resolved_org = run.org_id if run is not None else org_id
    if resolved_org is None and resolved_site is not None:
        site = get_site(session, resolved_site)
        if site is None:
            raise LookupError(f"site {resolved_site} not found")
        resolved_org = site.org_id
    if resolved_org is None:
        raise ValueError("record_usage needs a run, a site_id or an org_id")

    event = UsageEvent(
        org_id=resolved_org,
        site_id=resolved_site,
        run_id=run.id if run is not None else None,
        kind=kind,
        quantity=amount,
        cost_micros=cost_micros,
        occurred_at=now or _now(),
    )
    session.add(event)
    session.flush()
    return event


def record_run_usage(
    session: Session, run: Run, site_audit, *, now: datetime | None = None
) -> list[UsageEvent]:
    """Meter one whole-site run from its observed outcomes.

    Every quantity here is counted off something that happened: pages whose
    audit returned a result, pages whose fetch failed, and the discovery
    fetches the inventory itself reports. None of them is the run's budget,
    which is what was permitted rather than what occurred.
    """
    audited = len(site_audit.results)
    failed = len(site_audit.failures)
    discovered = int(getattr(site_audit.plan.inventory, "pages_fetched", 0) or 0)

    events: list[UsageEvent] = []
    for kind, quantity in (
        ("page_audited", audited),
        ("page_failed", failed),
        ("page_discovered", discovered),
        ("site_run", 1),
    ):
        if quantity:
            events.append(
                record_usage(session, kind=kind, quantity=quantity, run=run, now=now)
            )
    return events


def usage_events_in_period(
    session: Session, *, now: datetime | None = None
) -> list[UsageEvent]:
    start, end = metering.period_bounds(now or _now())
    return list(
        session.scalars(
            select(UsageEvent)
            .where(UsageEvent.occurred_at >= start)
            .where(UsageEvent.occurred_at < end)
            .order_by(UsageEvent.occurred_at, UsageEvent.id)
        ).all()
    )


def usage_in_period(
    session: Session, *, now: datetime | None = None
) -> dict[str, Decimal]:
    """This org's metered quantities for the current billing period, by kind.

    Summed in the database rather than in Python: the row count for a busy org
    over a month is not something to pull across the wire to add up.
    """
    start, end = metering.period_bounds(now or _now())
    rows = session.execute(
        select(UsageEvent.kind, sa_func.sum(UsageEvent.quantity))
        .where(UsageEvent.occurred_at >= start)
        .where(UsageEvent.occurred_at < end)
        .group_by(UsageEvent.kind)
    ).all()
    return {kind: Decimal(str(total or 0)) for kind, total in rows}


def pages_used_in_period(session: Session, *, now: datetime | None = None) -> int:
    """Billable pages this org has used in the current period."""
    return metering.pages_used(usage_in_period(session, now=now))


def gap_lookups_used_in_period(
    session: Session, *, now: datetime | None = None
) -> int:
    """Paid competitor lookups this org has made in the current period.

    Counts **rows of the table**, not the sum of their quantities, and that
    distinction is the whole correctness of the cap. A `backlink_gap_query`
    event's quantity is the number of referring domains the index returned, so
    summing quantity would read one 400-row lookup as 400 lookups and refuse
    the next one on a plan with hundreds left.
    """
    start, end = metering.period_bounds(now or _now())
    return int(
        session.scalar(
            select(sa_func.count())
            .select_from(UsageEvent)
            .where(
                UsageEvent.kind == "backlink_gap_query",
                UsageEvent.occurred_at >= start,
                UsageEvent.occurred_at < end,
            )
        )
        or 0
    )


def cap_for_gap_lookup(
    session: Session, *, now: datetime | None = None
) -> metering.CapDecision:
    """Whether one more paid lookup is allowed. Read before the money moves."""
    return metering.decide_gap_lookups(
        gap_lookups_used_in_period(session, now=now),
        plan=allowances_for_org(session, current_org(session)),
    )


def sites_of_org(session: Session) -> list[Site]:
    """Every site in the scoped org. No org filter here on purpose.

    There is nothing to filter by: the session is scoped and row-level
    security has already decided which rows exist. A `where org_id = ...`
    would read like the thing keeping tenants apart, and it is not.
    """
    return list(session.scalars(select(Site).order_by(Site.origin)).all())


def site_count(session: Session) -> int:
    """How many live sites this org has. RLS scopes it; no org_id to pass.

    Archived sites are not counted, which is the point of archiving: a
    customer who retires a site gets the slot back. They are also not crawled,
    so a slot freed this way costs nothing to leave lying around.
    """
    return int(
        session.scalar(
            select(sa_func.count())
            .select_from(Site)
            .where(Site.archived_at.is_(None))
        )
        or 0
    )


def cap_for_new_site(
    session: Session, org_id: uuid.UUID, *, now: datetime | None = None
) -> metering.CapDecision:
    return metering.decide_sites(
        site_count(session), plan=allowances_for_org(session, org_id)
    )


def cap_for_site_run(
    session: Session,
    site: Site,
    requested: int,
    *,
    now: datetime | None = None,
) -> metering.CapDecision:
    """How many pages this site's next run may fetch.

    Read before the crawl, so a refusal costs the customer's server nothing.
    """
    return metering.decide_pages(
        requested,
        used=pages_used_in_period(session, now=now),
        plan=allowances_for_org(session, site.org_id),
    )


def statement_for_org(
    session: Session, org_id: uuid.UUID, *, now: datetime | None = None
) -> metering.Statement:
    """This org's statement for the current period. Derived, never stored."""
    org = org_row(session, org_id)
    if org is None:
        raise LookupError(f"org {org_id} not found")
    moment = now or _now()
    start, end = metering.period_bounds(moment)
    return metering.build_statement(
        org_name=org.name,
        plan=metering.plan_for(org.plan),
        usage=usage_in_period(session, now=moment),
        period_start=start,
        period_end=end,
    )


def active_run(session: Session, site_id: uuid.UUID) -> Run | None:
    """A run of this site that has not finished, if there is one.

    What stops a second request queueing a second crawl of the same site. The
    row lock in `claim_due_sites` stops two workers colliding; this stops one
    impatient owner.
    """
    return session.scalars(
        select(Run)
        .where(Run.site_id == site_id)
        .where(Run.status.in_(("queued", "running")))
        .order_by(Run.started_at.desc().nullsfirst())
        .limit(1)
    ).first()


def count_runs_for_site(session: Session, site_id: uuid.UUID) -> int:
    return int(
        session.scalar(
            select(sa_func.count()).select_from(Run).where(Run.site_id == site_id)
        )
        or 0
    )


def runs_for_site(
    session: Session, site_id: uuid.UUID, *, limit: int = 20
) -> list[Run]:
    """Recent runs, newest first, with anything unfinished at the top.

    `nullsfirst` because a queued run has no `started_at` yet and is the row
    the owner is most likely asking about.
    """
    return list(
        session.scalars(
            select(Run)
            .where(Run.site_id == site_id)
            .order_by(Run.started_at.desc().nullsfirst())
            .limit(limit)
        ).all()
    )


def findings_for_site(
    session: Session,
    site_id: uuid.UUID,
    *,
    status: str | None = None,
    severity: str | None = None,
    limit: int = 500,
) -> list[FindingState]:
    """The lifecycle view of one site's findings.

    `finding_state` rather than `findings`: a finding row is what one run saw,
    while the state row is the fingerprint's history across runs, which is what
    somebody asking "what is wrong with my site" actually means. Oldest first,
    so a long-standing problem reads above one found this morning.
    """
    query = select(FindingState).where(FindingState.site_id == site_id)
    if status is not None:
        query = query.where(FindingState.status == status)
    if severity is not None:
        query = query.where(FindingState.severity == severity)
    return list(
        session.scalars(
            query.order_by(FindingState.first_seen_at).limit(limit)
        ).all()
    )


def count_findings_for_site(
    session: Session,
    site_id: uuid.UUID,
    *,
    status: str | None = None,
    severity: str | None = None,
) -> dict[str, int]:
    """How many findings this site has, by status, for the whole site.

    Counted in SQL over every matching row, which is the point: the route
    above it used to build this dict by walking the page it had just fetched,
    so a site with more findings than the page holds reported the page size as
    its count. A number that is quietly smaller than the truth is the one
    thing the rest of this codebase goes out of its way not to produce - runs
    carry `urls_seen` beside `urls_audited`, and a `count_is_lower_bound` flag
    when even that is partial.

    The same `status` and `severity` filters as `findings_for_site`, so the
    count describes the set the caller asked about rather than the site as a
    whole. Ask for open findings and you are told how many open findings
    there are, not how many findings exist.
    """
    query = select(FindingState.status, sa_func.count()).where(
        FindingState.site_id == site_id
    )
    if status is not None:
        query = query.where(FindingState.status == status)
    if severity is not None:
        query = query.where(FindingState.severity == severity)
    rows = session.execute(query.group_by(FindingState.status)).all()
    return {row[0]: row[1] for row in rows}


# ---------------------------------------------------------------------------
# Off-page: what the customer uploaded about who links to them.


def record_backlink_import(
    session: Session,
    *,
    site_id: uuid.UUID,
    source: str,
    rows,
    exported_at=None,
    note: str | None = None,
) -> BacklinkImport:
    """Store one upload, rows and all.

    Kept as a new import rather than merged into the last one. Two exports
    taken a month apart are two observations, and overwriting the older with
    the newer would destroy the only thing that makes this data useful over
    time: whether a profile is growing, shrinking or standing still.
    """
    org_id = current_org(session)
    counts: dict[str, int] = {}
    for row in rows:
        counts[row.kind] = counts.get(row.kind, 0) + 1
    record = BacklinkImport(
        org_id=org_id,
        site_id=site_id,
        source=source,
        exported_at=exported_at,
        row_counts=counts,
        note=note,
    )
    session.add(record)
    session.flush()
    for row in rows:
        session.add(
            BacklinkRow(
                org_id=org_id,
                site_id=site_id,
                import_id=record.id,
                kind=row.kind,
                key=row.key,
                links=row.links,
                sites=row.sites,
            )
        )
    return record


def latest_backlink_import(
    session: Session, site_id: uuid.UUID
) -> BacklinkImport | None:
    return session.scalars(
        select(BacklinkImport)
        .where(BacklinkImport.site_id == site_id)
        .order_by(BacklinkImport.imported_at.desc(), BacklinkImport.id.desc())
        .limit(1)
    ).first()


def backlink_rows(
    session: Session,
    *,
    import_id: uuid.UUID,
    kind: str | None = None,
    limit: int | None = None,
) -> list[BacklinkRow]:
    query = select(BacklinkRow).where(BacklinkRow.import_id == import_id)
    if kind is not None:
        query = query.where(BacklinkRow.kind == kind)
    query = query.order_by(BacklinkRow.links.desc(), BacklinkRow.key)
    if limit is not None:
        query = query.limit(limit)
    return list(session.scalars(query).all())


def count_backlink_rows(
    session: Session, *, import_id: uuid.UUID, kind: str | None = None
) -> int:
    query = select(sa_func.count()).select_from(BacklinkRow).where(
        BacklinkRow.import_id == import_id
    )
    if kind is not None:
        query = query.where(BacklinkRow.kind == kind)
    return int(session.scalar(query) or 0)


# ---------------------------------------------------------------------------
# The human-review loop.
#
# `status == "ignored"` is the state; `ignored_by` and `ignore_reason` are who
# decided and why. All three are written together here, and this is the only
# place that writes any of them, because a dismissal with no author is not a
# judgement - it is a finding that went quiet and nobody can say why.
#
# `reconcile_state` already protects the decision in both directions, with its
# reasoning written down: an ignored finding is neither reopened when a later
# run sees it again nor marked fixed when one does not. What was missing was
# any way to make the decision in the first place.
# ---------------------------------------------------------------------------


class DuplicateOrigin(Exception):
    """This org already has a site for that origin, live or retired."""

    def __init__(self, origin: str, *, site_id: uuid.UUID, archived: bool) -> None:
        super().__init__(origin)
        self.origin = origin
        self.site_id = site_id
        self.archived = archived


class NoSuchFinding(Exception):
    """No finding with that fingerprint on that site."""


def _state_or_raise(
    session: Session, site_id: uuid.UUID, fingerprint: str
) -> FindingState:
    state = session.scalars(
        select(FindingState)
        .where(FindingState.site_id == site_id)
        .where(FindingState.fingerprint == fingerprint)
    ).first()
    if state is None:
        raise NoSuchFinding(fingerprint)
    return state


def ignore_finding(
    session: Session,
    site_id: uuid.UUID,
    fingerprint: str,
    *,
    user_id: uuid.UUID,
    reason: str,
    now: datetime | None = None,
) -> FindingState:
    """Dismiss a finding, on the record.

    Nothing is deleted. The check keeps running, later runs keep recording the
    `findings` row, and the evidence stays exactly where it was - what changes
    is that the weekly email stops raising it. A tool that cannot be told "we
    looked, and this one is fine" is a tool whose report gets skimmed, and the
    vertical checks in particular are flags for a human to review rather than
    verdicts, so clearing one is part of the design rather than a concession.
    """
    state = _state_or_raise(session, site_id, fingerprint)
    state.status = "ignored"
    state.ignored_by = user_id
    state.ignore_reason = reason
    session.flush()
    return state


def unignore_finding(
    session: Session,
    site_id: uuid.UUID,
    fingerprint: str,
    *,
    now: datetime | None = None,
) -> FindingState:
    """Put a dismissed finding back in the report.

    It comes back as `open`, which is what it was when it was dismissed, and
    the next run reconciles it properly: still there and it stays open, gone
    and it is marked fixed. The alternative - storing the lifecycle the row
    would have had while it was ignored - means maintaining a shadow state
    nobody reads, to save being briefly wrong about one finding for one run.
    """
    state = _state_or_raise(session, site_id, fingerprint)
    if state.status != "ignored":
        return state
    state.status = "open"
    state.ignored_by = None
    state.ignore_reason = None
    session.flush()
    return state
