"""Persisting an audit, and the fingerprint state machine.

Every function here takes a Session that `tenant_session` already scoped. None
of them opens its own, and none takes an org_id to filter by — the database is
doing that. Passing an org_id in would reintroduce exactly the
forgot-a-WHERE-clause failure that RLS exists to prevent.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import verification
from app.findings import AuditResult
from app.models import Finding, FindingState, Run, Site, UrlPattern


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
        started_at=_now(),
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


def reconcile_state(session: Session, run: Run) -> RunDelta:
    """Diff this run's fingerprints against the site's known state.

    Transitions:
      unseen before            -> open       (new)
      open, seen again         -> open       (still_open)
      open, not seen this run  -> fixed      (fixed)
      fixed, seen again        -> regressed  (regressed)
      ignored                  -> ignored    (left alone; last_seen updated)

    `ignored` deliberately survives both directions. A tenant who dismissed a
    finding has made a judgement, and silently reopening it on the next run
    would train them to ignore the whole report.
    """
    now = _now()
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
                    status="open",
                    first_seen_at=now,
                    last_seen_at=now,
                )
            )
            delta.new.append(fingerprint)
            continue

        state.last_seen_at = now
        state.severity = finding.severity
        if state.status == "ignored":
            continue
        if state.status == "fixed":
            state.status = "regressed"
            state.fixed_at = None
            delta.regressed.append(fingerprint)
        else:
            state.status = "open"
            delta.still_open.append(fingerprint)

    for fingerprint, state in existing.items():
        if fingerprint in seen or state.status in {"fixed", "ignored"}:
            continue
        state.status = "fixed"
        state.fixed_at = now
        delta.fixed.append(fingerprint)

    session.flush()
    return delta


def finish_run(session: Session, run: Run, *, error: str | None = None) -> Run:
    run.status = "failed" if error else "done"
    run.error = error
    run.finished_at = _now()
    session.flush()
    return run


def persist_audit(
    session: Session,
    *,
    site_id: uuid.UUID,
    result: AuditResult,
    kind: str = "page",
    trigger: str = "user",
) -> RunDelta:
    """Start a run, record one page, reconcile, finish. One transaction."""
    run = start_run(session, site_id=site_id, kind=kind, trigger=trigger)
    record_findings(session, run, result)
    delta = reconcile_state(session, run)
    finish_run(session, run)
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
    """
    run = start_run(
        session,
        site_id=site_id,
        kind="site",
        trigger=trigger,
        pages_budget=site_audit.plan.budget,
    )
    record_patterns(session, run, site_audit)

    for outcome in site_audit.outcomes:
        if outcome.result is None:
            continue
        record_findings(session, run, outcome.result, url_pattern=outcome.pattern)

    delta = reconcile_state(session, run)

    failures = site_audit.failures
    if failures and not site_audit.results:
        finish_run(
            session,
            run,
            error=f"every audited page failed ({len(failures)} of {len(failures)})",
        )
        return delta

    note = None
    if failures:
        note = (
            f"{len(failures)} of {len(site_audit.outcomes)} audited page(s) failed: "
            + "; ".join(f"{o.url} ({o.error})" for o in failures[:5])
        )
    finish_run(session, run)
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
    """
    site = Site(
        org_id=org_id,
        origin=origin.rstrip("/"),
        verify_token=verification.new_token(),
        vertical=vertical,
    )
    session.add(site)
    session.flush()
    return site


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
