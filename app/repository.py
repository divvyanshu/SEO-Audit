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

from app.findings import AuditResult
from app.models import Finding, FindingState, Run, Site


class SiteNotVerified(Exception):
    """A run was requested for a site whose ownership is unproven.

    Groundwork for milestone 4, enforced from the start because the safe
    default is the one you do not have to remember to add later: an unverified
    site is a domain we have no standing to crawl.
    """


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


def record_findings(session: Session, run: Run, result: AuditResult) -> None:
    """Write one page's findings against a run."""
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
