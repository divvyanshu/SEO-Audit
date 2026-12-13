"""When a site gets audited, and what happens when that goes wrong.

A scheduler for a service that fetches other people's websites has one job
beyond "run things on time": never become the reason a customer's server falls
over. Three rules come out of that.

**Failures back off, they do not retry hard.** A site that errors is
rescheduled with an exponential delay rather than left due, because a site left
due is retried on every tick - which is how one broken site turns into a crawl
loop against somebody's server. After enough consecutive failures the cadence
is left alone but the delay is capped, so a site that has been down for a week
is checked daily rather than hourly.

**Claiming is a row lock, not an assumption.** `repository.claim_due_sites`
uses `FOR UPDATE SKIP LOCKED`; two workers can run and neither double-audits
nor double-emails. Assuming a single worker is an assumption that holds until
the first overlapping deploy.

**A plan cap is not a malfunction.** An org out of allowance has its runs
refused, but the site keeps its cadence and its failure count: backing it off
exponentially would punish a customer for their own billing and leave them
waiting days after an upgrade. Nothing is fetched, and the owner is told once
per billing period.

**A run can be asked for, and that is a different fact from being due.**
`apply_cadence` computes `next_run_at` from a site's settings.
`request_run_now` does not touch it: it stamps `run_requested_at`, a column of
its own, and the worker treats either as a reason to run. Writing "now" into
`next_run_at` would have been fewer moving parts and quietly wrong, because a
site paused with a stale timestamp and a site somebody asked for would then be
the same row, and the claim query must be able to crawl one and never the
other. A request does not change the cadence, so a site set to `off` can be
audited on demand and goes back to never afterwards.

**The clock is an argument.** Every function takes `now`, so cadence arithmetic
is tested rather than hoped at - including the two cases that bite: a weekly
run whose weekday is today but whose hour has passed, and a run that was missed
entirely while a worker was down.

What this module does NOT do is loop. There is no thread, no asyncio task and
no in-process timer: `tick()` does one pass and returns what it did. Whatever
runs it - cron, a Render job, a worker calling it every minute - is operational
configuration, and a scheduler that owns its own loop is one that cannot be
tested, cannot be run twice safely, and dies with the web process.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

from sqlalchemy.orm import Session

from app import digest as digest_module
from app import metering, repository, runner, verification
from app.models import Site

logger = logging.getLogger("seo-agent.scheduler")

CADENCES = ("off", "daily", "weekly")

# How long after a failure to try again, by consecutive-failure count. The last
# value repeats, so a site that is simply gone settles at one attempt a day
# instead of growing an unbounded delay that would never recover.
BACKOFF = (
    timedelta(hours=1),
    timedelta(hours=4),
    timedelta(hours=12),
    timedelta(days=1),
)

# A run that has been due for longer than this was missed, not merely late:
# the worker was down. It runs now rather than at the next slot, because a
# customer who expected a Monday digest would rather have it late on Tuesday
# than not at all.
MISSED_RUN_GRACE = timedelta(hours=36)

DEFAULT_TICK_LIMIT = 20


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Cadence arithmetic
# ---------------------------------------------------------------------------


def next_run_after(
    site: Site, *, now: Optional[datetime] = None, after_failure: bool = False
) -> Optional[datetime]:
    """When this site should next be audited, or None if scheduling is off.

    Computed from `now` rather than from the previous `next_run_at`, so a
    worker that was down for two days does not then fire a backlog of runs it
    owes - it resumes on the next real slot. A missed audit is not worth
    running three times.
    """
    moment = now or _now()
    cadence = (site.cadence or "weekly").lower()
    if cadence == "off":
        return None

    if after_failure:
        failures = max(0, (site.consecutive_failures or 0))
        delay = BACKOFF[min(failures, len(BACKOFF) - 1)]
        return moment + delay

    hour = min(23, max(0, site.run_hour or 0))
    target = moment.replace(hour=hour, minute=0, second=0, microsecond=0)

    if cadence == "daily":
        # Strictly after `now`: the slot that has just been used must not be
        # handed back, or the site is due again immediately.
        return target if target > moment else target + timedelta(days=1)

    weekday = min(6, max(0, site.run_weekday or 0))
    ahead = (weekday - target.weekday()) % 7
    candidate = target + timedelta(days=ahead)
    if candidate <= moment:
        candidate += timedelta(days=7)
    return candidate


def apply_cadence(
    session: Session,
    site: Site,
    *,
    cadence: Optional[str] = None,
    run_weekday: Optional[int] = None,
    run_hour: Optional[int] = None,
    pages_budget: Optional[int] = None,
    now: Optional[datetime] = None,
) -> Site:
    """Change a site's schedule and recompute when it is next due.

    One function, so `next_run_at` cannot be left stale by a settings change.
    Switching to `off` clears it rather than leaving a past timestamp that a
    future cadence change would read as overdue.
    """
    if cadence is not None:
        if cadence not in CADENCES:
            raise ValueError(f"cadence must be one of {CADENCES}, not {cadence!r}")
        site.cadence = cadence
    if run_weekday is not None:
        if not 0 <= run_weekday <= 6:
            raise ValueError("run_weekday is 0 (Monday) to 6 (Sunday)")
        site.run_weekday = run_weekday
    if run_hour is not None:
        if not 0 <= run_hour <= 23:
            raise ValueError("run_hour is 0 to 23")
        site.run_hour = run_hour
    if pages_budget is not None:
        if pages_budget < 1:
            raise ValueError("pages_budget must be at least 1")
        site.pages_budget = pages_budget
    site.next_run_at = next_run_after(site, now=now)
    session.flush()
    return site


def request_run_now(session: Session, site: Site, *, now: Optional[datetime] = None) -> Site:
    """Make this site due, because its owner asked rather than because a slot came.

    Deliberately the whole implementation. It does not crawl: a full audit
    takes minutes and an HTTP request that holds a crawl open is a request that
    times out half way through somebody's site. It makes the site due and the
    worker, which already claims with `FOR UPDATE SKIP LOCKED`, picks it up on
    its next pass - so an asked-for run and a scheduled one are the same code
    path, and asking twice cannot produce two crawls.

    The cadence is untouched. A site whose schedule is `off` can still be
    audited on request, and goes back to never afterwards.
    """
    site.run_requested_at = _aware(now or _now())
    session.flush()
    return site


def is_overdue(site: Site, *, now: Optional[datetime] = None) -> bool:
    if site.next_run_at is None or site.cadence == "off":
        return False
    return _aware(site.next_run_at) <= (now or _now())


def was_missed(site: Site, *, now: Optional[datetime] = None) -> bool:
    """True when the site is not merely due but overdue enough to be a gap."""
    if not is_overdue(site, now=now):
        return False
    return (now or _now()) - _aware(site.next_run_at) > MISSED_RUN_GRACE


# ---------------------------------------------------------------------------
# One pass
# ---------------------------------------------------------------------------


@dataclass
class SiteOutcome:
    """What one site's turn produced. `ok` false means the site, not the tick."""

    site_id: uuid.UUID
    origin: str
    ok: bool
    action: str
    detail: str = ""
    delta: Optional[repository.RunDelta] = None
    notification_id: Optional[uuid.UUID] = None


@dataclass
class TickReport:
    """What a pass did, for logs, tests and an operator's dashboard."""

    started_at: datetime
    outcomes: list[SiteOutcome] = field(default_factory=list)

    @property
    def audited(self) -> list[SiteOutcome]:
        return [o for o in self.outcomes if o.action == "audited" and o.ok]

    @property
    def failures(self) -> list[SiteOutcome]:
        return [o for o in self.outcomes if not o.ok]

    @property
    def capped(self) -> list[SiteOutcome]:
        return [o for o in self.outcomes if o.action == "capped"]

    @property
    def emails(self) -> list[SiteOutcome]:
        return [o for o in self.outcomes if o.notification_id is not None]

    def summary(self) -> dict[str, Any]:
        return {
            "sites": len(self.outcomes),
            "audited": len(self.audited),
            "capped": len(self.capped),
            "failed": len(self.failures),
            "emailed": len(self.emails),
        }


def tick(
    session: Session,
    *,
    now: Optional[datetime] = None,
    limit: int = DEFAULT_TICK_LIMIT,
    sender: Optional[Callable[..., Any]] = None,
    send_digests: bool = True,
    **run_io: Any,
) -> TickReport:
    """Audit every due site for this org, then email what changed.

    One site's failure does not end the pass. That is the whole reason this is
    a loop with a try around the body rather than a comprehension: a tenant
    whose DNS broke must not stop every other tenant's run, and an exception
    escaping here would leave the remaining sites claimed-but-not-rescheduled.

    Re-verification is checked first, because a site whose ownership proof has
    expired must stop being crawled - and its owner has to be told, or the
    product just silently goes quiet on them.
    """
    moment = now or _now()
    report = TickReport(started_at=moment)

    for site in repository.claim_due_sites(session, now=moment, limit=limit):
        try:
            report.outcomes.append(
                _run_one(
                    session,
                    site,
                    now=moment,
                    sender=sender,
                    send_digests=send_digests,
                    **run_io,
                )
            )
        except Exception as exc:  # one site must not take down the pass
            logger.exception("scheduled run failed for %s", site.origin)
            repository.record_schedule_outcome(
                session,
                site,
                next_run_at=next_run_after(site, now=moment, after_failure=True),
                succeeded=False,
                now=moment,
            )
            report.outcomes.append(
                SiteOutcome(
                    site_id=site.id,
                    origin=site.origin,
                    ok=False,
                    action="error",
                    detail=f"{type(exc).__name__}: {exc}",
                )
            )
    return report


def _run_one(
    session: Session,
    site: Site,
    *,
    now: datetime,
    sender: Optional[Callable[..., Any]],
    send_digests: bool,
    **run_io: Any,
) -> SiteOutcome:
    """One site: re-verify if due, audit, then digest."""
    verify_io = run_io.pop("verify_io", {})

    if verification.is_due_for_reverification(site, now=now):
        result = runner.verify_site(session, site.id, **verify_io)
        if not result.ok:
            # `record_verification` has already cleared `verified_at`, so the
            # audit below would refuse anyway. Telling the owner is the part
            # that matters: silence looks like the product forgetting them.
            notification_id = None
            if send_digests:
                notification_id = digest_module.send_verification_failed(
                    session, site, result, sender=sender, now=now
                )
            repository.record_schedule_outcome(
                session,
                site,
                next_run_at=next_run_after(site, now=now, after_failure=True),
                succeeded=False,
                now=now,
            )
            return SiteOutcome(
                site_id=site.id,
                origin=site.origin,
                ok=False,
                action="verification_failed",
                detail=result.detail,
                notification_id=notification_id,
            )

    try:
        delta = runner.run_site_audit(
            session,
            site.id,
            budget=site.pages_budget or 50,
            trigger="schedule",
            now=now,
            **run_io,
        )
    except metering.CapExceeded as exc:
        # Not a failure of the site, so it does not go on the backoff ladder:
        # `consecutive_failures` stays where it is and the schedule keeps its
        # normal slot. The moment the period rolls over or the plan changes,
        # this site should resume on its own day rather than climb out of an
        # exponential delay it did nothing to earn. Re-checking costs one
        # query and no requests to anybody's server.
        notification_id = None
        if send_digests:
            notification_id = digest_module.send_cap_reached(
                session, site, exc.decision, sender=sender, now=now
            )
        repository.record_schedule_outcome(
            session,
            site,
            next_run_at=next_run_after(site, now=now),
            succeeded=True,
            now=now,
        )
        return SiteOutcome(
            site_id=site.id,
            origin=site.origin,
            ok=True,
            action="capped",
            detail=exc.decision.reason,
            notification_id=notification_id,
        )
    repository.record_schedule_outcome(
        session,
        site,
        next_run_at=next_run_after(site, now=now),
        succeeded=True,
        now=now,
    )

    notification_id = None
    if send_digests:
        notification_id = digest_module.send_site_digest(
            session, site, sender=sender, now=now
        )

    return SiteOutcome(
        site_id=site.id,
        origin=site.origin,
        ok=True,
        action="audited",
        delta=delta,
        notification_id=notification_id,
    )


__all__ = [
    "BACKOFF",
    "CADENCES",
    "MISSED_RUN_GRACE",
    "SiteOutcome",
    "TickReport",
    "apply_cadence",
    "is_overdue",
    "next_run_after",
    "tick",
    "was_missed",
]
