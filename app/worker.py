"""The entry point a cron job calls: one scheduler pass across all tenants.

    python -m app.worker

This is the only place in the codebase that iterates orgs, and it is worth
saying why that is allowed here and nowhere else. Every tenant-scoped query
runs under RLS with one org's context, so "all due sites everywhere" cannot be
a single query - by design. The scheduler therefore asks each org in turn,
through its own `tenant_session`, which means the cross-tenant step is one
explicit loop over org ids rather than a query that could accidentally return
another tenant's row.

The org list comes from `admin_session`, which is correct for the same reason
provisioning does: enumerating tenants is not done on behalf of one.

Each org gets its own transaction. One tenant's failure - a dead database
connection mid-run, a crawl that raised something unexpected - rolls back that
org's work and leaves the rest of the pass to continue, rather than discarding
every other tenant's completed audits.

No loop, no sleep, no daemon: it runs once and exits with a status. Whatever
calls it on a schedule (cron, a Render cron job, a systemd timer) is
operational configuration. Two overlapping invocations are safe, because
claiming uses `FOR UPDATE SKIP LOCKED` and emails are deduplicated by a unique
constraint.
"""

from __future__ import annotations

import logging
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import select

from app import scheduler
from app.db import admin_session, tenant_session
from app.models import Org

logger = logging.getLogger("seo-agent.worker")


@dataclass
class PassReport:
    started_at: datetime
    orgs: int = 0
    reports: list[scheduler.TickReport] = field(default_factory=list)
    errors: list[tuple[uuid.UUID, str]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        audited = sum(len(r.audited) for r in self.reports)
        failed = sum(len(r.failures) for r in self.reports)
        emailed = sum(len(r.emails) for r in self.reports)
        return {
            "orgs": self.orgs,
            "audited": audited,
            "site_failures": failed,
            "emailed": emailed,
            "org_errors": len(self.errors),
        }


def org_ids() -> list[uuid.UUID]:
    """Every org, newest last. Unscoped by necessity; see the module docstring."""
    with admin_session() as session:
        return list(session.scalars(select(Org.id).order_by(Org.created_at)).all())


def run_pass(
    *,
    now: Optional[datetime] = None,
    limit: int = scheduler.DEFAULT_TICK_LIMIT,
    **tick_io: Any,
) -> PassReport:
    """One scheduler pass over every tenant."""
    moment = now or datetime.now(timezone.utc)
    report = PassReport(started_at=moment)

    for org_id in org_ids():
        report.orgs += 1
        try:
            with tenant_session(org_id) as session:
                report.reports.append(
                    scheduler.tick(session, now=moment, limit=limit, **tick_io)
                )
        except Exception as exc:  # one tenant must not end the pass
            logger.exception("scheduler pass failed for org %s", org_id)
            report.errors.append((org_id, f"{type(exc).__name__}: {exc}"))
    return report


def main(argv: Optional[list[str]] = None) -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    report = run_pass()
    logger.info("scheduler pass complete: %s", report.summary())
    for org_id, error in report.errors:
        logger.error("org %s: %s", org_id, error)
    # Non-zero only for an org-level failure. A single site that could not be
    # crawled is a normal outcome recorded on the site, not a reason to make a
    # cron job look broken - that distinction is what keeps the alert useful.
    return 1 if report.errors else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
