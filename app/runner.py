"""Orchestration: the two operations a worker or API handler actually calls.

Each one is a single transaction that reads a tenant-scoped session, does the
network work, and writes the result. They exist so that no caller has to
remember the ordering - verify, authorise, crawl, persist - because forgetting a
step is exactly how an unverified site ends up crawled.
"""

from __future__ import annotations

import uuid
from typing import Any, Callable, Optional

from sqlalchemy.orm import Session

from app import crawl, repository, verification
from app.findings import AuditResult
from app.verification import SiteNotVerified, VerificationResult


def verify_site(
    session: Session,
    site_id: uuid.UUID,
    *,
    method: Optional[str] = None,
    **io: Any,
) -> VerificationResult:
    """Attempt verification for a site and record the outcome.

    `method` defaults to whatever the site last used, so re-verification needs
    no argument. The result is returned AND persisted, because the UI wants to
    show it immediately and the scheduler wants it durable.
    """
    site = repository.get_site(session, site_id)
    if site is None:
        raise LookupError(f"site {site_id} not found")

    chosen = method or site.verify_method or "dns_txt"
    result = verification.verify(site.origin, site.verify_token, chosen, **io)
    repository.record_verification(session, site, result)
    return result


def run_site_audit(
    session: Session,
    site_id: uuid.UUID,
    *,
    budget: int,
    discovery_budget: int = crawl.DEFAULT_DISCOVERY_BUDGET,
    trigger: str = "user",
    fetcher: Optional[Callable[..., dict[str, Any]]] = None,
    auditor: Optional[Callable[[str], AuditResult]] = None,
) -> repository.RunDelta:
    """Verify-gate, crawl, audit and persist one whole-site run.

    Raises `SiteNotVerified` before touching the network. That ordering is the
    point of the milestone: the refusal happens before any request leaves the
    building, not after a crawl that then fails to save.
    """
    site = repository.get_site(session, site_id)
    if site is None:
        raise LookupError(f"site {site_id} not found")

    # Raises SiteNotVerified for a never-verified or expired site. Nothing
    # below this line can run without the capability it returns.
    auth = verification.authorise(site)

    site_audit = crawl.crawl_and_audit(
        auth,
        budget=budget,
        discovery_budget=discovery_budget,
        fetcher=fetcher,
        auditor=auditor,
    )
    return repository.persist_site_audit(
        session, site_id=site_id, site_audit=site_audit, trigger=trigger
    )


__all__ = ["SiteNotVerified", "run_site_audit", "verify_site"]
