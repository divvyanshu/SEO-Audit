"""Orchestration: the two operations a worker or API handler actually calls.

Each one is a single transaction that reads a tenant-scoped session, does the
network work, and writes the result. They exist so that no caller has to
remember the ordering - verify, authorise, crawl, persist - because forgetting a
step is exactly how an unverified site ends up crawled.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Optional

from sqlalchemy.orm import Session

logger = logging.getLogger("seo-agent.runner")

from app import crawl, gsc, metering, oauth, repository, verification
from app.findings import AuditResult
from app.models import OAuthToken, Site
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
    if chosen == "gsc" and "properties" not in io:
        # Fetched here rather than inside `verification`, which deliberately
        # knows nothing about HTTP or the token store. A connection that is
        # missing or broken is a failed check with a readable reason, not an
        # exception: the owner's next move is to connect an account, and that
        # belongs in the UI next to the instructions.
        try:
            io["properties"] = search_console_properties(session, **io.pop("gsc_io", {}))
            io["connected"] = True
        except NoGoogleConnection:
            io["connected"] = False
            io["properties"] = None
        except (oauth.OAuthError, gsc.GscError) as exc:
            return VerificationResult(
                False,
                "gsc",
                f"Search Console unavailable: {exc}",
                datetime.now(timezone.utc),
            )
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
    priority: Optional[Mapping[str, float]] = None,
    use_search_console: bool = True,
    now: Optional[datetime] = None,
) -> repository.RunDelta:
    """Verify-gate, crawl, audit and persist one whole-site run.

    Raises `SiteNotVerified` before touching the network. That ordering is the
    point of milestone 4: the refusal happens before any request leaves the
    building, not after a crawl that then fails to save.

    Raises `metering.CapExceeded` for an org with no page allowance left, in
    the same place and for the same reason as the verification gate: before any
    request leaves the building. A cap that let the crawl happen and then
    withheld the findings would have spent the customer's server's time
    anyway. Where some allowance is left but not enough, the run is trimmed
    rather than refused, and the trim is recorded on the run so no report can
    present a short run as a complete one.

    `use_search_console` governs whether impression data is fetched to
    prioritise the sample. It defaults on and degrades to a flat priority if
    anything about the connection is broken; pass `priority` directly to
    override, or `False` to keep a run entirely off Google.
    """
    site = repository.get_site(session, site_id)
    if site is None:
        raise LookupError(f"site {site_id} not found")

    # Raises SiteNotVerified for a never-verified or expired site. Nothing
    # below this line can run without the capability it returns.
    auth = verification.authorise(site)

    # The plan cap, read before anything is fetched - Google included.
    cap = repository.cap_for_site_run(session, site, budget, now=now)
    if cap.refused:
        raise metering.CapExceeded(cap)
    notes: tuple[str, ...] = (f"capped by plan: {cap.reason}",) if cap.capped else ()

    # Search Console impressions, when the org has a connection. Asked for
    # after the verification gate, not before: an unverified site should not
    # cause any outbound request at all, Google included.
    if priority is None and use_search_console:
        priority = search_priority(session, site, now=now)

    site_audit = crawl.crawl_and_audit(
        auth,
        budget=cap.allowed,
        discovery_budget=discovery_budget,
        fetcher=fetcher,
        auditor=auditor,
        priority=priority,
    )
    return repository.persist_site_audit(
        session,
        site_id=site_id,
        site_audit=site_audit,
        trigger=trigger,
        notes=notes,
        # The same clock the scheduler used, so this run's findings land inside
        # the window the digest will ask about.
        now=now,
    )




# ---------------------------------------------------------------------------
# The Google connection (spec SS5).
# ---------------------------------------------------------------------------


# Re-exported so a caller that handles "this run cannot happen" does not need
# to know whether the refusal came from ownership or from billing.
CapExceeded = metering.CapExceeded


class NoGoogleConnection(Exception):
    """This org has no usable Google connection."""


def begin_google_connection(
    session: Session,
    *,
    org_id: uuid.UUID,
    site_id: Optional[uuid.UUID] = None,
    config: Optional[oauth.ClientConfig] = None,
) -> tuple[str, str]:
    """Start an authorisation. Returns (url to send the browser to, state).

    The PKCE verifier is generated here and never leaves the server: it goes
    into the database sealed, and only the derived challenge is put in the URL.
    """
    cfg = config or oauth.client_config()
    verifier = oauth.new_code_verifier()
    row = repository.create_oauth_state(
        session,
        org_id=org_id,
        redirect_uri=cfg.redirect_uri,
        verifier=verifier,
        site_id=site_id,
    )
    url = oauth.authorisation_url(state=row.state, verifier=verifier, config=cfg)
    return url, row.state


def complete_google_connection(
    session: Session,
    *,
    state: str,
    code: str,
    config: Optional[oauth.ClientConfig] = None,
    transport: Optional[oauth.Transport] = None,
    now: Optional[datetime] = None,
) -> OAuthToken:
    """Finish an authorisation and store the connection.

    `session` must be scoped to `oauth.org_of_state(state)`. That is the
    caller's job because opening a session is the caller's job, and the check
    is not on trust: RLS will hide the state row if the two disagree, so a
    mismatched pair fails as an invalid state rather than crossing a tenant
    boundary.
    """
    row, verifier = repository.claim_oauth_state(session, state, now=now)
    cfg = config or oauth.client_config()
    tokens = oauth.exchange_code(
        code,
        verifier=verifier,
        config=cfg,
        # The redirect_uri stored with the flow, not today's environment: it
        # has to match the authorisation request byte for byte.
        redirect_uri=row.redirect_uri,
        transport=transport,
    )
    email = tokens.account_email or "unknown"
    assert tokens.refresh_token is not None  # exchange_code refuses without one
    return repository.save_oauth_token(
        session,
        org_id=row.org_id,
        account_email=email,
        refresh_token=tokens.refresh_token,
        access_token=tokens.access_token,
        expires_in=tokens.expires_in,
        scopes=tokens.scope,
        now=now,
    )


def google_access_token(
    session: Session,
    row: Optional[OAuthToken] = None,
    *,
    config: Optional[oauth.ClientConfig] = None,
    transport: Optional[oauth.Transport] = None,
    now: Optional[datetime] = None,
) -> str:
    """A usable access token for this org, refreshing if the cached one is stale.

    A permanently dead grant marks the row invalid before raising, so the next
    caller does not repeat the round trip and the UI can tell the customer to
    reconnect. A transient failure leaves the row alone: throwing away a
    working credential because Google returned a 503 would be the expensive
    mistake here.
    """
    token = row or repository.get_oauth_token(session)
    if token is None:
        raise NoGoogleConnection("no Google account is connected for this org")

    cached = repository.cached_access_token(session, token, now=now)
    if cached is not None:
        return cached

    refresh_token = repository.oauth_refresh_token(session, token)
    try:
        fresh = oauth.refresh_access_token(
            refresh_token, config=config or oauth.client_config(), transport=transport
        )
    except oauth.TokenRefreshFailed as exc:
        if exc.permanent:
            repository.mark_oauth_invalid(session, token, str(exc), now=now)
        raise
    repository.store_access_token(
        session, token, fresh.access_token, expires_in=fresh.expires_in, now=now
    )
    return fresh.access_token


def search_console_properties(
    session: Session,
    *,
    config: Optional[oauth.ClientConfig] = None,
    transport: Optional[oauth.Transport] = None,
    api_transport: Optional[gsc.Transport] = None,
    now: Optional[datetime] = None,
) -> list[gsc.Property]:
    """Every property the org's connected account can see."""
    access_token = google_access_token(
        session, config=config, transport=transport, now=now
    )
    return gsc.list_properties(access_token, transport=api_transport)


def search_priority(
    session: Session,
    site: Site,
    *,
    config: Optional[oauth.ClientConfig] = None,
    transport: Optional[oauth.Transport] = None,
    api_transport: Optional[gsc.Transport] = None,
    now: Optional[datetime] = None,
) -> dict[str, float]:
    """Impressions per URL for this site, or `{}` if unavailable.

    Never raises. Prioritisation is an improvement to the sample, not a
    precondition for auditing: a site whose Google connection broke this
    morning should still get its weekly run, with a flat priority. Failing the
    run instead would turn an optional integration into a dependency.
    """
    try:
        access_token = google_access_token(
            session, config=config, transport=transport, now=now
        )
        properties = gsc.list_properties(access_token, transport=api_transport)
        # Metered one event per request actually made, rather than a constant
        # per call site: a count written next to the call cannot drift from
        # the number of requests the way a hardcoded total would.
        repository.record_usage(
            session, kind="gsc_query", quantity=1, site_id=site.id, now=now
        )
        owner = gsc.owning_property(properties, site.origin)
        if owner is None:
            return {}
        pages = gsc.top_pages(
            access_token,
            owner.site_url,
            today=now.date() if now else None,
            transport=api_transport,
        )
        repository.record_usage(
            session, kind="gsc_query", quantity=1, site_id=site.id, now=now
        )
        return pages
    except (NoGoogleConnection, oauth.OAuthError, gsc.GscError) as exc:
        logger.info("no Search Console priority for %s: %s", site.origin, exc)
        return {}


__all__ = [
    "CapExceeded",
    "NoGoogleConnection",
    "SiteNotVerified",
    "begin_google_connection",
    "complete_google_connection",
    "google_access_token",
    "run_site_audit",
    "search_console_properties",
    "search_priority",
    "verify_site",
]
