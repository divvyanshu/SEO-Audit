"""FastAPI app.

`POST /audit` fetches one arbitrary page on request, with no authentication and
no ownership check. That is the drive-by case milestone 4 exists to remove, so
it is **off unless explicitly switched on**:

    SEO_AGENT_ALLOW_UNVERIFIED_AUDIT=1

Default-off rather than documented-as-dangerous. A README warning does not
survive someone deploying this to see if it runs; a 403 does. Whole-site runs
have no such escape hatch - they go through `app.runner`, which requires a
verified site (spec SS6).

**Why `payments_configured` is asked rather than asserted.**

It is in `/health` next to the other integration flags because the honest
answer to "can this service charge me?" is a fact an operator should be able
to read off the deployment, not a thing they have to trust. There is still no
payment credential in this codebase and no code path that could use one; a
statement is produced for a human to read.

It used to be a literal `False`, which was true but fragile - a constant
saying "no payments" would go on saying it after somebody wired a provider in.
It now asks `billing.payments_configured()`, which reports whether the
configured provider is the one that refuses. Same answer today, and it stops
being the answer by itself rather than by somebody remembering to edit it.

**How a route gets an org.** Never from the request. Every authenticated route
depends on `current_caller`, which resolves a bearer token to a
`auth.Caller` and hands back the org that credential belongs to; the route
then opens `tenant_session(caller.org_id)`. No route takes an `org_id`, a
`user_id` or an email as input, so there is no parameter to tamper with - and
even if one leaked in, the session is scoped to the caller's org and row-level
security answers before this file does.

That is also why `GET /oauth/google/callback` stays unauthenticated. It is a
browser redirect from Google and cannot carry one of our sessions; it does not
need to, because `state` plus PKCE authenticate it and the org is read from the
stored flow. Its sibling `POST /sites/{site_id}/google/connect` could not exist
until there was a login, because starting a flow needs an org - it now takes
that org from the caller rather than from the body.

**Proposals, and the one thing an API key cannot do.** Milestone 8 recorded
that an approval is a statement by a named user about a specific diff, and that
without a login there was nobody to name. There is one now, so the approve and
reject routes exist - and they call `Caller.require_user()`, which refuses an
API key with 403. A key names an organisation; the machine using it is not the
person who minted it. Recording that person as the approver of a diff they
never saw would make the audit trail a lie, which is worse than the gap it
replaces.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlsplit

import uuid

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from pydantic import ValidationError as PydanticValidationError

import engine_ext
from app import email as email_module
import urllib.parse
from pathlib import Path

from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app import activity, auth, backlinks, browser, catalogue, dataforseo, export, metering
from app import oauth
from app import proposals
from app import billing, boot, repository, runner, signup
from app import provisioning, scheduler, verification
from app.audit import AuditError, audit_url
from app.db import tenant_session
from app.models import Site, User
from app.engine_loader import CHECKS, SECURITY_CHECKS, vendor_commit

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("seo-agent")

app = FastAPI(
    title="SEO agent",
    version="0.1.0",
    description="Single-page SEO audit. Whole-site runs require a verified site.",
)

@app.on_event("startup")
def refuse_a_misconfigured_production_boot() -> None:
    """Stop before serving if this is production with an escape hatch open.

    `app/boot.py` says why each setting is fatal. This is the second of two
    chances to catch it: the container runs `python -m app.boot` before
    uvicorn binds a socket, which is the one that protects a real deployment,
    and this covers a process started some other way.

    Nothing happens outside production, so a laptop and the test suite are
    unaffected - `SEO_AGENT_ENV` has to say `production` before a single
    check runs.
    """
    boot.verify()


@app.on_event("startup")
def warn_about_missing_mail() -> None:
    """Say at boot what `/health` has always reported, so somebody sees it.

    Without a mail provider nobody can sign in at all: every sign-in request
    is refused by `request_login_link`. That was worth saying once here rather
    than only once per rejected attempt, because the attempts are made by
    customers who cannot get in, while this line is read by the operator who
    can fix it.

    A warning and not a refusal to boot: the audit CLI, provisioning and the
    whole test suite run happily without mail, and a service that would not
    start without a Resend key would be a worse trade than one that says so.
    """
    if not email_module.is_configured():
        logger.error(
            "no mail provider is configured (%s and %s): sign-in is disabled "
            "until one is set, and every sign-in request will be refused",
            email_module.API_KEY_ENV,
            email_module.FROM_ENV,
        )


# Read per request rather than at import, so a test (or an operator) can change
# it without reloading the module, and so the value in effect is the current
# one rather than whatever was set when the process booted.
UNVERIFIED_AUDIT_FLAG = "SEO_AGENT_ALLOW_UNVERIFIED_AUDIT"


def unverified_audit_allowed() -> bool:
    return os.environ.get(UNVERIFIED_AUDIT_FLAG, "").strip().lower() in {
        "1", "true", "yes", "on",
    }


# ---------------------------------------------------------------------------
# How much of an answer a route gives, and whether it says so.
#
# Milestone 20. Three routes carried a `limit` and the rest carried none, but
# the problem they shared was worse than the missing ones: no response said
# whether it was complete. A caller reading 500 findings could not tell a
# whole answer from the first page of four thousand, and the findings route
# built its `counts` by walking the page it had just fetched - so a site with
# 601 open findings reported 500 open. `site_inventory` had been saying the
# honest version of this all along, with `urls_seen` beside `urls_audited`
# and a `count_is_lower_bound` flag; the lists had simply never been held to
# the same standard.
#
# Every GET route appears in exactly one of these two maps, and a test walks
# the real routes against them. A list route cannot be added without somebody
# deciding what one page of it is, and a route cannot quietly return
# everything without writing down why that is safe.

# These are not documentation. Each paged route reads its own default page
# size out of this map in its signature, so deleting an entry does not make a
# test fail later - it stops the module importing, and the service does not
# boot. That is the strongest version of a completeness map this codebase has:
# milestone 17's could be broken and caught by a test, this one cannot be
# broken at all.
#
# route key -> (default page, largest page a caller may ask for)
LIST_PAGES: dict[str, tuple[int, int]] = {
    # The main screen. Grows with pages crawled times checks run, so this is
    # the one that reaches thousands on an ordinary site.
    "GET /sites/{site_id}/findings": (500, 1000),
    # Append-only, so it grows forever by definition.
    "GET /org/activity": (50, 200),
    # One row per run, kept for history.
    "GET /sites/{site_id}/runs": (20, 100),
    # One per generated edit, across every run.
    "GET /sites/{site_id}/proposals": (100, 500),
    # One row per linking domain, linked page or anchor phrase in an upload.
    # A large site's export runs to thousands of rows.
    "GET /sites/{site_id}/backlinks/rows": (200, 1000),
}

# route key -> why the whole answer is the right answer
WHOLE_ANSWER: dict[str, str] = {
    # Not lists at all: one record, or a fixed document.
    "GET /health": "one status record",
    "GET /auth/whoami": "one caller: whoever holds this credential",
    "GET /me/notifications": "one person's preferences",
    "GET /me/statement": "one period's figures",
    "GET /sites/{site_id}/verification": "one site's verification record",
    "GET /oauth/google/callback": "a browser redirect, not a listing",
    "GET /checks": "the catalogue: 58 entries fixed at release, not per-tenant",
    # Lists that a plan or the shape of the data already bounds.
    "GET /me/sites": "a plan caps how many sites an org may have",
    "GET /org/members": "an organisation's people, and a silently truncated "
    "member list would hide somebody who has access",
    "GET /auth/api-keys": "the same, for credentials: a key missing from the "
    "list is a key nobody revokes",
    "GET /sites/{site_id}/inventory": "URL patterns, not URLs - the pattern "
    "layer exists precisely so this stays small, and it already reports "
    "urls_seen, urls_audited and count_is_lower_bound",
    # Deliberately everything, and dangerous to truncate.
    "GET /sites/{site_id}/changeset": "a half-applied changeset is worse than "
    "a large one: a caller acting on page one would apply part of a set it "
    "believed was whole",
    "GET /org/export": "the whole point is that it is everything (milestone 18)",
    "GET /sites/{site_id}/backlinks": "one summary of the latest upload, with "
    "its own top-ten lists already bounded",
    # The browser UI (milestone 24). A page is a whole answer by nature: it
    # renders what fits and says when there is more, rather than handing the
    # reader a cursor. The findings page borrows the API's page size and
    # prints the count it did not show.
    "GET /app": "every site the org has; a plan caps how many there can be",
    "GET /app/signin": "a sign-in form, which has nothing to page through",
    "GET /app/signup": "a form for somebody who has no account yet",
    "GET /app/sites/{site_id}": "one page of findings, which says how many more there are",
    "GET /app/sites/new": "a form, plus the plan's site allowance",
    "GET /app/sites/{site_id}/verify": "the three things a customer may publish",
}


def page_size(route_key: str, asked: int) -> int:
    """Clamp what a caller asked for to what this route will serve.

    Clamped rather than refused: a caller asking for 5,000 rows wants as many
    as it can get, and a 422 teaches it nothing it could not learn from the
    `returned` field. Asking for zero or less is the one case worth reading as
    a mistake rather than an intention, so it gets one row, not none.
    """
    default, largest = LIST_PAGES[route_key]
    if asked is None:
        return default
    return max(1, min(asked, largest))


def paged(rows: list[Any], *, total: int, key: str) -> dict[str, Any]:
    """The envelope every paged route answers with.

    `total` is counted in SQL over the whole filtered set, never derived from
    `rows`, which is the mistake this milestone exists to correct.
    """
    return {
        key: rows,
        "returned": len(rows),
        "total": total,
        "has_more": total > len(rows),
    }


class AuditRequest(BaseModel):
    url: str = Field(..., description="Absolute http(s) URL of the page to audit.")

    @field_validator("url")
    @classmethod
    def must_be_http_url(cls, value: str) -> str:
        value = value.strip()
        if not value.lower().startswith(("http://", "https://")):
            raise ValueError("url must start with http:// or https://")
        return value


class FindingOut(BaseModel):
    check_id: str
    severity: str
    message: str
    url: str
    evidence: Optional[str] = None
    count: Optional[int] = None
    is_heuristic: bool
    source: str
    fingerprint: str


class AuditResponse(BaseModel):
    url: str
    final_url: str
    status_code: Optional[int]
    checks_run: int
    headers_available: bool
    counts: dict[str, int]
    findings: list[FindingOut]
    not_checked: list[dict[str, Any]]


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "engine_vendor_commit": vendor_commit(),
        "engine_checks": len(CHECKS) + len(SECURITY_CHECKS),
        "ext_checks": engine_ext.registered_check_count(),
        "unverified_audit_enabled": unverified_audit_allowed(),
        "google_oauth_configured": oauth.is_configured(),
        "email_configured": email_module.is_configured(),
        "proposal_generators": len(proposals.GENERATORS),
        "proposal_declined_checks": len(proposals.DECLINED),
        "plans": sorted(metering.PLANS),
        "metered_kinds": len(metering.METERED_KINDS),
        "currency": metering.CURRENCY,
        "payments_configured": billing.payments_configured(),
        # Names only, never values. Which mode a deployment is in is
        # operational and worth reporting; what is in a key is not this
        # endpoint's business, and the full report is `python -m app.boot`.
        "deployment_mode": boot.mode(),
        "auth_required": True,
        "session_ttl_days": int(auth.SESSION_TTL.total_seconds() // 86400),
    }


@app.get("/oauth/google/callback")
def google_callback(
    state: Optional[str] = None,
    code: Optional[str] = None,
    error: Optional[str] = None,
) -> dict[str, Any]:
    """Finish a Google authorisation.

    Unauthenticated by necessity and safe by construction: the only way to
    reach a tenant's data here is to present a `state` that tenant's own flow
    created, which is single-use and expires. The org is taken from the state
    rather than from anything else in the request, and the session is scoped to
    it, so RLS has the final say.

    `error` is what Google sends when the customer declines. It is a normal
    outcome, not a failure of ours, so it answers 400 with the reason rather
    than 500.
    """
    if error:
        raise HTTPException(
            status_code=400,
            detail={"kind": "authorisation_declined", "message": error},
        )
    if not state or not code:
        raise HTTPException(
            status_code=400,
            detail={"kind": "invalid_callback", "message": "state and code are required"},
        )
    try:
        org_id = oauth.org_of_state(state)
    except oauth.OAuthError:
        raise HTTPException(
            status_code=400, detail={"kind": "invalid_state", "message": "malformed state"}
        )

    try:
        with tenant_session(org_id) as session:
            token = runner.complete_google_connection(session, state=state, code=code)
            account = token.account_email
    except repository.OAuthStateInvalid as exc:
        # Unknown, expired, replayed, or belonging to another org. One answer
        # for all four: distinguishing them is free information for a prober.
        raise HTTPException(
            status_code=400, detail={"kind": "invalid_state", "message": str(exc)}
        )
    except oauth.OAuthConfigError as exc:
        raise HTTPException(
            status_code=503, detail={"kind": "oauth_not_configured", "message": str(exc)}
        )
    except oauth.OAuthError as exc:
        logger.info("google callback failed: %s", exc)
        raise HTTPException(
            status_code=502, detail={"kind": "oauth_exchange_failed", "message": str(exc)}
        )
    except ValueError:
        # `tenant_session` rejects an org id that is not a UUID.
        raise HTTPException(
            status_code=400, detail={"kind": "invalid_state", "message": "malformed state"}
        )

    logger.info("connected a Google account for org %s", org_id)
    return {"status": "connected", "account_email": account}


@app.post("/audit", response_model=AuditResponse)
def post_audit(request: AuditRequest) -> AuditResponse:
    if not unverified_audit_allowed():
        # 403 and not 404: the endpoint exists, and saying so plainly is more
        # useful to the operator who has to switch it on than pretending it
        # does not.
        raise HTTPException(
            status_code=403,
            detail={
                "kind": "unverified_audit_disabled",
                "message": (
                    "Auditing an arbitrary URL is disabled. Site ownership must "
                    "be verified first (see app/verification.py). For local "
                    f"development set {UNVERIFIED_AUDIT_FLAG}=1."
                ),
            },
        )
    try:
        result = audit_url(request.url)
    except AuditError as exc:
        # 400 for a URL we refuse or cannot use; 502 for a page that failed to
        # answer. The distinction matters to a caller deciding whether to retry.
        status = 400 if exc.kind in {"unsafe_url", "invalid_url"} else 502
        logger.info("audit rejected (%s)", exc.kind)
        raise HTTPException(status_code=status, detail={"kind": exc.kind, "message": str(exc)})

    return AuditResponse(
        url=result.url,
        final_url=result.final_url,
        status_code=result.status_code,
        checks_run=result.checks_run,
        headers_available=result.headers_available,
        counts=result.counts_by_severity(),
        findings=[FindingOut(**f.as_dict()) for f in result.findings],
        not_checked=result.not_checked,
    )


# ---------------------------------------------------------------------------
# Authentication (spec SS12)
# ---------------------------------------------------------------------------


# What a closed account may still do. Short and deliberate: somebody who has
# closed an account must still be able to take their data out, see that it is
# closed, and read what they owe. A closure that also locked them out of their
# own export would make "export first" advice you had to follow perfectly, on
# the first try, with no second chance.
CLOSED_ACCOUNT_MAY = {
    "GET /org/export",
    "GET /auth/whoami",
    "GET /me/statement",
}


def _route_key(request: Request) -> str:
    """"METHOD /the/registered/path", or "" when there is no matched route."""
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    return f"{request.method} {path}" if path else ""


def current_caller(
    request: Request, authorization: Optional[str] = Header(default=None)
) -> auth.Caller:
    """The dependency every authenticated route uses.

    One answer for every way a credential can be unusable - missing,
    malformed, unknown, wrong, expired, revoked, already spent: 401 with the
    same body. The distinctions are in our logs, where they help us, and not in
    the response, where they would only help somebody probing.
    """
    if not authorization:
        raise HTTPException(
            status_code=401,
            detail={
                "kind": "unauthenticated",
                "message": "send Authorization: Bearer <token>",
            },
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        caller = auth.authenticate(authorization)
    except auth.InvalidCredential as exc:
        logger.info("rejected a credential: %s", exc.reason)
        raise HTTPException(
            status_code=401,
            detail={
                "kind": "unauthenticated",
                "message": "invalid or expired credential",
            },
            headers={"WWW-Authenticate": "Bearer"},
        )

    if caller.org_closed:
        # 403 rather than 401: the credential is fine, the account is not. A
        # 401 would send a signed-in person round the sign-in loop forever
        # trying to fix something that signing in cannot fix.
        #
        # The allowlist is short and deliberate. Somebody who has closed an
        # account must still be able to take their data out and see that it
        # is closed - a closure that also locks you out of your own export
        # would make "export first" advice you had to follow perfectly, once,
        # with no second chance.
        if _route_key(request) not in CLOSED_ACCOUNT_MAY:
            raise HTTPException(
                status_code=403,
                detail={
                    "kind": "account_closed",
                    "message": (
                        "this account is closed. Its data is still here and "
                        "GET /org/export still works; talk to us to reopen it."
                    ),
                },
            )
    return caller


def _forbidden(exc: auth.NotPermitted) -> HTTPException:
    return HTTPException(
        status_code=403, detail={"kind": "not_permitted", "message": str(exc)}
    )


class LoginRequestBody(BaseModel):
    email: str = Field(..., max_length=320)


class ExchangeBody(BaseModel):
    code: str = Field(..., max_length=512)


class ApiKeyBody(BaseModel):
    label: str = Field(default="", max_length=200)


class DecisionBody(BaseModel):
    note: Optional[str] = Field(default=None, max_length=2000)


@app.post("/auth/request-link", status_code=202)
def request_login_link(body: LoginRequestBody) -> dict[str, Any]:
    """Email a sign-in code, if the address belongs to anybody.

    Always 202 with the same body. An endpoint that answered differently for a
    known and an unknown address would be an account enumerator, so this one
    does not know how to say "no such user".
    """
    if not email_module.is_configured():
        # Checked before the address is looked up, which is what makes this
        # safe to say out loud: the answer depends only on this deployment's
        # own configuration, so it is identical for every address and tells a
        # prober nothing about who has an account.
        #
        # Until milestone 19's audit this route answered "a sign-in code is on
        # its way" here. `auth.request_login` is honest about it - it issues
        # the token, logs a warning and leaves the code unreachable, which is
        # better than pretending - but the claim this route then made was
        # exactly that pretence. A deployment that had lost its mail
        # credentials looked healthy, nobody could sign in, and the only trace
        # was one warning per attempt. 503 is the truth: the fault is ours,
        # the address is fine, and trying again will not help until an
        # operator fixes it.
        #
        # Returning before the lookup also means no token is minted that
        # nobody can reach - and those tokens counted towards the sign-in
        # burst limit, so enough of them would lock the address out too.
        logger.error(
            "refused a sign-in request: this deployment has no mail provider "
            "configured, so no code can be delivered"
        )
        raise HTTPException(
            status_code=503,
            detail={
                "kind": "email_not_configured",
                "message": (
                    "This service cannot send email at the moment, so no "
                    "sign-in code can be delivered. This is a fault on our "
                    "side, not a problem with your address."
                ),
            },
        )
    try:
        auth.request_login(body.email)
    except auth.RateLimited as exc:
        # The one case that does answer differently, and knowingly: a prober
        # who trips this has learned the address is real. It is here to stop
        # this service being used as a mailer, not to hide accounts; the
        # burst is far above what a person reaches by hand.
        raise HTTPException(
            status_code=429, detail={"kind": "rate_limited", "message": str(exc)}
        )
    except email_module.EmailError as exc:
        logger.warning("could not send a sign-in code: %s", exc)
        raise HTTPException(
            status_code=502,
            detail={"kind": "email_failed", "message": "could not send the code"},
        )
    return {
        "status": "accepted",
        "message": (
            "If that address has an account, a sign-in code is on its way. "
            f"It expires in {int(auth.LOGIN_TOKEN_TTL.total_seconds() // 60)} minutes."
        ),
    }


@app.post("/auth/exchange")
def exchange_code(body: ExchangeBody) -> dict[str, Any]:
    """Spend a sign-in code for a session token.

    POST, and no GET equivalent: a single-use token in a URL is spent by
    whichever mail scanner or link prefetcher reaches it first, and the
    customer is then told their own link is used up.
    """
    try:
        token, caller = auth.exchange_login_token(body.code)
    except auth.InvalidCredential as exc:
        logger.info("rejected a sign-in code: %s", exc.reason)
        raise HTTPException(
            status_code=401,
            detail={"kind": "invalid_code", "message": "invalid or expired code"},
        )
    return {
        "token": token,
        "token_type": "Bearer",
        "expires_at": caller.expires_at.isoformat() if caller.expires_at else None,
        "caller": caller.describe(),
    }


@app.get("/auth/whoami")
def whoami(caller: auth.Caller = Depends(current_caller)) -> dict[str, Any]:
    return caller.describe()


@app.post("/auth/logout")
def logout(caller: auth.Caller = Depends(current_caller)) -> dict[str, Any]:
    """Revoke this session. An API key cannot log out; it is revoked instead."""
    return {"status": "signed_out" if auth.revoke_session(caller) else "nothing_to_do"}


@app.post("/auth/api-keys", status_code=201)
def create_api_key(
    body: ApiKeyBody, caller: auth.Caller = Depends(current_caller)
) -> dict[str, Any]:
    """Mint a key for the caller's org. The secret is shown exactly once."""
    try:
        token, summary = auth.create_api_key(caller, label=body.label)
    except auth.NotPermitted as exc:
        raise _forbidden(exc)
    return {
        "token": token,
        "key": summary,
        "note": (
            "This is the only time the secret is shown. What we store is a "
            "hash, so a lost key is replaced rather than recovered."
        ),
    }


@app.get("/auth/api-keys")
def list_api_keys(caller: auth.Caller = Depends(current_caller)) -> dict[str, Any]:
    return {"keys": auth.list_api_keys(caller)}


@app.delete("/auth/api-keys/{key_id}")
def revoke_api_key(
    key_id: str, caller: auth.Caller = Depends(current_caller)
) -> dict[str, Any]:
    try:
        revoked = auth.revoke_api_key(caller, key_id)
    except auth.NotPermitted as exc:
        raise _forbidden(exc)
    if not revoked:
        # Includes a key id belonging to another tenant, which never gets a
        # different answer because the session is scoped before we look.
        raise HTTPException(
            status_code=404,
            detail={"kind": "no_such_key", "message": "no live key with that id"},
        )
    return {"status": "revoked", "id": key_id}


# ---------------------------------------------------------------------------
# The caller's own org
# ---------------------------------------------------------------------------


@app.get("/me/sites")
def my_sites(caller: auth.Caller = Depends(current_caller)) -> dict[str, Any]:
    with tenant_session(caller.org_id) as session:
        sites = repository.sites_of_org(session)
        return {
            "sites": [
                {
                    "site_id": str(site.id),
                    "origin": site.origin,
                    "verified": site.is_verified,
                    "verify_method": site.verify_method,
                    "verify_token": site.verify_token,
                    "cadence": site.cadence,
                    "pages_budget": site.pages_budget,
                    "next_run_at": (
                        site.next_run_at.isoformat() if site.next_run_at else None
                    ),
                    "last_run_at": (
                        site.last_run_at.isoformat() if site.last_run_at else None
                    ),
                    # Listed rather than hidden: a site that has quietly
                    # stopped being audited is exactly the thing an owner
                    # needs to see, and a filtered list would make it look
                    # like it had been deleted.
                    "archived_at": (
                        site.archived_at.isoformat() if site.archived_at else None
                    ),
                }
                for site in sites
            ]
        }


@app.get("/me/statement")
def my_statement(caller: auth.Caller = Depends(current_caller)) -> dict[str, Any]:
    """This period's usage, priced. Nothing here charges anybody."""
    with tenant_session(caller.org_id) as session:
        try:
            statement = repository.statement_for_org(session, caller.org_id)
        except metering.UnknownPlan as exc:
            raise HTTPException(
                status_code=500,
                detail={"kind": "unknown_plan", "message": str(exc)},
            )
        usage = repository.usage_in_period(session)
    return {
        "period": statement.label,
        "plan": statement.plan.name,
        "currency": metering.CURRENCY,
        "total_micros": statement.total_micros,
        "total": metering.format_micros(statement.total_micros),
        "lines": [
            {
                "label": line.label,
                "quantity": str(line.quantity),
                "amount_micros": line.amount_micros,
                "amount": metering.format_micros(line.amount_micros),
                "note": line.note,
            }
            for line in statement.lines
        ],
        "usage": {kind: str(value) for kind, value in sorted(usage.items())},
        "rendered": statement.render(),
        "payments_configured": billing.payments_configured(),
    }


# ---------------------------------------------------------------------------
# Proposals
# ---------------------------------------------------------------------------


def _proposal_out(row) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "site_id": str(row.site_id),
        "check_id": row.check_id,
        "url": row.url,
        "kind": row.kind,
        "locator": row.locator,
        "rationale": row.rationale,
        "diff": row.diff,
        "placeholders": row.placeholders,
        "status": row.status,
        "decided_by": str(row.decided_by) if row.decided_by else None,
        "decided_at": row.decided_at.isoformat() if row.decided_at else None,
        "decided_note": row.decided_note,
        "verified_fixed_at": (
            row.verified_fixed_at.isoformat() if row.verified_fixed_at else None
        ),
    }


def _site_or_404(session, site_id: uuid.UUID):
    site = repository.get_site(session, site_id)
    if site is None:
        raise HTTPException(
            status_code=404,
            detail={"kind": "no_such_site", "message": "no such site"},
        )
    return site


@app.get("/sites/{site_id}/proposals")
def site_proposals(
    site_id: uuid.UUID,
    status: Optional[str] = None,
    limit: int = LIST_PAGES["GET /sites/{site_id}/proposals"][0],
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    with tenant_session(caller.org_id) as session:
        _site_or_404(session, site_id)
        size = page_size("GET /sites/{site_id}/proposals", limit)
        rows = repository.proposals_for_site(
            session, site_id, status=status or None, limit=size
        )
        total = repository.count_proposals_for_site(
            session, site_id, status=status or None
        )
        return paged(
            [_proposal_out(row) for row in rows], total=total, key="proposals"
        )


def _decide(
    proposal_id: uuid.UUID,
    caller: auth.Caller,
    body: DecisionBody,
    *,
    approve: bool,
) -> dict[str, Any]:
    verb = "approving a proposal" if approve else "rejecting a proposal"
    try:
        user_id = caller.require_user(verb)
    except auth.NotPermitted as exc:
        raise _forbidden(exc)
    with tenant_session(caller.org_id) as session:
        row = repository.get_proposal(session, proposal_id)
        if row is None:
            raise HTTPException(
                status_code=404,
                detail={"kind": "no_such_proposal", "message": "no such proposal"},
            )
        decide = (
            repository.approve_proposal if approve else repository.reject_proposal
        )
        try:
            row = decide(session, row, user_id=user_id, note=body.note)
        except repository.ProposalAlreadyDecided as exc:
            # 409 and not 200: a second decision means two people are looking
            # at different states of the same page, and quietly accepting it
            # would hide that.
            raise HTTPException(
                status_code=409,
                detail={"kind": "already_decided", "message": str(exc)},
            )
        activity.record(
            session,
            caller=caller,
            action="proposal.approved" if approve else "proposal.rejected",
            subject=row.check_id,
            detail={"proposal_id": str(row.id), "note": body.note or ""},
            site_id=row.site_id,
        )
        out = _proposal_out(row)
    return out


@app.post("/proposals/{proposal_id}/approve")
def approve_proposal(
    proposal_id: uuid.UUID,
    body: DecisionBody,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Record that this person approved this exact diff.

    Changes nothing on the customer's site: it moves the diff into the
    changeset they can export and apply themselves. Signed-in users only - see
    the note at the top of this file about why an API key is refused here.
    """
    return _decide(proposal_id, caller, body, approve=True)


@app.post("/proposals/{proposal_id}/reject")
def reject_proposal(
    proposal_id: uuid.UUID,
    body: DecisionBody,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    return _decide(proposal_id, caller, body, approve=False)


@app.get("/sites/{site_id}/changeset")
def site_changeset(
    site_id: uuid.UUID, caller: auth.Caller = Depends(current_caller)
) -> dict[str, Any]:
    """Everything approved and not yet observed as fixed."""
    with tenant_session(caller.org_id) as session:
        _site_or_404(session, site_id)
        rows = repository.approved_changeset(session, site_id)
        return {"changeset": [_proposal_out(row) for row in rows]}


# ---------------------------------------------------------------------------
# Connecting Search Console
# ---------------------------------------------------------------------------


@app.post("/sites/{site_id}/google/connect")
def connect_google(
    site_id: uuid.UUID, caller: auth.Caller = Depends(current_caller)
) -> dict[str, Any]:
    """Start a Google authorisation for one of the caller's sites.

    The org comes from the credential, never from the request, which is what
    makes this safe to expose at all: before there was a login, an endpoint
    that accepted an org id would have let anybody attach their own Google
    account to somebody else's tenant.
    """
    try:
        caller.require_user("connecting a Google account")
    except auth.NotPermitted as exc:
        raise _forbidden(exc)
    try:
        with tenant_session(caller.org_id) as session:
            site = _site_or_404(session, site_id)
            url, state = runner.begin_google_connection(
                session, org_id=caller.org_id, site_id=site_id
            )
            # Recorded where a person asked for it. The callback that follows
            # is Google's request rather than theirs, and a line written there
            # would name whoever happened to be in the redirect.
            activity.record(
                session,
                caller=caller,
                action="site.google_connected",
                subject=site.origin,
                detail={"stage": "authorisation_requested"},
                site=site,
            )
    except oauth.OAuthConfigError as exc:
        raise HTTPException(
            status_code=503,
            detail={"kind": "oauth_not_configured", "message": str(exc)},
        )
    return {"authorisation_url": url, "state": state}


# ---------------------------------------------------------------------------
# Getting a site in, and proving you own it.
# ---------------------------------------------------------------------------


# A site's own origin is the only thing these checks ever fetch, but a caller
# who could hammer the check would still be using us to make repeated requests
# at somebody's server, so one check a minute per site is plenty.
VERIFY_CHECK_COOLDOWN_SECONDS = 60


class SiteBody(BaseModel):
    """What it takes to register a site. Deliberately no `verified` field."""

    origin: str = Field(..., max_length=2000)
    vertical: str = Field(default="finance_in", max_length=60)
    cadence: str = Field(default="weekly", max_length=20)
    run_weekday: int = Field(default=1, ge=0, le=6)
    run_hour: int = Field(default=6, ge=0, le=23)

    @field_validator("origin")
    @classmethod
    def _a_real_origin(cls, value: str) -> str:
        """An origin, spelled out in full, and nothing else.

        `verification.host_of` is NOT the check to use here. It answers "what
        host is this", for comparing two URLs, and to do that it is lenient:
        it prepends a scheme when there is none, so it reads `not-a-url` as a
        hostname and `ftp://example.in` as `example.in`. Both would be stored
        happily and neither is a site. Validating is a different question from
        comparing, so it gets its own rules:

        a scheme we actually fetch, a hostname with a dot in it, no credentials
        in the URL, and no path, query or fragment - an origin with a path is
        somebody pasting the page they were looking at.
        """
        parts = urlsplit(value.strip())
        if parts.scheme not in ("http", "https"):
            raise ValueError("origin must start with http:// or https://")
        if not parts.hostname or "." not in parts.hostname:
            raise ValueError("origin needs a hostname, such as https://example.in")
        if parts.username or parts.password:
            raise ValueError("origin must not carry credentials")
        if parts.path.strip("/") or parts.query or parts.fragment:
            raise ValueError("origin is a site, not a page: drop the path")
        return f"{parts.scheme}://{parts.netloc}".rstrip("/").lower()

    @field_validator("cadence")
    @classmethod
    def _a_known_cadence(cls, value: str) -> str:
        if value not in scheduler.CADENCES:
            raise ValueError(f"cadence must be one of {scheduler.CADENCES}")
        return value


class VerifyCheckBody(BaseModel):
    """Which method to try. A method name, and nothing else, by design.

    `verification.verify` takes `**io` - a DNS lookup, a fetcher, an HTML
    string - so that tests can drive it without a network. If any of that were
    reachable from a request body, a caller could verify a site by handing us
    the answer. The route passes the method plus the site's own stored origin
    and token, and nothing from here reaches `**io`.
    """

    method: str = Field(..., max_length=20)

    @field_validator("method")
    @classmethod
    def _self_serve_only(cls, value: str) -> str:
        if value not in verification.SELF_SERVE_METHODS:
            raise ValueError(
                f"method must be one of {verification.SELF_SERVE_METHODS}"
            )
        return value


def _instructions_for(site) -> dict[str, Any]:
    """Every self-serve method's instructions, for the site as it stands."""
    return {
        method: verification.instructions(site.origin, site.verify_token, method)
        for method in verification.SELF_SERVE_METHODS
    }


def _verification_out(site) -> dict[str, Any]:
    return {
        "site_id": str(site.id),
        "origin": site.origin,
        "verified": site.verified_at is not None,
        "verified_at": site.verified_at.isoformat() if site.verified_at else None,
        "verify_method": site.verify_method,
        "checked_at": (
            site.verification_checked_at.isoformat()
            if site.verification_checked_at
            else None
        ),
        "error": site.verification_error,
        "methods": _instructions_for(site),
    }


@app.post("/sites", status_code=201)
def add_site(
    body: SiteBody,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Register a site. Owner only, and a person rather than a key.

    Adding a site is the one self-serve action that changes what the org is
    billed for, so it needs the same kind of caller an approval needs: a named
    user, in the owner role. An API key belongs to the org rather than to
    anyone in it, and nobody should be able to grow the bill anonymously.

    The site arrives unverified and therefore uncrawlable - `add_site` has no
    argument that could say otherwise - so the response is the instructions for
    proving ownership rather than a finished site.
    """
    try:
        caller.require_user("adding a site")
        caller.require_role(*auth.KEY_MANAGING_ROLES)
    except auth.NotPermitted as exc:
        raise _forbidden(exc)

    with tenant_session(caller.org_id) as session:
        plan = repository.plan_for_org(session, caller.org_id)
        try:
            site = repository.add_site(
                session,
                org_id=caller.org_id,
                origin=body.origin,
                vertical=body.vertical,
            )
        except metering.CapExceeded as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "kind": "cap_exceeded",
                    "message": exc.decision.reason,
                    "limit": exc.decision.limit,
                },
            )
        except repository.DuplicateOrigin as exc:
            # Points at the row that already exists, because the useful next
            # move differs: a retired site wants restoring, a live one is
            # already there and the caller has probably lost track of it.
            raise HTTPException(
                status_code=409,
                detail={
                    "kind": "duplicate_origin",
                    "message": (
                        "this organisation already has a retired site for that "
                        "origin; restore it instead of adding a second one"
                        if exc.archived
                        else "this organisation already has that site"
                    ),
                    "site_id": str(exc.site_id),
                    "archived": exc.archived,
                    "hint": (
                        f"POST /sites/{exc.site_id}/restore"
                        if exc.archived
                        else f"GET /sites/{exc.site_id}/findings"
                    ),
                },
            )
        scheduler.apply_cadence(
            session,
            site,
            cadence=body.cadence,
            run_weekday=body.run_weekday,
            run_hour=body.run_hour,
            pages_budget=provisioning.default_pages_budget(
                plan,
                cadence=body.cadence,
                sites=max(1, repository.site_count(session)),
            ),
        )
        activity.record(
            session,
            caller=caller,
            action="site.added",
            subject=site.origin,
            detail={"vertical": body.vertical, "cadence": body.cadence},
            site=site,
        )
        return {
            "site_id": str(site.id),
            "origin": site.origin,
            "vertical": site.vertical,
            "cadence": site.cadence,
            "pages_budget": site.pages_budget,
            "next_run_at": (
                site.next_run_at.isoformat() if site.next_run_at else None
            ),
            "verified": False,
            "methods": _instructions_for(site),
        }


@app.get("/sites/{site_id}/verification")
def site_verification(
    site_id: uuid.UUID,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Where this site stands, and what to publish to move it along."""
    with tenant_session(caller.org_id) as session:
        return _verification_out(_site_or_404(session, site_id))


@app.post("/sites/{site_id}/verification/check")
def check_verification(
    site_id: uuid.UUID,
    body: VerifyCheckBody,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Run one check now, against the real DNS or the real site.

    A key may do this: re-checking is the sort of thing a deploy script should
    be able to drive, it changes no money, and the most a caller learns is
    whether their own token is published yet.

    A failed check is an answer rather than an error, so this returns 200 with
    `verified: false` - the detail belongs next to the instructions. The one
    4xx is the cooldown.
    """
    with tenant_session(caller.org_id) as session:
        site = _site_or_404(session, site_id)
        last = site.verification_checked_at
        if last is not None:
            if last.tzinfo is None:
                last = last.replace(tzinfo=timezone.utc)
            waited = (datetime.now(timezone.utc) - last).total_seconds()
            if waited < VERIFY_CHECK_COOLDOWN_SECONDS:
                raise HTTPException(
                    status_code=429,
                    detail={
                        "kind": "too_soon",
                        "message": "a check just ran for this site",
                        "retry_after_seconds": int(
                            VERIFY_CHECK_COOLDOWN_SECONDS - waited
                        ),
                    },
                )
        result = verification.verify(site.origin, site.verify_token, body.method)
        repository.record_verification(session, site, result)
        out = _verification_out(site)
        out["detail"] = result.detail
        return out


@app.post("/sites/{site_id}/verification/rotate")
def rotate_verification_token(
    site_id: uuid.UUID,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Issue a fresh token. Owner only, because a token is a credential.

    A site that is verified now stays verified until its next re-verification,
    for the reason `repository.rotate_verify_token` gives: rotating should not
    punish an owner by taking their crawl away the moment they ask.
    """
    try:
        caller.require_user("rotating a verification token")
        caller.require_role(*auth.KEY_MANAGING_ROLES)
    except auth.NotPermitted as exc:
        raise _forbidden(exc)

    with tenant_session(caller.org_id) as session:
        site = _site_or_404(session, site_id)
        repository.rotate_verify_token(session, site)
        # That it was rotated, never the token: a verification token is a
        # credential, and this table is read by everyone in the org.
        activity.record(
            session,
            caller=caller,
            action="site.verification_rotated",
            subject=site.origin,
            site=site,
        )
        return _verification_out(site)


# ---------------------------------------------------------------------------
# The results: what was found, what ran, and what the crawl actually saw.
# ---------------------------------------------------------------------------


def _run_out(run) -> dict[str, Any]:
    return {
        "run_id": str(run.id),
        "kind": run.kind,
        "status": run.status,
        "trigger": run.trigger,
        "pages_crawled": run.pages_crawled,
        "pages_budget": run.pages_budget,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "error": run.error,
    }


def _finding_out(state) -> dict[str, Any]:
    # What the check is, from the catalogue. The finding's own message says
    # what is wrong with this page; this says what the check looks for at all,
    # which is the question somebody reading a list of twelve `check_id`
    # strings actually has. `flag_only` travels with it, so a compliance
    # -adjacent flag cannot reach a screen without the sentence saying it is
    # not a verdict.
    entry = catalogue.describe(state.check_id)
    return {
        "fingerprint": state.fingerprint,
        "check_id": state.check_id,
        "means": entry["description"] if entry else None,
        "flag_only": bool(entry and entry["flag_only"]),
        "note": entry.get("note") if entry else None,
        "url": state.url,
        "severity": state.severity,
        "status": state.status,
        # Carried through rather than flattened into "problem". A heuristic
        # check is a display or editorial judgement, not a ranking rule, and a
        # caller that cannot tell the difference will present it as one.
        "is_heuristic": state.is_heuristic,
        "first_seen_at": state.first_seen_at.isoformat(),
        "last_seen_at": state.last_seen_at.isoformat(),
        "fixed_at": state.fixed_at.isoformat() if state.fixed_at else None,
        "regressed_at": (
            state.regressed_at.isoformat() if state.regressed_at else None
        ),
        # From the status, which is what the lifecycle and the digest both
        # read. Milestone 13 derived this from `ignored_by` instead, which is
        # the author of the decision rather than the decision.
        "ignored": state.status == "ignored",
        "ignore_reason": state.ignore_reason,
    }


@app.post("/sites/{site_id}/runs", status_code=202)
def request_run(
    site_id: uuid.UUID,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Ask for an audit now rather than at the next slot.

    202, not 200: this queues work. The route makes the site due and returns;
    the worker runs it. Holding an HTTP request open for a crawl of a few
    hundred pages is how a request times out mid-crawl and leaves a half-run
    behind, and the worker already has the claiming, the budget and the
    failure handling.

    A key may do this. It spends page allowance, but allowance is what the cap
    is for, and re-auditing after a deploy is exactly what a key is for. The
    three refusals are an unverified site, a run already in flight, and no
    allowance left.
    """
    with tenant_session(caller.org_id) as session:
        site = _site_or_404(session, site_id)
        _refuse_if_archived(site)

        try:
            verification.authorise(site)
        except verification.SiteNotVerified as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "kind": "not_verified",
                    "message": str(exc),
                    "hint": f"POST /sites/{site_id}/verification/check",
                },
            )

        in_flight = repository.active_run(session, site_id)
        if in_flight is not None:
            raise HTTPException(
                status_code=409,
                detail={
                    "kind": "run_in_progress",
                    "message": "this site already has a run waiting or running",
                    "run_id": str(in_flight.id),
                },
            )

        decision = repository.cap_for_site_run(session, site, site.pages_budget)
        if decision.refused:
            raise HTTPException(
                status_code=409,
                detail={
                    "kind": "cap_exceeded",
                    "message": decision.reason,
                    "limit": decision.limit,
                },
            )

        scheduler.request_run_now(session, site)
        activity.record(
            session,
            caller=caller,
            action="run.requested",
            subject=site.origin,
            detail={"pages_allowed": decision.allowed},
            site=site,
        )
        return {
            "queued": True,
            "site_id": str(site.id),
            "requested_at": (
                site.run_requested_at.isoformat() if site.run_requested_at else None
            ),
            "next_scheduled_at": (
                site.next_run_at.isoformat() if site.next_run_at else None
            ),
            "pages_allowed": decision.allowed,
            "note": "a worker picks this up on its next pass",
        }


@app.get("/sites/{site_id}/runs")
def site_runs(
    site_id: uuid.UUID,
    limit: int = LIST_PAGES["GET /sites/{site_id}/runs"][0],
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    with tenant_session(caller.org_id) as session:
        _site_or_404(session, site_id)
        size = page_size("GET /sites/{site_id}/runs", limit)
        rows = repository.runs_for_site(session, site_id, limit=size)
        total = repository.count_runs_for_site(session, site_id)
        return paged([_run_out(row) for row in rows], total=total, key="runs")


@app.get("/sites/{site_id}/findings")
def site_findings(
    site_id: uuid.UUID,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = LIST_PAGES["GET /sites/{site_id}/findings"][0],
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """What is wrong with this site, as a lifecycle rather than a snapshot.

    These are `finding_state` rows: one per fingerprint, carrying when it was
    first seen, when it was fixed and whether it came back. A caller wanting
    "what changed this week" reads the dates; a caller wanting "what is wrong
    now" passes `status=open`.
    """
    with tenant_session(caller.org_id) as session:
        _site_or_404(session, site_id)
        rows = repository.findings_for_site(
            session,
            site_id,
            status=status or None,
            severity=severity or None,
            limit=page_size("GET /sites/{site_id}/findings", limit),
        )
        # Counted in SQL across the whole site, not by walking the page that
        # was just fetched. Until milestone 20 this dict was built from
        # `rows`, so a site with more findings than one page holds reported
        # the page size as its count: 601 open findings read as 500 open.
        counts = repository.count_findings_for_site(
            session,
            site_id,
            status=status or None,
            severity=severity or None,
        )
        return {
            **paged(
                [_finding_out(row) for row in rows],
                total=sum(counts.values()),
                key="findings",
            ),
            "counts": counts,
        }


@app.get("/sites/{site_id}/inventory")
def site_inventory(
    site_id: uuid.UUID,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """What the last run saw, by URL shape - observed and audited kept apart.

    The one place the service says out loud how much of a site it actually
    looked at. `urls_seen` is how many URLs a pattern covers, `urls_audited`
    how many of those were fetched, and `count_is_lower_bound` says the
    discovery itself was truncated, so even `urls_seen` is a floor. Collapsing
    these into one number would be the service inferring a site's size and
    presenting it as measured.
    """
    with tenant_session(caller.org_id) as session:
        _site_or_404(session, site_id)
        run = repository.last_run(session, site_id)
        if run is None:
            return {"run_id": None, "patterns": [], "count_is_lower_bound": None}
        patterns = repository.patterns_for_run(session, run.id)
        return {
            "run_id": str(run.id),
            "ran_at": run.started_at.isoformat() if run.started_at else None,
            "pages_crawled": run.pages_crawled,
            "patterns": [
                {
                    "pattern": row.pattern,
                    "urls_seen": row.urls_seen,
                    "urls_audited": row.urls_audited,
                    "count_is_lower_bound": row.count_is_lower_bound,
                    "representative_url": row.representative_url,
                }
                for row in patterns
            ],
            "count_is_lower_bound": any(
                row.count_is_lower_bound for row in patterns
            ),
        }


# ---------------------------------------------------------------------------
# Answering a finding.
# ---------------------------------------------------------------------------


class IgnoreBody(BaseModel):
    """Why this finding is being dismissed. The reason is not optional.

    A dismissal with no reason is indistinguishable six months later from a
    finding nobody looked at, and these checks are read by whoever inherits the
    site next. Making the field required costs one sentence and is the only
    thing that makes `ignore_reason` worth storing.
    """

    reason: str = Field(..., min_length=3, max_length=2000)

    @field_validator("reason")
    @classmethod
    def _not_just_whitespace(cls, value: str) -> str:
        """`min_length` counts characters, and three spaces are three of them."""
        stripped = value.strip()
        if len(stripped) < 3:
            raise ValueError("give a reason: a few words on why this is fine")
        return stripped


def _finding_decision(
    site_id: uuid.UUID,
    fingerprint: str,
    caller: auth.Caller,
    *,
    ignore: bool,
    reason: str = "",
) -> dict[str, Any]:
    verb = "ignoring a finding" if ignore else "restoring a finding"
    try:
        user_id = caller.require_user(verb)
    except auth.NotPermitted as exc:
        raise _forbidden(exc)

    with tenant_session(caller.org_id) as session:
        _site_or_404(session, site_id)
        try:
            if ignore:
                state = repository.ignore_finding(
                    session, site_id, fingerprint, user_id=user_id, reason=reason
                )
            else:
                state = repository.unignore_finding(session, site_id, fingerprint)
        except repository.NoSuchFinding:
            raise HTTPException(
                status_code=404,
                detail={
                    "kind": "no_such_finding",
                    "message": "no finding with that fingerprint on this site",
                },
            )
        # The reason is the point of the line. A dismissal without one is the
        # thing this whole surface was built to stop being possible.
        activity.record(
            session,
            caller=caller,
            action="finding.ignored" if ignore else "finding.unignored",
            subject=state.check_id,
            detail=(
                {"fingerprint": fingerprint, "reason": reason}
                if ignore
                else {"fingerprint": fingerprint}
            ),
            site_id=site_id,
        )
        return _finding_out(state)


@app.post("/sites/{site_id}/findings/{fingerprint}/ignore")
def ignore_finding(
    site_id: uuid.UUID,
    fingerprint: str,
    body: IgnoreBody,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Dismiss a finding, with a reason, as a named person.

    The same rule as an approval, for the same reason: this is a judgement
    about somebody's site, and an API key names an organisation rather than
    anyone in it. A dismissal nobody can be asked about is not a review.

    Any role may do it. Reviewing content is the job a member is for; it is
    adding sites and minting credentials that the owner keeps.

    Nothing is deleted. The check keeps running and later runs keep recording
    it; what stops is the weekly email raising it.
    """
    return _finding_decision(
        site_id, fingerprint, caller, ignore=True, reason=body.reason
    )


@app.post("/sites/{site_id}/findings/{fingerprint}/unignore")
def unignore_finding(
    site_id: uuid.UUID,
    fingerprint: str,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Put it back in the report. Returns to `open`; the next run reconciles it."""
    return _finding_decision(site_id, fingerprint, caller, ignore=False)


# ---------------------------------------------------------------------------
# Who is in the organisation.
# ---------------------------------------------------------------------------


def _a_known_role(value: str) -> str:
    """A role the code knows about.

    Checked here so a typo is a 422 about the field rather than a 403, which
    would say the caller may not do this when in fact they may. `auth` checks
    it again for callers that arrive without passing through a route.
    """
    role = value.strip().lower()
    if role not in auth.ROLES:
        raise ValueError(f"role must be one of: {', '.join(auth.ROLES)}")
    return role


class InviteBody(BaseModel):
    email: str = Field(..., min_length=3, max_length=320)
    role: str = Field(default="member")

    @field_validator("role")
    @classmethod
    def _role_is_known(cls, value: str) -> str:
        return _a_known_role(value)


class RoleBody(BaseModel):
    role: str = Field(...)

    @field_validator("role")
    @classmethod
    def _role_is_known(cls, value: str) -> str:
        return _a_known_role(value)


def _member_error(exc: Exception) -> HTTPException:
    if isinstance(exc, auth.AlreadyAMember):
        return HTTPException(
            status_code=409,
            detail={
                "kind": "already_a_member",
                "message": "that address is already in this organisation",
            },
        )
    if isinstance(exc, auth.AddressTaken):
        return HTTPException(
            status_code=409,
            detail={
                "kind": "address_taken",
                "message": (
                    "that address already has an account elsewhere; it can "
                    "belong to one organisation only"
                ),
            },
        )
    if isinstance(exc, auth.NoSuchMember):
        return HTTPException(
            status_code=404,
            detail={"kind": "no_such_member", "message": "nobody here with that id"},
        )
    return HTTPException(
        status_code=409,
        detail={"kind": "would_strand_org", "message": str(exc)},
    )


@app.post("/org/members", status_code=201)
def invite_member(
    body: InviteBody, caller: auth.Caller = Depends(current_caller)
) -> dict[str, Any]:
    """Add somebody to this org. Owners only.

    There is no invite link and no acceptance step. `request_login` already
    issues a code to any address that has a user row, so the row is the
    invite: they still prove they can read that mailbox before anything
    happens, which is what an acceptance token would have bought, without a
    second secret to store, expire and leak.
    """
    try:
        member = auth.invite_member(caller, body.email, role=body.role)
    except auth.NotPermitted as exc:
        raise _forbidden(exc)
    except (auth.AlreadyAMember, auth.AddressTaken) as exc:
        raise _member_error(exc)
    return {"member": member}


@app.get("/org/members")
def list_members(caller: auth.Caller = Depends(current_caller)) -> dict[str, Any]:
    """Everybody in this org. Any role may look; only an owner may change it."""
    try:
        return {"members": auth.list_members(caller)}
    except auth.NotPermitted as exc:
        raise _forbidden(exc)


@app.patch("/org/members/{user_id}")
def change_member_role(
    user_id: str, body: RoleBody, caller: auth.Caller = Depends(current_caller)
) -> dict[str, Any]:
    try:
        return {"member": auth.change_member_role(caller, user_id, role=body.role)}
    except auth.NotPermitted as exc:
        raise _forbidden(exc)
    except (auth.NoSuchMember, auth.WouldStrandOrg) as exc:
        raise _member_error(exc)
    except ValueError:
        raise _member_error(auth.NoSuchMember(user_id))


@app.delete("/org/members/{user_id}")
def remove_member(
    user_id: str, caller: auth.Caller = Depends(current_caller)
) -> dict[str, Any]:
    """Take somebody out. Their sessions and codes go with them; what they
    decided stays, and keys they minted keep working until revoked."""
    try:
        return {"status": "removed", "member": auth.remove_member(caller, user_id)}
    except auth.NotPermitted as exc:
        raise _forbidden(exc)
    except (auth.NoSuchMember, auth.WouldStrandOrg) as exc:
        raise _member_error(exc)
    except ValueError:
        raise _member_error(auth.NoSuchMember(user_id))


# ---------------------------------------------------------------------------
# A site's settings, and retiring one.
# ---------------------------------------------------------------------------


def _refuse_if_archived(site: Site) -> None:
    if site.is_archived:
        raise HTTPException(
            status_code=409,
            detail={
                "kind": "site_archived",
                "message": "this site is retired; restore it first",
                "hint": f"POST /sites/{site.id}/restore",
            },
        )


class SiteSettingsBody(BaseModel):
    """What an owner may change about a site after adding it.

    Not the origin: a site's identity is its origin, findings are fingerprinted
    against its URLs, and letting it be edited would silently reattribute a
    history to a different site. Add the other one and retire this one.
    """

    cadence: Optional[str] = None
    run_weekday: Optional[int] = Field(default=None, ge=0, le=6)
    run_hour: Optional[int] = Field(default=None, ge=0, le=23)

    @field_validator("cadence")
    @classmethod
    def _a_known_cadence(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cadence = value.strip().lower()
        if cadence not in scheduler.CADENCES:
            raise ValueError(
                f"cadence must be one of: {', '.join(scheduler.CADENCES)}"
            )
        return cadence


@app.patch("/sites/{site_id}")
def update_site(
    site_id: uuid.UUID,
    body: SiteSettingsBody,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Change how often a site is audited, and when.

    Owners only: cadence is what the plan's page allowance is spent on, and
    spending is the owner's call. `scheduler.apply_cadence` owns `next_run_at`,
    so a settings change can never leave it stale.
    """
    try:
        caller.require_role("owner")
    except auth.NotPermitted as exc:
        raise _forbidden(exc)

    with tenant_session(caller.org_id) as session:
        site = _site_or_404(session, site_id)
        _refuse_if_archived(site)
        scheduler.apply_cadence(
            session,
            site,
            cadence=body.cadence,
            run_weekday=body.run_weekday,
            run_hour=body.run_hour,
        )
        activity.record(
            session,
            caller=caller,
            action="site.schedule_changed",
            subject=site.origin,
            detail={
                "cadence": site.cadence,
                "run_weekday": site.run_weekday,
                "run_hour": site.run_hour,
            },
            site=site,
        )
        return {"site": _site_settings_out(site)}


@app.post("/sites/{site_id}/archive")
def archive_site(
    site_id: uuid.UUID, caller: auth.Caller = Depends(current_caller)
) -> dict[str, Any]:
    """Retire a site: stop auditing it and give the plan slot back.

    There is no `DELETE /sites/{site_id}`, deliberately. Everything a site has
    produced either cascades from the row or loses its link to it, including
    the usage events behind the statement, so a delete would leave a bill that
    totals correctly and can no longer say what it was for. Retiring stops the
    crawling, which is what "remove this site" nearly always means, and the
    history stays. Erasure is a question for an operator, not a button.
    """
    try:
        caller.require_role("owner")
    except auth.NotPermitted as exc:
        raise _forbidden(exc)

    with tenant_session(caller.org_id) as session:
        site = _site_or_404(session, site_id)
        if site.is_archived:
            return {"status": "already_archived", "site": _site_settings_out(site)}
        repository.archive_site(session, site)
        activity.record(
            session,
            caller=caller,
            action="site.archived",
            subject=site.origin,
            site=site,
        )
        return {"status": "archived", "site": _site_settings_out(site)}


@app.post("/sites/{site_id}/restore")
def restore_site(
    site_id: uuid.UUID, caller: auth.Caller = Depends(current_caller)
) -> dict[str, Any]:
    """Bring a retired site back, if the plan still has room.

    The cap is checked again here because archiving freed the slot and the
    owner may have used it since. Ownership verification survives, and the
    crawl does not resume until a cadence is set.
    """
    try:
        caller.require_role("owner")
    except auth.NotPermitted as exc:
        raise _forbidden(exc)

    with tenant_session(caller.org_id) as session:
        site = _site_or_404(session, site_id)
        if not site.is_archived:
            return {"status": "not_archived", "site": _site_settings_out(site)}
        try:
            repository.restore_site(session, site)
        except metering.CapExceeded as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "kind": "cap_exceeded",
                    "message": exc.decision.reason,
                    "limit": exc.decision.limit,
                    "hint": "retire another site, or move to a bigger plan",
                },
            )
        activity.record(
            session,
            caller=caller,
            action="site.restored",
            subject=site.origin,
            site=site,
        )
        return {"status": "restored", "site": _site_settings_out(site)}


def _site_settings_out(site: Site) -> dict[str, Any]:
    return {
        "site_id": str(site.id),
        "origin": site.origin,
        "verified": site.is_verified,
        "cadence": site.cadence,
        "run_weekday": site.run_weekday,
        "run_hour": site.run_hour,
        "pages_budget": site.pages_budget,
        "next_run_at": site.next_run_at.isoformat() if site.next_run_at else None,
        "archived_at": site.archived_at.isoformat() if site.archived_at else None,
    }


# ---------------------------------------------------------------------------
# What mail you get.
# ---------------------------------------------------------------------------


class NotificationsBody(BaseModel):
    digest: bool


@app.get("/me/notifications")
def my_notifications(caller: auth.Caller = Depends(current_caller)) -> dict[str, Any]:
    """What mail this caller gets. A key has no inbox, so it has no answer."""
    try:
        user_id = caller.require_user("reading notification settings")
    except auth.NotPermitted as exc:
        raise _forbidden(exc)
    with tenant_session(caller.org_id) as session:
        user = session.get(User, user_id)
        if user is None:  # pragma: no cover - a live session implies a row
            raise HTTPException(status_code=404, detail={"kind": "no_such_member"})
        return {
            "digest": user.wants_digest,
            "account": True,
            "note": (
                "Mail about the account itself - ownership that stopped "
                "verifying, an allowance that ran out - goes to owners and "
                "cannot be turned off."
            ),
        }


@app.patch("/me/notifications")
def update_my_notifications(
    body: NotificationsBody, caller: auth.Caller = Depends(current_caller)
) -> dict[str, Any]:
    """Turn the weekly digest on or off, for yourself only.

    Yourself only, owners included: the route reads the caller's own id rather
    than taking one, so there is no request that changes somebody else's mind
    about their own inbox. An owner who wants a colleague to stop receiving it
    can remove them from the org, which is a different and visible act.
    """
    try:
        user_id = caller.require_user("changing notification settings")
    except auth.NotPermitted as exc:
        raise _forbidden(exc)
    with tenant_session(caller.org_id) as session:
        try:
            wants = repository.set_digest_preference(
                session, user_id, wants_digest=body.digest
            )
        except repository.NoSuchMemberRow:  # pragma: no cover
            raise HTTPException(status_code=404, detail={"kind": "no_such_member"})
        return {"digest": wants, "account": True}


# ---------------------------------------------------------------------------
# What happened in this organisation.
# ---------------------------------------------------------------------------


# Every route that changes something, and the action it records - or why it
# records nothing. A test walks the app's own route table against this map and
# fails on anything missing, so a new mutating route cannot ship without
# somebody deciding which of the two it is. That decision is cheap to make now
# and impossible to reconstruct later from an empty trail.
RECORDED_WRITES = {
    "POST /auth/api-keys": "api_key.created",
    "DELETE /auth/api-keys/{key_id}": "api_key.revoked",
    "POST /org/members": "member.invited",
    "PATCH /org/members/{user_id}": "member.role_changed",
    "DELETE /org/members/{user_id}": "member.removed",
    "POST /sites": "site.added",
    "PATCH /sites/{site_id}": "site.schedule_changed",
    "POST /sites/{site_id}/archive": "site.archived",
    "POST /sites/{site_id}/restore": "site.restored",
    "POST /sites/{site_id}/verification/rotate": "site.verification_rotated",
    "POST /sites/{site_id}/google/connect": "site.google_connected",
    "POST /sites/{site_id}/runs": "run.requested",
    "POST /sites/{site_id}/findings/{fingerprint}/ignore": "finding.ignored",
    "POST /sites/{site_id}/findings/{fingerprint}/unignore": "finding.unignored",
    "POST /org/close": "org.closed",
    "POST /sites/{site_id}/backlinks/imports": "backlinks.imported",
    "POST /sites/{site_id}/backlinks/gap": "backlinks.gap_queried",
    # The browser's own versions of three recorded acts. Each calls the same
    # repository function the JSON route does, so the activity line is written
    # once, by the same code, whichever surface asked.
    "POST /app/sites": "site.added",
    "POST /app/sites/{site_id}/run": "run.requested",
    # Signing in and out are already recorded by `app.auth` against the
    # session itself, so the browser forms that drive them are listed as
    # unrecorded below rather than recording a second, duplicate line.
    "POST /proposals/{proposal_id}/approve": "proposal.approved",
    "POST /proposals/{proposal_id}/reject": "proposal.rejected",
}


# Routes that change nothing and are recorded anyway. Exactly one so far, and
# it earns it: "who took a copy of every address, dismissal and reason in this
# account" is the kind of thing an audit trail exists to answer, and a read
# can be the most consequential thing somebody does all year.
RECORDED_READS = {
    "GET /org/export": "org.exported",
}


UNRECORDED_WRITES = {
    # Changes nothing: a single-page audit is not persisted.
    "POST /audit": "stateless",
    # Signing in is not an act in the org. These are also the routes an
    # attacker hits, so a trail of them is a trail of attempts rather than of
    # decisions, and it belongs in request logs where it can be rate-limited
    # and rotated - not in a table every member can read.
    "POST /auth/request-link": "authentication",
    "POST /auth/exchange": "authentication",
    "POST /auth/logout": "authentication",
    # Observes DNS and records what it found. The act is the world's, not the
    # caller's; `site.verification_rotated` covers the part a person does.
    "POST /sites/{site_id}/verification/check": "observation",
    # Fetches the site's own linked pages and reports their status. Stores
    # nothing and changes nothing, so there is no act to record - the same
    # reasoning as the verification check above it.
    "POST /sites/{site_id}/backlinks/reclaim": "observation",
    # The browser forms. Each one drives a call that is already recorded where
    # it happens, and recording the form as well would double every line.
    #
    # `POST /app/signin` is deliberately never recorded against an address:
    # the route answers identically whether or not an account exists, and an
    # activity line naming the address would undo that in the one place a
    # reader can see it.
    "POST /app/signin": "an unauthenticated request that must not confirm an address exists",
    # Same reasoning, and the stakes are higher: this is the one route a
    # stranger can use to cause rows to be written. An activity line naming
    # the address would undo the enumeration defence, and there is no org to
    # record it against until the code is spent anyway.
    "POST /app/signup": "no org exists yet, and naming the address would confirm it",
    # A check is an observation, exactly as the JSON route's is: it reads what
    # the customer published and records the outcome on the site row.
    "POST /app/sites/{site_id}/verify": "observation",
    "POST /app/code": "the exchange itself is the recorded act",
    "POST /app/signout": "ends a session; the session row is the record",
    # Your own inbox, nobody else's business. A line saying somebody turned
    # the weekly email off is surveillance of a personal preference, not a
    # record of something done to the account.
    "PATCH /me/notifications": "personal preference",
    # Google's request, not a person's. The authorisation that a person did
    # ask for is recorded on POST /sites/{site_id}/google/connect.
    "GET /oauth/google/callback": "third-party callback",
}


@app.get("/org/activity")
def org_activity(
    site_id: Optional[uuid.UUID] = None,
    action: Optional[str] = None,
    limit: int = LIST_PAGES["GET /org/activity"][0],
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """What has been done in this organisation, newest first.

    Any role, and an API key too: this is a record, and a record nobody can
    read is decoration. Nothing here is a credential - a rotated verification
    token is recorded as having been rotated, and a created API key by its
    label - so there is nothing in it that reading could leak.
    """
    if action is not None and action not in activity.ACTIONS:
        raise HTTPException(
            status_code=422,
            detail={
                "kind": "unknown_action",
                "message": f"no such action: {action}",
                "actions": sorted(activity.ACTIONS),
            },
        )
    with tenant_session(caller.org_id) as session:
        if site_id is not None:
            _site_or_404(session, site_id)
        rows = activity.recent(
            session,
            site_id=site_id,
            action=action,
            limit=page_size("GET /org/activity", limit),
        )
        total = activity.count(session, site_id=site_id, action=action)
        lines = [
                {
                    "at": row.created_at.isoformat(),
                    "actor": row.actor_label,
                    "actor_kind": row.actor_kind,
                    "actor_user_id": (
                        str(row.actor_user_id) if row.actor_user_id else None
                    ),
                    "action": row.action,
                    "means": activity.ACTIONS[row.action],
                    "subject": row.subject,
                    "detail": row.detail,
                    "site_id": str(row.site_id) if row.site_id else None,
                    "site_origin": row.site_origin,
                }
            for row in rows
        ]
        return {
            **paged(lines, total=total, key="activity"),
            "actions": sorted(activity.ACTIONS),
        }


# ---------------------------------------------------------------------------
# Leaving.
# ---------------------------------------------------------------------------


class CloseBody(BaseModel):
    confirm: str
    reason: str = ""


@app.get("/org/export")
def export_everything(caller: auth.Caller = Depends(current_caller)) -> dict[str, Any]:
    """Everything this organisation's, as one document.

    Owner only, and signed-in only: this is every colleague's address, every
    dismissal and every reason anybody wrote, and an API key names an
    organisation rather than a person who can be asked about it afterwards.

    Works on a closed account, deliberately - see `CLOSED_ACCOUNT_MAY`.

    No credential is in it. The verification token, the key hashes and the
    sealed Google tokens are withheld, and what the document carries instead is
    that they existed: this site was verified, a key called "ci" was made on
    this date, Search Console was connected to this account. A credential is a
    key to a door you are leaving.
    """
    try:
        caller.require_user("exporting the account")
        caller.require_role("owner")
    except auth.NotPermitted as exc:
        raise _forbidden(exc)

    with tenant_session(caller.org_id) as session:
        document = export.export_org(session)
        # Recorded in the trail, which is itself in the document - so the line
        # appears in the next export rather than this one. That is the honest
        # ordering: a document cannot contain the record of its own creation.
        activity.record(
            session,
            caller=caller,
            action="org.exported",
            subject=document["organisation"]["name"],
            detail={"counts": document["counts"]},
        )
    return document


@app.post("/org/close")
def close_account(
    body: CloseBody, caller: auth.Caller = Depends(current_caller)
) -> dict[str, Any]:
    """Stop everything and close the account. Owner only.

    Not a deletion. Every row stays, the export keeps working, and an operator
    can undo it; `python -m app.provisioning --purge` is the separate act that
    destroys the data. A self-serve button that irreversibly erased the audit
    trail would be bad for both sides of the relationship.

    `confirm` has to be the organisation's own name. This is the one act a
    customer cannot undo themselves, so it asks them to type something only
    somebody who meant it would type - and the 409 for a wrong confirmation
    says what to type, because this is a guard against a mis-click, not a
    password.
    """
    try:
        caller.require_user("closing the account")
        caller.require_role("owner")
    except auth.NotPermitted as exc:
        raise _forbidden(exc)

    with tenant_session(caller.org_id) as session:
        try:
            stopped = repository.close_org(session, confirm=body.confirm)
        except repository.NotClosable as exc:
            raise HTTPException(
                status_code=409,
                detail={"kind": "not_closable", "message": str(exc)},
            )
        # Written while the session can still write: after this transaction
        # commits, every route but the export refuses this caller.
        activity.record(
            session,
            caller=caller,
            action="org.closed",
            detail={"reason": body.reason, **stopped},
        )
    return {
        "status": "closed",
        **stopped,
        "note": (
            "Nothing is scheduled and no key works any more. Your data is "
            "still here: GET /org/export keeps working, and talking to us can "
            "reopen the account."
        ),
    }


# ---------------------------------------------------------------------------
# What we check.
# ---------------------------------------------------------------------------


@app.get("/checks")
def list_checks(
    source: Optional[str] = None,
    flag_only: Optional[bool] = None,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Every check this product runs, what it looks for, and what it will not claim.

    Authenticated, any role, API keys included. It holds no tenant data at all
    - it is the same list for everybody - but it is not public, because a
    prospect asking what we check should be reading the website, and an
    unauthenticated route is a surface to be maintained forever in exchange for
    saving them a sign-up.

    `flag_only` marks the compliance-adjacent checks. Those look at pages in a
    regulated industry, where whether a page is acceptable depends on who
    published it, what they are selling and which rules bind them - none of
    which can be read off the HTML. They report what is present or absent and
    stop, and each carries the sentence saying so.
    """
    rows = catalogue.entries()
    if source is not None:
        rows = [r for r in rows if r["source"] == source]
    if flag_only is not None:
        rows = [r for r in rows if r["flag_only"] is flag_only]
    return {
        "checks": rows,
        "counts": catalogue.summary(),
        "classes": list(catalogue.CLASSES),
        "engine_commit": vendor_commit(),
    }


# ---------------------------------------------------------------------------
# Off-page: who links to this site.
#
# This service cannot discover a backlink. It has no index, it cannot crawl the
# web, and `engine/url_safety.py` exists to keep every fetch narrow and
# ownership-verified, which is the opposite of a crawler. Search Console knows,
# and its API does not say - the Links report is the web interface only, with a
# CSV export - so the data arrives the one authorised way it can: the customer
# exports it and uploads it.
#
# The CSV is taken as a string in the body rather than a file upload because a
# multipart parser is a dependency this project does not have, and a dependency
# added for convenience is still a dependency.


class BacklinkImportBody(BaseModel):
    csv: str = Field(..., max_length=4_000_000)
    source: str = Field(default="gsc_export", max_length=40)
    kind: Optional[str] = Field(default=None, max_length=40)
    exported_at: Optional[datetime] = None
    note: Optional[str] = Field(default=None, max_length=500)


@app.post("/sites/{site_id}/backlinks/imports", status_code=201)
def import_backlinks(
    site_id: uuid.UUID,
    body: BacklinkImportBody,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Upload one exported Search Console links report.

    Any role, API keys included: this is the customer handing us their own
    data about their own site, and a member who can read findings can
    reasonably supply the file they were asked for. It is recorded in the
    activity trail, so who uploaded what is answerable either way.

    Each upload is kept as its own import rather than replacing the last.
    Two exports a month apart are two observations, and whether a profile is
    growing or shrinking is the only thing that makes this data worth having.
    """
    if body.source not in backlinks.UPLOAD_SOURCES:
        # Not `SOURCES`: a paid index is a source of rows but nobody uploads a
        # file for it, and accepting one here would parse index data with a
        # reader written for a Search Console export.
        raise HTTPException(
            status_code=422,
            detail={
                "kind": "unknown_source",
                "message": f"not a source you can upload a file for: {body.source}",
                "known": sorted(backlinks.UPLOAD_SOURCES),
            },
        )
    try:
        rows = backlinks.parse_export(body.csv, kind=body.kind)
    except backlinks.BacklinkParseError as exc:
        # 422 and the parser's own words. It says which columns it saw and
        # which three reports it would accept, which is the only useful thing
        # to tell somebody who exported the wrong screen.
        raise HTTPException(
            status_code=422,
            detail={"kind": "unreadable_export", "message": str(exc)},
        )
    if not rows:
        raise HTTPException(
            status_code=422,
            detail={
                "kind": "empty_export",
                "message": "the file parsed but held no rows",
            },
        )
    with tenant_session(caller.org_id) as session:
        site = _site_or_404(session, site_id)
        record = repository.record_backlink_import(
            session,
            site_id=site_id,
            source=body.source,
            rows=rows,
            exported_at=body.exported_at,
            note=body.note,
        )
        activity.record(
            session,
            caller=caller,
            action="backlinks.imported",
            subject=body.source,
            detail={"rows": len(rows), "counts": record.row_counts},
            site_id=site_id,
            site=site,
        )
        return {
            "import_id": str(record.id),
            "source": record.source,
            "rows": len(rows),
            "counts": record.row_counts,
        }


@app.get("/sites/{site_id}/backlinks")
def site_backlinks(
    site_id: uuid.UUID,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """What the latest upload says, and what a person should look at.

    Every figure here is "as reported by the export", and the response says so
    in `measured_by`. This product did not observe a single one of these links
    and will not present somebody else's count as its own measurement.
    """
    with tenant_session(caller.org_id) as session:
        _site_or_404(session, site_id)
        record = repository.latest_backlink_import(session, site_id)
        if record is None:
            return {
                "import": None,
                "profile": None,
                "risks": [],
                "how_to_get_one": (
                    "Search Console > Links > export 'Top linking sites', "
                    "'Top linked pages' or 'Top linking text', then POST the "
                    "file to /sites/{site_id}/backlinks/imports."
                ),
            }
        rows = [
            backlinks.ParsedRow(
                kind=row.kind, key=row.key, links=row.links, sites=row.sites
            )
            for row in repository.backlink_rows(session, import_id=record.id)
        ]
        return {
            "import": {
                "id": str(record.id),
                "source": record.source,
                "source_means": backlinks.SOURCES[record.source],
                "imported_at": record.imported_at.isoformat(),
                "exported_at": (
                    record.exported_at.isoformat() if record.exported_at else None
                ),
                "counts": record.row_counts,
                "note": record.note,
            },
            # Said plainly, because every other number this API returns was
            # measured by this service and these were not.
            "measured_by": "the customer's Search Console export, not by us",
            "profile": backlinks.profile(rows),
            "risks": backlinks.risks(rows),
        }


@app.get("/sites/{site_id}/backlinks/rows")
def site_backlink_rows(
    site_id: uuid.UUID,
    kind: Optional[str] = None,
    limit: int = LIST_PAGES["GET /sites/{site_id}/backlinks/rows"][0],
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """The uploaded rows themselves, paged (milestone 20)."""
    if kind is not None and kind not in backlinks.KINDS:
        raise HTTPException(
            status_code=422,
            detail={
                "kind": "unknown_kind",
                "message": f"unknown report kind: {kind}",
                "known": list(backlinks.KINDS),
            },
        )
    with tenant_session(caller.org_id) as session:
        _site_or_404(session, site_id)
        record = repository.latest_backlink_import(session, site_id)
        if record is None:
            return paged([], total=0, key="rows")
        size = page_size("GET /sites/{site_id}/backlinks/rows", limit)
        rows = repository.backlink_rows(
            session, import_id=record.id, kind=kind, limit=size
        )
        total = repository.count_backlink_rows(
            session, import_id=record.id, kind=kind
        )
        return paged(
            [
                {
                    "kind": row.kind,
                    "key": row.key,
                    "links": row.links,
                    "linking_sites": row.sites,
                }
                for row in rows
            ],
            total=total,
            key="rows",
        )


@app.post("/sites/{site_id}/backlinks/reclaim")
def reclaim_backlinks(
    site_id: uuid.UUID,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Which linked pages no longer answer, so their links are being wasted.

    The one piece of off-page work this product can do end to end without a
    third party: the linked pages are the customer's own, the site's ownership
    is already verified, and fetching them is what this service is for.

    Requires a verified site. Not because the fetch is dangerous - the URLs are
    filtered to the site's own host first, and `url_safety` refuses private
    addresses - but because the URLs come out of a file somebody uploaded, and
    "fetch this list of URLs" is the shape of request that deserves every gate
    already built rather than a new exception to them.
    """
    with tenant_session(caller.org_id) as session:
        site = _site_or_404(session, site_id)
        if site.verified_at is None:
            raise HTTPException(
                status_code=409,
                detail={
                    "kind": "not_verified",
                    "message": (
                        f"{site.origin} has never been verified; nothing is "
                        "fetched for an unverified site"
                    ),
                },
            )
        record = repository.latest_backlink_import(session, site_id)
        if record is None:
            raise HTTPException(
                status_code=409,
                detail={
                    "kind": "no_import",
                    "message": "upload a links export first",
                },
            )
        rows = [
            backlinks.ParsedRow(
                kind=row.kind, key=row.key, links=row.links, sites=row.sites
            )
            for row in repository.backlink_rows(
                session, import_id=record.id, kind="linked_page"
            )
        ]
        origin = site.origin

    def status_of(url: str) -> Optional[int]:
        try:
            return audit_url(url).status_code
        except AuditError:
            # Unreachable is a finding, not an error: a page nobody can fetch
            # is as useless to a link as a 404, and the caller is told which.
            return None

    return {
        "import_id": str(record.id),
        **backlinks.reclaimable(rows, origin=origin, status_of=status_of),
    }



class GapRequest(BaseModel):
    competitors: list[str] = Field(..., min_length=1, max_length=dataforseo.MAX_TARGETS)
    limit: int = Field(default=100, ge=1, le=dataforseo.MAX_ROWS)


@app.post("/sites/{site_id}/backlinks/gap")
def backlink_gap(
    site_id: uuid.UUID,
    body: GapRequest,
    caller: auth.Caller = Depends(current_caller),
) -> dict[str, Any]:
    """Domains that link to the competitors named, and not to this site.

    The only route in this service that spends money, which decides three
    things about it:

    Owner only. `require_role` excludes an API key by construction, because a
    key names an org and no person, and authorising spend is something a
    person does. Automating a paid lookup is a feature somebody can ask for
    with their eyes open; it is not one to get by default from a key issued
    for reporting.

    Verified sites only. Not because anything is fetched from the customer's
    site here - nothing is - but because spending on behalf of an org that has
    not proved it owns the domain it is asking about is not a thing to do.

    The competitors are named by the caller in the request. They are never
    read from a page, an import or a previous answer: a list of domains that
    this service pays to look up is not something another system gets to fill
    in.
    """
    try:
        caller.require_role("owner")
    except auth.NotPermitted as exc:
        raise _forbidden(exc)
    if not dataforseo.is_configured():
        # Said before anything else, and without naming the credential: this
        # deployment simply has no index account, which is our configuration
        # and not the caller's mistake.
        logger.error(
            "refused a backlink gap lookup: no index configured (%s, %s)",
            dataforseo.LOGIN_ENV,
            dataforseo.PASSWORD_ENV,
        )
        raise HTTPException(
            status_code=503,
            detail={
                "kind": "index_not_configured",
                "message": (
                    "This deployment has no backlink index account, so a "
                    "competitor gap lookup cannot be made. This is a fault on "
                    "our side, not a problem with your request."
                ),
            },
        )

    with tenant_session(caller.org_id) as session:
        site = _site_or_404(session, site_id)
        if site.verified_at is None:
            raise HTTPException(
                status_code=409,
                detail={
                    "kind": "not_verified",
                    "message": (
                        f"{site.origin} has never been verified; nothing is "
                        "bought for an unverified site"
                    ),
                },
            )
        # Read before the money moves, in the same session that just proved
        # ownership. A cap checked after the call would be a record of
        # overspend rather than a limit on it.
        decision = repository.cap_for_gap_lookup(session)
        if decision.refused:
            raise HTTPException(
                status_code=409,
                detail={
                    "kind": "cap_exceeded",
                    "message": decision.reason,
                    "limit": decision.limit,
                    "used": decision.used,
                },
            )
        origin = site.origin

    try:
        found = dataforseo.link_gap(
            ours=origin, competitors=list(body.competitors), limit=body.limit
        )
    except dataforseo.DataForSEOError as exc:
        # 502, because the failure is upstream of us and the caller's request
        # was well formed. The money question is handled below: a refusal that
        # was still billed is recorded by the adapter's own logging.
        raise HTTPException(
            status_code=502,
            detail={"kind": "index_refused", "message": str(exc)},
        )

    report = backlinks.gap_report(
        found, ours=origin, competitors=list(body.competitors)
    )
    with tenant_session(caller.org_id) as session:
        site = _site_or_404(session, site_id)
        repository.record_usage(
            session,
            kind="backlink_gap_query",
            # An observed count, like every other metered quantity here.
            quantity=found.returned,
            site_id=site_id,
        )
        activity.record(
            session,
            caller=caller,
            action="backlinks.gap_queried",
            subject=", ".join(report["competitors"])[:200],
            # The spend goes here rather than in the usage event's cost field:
            # this is what the supplier charged us, not what we charge the
            # customer, and the trail is where "what was spent, and who asked"
            # belongs.
            detail={
                "competitors": report["competitors"],
                "rows": found.returned,
                "supplier_cost_usd": found.cost_usd,
            },
            site_id=site_id,
            site=site,
        )
    return {
        **report,
        "supplier_cost_usd": found.cost_usd,
        # Said in every answer, so the ceiling is visible before it is hit.
        "allowance": {
            "plan": decision.plan,
            "limit": decision.limit,
            "used_before_this": decision.used,
            "remaining_after_this": max(0, decision.limit - decision.used - 1),
        },
    }


# ---------------------------------------------------------------------------
# The browser UI (milestone 24).
#
# Server-rendered, so there is no Node toolchain, no second deploy target and
# no bundle to keep in step with the API. Jinja autoescapes, which is why a
# template engine rather than f-strings: a customer's page title and a
# finding's message both come from somebody else's website, and they are
# rendered here.
#
# Every page is a thin reader of the same functions the JSON API calls. No
# route below reaches into the database in a way `/sites` or `/findings` does
# not, so the two surfaces cannot drift into disagreeing about what is true.

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


async def _form(request: Request) -> dict[str, str]:
    """Parse an urlencoded form body without adding a multipart dependency.

    `python-multipart` is what FastAPI wants for `Form(...)`, and it is a
    dependency this project does not have. These forms are all simple
    urlencoded fields, and the standard library parses those, so the
    dependency buys nothing here.
    """
    raw = (await request.body()).decode("utf-8", "replace")
    return {
        key: values[0]
        for key, values in urllib.parse.parse_qs(raw, keep_blank_values=True).items()
    }


def _page(
    request: Request,
    template: str,
    context: dict[str, Any],
    *,
    status_code: int = 200,
    caller: Optional[auth.Caller] = None,
    session_token: Optional[str] = None,
) -> Any:
    base = {"request": request, "signed_in": caller is not None}
    if caller is not None and session_token:
        base["email"] = caller.email
        base["csrf"] = browser.csrf_token(session_token)
    return TEMPLATES.TemplateResponse(
        request=request, name=template, context={**base, **context},
        status_code=status_code,
    )


def _first_message(exc: PydanticValidationError) -> str:
    """The first validation complaint, in the validator's own words.

    Pydantic prefixes its own framing; the sentence the validator wrote is
    what a person needs, so it is the sentence they get.
    """
    for error in exc.errors():
        message = str(error.get("msg", ""))
        return message.removeprefix("Value error, ").strip() or "That address is not a site."
    return "That address is not a site."


def _browser_caller(request: Request) -> tuple[Optional[auth.Caller], Optional[str]]:
    """Who is signed in on this browser, if anybody.

    Returns the caller and the raw session token, because the token is what a
    form token is bound to. Never raises: a stale or forged cookie means
    signed out, not an error page.
    """
    token = browser.session_from_cookie(request)
    if not token:
        return None, None
    try:
        return auth.authenticate(token), token
    except auth.InvalidCredential:
        return None, None


def _signed_in_or_redirect(request: Request):
    caller, token = _browser_caller(request)
    if caller is None:
        raise _Redirect("/app/signin")
    return caller, token


class _Redirect(Exception):
    def __init__(self, to: str) -> None:
        self.to = to


@app.exception_handler(_Redirect)
def _handle_redirect(request: Request, exc: _Redirect):
    return RedirectResponse(exc.to, status_code=303)


@app.get("/app/signin", response_class=HTMLResponse)
def ui_signin(request: Request):
    caller, _ = _browser_caller(request)
    if caller is not None:
        return RedirectResponse("/app", status_code=303)
    return _page(request, "signin.html", {})


@app.post("/app/signin")
async def ui_request_code(request: Request):
    """Ask for a code. Answers the same way whatever the address.

    No CSRF token is required here and that is deliberate: there is no session
    to protect yet, and demanding one would mean minting a token for an
    anonymous visitor. The worst a forged submission achieves is causing an
    email to an address the attacker already knew.
    """
    form = await _form(request)
    address = (form.get("email") or "").strip()
    if not address:
        return _page(
            request, "signin.html", {"error": "Enter your email address."},
            status_code=400,
        )
    if not email_module.is_configured():
        logger.error("a sign-in was attempted but this deployment has no mail provider")
        return _page(
            request,
            "signin.html",
            {"error": (
                "This service cannot send email at the moment, so no sign-in "
                "code can be delivered. This is a fault on our side, not a "
                "problem with your address."
            )},
            status_code=503,
        )
    try:
        # Returns `issued=False` for an address with no account rather than
        # raising, which is the enumeration defence: this route cannot tell
        # the difference and so cannot leak it. There is deliberately no
        # `except InvalidCredential` here - it would be dead code that looked
        # like it was doing that work.
        auth.request_login(address)
    except auth.RateLimited:
        # This one is real, and reachable. The limit counts live tokens, which
        # only exist for an address that has an account, so being told you are
        # rate limited does confirm the address - but that is true of the API
        # too and is documented where the limit lives. Saying nothing here
        # would mean a 500 for a customer who simply asked twice.
        logger.info("a sign-in request was rate limited")
        return _page(
            request,
            "signin.html",
            {"error": (
                "A code was requested for that address very recently. Check "
                "your email, including spam, before asking again."
            )},
            status_code=429,
        )
    # No form token on the code page, deliberately, and the reasoning is the
    # same one that removed the dead handler above: a token nothing verifies
    # is theatre, and this one could not be verified. A pre-session CSRF token
    # has nothing to bind to - there is no session yet - so an attacker can
    # mint a matching pair as easily as the customer can.
    #
    # What remains is login CSRF: somebody tricking a visitor into submitting
    # *their* code and signing the visitor into the attacker's account. The
    # code is single use and typed by hand from the person's own mailbox,
    # which makes the attack awkward rather than impossible; closing it
    # properly needs a pre-auth cookie, which is a thing to build when there
    # is a reason to, not a comment to leave looking solved.
    return _page(request, "code.html", {})


@app.get("/app/signup", response_class=HTMLResponse)
def ui_signup(request: Request):
    caller, _ = _browser_caller(request)
    if caller is not None:
        return RedirectResponse("/app", status_code=303)
    return _page(request, "signup.html", {})


@app.post("/app/signup")
async def ui_request_signup(request: Request):
    """Ask for an account.

    No form token, for the same reason the sign-in form has none: there is no
    session to protect and nothing to bind one to.

    The answer is the code page whatever happened - address taken or not,
    code sent or not. What differs is which code arrives in the mailbox, and
    a mailbox is the one place it is safe to tell somebody that their address
    already has an account.
    """
    form = await _form(request)
    email_address = (form.get("email") or "").strip()
    org_name = (form.get("org_name") or "").strip()

    def again(message: str, status: int = 400):
        return _page(
            request,
            "signup.html",
            {"error": message, "email": email_address, "org_name": org_name},
            status_code=status,
        )

    if not email_module.is_configured():
        logger.error("a signup was attempted but this deployment has no mail provider")
        return again(
            "This service cannot send email at the moment, so no code can be "
            "delivered. This is a fault on our side, not a problem with your "
            "address.",
            status=503,
        )
    try:
        signup.start(email_address, org_name)
    except signup.SignupRateLimited as exc:
        return again(str(exc), status=429)
    except signup.SignupError as exc:
        return again(str(exc))

    return _page(request, "code.html", {})


@app.post("/app/code")
async def ui_exchange_code(request: Request):
    """Spend a code, of either kind.

    One page for both, because the person cannot know which kind they were
    sent: asking to sign up with an address that already has an account gets
    a sign-in code, and that is the whole point of answering identically.
    Tried in order, and a failure of one is not reported differently from a
    failure of the other.
    """
    form = await _form(request)
    code = (form.get("code") or "").strip()
    try:
        if code.startswith(f"{auth.PREFIX_SIGNUP}_"):
            token, caller = signup.complete(code)
        else:
            token, caller = auth.exchange_login_token(code)
    except auth.InvalidCredential:
        return _page(
            request,
            "code.html",
            {"error": "That code is not valid. Codes are single use and expire."},
            status_code=400,
        )
    response = RedirectResponse("/app", status_code=303)
    response.set_cookie(value=token, **browser.cookie_settings())
    return response


@app.post("/app/signout")
async def ui_signout(request: Request):
    caller, token = _browser_caller(request)
    if caller is not None and token:
        form = await _form(request)
        try:
            browser.check_csrf(token, form.get(browser.CSRF_FIELD))
        except browser.CsrfInvalid:
            # A forged sign-out is only a nuisance, but it is still somebody
            # else deciding what this session does, so it is refused.
            raise HTTPException(status_code=403, detail="invalid form token")
        auth.revoke_session(caller)
    response = RedirectResponse("/app/signin", status_code=303)
    response.delete_cookie(browser.COOKIE_NAME, path="/")
    return response


@app.get("/app", response_class=HTMLResponse)
def ui_sites(request: Request):
    caller, token = _signed_in_or_redirect(request)
    with tenant_session(caller.org_id) as session:
        sites = repository.sites_of_org(session)
        plan = repository.plan_for_org(session, caller.org_id)
        rows = [
            {
                "id": site.id,
                "origin": site.origin,
                "verified_at": site.verified_at,
                "last_run_at": site.last_run_at,
            }
            for site in sites
        ]
    return _page(
        request,
        "sites.html",
        {"sites": rows, "plan": plan.name},
        caller=caller,
        session_token=token,
    )


# Declared before `/app/sites/{site_id}`, and it has to stay there. FastAPI
# matches routes in declaration order, so with the parameterised route first
# this path is read as a site id, "new" fails to parse as a UUID, and the page
# answers 422 instead of existing. A test holds this order in place.
@app.get("/app/sites/new", response_class=HTMLResponse)
def ui_new_site(request: Request):
    caller, token = _signed_in_or_redirect(request)
    with tenant_session(caller.org_id) as session:
        plan = repository.plan_for_org(session, caller.org_id)
        used = repository.site_count(session)
    return _page(
        request,
        "new_site.html",
        {"plan": plan.name, "limit": plan.sites, "used": used, "origin": ""},
        caller=caller,
        session_token=token,
    )


@app.get("/app/sites/{site_id}", response_class=HTMLResponse)
def ui_site(request: Request, site_id: uuid.UUID):
    caller, token = _signed_in_or_redirect(request)
    size = page_size("GET /sites/{site_id}/findings", 50)
    with tenant_session(caller.org_id) as session:
        site = repository.get_site(session, site_id)
        if site is None:
            # 404 rather than 403, for the same reason the API does: a
            # different answer would confirm the site exists for somebody.
            raise HTTPException(status_code=404, detail="no such site")
        found = repository.findings_for_site(session, site_id, limit=size)
        counts = repository.count_findings_for_site(session, site_id)
        rows = [_finding_out(row) for row in found]
        total = sum(counts.values())
        view = {"id": site.id, "origin": site.origin, "verified_at": site.verified_at}
    return _page(
        request,
        "findings.html",
        {
            "site": view,
            "findings": rows,
            "total": total,
            "has_more": total > len(rows),
        },
        caller=caller,
        session_token=token,
    )


@app.post("/app/sites")
async def ui_add_site(request: Request):
    """Add a site from the browser.

    Calls `repository.add_site`, which is the same function `POST /sites`
    calls, so the plan cap, the duplicate check and the "unverified by
    construction" guarantee are the ones already tested - not a second set
    that could disagree with them.
    """
    caller, token = _signed_in_or_redirect(request)
    form = await _form(request)
    try:
        browser.check_csrf(token, form.get(browser.CSRF_FIELD))
    except browser.CsrfInvalid:
        raise HTTPException(status_code=403, detail="invalid form token")

    origin = (form.get("origin") or "").strip()

    def again(message: str, status: int = 400):
        with tenant_session(caller.org_id) as session:
            plan = repository.plan_for_org(session, caller.org_id)
            used = repository.site_count(session)
        return _page(
            request,
            "new_site.html",
            {
                "plan": plan.name, "limit": plan.sites, "used": used,
                "origin": origin, "error": message,
            },
            status_code=status,
            caller=caller,
            session_token=token,
        )

    if not origin:
        return again("Enter the site's address.")

    # Validated by `SiteBody`, the same model `POST /sites` is validated by.
    # A form post does not go through Pydantic, so without this the browser
    # is a way around `_a_real_origin` - and that validator is the only thing
    # standing between the database and rows like "not a url" or
    # "ftp://example.in", which are not sites and can never be verified.
    try:
        checked = SiteBody(origin=origin)
    except PydanticValidationError as exc:
        return again(_first_message(exc))

    with tenant_session(caller.org_id) as session:
        try:
            site = repository.add_site(
                session, org_id=caller.org_id, origin=checked.origin
            )
        except metering.CapExceeded as exc:
            return again(exc.decision.reason, status=409)
        except repository.DuplicateOrigin as exc:
            return again(
                "That site is already on this account, retired rather than live."
                if exc.archived
                else "That site is already on this account.",
                status=409,
            )
        activity.record(
            session,
            caller=caller,
            action="site.added",
            subject=site.origin,
            detail={"vertical": site.vertical},
            site=site,
        )
        site_id = site.id
    return RedirectResponse(f"/app/sites/{site_id}/verify", status_code=303)


def _verify_page(request, caller, token, site, *, error=None, status_code=200):
    """The verification page, built once and used by every route that shows it.

    The instructions come from `verification.instructions`, the same function
    the JSON route serves, so the UI cannot drift into telling somebody to
    publish something the checker does not look for.
    """
    methods = [
        {
            **verification.instructions(site.origin, site.verify_token, method),
            "label": _VERIFY_LABELS[method],
        }
        for method in verification.SELF_SERVE_METHODS
    ]
    return _page(
        request,
        "verify.html",
        {
            "site": {"id": site.id, "origin": site.origin},
            "methods": methods,
            "last_error": error if error is not None else site.verification_error,
        },
        status_code=status_code,
        caller=caller,
        session_token=token,
    )


@app.get("/app/sites/{site_id}/verify", response_class=HTMLResponse)
def ui_verify_site(request: Request, site_id: uuid.UUID):
    caller, token = _signed_in_or_redirect(request)
    with tenant_session(caller.org_id) as session:
        site = _site_or_404(session, site_id)
        if site.verified_at is not None:
            return RedirectResponse(f"/app/sites/{site_id}", status_code=303)
        return _verify_page(request, caller, token, site)


_VERIFY_LABELS = {
    "dns_txt": "A DNS TXT record",
    "file": "A file on the site",
    "meta": "A tag on the home page",
}


@app.post("/app/sites/{site_id}/verify")
async def ui_check_verification(request: Request, site_id: uuid.UUID):
    """Check what the customer published.

    A failed check is an answer, not an error: the page re-renders with the
    reason next to the instructions, which is where somebody fixing it is
    looking. The cooldown is the API's, for the same reason - a check fetches
    somebody's DNS or home page, and a button is easy to lean on.
    """
    caller, token = _signed_in_or_redirect(request)
    form = await _form(request)
    try:
        browser.check_csrf(token, form.get(browser.CSRF_FIELD))
    except browser.CsrfInvalid:
        raise HTTPException(status_code=403, detail="invalid form token")

    method = (form.get("method") or "").strip()
    if method not in verification.SELF_SERVE_METHODS:
        raise HTTPException(status_code=422, detail="unknown verification method")

    with tenant_session(caller.org_id) as session:
        site = _site_or_404(session, site_id)
        last = site.verification_checked_at
        if last is not None:
            if last.tzinfo is None:
                last = last.replace(tzinfo=timezone.utc)
            waited = (datetime.now(timezone.utc) - last).total_seconds()
            if waited < VERIFY_CHECK_COOLDOWN_SECONDS:
                # Rendered rather than redirected, and nothing is written: a
                # refused check is not an observation, so recording it would
                # overwrite the real last error with our own rate limit.
                return _verify_page(
                    request, caller, token, site,
                    error=(
                        "A check just ran for this site. Wait "
                        f"{int(VERIFY_CHECK_COOLDOWN_SECONDS - waited)} seconds "
                        "and try again."
                    ),
                    status_code=429,
                )
        result = verification.verify(site.origin, site.verify_token, method)
        repository.record_verification(session, site, result)
    # Redirect either way. A failed check is an answer, and the answer lives
    # next to the instructions, which is where somebody fixing it is looking.
    return RedirectResponse(f"/app/sites/{site_id}/verify", status_code=303)


@app.post("/app/sites/{site_id}/run")
async def ui_request_run(request: Request, site_id: uuid.UUID):
    """Ask for an audit now. Queues it; the worker does the crawling."""
    caller, token = _signed_in_or_redirect(request)
    form = await _form(request)
    try:
        browser.check_csrf(token, form.get(browser.CSRF_FIELD))
    except browser.CsrfInvalid:
        raise HTTPException(status_code=403, detail="invalid form token")

    with tenant_session(caller.org_id) as session:
        site = _site_or_404(session, site_id)
        try:
            # The capability, minted the one way it can be. A button that
            # skipped this would be the whole verification story undone by a
            # convenience.
            verification.authorise(site)
        except verification.SiteNotVerified:
            return RedirectResponse(f"/app/sites/{site_id}/verify", status_code=303)
        if repository.active_run(session, site_id) is not None:
            return RedirectResponse(f"/app/sites/{site_id}", status_code=303)
        decision = repository.cap_for_site_run(session, site, site.pages_budget)
        if decision.refused:
            return RedirectResponse(f"/app/sites/{site_id}", status_code=303)
        scheduler.request_run_now(session, site)
        activity.record(
            session,
            caller=caller,
            action="run.requested",
            subject=site.origin,
            detail={"pages_allowed": decision.allowed},
            site=site,
        )
    return RedirectResponse(f"/app/sites/{site_id}", status_code=303)
