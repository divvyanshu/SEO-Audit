"""FastAPI app.

`POST /audit` fetches one arbitrary page on request, with no authentication and
no ownership check. That is the drive-by case milestone 4 exists to remove, so
it is **off unless explicitly switched on**:

    SEO_AGENT_ALLOW_UNVERIFIED_AUDIT=1

Default-off rather than documented-as-dangerous. A README warning does not
survive someone deploying this to see if it runs; a 403 does. Whole-site runs
have no such escape hatch - they go through `app.runner`, which requires a
verified site (spec SS6).

**Why `payments_configured` is a constant False.**

It is in `/health` next to the other integration flags because the honest
answer to "can this service charge me?" is a fact an operator should be able
to read off the deployment, not a thing they have to trust. There is no
payment credential in this codebase and no code path that could use one; a
statement is produced for a human to read. The field is there so that the day
that changes, it changes visibly.

**Why there are no proposal routes.** Milestone 8 generates fix proposals and
records approvals, and an approval is a statement by a named user about a
specific diff. Without authentication there is no named user, and an
unauthenticated endpoint that took a user id would let anyone approve changes
in any tenant's name - which is worse than the drive-by audit this file
already disables, because the record would then be a lie rather than a gap.
Approvals therefore go through `app.repository` until there is a login.

**Why there is a Google callback route but no "connect" route.** Milestone 5
added the OAuth flow, and only half of it can exist safely before
authentication does. The callback is a browser redirect from Google: it cannot
carry one of our sessions, and it does not need to, because `state` plus PKCE
authenticate it and the org is read from the stored flow rather than from the
request. Starting a flow is the opposite - it takes an org id, and an
unauthenticated endpoint that accepts one would let anyone attach a Google
account to any tenant. So until there is a login, flows are started from the
operator side through `app.runner.begin_google_connection` and finished here.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator

import engine_ext
from app import email as email_module
from app import metering, oauth, proposals, repository, runner
from app.audit import AuditError, audit_url
from app.db import tenant_session
from app.engine_loader import CHECKS, SECURITY_CHECKS, vendor_commit

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("seo-agent")

app = FastAPI(
    title="SEO agent",
    version="0.1.0",
    description="Single-page SEO audit. Whole-site runs require a verified site.",
)

# Read per request rather than at import, so a test (or an operator) can change
# it without reloading the module, and so the value in effect is the current
# one rather than whatever was set when the process booted.
UNVERIFIED_AUDIT_FLAG = "SEO_AGENT_ALLOW_UNVERIFIED_AUDIT"


def unverified_audit_allowed() -> bool:
    return os.environ.get(UNVERIFIED_AUDIT_FLAG, "").strip().lower() in {
        "1", "true", "yes", "on",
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
        "payments_configured": False,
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
