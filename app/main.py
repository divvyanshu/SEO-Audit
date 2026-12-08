"""FastAPI app.

`POST /audit` fetches one arbitrary page on request, with no authentication and
no ownership check. That is the drive-by case milestone 4 exists to remove, so
it is **off unless explicitly switched on**:

    SEO_AGENT_ALLOW_UNVERIFIED_AUDIT=1

Default-off rather than documented-as-dangerous. A README warning does not
survive someone deploying this to see if it runs; a 403 does. Whole-site runs
have no such escape hatch - they go through `app.runner`, which requires a
verified site (spec SS6).
"""

from __future__ import annotations

import logging
import os
from typing import Any, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator

import engine_ext
from app.audit import AuditError, audit_url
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
    }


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
