"""Single-page audit: fetch, check, normalise.

This is milestone 1 of the build spec. It deliberately does NOT persist
anything, know about tenants, or call an LLM — those arrive in milestones 2
and 8. What it does establish is the shape every later stage reuses: all
network access goes through the vendored ``url_safety`` path, and all findings
come back fingerprinted.
"""

from __future__ import annotations

from typing import Any, Optional

import engine_ext
from app.engine_loader import URLSafetyError, fetch_page, run_checks, validate_public_url_strict
from app.findings import AuditResult, normalise

# Budgets. Deliberately conservative: a tenant-supplied URL is an untrusted,
# possibly hostile endpoint, and a slow one must not pin a worker.
FETCH_TIMEOUT_SECONDS = 20
FETCH_MAX_TIME_SECONDS = 45.0
MAX_PAGE_BYTES = 5_000_000


class AuditError(Exception):
    """A page could not be audited. The message is safe to show a user."""

    def __init__(self, message: str, *, kind: str = "fetch_failed") -> None:
        super().__init__(message)
        self.kind = kind


def audit_url(url: str) -> AuditResult:
    """Fetch one URL and run every check against it.

    ``public_only=True`` is not optional here. The URL comes from a user, so
    ``CLAUDE_SEO_LOCAL_TARGETS`` must be ignored and only public addresses
    fetched — otherwise this endpoint is an SSRF proxy into our own network
    (spec §9).
    """
    # Validate before fetching so an obviously unsafe URL is rejected with a
    # clear error rather than a generic connection failure.
    try:
        validate_public_url_strict(url)
    except URLSafetyError as exc:
        raise AuditError(str(exc), kind="unsafe_url") from exc
    except ValueError as exc:
        raise AuditError(str(exc), kind="invalid_url") from exc

    fetched = fetch_page(
        url,
        timeout=FETCH_TIMEOUT_SECONDS,
        max_time=FETCH_MAX_TIME_SECONDS,
        max_bytes=MAX_PAGE_BYTES,
        public_only=True,
    )

    error = fetched.get("error")
    content = fetched.get("content")
    # A partial body with an error (deadline hit, too large) is still worth
    # checking; a fetch with no body at all is not.
    if error and not content:
        raise AuditError(error)
    if not content:
        raise AuditError("the page returned no content", kind="empty_response")

    final_url = fetched.get("url") or url
    engine_result = run_checks(
        content,
        final_url,
        headers=fetched.get("headers"),
        html_bytes=fetched.get("content_bytes"),
    )

    result = AuditResult(
        url=url,
        final_url=final_url,
        status_code=fetched.get("status_code"),
        findings=normalise(engine_result),
        not_checked=engine_result.get("not_checked", []),
        facts=engine_result.get("facts", {}),
        checks_run=engine_result.get("summary", {}).get("checks_run", 0),
        headers_available=engine_result.get("headers_available", False),
    )

    # The extension seam. Facts first: the vertical checks do not read them,
    # but the fix proposals do, and a proposal must never be built from a
    # different reading of the page than the finding it answers.
    result.facts.update(
        engine_ext.extra_facts(html=content, url=final_url, facts=result.facts)
    )
    result.findings.extend(
        engine_ext.run_extra_checks(
            html=content,
            url=final_url,
            facts=result.facts,
        )
    )
    return result


def audit_html(html: str, url: str, headers: Optional[dict[str, Any]] = None) -> AuditResult:
    """Check HTML we already hold. No network access, so safe for tests."""
    engine_result = run_checks(html, url, headers=headers)
    result = AuditResult(
        url=url,
        final_url=url,
        status_code=None,
        findings=normalise(engine_result),
        not_checked=engine_result.get("not_checked", []),
        facts=engine_result.get("facts", {}),
        checks_run=engine_result.get("summary", {}).get("checks_run", 0),
        headers_available=engine_result.get("headers_available", False),
    )
    result.facts.update(engine_ext.extra_facts(html=html, url=url, facts=result.facts))
    result.findings.extend(
        engine_ext.run_extra_checks(html=html, url=url, facts=result.facts)
    )
    return result
