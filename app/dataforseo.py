"""The one paid backlink index this product talks to, and the only way out.

Milestone 22. Milestone 21 could describe a link profile the customer already
had; it could not answer the question anybody actually asks - "who links to my
competitors and not to me?" - because that needs an index of the whole web and
this service has none, by design.

So it buys the answer. This module is the fourth documented exception to the
rule that every fetch goes through `engine/url_safety.py`, alongside
`app.oauth`, `app.gsc` and `app.email`, and it keeps their shape exactly: one
frozen endpoint constant, an allowlist assertion on the single way out, and no
other function in this file that can reach the network.

**What is different about this one, and why it is handled carefully.**

It costs money per call. Every other network call in this codebase is free, so
nothing here was ever written to think about spend. Three consequences:

  - Nothing calls it on a schedule. The worker never does. A gap report happens
    because a person asked for one, which is why the route requires a person
    (an API key names an org and no human, and cannot authorise spend).
  - The charge recorded is the one DataForSEO reports in its own response, not
    an estimate from the price list. A metered quantity is an observed count
    everywhere else in this codebase, and a price list is not an observation.
  - A failed call still costs. `last_cost` is read from the response whatever
    its status, so a refusal that was billed is recorded as billed.

**What it measures is not what Search Console measures.** A third-party crawl
has a different definition of a link, a different crawl frequency and a
different index. Numbers from here are never added to numbers from a GSC
export; `backlinks.SOURCES` keeps them apart and every row says which source
it came from.
"""

from __future__ import annotations

import base64
import logging
import os
from dataclasses import dataclass
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit

import requests

logger = logging.getLogger(__name__)

__all__ = [
    "API_ROOT",
    "GAP_ENDPOINT",
    "ALLOWED_ENDPOINTS",
    "ALLOWED_HOSTS",
    "LOGIN_ENV",
    "PASSWORD_ENV",
    "MAX_TARGETS",
    "MAX_EXCLUDES",
    "MAX_ROWS",
    "DataForSEOError",
    "NotConfigured",
    "GapRow",
    "GapResult",
    "credentials",
    "is_configured",
    "link_gap",
]

# Frozen. The allowlist below is asserted against these on the way out, so a
# constant edited to point somewhere else fails loudly instead of quietly
# posting a customer's competitor list to a new host.
API_ROOT = "https://api.dataforseo.com/v3"
GAP_ENDPOINT = f"{API_ROOT}/backlinks/domain_intersection/live"
ALLOWED_ENDPOINTS = frozenset({GAP_ENDPOINT})
ALLOWED_HOSTS = frozenset({"api.dataforseo.com"})

LOGIN_ENV = "DATAFORSEO_LOGIN"
PASSWORD_ENV = "DATAFORSEO_PASSWORD"

# The API's own ceilings, mirrored here so a request that would be refused is
# refused locally first - a rejected call is still a charged call.
MAX_TARGETS = 20
MAX_EXCLUDES = 10
MAX_ROWS = 1000

TIMEOUT_SECONDS = 60


class DataForSEOError(Exception):
    """The index refused, or answered with something unusable."""


class NotConfigured(DataForSEOError):
    """No credentials for the index on this deployment."""


@dataclass(frozen=True)
class GapRow:
    """One referring domain, and which of the competitors it links to."""

    domain: str
    links_to: tuple[str, ...]
    rank: Optional[int]
    backlinks: Optional[int]


@dataclass(frozen=True)
class GapResult:
    rows: tuple[GapRow, ...]
    total: int
    returned: int
    cost_usd: float
    truncated: bool


@dataclass(frozen=True)
class Credentials:
    login: str
    password: str

    def header(self) -> str:
        raw = f"{self.login}:{self.password}".encode("utf-8")
        return "Basic " + base64.b64encode(raw).decode("ascii")


def credentials(env: Optional[Mapping[str, str]] = None) -> Credentials:
    """Read the account from the environment.

    Platform-wide rather than per-tenant, and deliberately so: this is the
    product's own supplier account, the same as the mail provider in
    `app.email`. A per-tenant key would mean storing a replayable third-party
    credential for every customer, and `app.crypto` exists for exactly that
    when a customer brings their own - but nobody has asked to, and a sealed
    secret nobody needs is a liability, not a feature.
    """
    source = env if env is not None else os.environ
    login = (source.get(LOGIN_ENV) or "").strip()
    password = (source.get(PASSWORD_ENV) or "").strip()
    missing = [
        name
        for name, value in ((LOGIN_ENV, login), (PASSWORD_ENV, password))
        if not value
    ]
    if missing:
        raise NotConfigured(
            "this deployment has no backlink index configured; missing "
            + ", ".join(missing)
        )
    return Credentials(login=login, password=password)


def is_configured(env: Optional[Mapping[str, str]] = None) -> bool:
    try:
        credentials(env)
    except NotConfigured:
        return False
    return True


def _normalise_target(value: str) -> str:
    """A bare host, as the API wants it, or a refusal.

    Competitor domains arrive from a customer, so they are untrusted input.
    They are never fetched by us - DataForSEO does the looking - but they are
    still posted to a third party, so a value that is not plausibly a hostname
    does not leave this process.
    """
    host = (value or "").strip().lower()
    if "://" in host:
        host = urlsplit(host).netloc or host
    host = host.split("/")[0].removeprefix("www.").strip(".")
    if not host or "." not in host or " " in host:
        raise DataForSEOError(f"not a domain: {value!r}")
    if len(host) > 253 or any(part == "" for part in host.split(".")):
        raise DataForSEOError(f"not a domain: {value!r}")
    # An address literal is not a hostname. It is no danger here - the only URL
    # this module can post to is the frozen constant above, and a competitor is
    # payload rather than a destination - but a bare IP buys nothing and is
    # still a charged request, and the docstring above should be true.
    if ":" in host or host.replace(".", "").isdigit():
        raise DataForSEOError(f"not a domain: {value!r}")
    return host


def _post(endpoint: str, task: dict[str, Any], creds: Credentials) -> dict[str, Any]:
    """The single way out of this module.

    Mirrors `app.email.send` and `app.gsc`: the endpoint is checked against a
    frozen allowlist, by host as well as by exact URL, because a constant and
    an allowlist edited together would otherwise agree with each other.
    """
    if endpoint not in ALLOWED_ENDPOINTS:  # pragma: no cover - constant
        raise DataForSEOError("endpoint allowlist is misconfigured")
    if urlsplit(endpoint).hostname not in ALLOWED_HOSTS:  # pragma: no cover
        raise DataForSEOError("endpoint host is not allowlisted")

    try:
        response = requests.post(
            endpoint,
            json=[task],
            headers={
                "Authorization": creds.header(),
                "Content-Type": "application/json",
            },
            timeout=TIMEOUT_SECONDS,
        )
    except requests.RequestException as exc:
        # No response, so nothing was billed that we can see. Said plainly
        # rather than reported as a zero-cost success.
        raise DataForSEOError(f"could not reach the backlink index: {exc}") from exc

    try:
        body = response.json()
    except ValueError as exc:
        raise DataForSEOError(
            f"the backlink index answered with non-JSON (HTTP {response.status_code})"
        ) from exc
    if not isinstance(body, dict):
        raise DataForSEOError("the backlink index answered with an unexpected shape")
    return body


def link_gap(
    *,
    ours: str,
    competitors: list[str],
    limit: int = 100,
    poster=None,
    env: Optional[Mapping[str, str]] = None,
) -> GapResult:
    """Referring domains that link to the competitors but not to us.

    `poster` is injected so tests never reach the network and never need a
    credential; production leaves it as None and gets `_post`.
    """
    if not competitors:
        raise DataForSEOError("no competitors given")
    if len(competitors) > MAX_TARGETS:
        raise DataForSEOError(
            f"at most {MAX_TARGETS} competitors in one request, got {len(competitors)}"
        )
    creds = credentials(env)

    us = _normalise_target(ours)
    targets = {}
    for index, competitor in enumerate(competitors, start=1):
        host = _normalise_target(competitor)
        if host == us:
            raise DataForSEOError(
                "one of the competitors is this site itself, which would cost "
                "money to learn nothing"
            )
        targets[str(index)] = host

    task: dict[str, Any] = {
        "targets": targets,
        # This is the whole trick: everything linking to them, minus everything
        # linking to us, computed by the index rather than by us over two
        # result sets we would have had to pay for separately.
        "exclude_targets": [us],
        "limit": max(1, min(limit, MAX_ROWS)),
        "order_by": ["1.rank,desc"],
    }

    body = (poster or _post)(GAP_ENDPOINT, task, creds)

    # Cost first, and whatever the status: a refused call can still be billed,
    # and a charge we did not record is a charge the customer cannot audit.
    cost_usd = float(body.get("cost") or 0.0)

    status = body.get("status_code")
    if status != 20000:
        raise _refusal(body, status, cost_usd)

    tasks = body.get("tasks") or []
    if not tasks:
        raise DataForSEOError("the backlink index returned no task")
    first = tasks[0] or {}
    if first.get("status_code") != 20000:
        raise _refusal(first, first.get("status_code"), cost_usd)

    results = first.get("result") or []
    if not results:
        return GapResult(rows=(), total=0, returned=0, cost_usd=cost_usd, truncated=False)
    result = results[0] or {}

    rows: list[GapRow] = []
    for item in result.get("items") or []:
        if not isinstance(item, dict):
            continue
        intersection = item.get("domain_intersection") or {}
        if not isinstance(intersection, dict):
            continue
        domain = None
        links_to: list[str] = []
        rank: Optional[int] = None
        backlinks: Optional[int] = None
        for key, found in intersection.items():
            if not isinstance(found, dict):
                continue
            # The referring domain lives inside each per-competitor object as
            # `target`, not at the top of the item. Read once, from whichever
            # object is present.
            domain = domain or found.get("target")
            if key in targets:
                links_to.append(targets[key])
            if rank is None and isinstance(found.get("rank"), int):
                rank = found["rank"]
            if backlinks is None and isinstance(found.get("backlinks"), int):
                backlinks = found["backlinks"]
        if not domain:
            continue
        rows.append(
            GapRow(
                domain=str(domain),
                links_to=tuple(sorted(links_to)),
                rank=rank,
                backlinks=backlinks,
            )
        )

    total = int(result.get("total_count") or result.get("items_count") or len(rows))
    return GapResult(
        rows=tuple(rows),
        total=total,
        returned=len(rows),
        cost_usd=cost_usd,
        # Said out loud rather than left for the caller to infer from a count,
        # which is milestone 20's rule applied to somebody else's pagination.
        truncated=total > len(rows),
    )


def _refusal(body: Mapping[str, Any], status: Any, cost_usd: float) -> DataForSEOError:
    message = body.get("status_message") or "no reason given"
    # The credential is never in this log line, and the message is the
    # provider's own words rather than a guess at what went wrong.
    logger.error(
        "the backlink index refused: status=%s cost=%s message=%s",
        status,
        cost_usd,
        message,
    )
    return DataForSEOError(f"the backlink index refused ({status}): {message}")
