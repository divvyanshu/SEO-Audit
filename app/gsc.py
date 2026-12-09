"""Search Console: the two things we read from it.

**Which properties the connected account controls.** This is the strongest
ownership proof available and the cheapest for the customer: no DNS record, no
file upload, nothing to publish. Google already made them prove it.

**Which URLs actually get impressions.** A crawl budget spent on the pages
nobody finds is a report nobody acts on. `top_pages` feeds
`urlpattern.allocate_budget(priority=...)`, which reorders sampling inside each
cluster without changing which clusters exist - so Search Console data makes
the sample smarter but never silently narrows what the audit says it covered.

Like `app.oauth`, this module talks HTTPS directly rather than through
`url_safety`, and for the same reason: the host is a frozen constant, the
requests are GET and POST against Google's API, and every call asserts the URL
begins with `API_ROOT` before anything leaves the process. Nothing here is
reachable with an attacker-supplied URL.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any, Callable, Mapping, Optional
from urllib.parse import quote, urlsplit

API_ROOT = "https://searchconsole.googleapis.com/webmasters/v3"

HTTP_TIMEOUT_SECONDS = 30

# Google returns one of: siteOwner, siteFullUser, siteRestrictedUser,
# siteUnverifiedUser.
#
# Only the first two count as proof for our purposes. `siteOwner` is ownership.
# `siteFullUser` is full access granted *by* an owner, which is a deliberate
# act by someone who proved control - the same trust we would extend to a
# colleague of the owner, and the practical case of an SEO lead whose client
# delegated access.
#
# `siteRestrictedUser` is explicitly a reduced grant, and `siteUnverifiedUser`
# means the account merely *added* the property without proving anything. That
# last one is the trap: anyone can add any domain to their own Search Console.
# Accepting it would make this verification method worthless.
OWNER_LEVELS = frozenset({"siteOwner", "siteFullUser"})

# How much history to weigh when prioritising pages. Long enough to be stable,
# short enough that a site's current traffic shape is what drives the sample.
DEFAULT_PRIORITY_DAYS = 28
DEFAULT_PRIORITY_ROWS = 500

# Search Console data lags by two to three days. Asking for yesterday returns
# mostly empty rows and makes the priority map look broken.
DATA_LAG_DAYS = 3


class GscError(Exception):
    """The Search Console API refused or returned something unusable."""


# (method, url, json body or None, access token) -> (status, parsed JSON)
Transport = Callable[..., tuple[int, dict[str, Any]]]


def _default_transport(
    method: str, url: str, body: Optional[dict[str, Any]], token: str
) -> tuple[int, dict[str, Any]]:
    import requests

    response = requests.request(
        method,
        url,
        json=body,
        headers={"Authorization": f"Bearer {token}"},
        timeout=HTTP_TIMEOUT_SECONDS,
    )
    try:
        payload = response.json()
    except ValueError:
        payload = {"error": {"message": response.text[:500]}}
    return response.status_code, payload


def _call(
    method: str,
    url: str,
    body: Optional[dict[str, Any]],
    token: str,
    transport: Optional[Transport],
) -> dict[str, Any]:
    if not url.startswith(API_ROOT + "/"):
        raise GscError(f"refusing to call {url!r}: outside the Search Console API")
    status, payload = (transport or _default_transport)(method, url, body, token)
    if status == 200:
        return payload
    detail = payload.get("error")
    if isinstance(detail, Mapping):
        message = detail.get("message") or detail.get("status") or ""
    else:
        message = str(detail or "")
    # 401/403 are the interesting ones: the first means the access token needs
    # refreshing, the second that this account cannot see this property. The
    # caller can tell them apart from the status in the message.
    raise GscError(f"Search Console returned HTTP {status}: {message}".strip())


@dataclass(frozen=True)
class Property:
    """One Search Console property as the connected account sees it."""

    site_url: str
    permission_level: str

    @property
    def proves_ownership(self) -> bool:
        return self.permission_level in OWNER_LEVELS

    @property
    def is_domain_property(self) -> bool:
        """A `sc-domain:` property covers every subdomain and both schemes."""
        return self.site_url.startswith("sc-domain:")

    @property
    def host(self) -> str:
        if self.is_domain_property:
            return self.site_url[len("sc-domain:") :].lower().rstrip("/")
        parts = urlsplit(self.site_url)
        return (parts.hostname or "").lower()


def list_properties(
    access_token: str, *, transport: Optional[Transport] = None
) -> list[Property]:
    payload = _call("GET", f"{API_ROOT}/sites", None, access_token, transport)
    properties: list[Property] = []
    for entry in payload.get("siteEntry") or []:
        site_url = entry.get("siteUrl")
        if not site_url:
            continue
        properties.append(
            Property(
                site_url=str(site_url),
                permission_level=str(entry.get("permissionLevel") or "unknown"),
            )
        )
    return properties


def _host_of(origin: str) -> str:
    parts = urlsplit(origin if "//" in origin else f"https://{origin}")
    return (parts.hostname or "").lower()


def covers_origin(prop: Property, origin: str) -> bool:
    """Whether this property is evidence of control over `origin`.

    A domain property covers the host and anything under it, which is what
    Google means by it. A URL-prefix property is matched on host only: the
    scheme is not a change of owner, and a path prefix narrower than the origin
    (`https://example.in/blog/`) is still proof that the account controls
    `example.in`, which is the question being asked.
    """
    host = _host_of(origin)
    if not host or not prop.host:
        return False
    if prop.is_domain_property:
        return host == prop.host or host.endswith("." + prop.host)
    return host == prop.host


def owning_property(properties: list[Property], origin: str) -> Optional[Property]:
    """The best proof among `properties`, or None.

    Exact `siteOwner` first, so the detail shown to the customer names the
    strongest evidence rather than whichever row came back first.
    """
    matches = [p for p in properties if p.proves_ownership and covers_origin(p, origin)]
    if not matches:
        return None
    matches.sort(key=lambda p: (p.permission_level != "siteOwner", p.is_domain_property))
    return matches[0]


def unverified_match(properties: list[Property], origin: str) -> Optional[Property]:
    """A property for this origin that does NOT prove anything.

    Worth finding so the failure message can say "the property is there but
    Google has it as unverified" instead of "not found", which would send the
    customer looking for a typo.
    """
    for prop in properties:
        if covers_origin(prop, origin) and not prop.proves_ownership:
            return prop
    return None


# ---------------------------------------------------------------------------
# Impressions, for crawl prioritisation
# ---------------------------------------------------------------------------


def top_pages(
    access_token: str,
    site_url: str,
    *,
    days: int = DEFAULT_PRIORITY_DAYS,
    row_limit: int = DEFAULT_PRIORITY_ROWS,
    today: Optional[date] = None,
    transport: Optional[Transport] = None,
) -> dict[str, float]:
    """Impressions per URL over the recent window, as a priority map.

    Returned raw rather than normalised: `allocate_budget` only compares
    weights, so scaling them would add a step that can go wrong without
    changing any decision.
    """
    end = (today or date.today()) - timedelta(days=DATA_LAG_DAYS)
    start = end - timedelta(days=days)
    url = f"{API_ROOT}/sites/{quote(site_url, safe='')}/searchAnalytics/query"
    payload = _call(
        "POST",
        url,
        {
            "startDate": start.isoformat(),
            "endDate": end.isoformat(),
            "dimensions": ["page"],
            "rowLimit": row_limit,
        },
        access_token,
        transport,
    )
    priority: dict[str, float] = {}
    for row in payload.get("rows") or []:
        keys = row.get("keys") or []
        if not keys:
            continue
        impressions = row.get("impressions")
        if impressions is None:
            continue
        priority[str(keys[0])] = float(impressions)
    return priority


__all__ = [
    "API_ROOT",
    "DEFAULT_PRIORITY_DAYS",
    "GscError",
    "OWNER_LEVELS",
    "Property",
    "covers_origin",
    "list_properties",
    "owning_property",
    "top_pages",
    "unverified_match",
]
