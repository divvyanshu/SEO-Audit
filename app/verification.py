"""Proving a customer controls the domain they ask us to crawl.

Two jobs, and the second is the important one.

The obvious job is abuse control: without it this is a crawl-for-hire proxy
that anyone can point at anyone. The spec calls that out as SSRF mitigation #2,
and it is the one that removes the drive-by case entirely rather than merely
making it safer - `url_safety` stops us reaching a private address, but nothing
stops a stranger using us to hammer a third party's site.

The less obvious job is that it makes the product honest. A finding about a site
is only worth sending to someone who can act on it.

Four methods, all implemented:

| method    | what the owner publishes                                |
|-----------|---------------------------------------------------------|
| `dns_txt` | a TXT record `seo-verify=<token>`                       |
| `file`    | `/.well-known/seo-verify-<token>` containing the token  |
| `meta`    | `<meta name="seo-verify" content="<token>">` on the home page |
| `gsc`     | the origin appears in the user's own Search Console     |

`gsc` is the strongest and the cheapest for the customer - Google already
made them prove it, so there is nothing to publish. It needs the OAuth
connection, so the caller passes in the properties the connected account can
see; this module decides what they prove and never fetches them itself.

**The capability, not just a flag.** `authorise()` is the only thing that mints
a `CrawlAuthorisation`, and `app.crawl` will not fetch anything without one. A
boolean check at the start of a function is a check you can forget to write in
the next function; a value you cannot obtain without passing the check is one
you cannot forget. That is what makes "an unverified site cannot be crawled" a
property of the code rather than a promise about it.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional, Protocol
from urllib.parse import urlsplit, urlunsplit

from app.engine_loader import (
    URLSafetyError,
    fetch_page,
    is_same_site_host,
    validate_public_url_strict,
)

# The name used in all three published artefacts. Fixed forever: changing it
# would invalidate every customer's existing record or file.
VERIFY_NAME = "seo-verify"

# Verification goes stale, because domains change hands. A site past this is
# not crawled until it re-verifies, and the owner is emailed (milestone 6).
VERIFICATION_TTL = timedelta(days=30)

# Re-verify before it actually expires, so a transient DNS failure has room to
# retry without a customer's scheduled runs stopping.
REVERIFY_AFTER = timedelta(days=23)

DNS_TIMEOUT_SECONDS = 5.0
FETCH_TIMEOUT_SECONDS = 10
MAX_VERIFY_FILE_BYTES = 4096

METHODS = ("dns_txt", "file", "meta", "gsc")
IMPLEMENTED_METHODS = ("dns_txt", "file", "meta", "gsc")
# The methods an owner can set up with nothing but their own domain. `gsc`
# additionally requires a connected Google account, so a site with no
# connection has to fall back to one of these.
SELF_SERVE_METHODS = ("dns_txt", "file", "meta")


class SiteNotVerified(Exception):
    """A crawl was requested for a site whose ownership is unproven.

    Raised for never-verified sites and for expired ones alike. The message
    says which, because "set up verification" and "your TXT record disappeared"
    need different things from the owner.
    """


class VerificationUnsupported(Exception):
    """A verification method was asked for that this build cannot perform.

    Kept now that all four methods exist, because it is still the right answer
    for a method name that is real but unavailable in a given deployment.
    """


def new_token() -> str:
    """A fresh, unguessable per-site token.

    Unguessable matters: a token someone can predict lets them claim a domain
    they do not own by publishing the record first.
    """
    return secrets.token_urlsafe(32)


def _origin_of(url: str) -> str:
    parts = urlsplit(url if "//" in url else f"https://{url}")
    if not parts.hostname:
        raise ValueError(f"no host in {url!r}")
    return urlunsplit((parts.scheme or "https", parts.netloc, "", "", ""))


def host_of(url: str) -> str:
    parts = urlsplit(url if "//" in url else f"https://{url}")
    if not parts.hostname:
        raise ValueError(f"no host in {url!r}")
    return parts.hostname.lower()


def dns_names_for(origin: str) -> tuple[str, ...]:
    """Which names to look for a TXT record on.

    Both the host and its apex, because DNS hosts differ on where they will let
    you put a TXT record, and a customer on `www.example.in` told to "add a TXT
    record" will usually add it at `example.in`. Checking both saves a support
    conversation and gives away nothing: either name proves the same control.
    """
    host = host_of(origin)
    names = [host]
    if host.startswith("www."):
        names.append(host[4:])
    return tuple(dict.fromkeys(names))


def txt_record_value(token: str) -> str:
    return f"{VERIFY_NAME}={token}"


def file_path_for(token: str) -> str:
    return f"/.well-known/{VERIFY_NAME}-{token}"


def meta_tag_for(token: str) -> str:
    return f'<meta name="{VERIFY_NAME}" content="{token}">'


def instructions(origin: str, token: str, method: str) -> dict[str, Any]:
    """Exactly what the owner has to publish. Shown in the UI verbatim."""
    if method == "dns_txt":
        return {
            "method": method,
            "names": list(dns_names_for(origin)),
            "record_type": "TXT",
            "value": txt_record_value(token),
            "note": "Either name works. DNS changes can take up to an hour.",
        }
    if method == "file":
        return {
            "method": method,
            "url": f"{_origin_of(origin)}{file_path_for(token)}",
            "contents": token,
            "note": "Must return HTTP 200 with the token in the body.",
        }
    if method == "meta":
        return {
            "method": method,
            "url": _origin_of(origin) + "/",
            "tag": meta_tag_for(token),
            "note": "In the <head> of the home page.",
        }
    if method == "gsc":
        return {
            "method": method,
            "action": "connect_google",
            "note": (
                "Connect the Google account that owns this property in Search "
                "Console. Nothing to publish: we read the ownership Google "
                "already recorded. Adding the property without verifying it "
                "there is not enough."
            ),
        }
    raise ValueError(f"unknown verification method: {method!r}")


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    method: str
    detail: str
    checked_at: datetime

    def __bool__(self) -> bool:  # pragma: no cover - convenience
        return self.ok


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# The three checks. Each is a pure-ish function of (origin, token) plus one
# injected I/O callable, so the tests exercise the real decision logic.
# ---------------------------------------------------------------------------


def _default_txt_lookup(name: str) -> list[str]:
    import dns.resolver  # imported lazily: only verification needs it

    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT_SECONDS
    resolver.lifetime = DNS_TIMEOUT_SECONDS
    answers = resolver.resolve(name, "TXT")
    values: list[str] = []
    for record in answers:
        # A TXT record arrives as one or more quoted strings which the standard
        # says to concatenate; long values are split at 255 bytes, so joining
        # is required, not cosmetic.
        parts = getattr(record, "strings", None)
        if parts:
            values.append(b"".join(parts).decode("utf-8", "replace"))
        else:  # pragma: no cover - resolver variants
            values.append(str(record).strip('"'))
    return values


def check_dns_txt(
    origin: str,
    token: str,
    *,
    lookup: Optional[Callable[[str], list[str]]] = None,
) -> VerificationResult:
    """Look for `seo-verify=<token>` in the TXT records of host or apex."""
    resolve = lookup or _default_txt_lookup
    expected = txt_record_value(token)
    errors: list[str] = []
    for name in dns_names_for(origin):
        try:
            values = resolve(name)
        except Exception as exc:  # resolver exceptions are many and vendor-specific
            errors.append(f"{name}: {type(exc).__name__}")
            continue
        for value in values:
            if secrets.compare_digest(value.strip(), expected):
                return VerificationResult(
                    True, "dns_txt", f"TXT record found on {name}", _now()
                )
    detail = "no matching TXT record on " + ", ".join(dns_names_for(origin))
    if errors:
        detail += f" (lookup problems: {'; '.join(errors)})"
    return VerificationResult(False, "dns_txt", detail, _now())


@dataclass(frozen=True)
class _Fetched:
    """One fetch, normalised.

    The two fetchers in this codebase disagree about key names: the vendored
    `fetch_page` returns `status_code` and `content` (text), while the vendored
    crawler's injectable fetcher returns `status` and `body` (bytes). Reading
    the wrong one silently produced `HTTP None` against a site that answers
    200 - found by running the checks against a real domain, not by a test,
    because the tests had been written against the same wrong assumption.
    Normalising once, here, is what stops that recurring.
    """

    status: Optional[int]
    text: str


def _normalise(response: dict[str, Any]) -> _Fetched:
    status = response.get("status_code")
    if status is None:
        status = response.get("status")
    body = response.get("content")
    if body is None:
        body = response.get("body")
    if body is None:
        body = ""
    if isinstance(body, (bytes, bytearray)):
        body = bytes(body).decode("utf-8", "replace")
    return _Fetched(status=status, text=body)


def _fetch(url: str, fetcher: Optional[Callable[..., dict[str, Any]]]) -> _Fetched:
    if fetcher is not None:
        return _normalise(fetcher(url))
    if not validate_public_url_strict(url):
        raise URLSafetyError(f"refusing to fetch {url!r}")
    response = fetch_page(url, timeout=FETCH_TIMEOUT_SECONDS, public_only=True)
    error = response.get("error")
    if error and response.get("status_code") is None:
        raise OSError(str(error))
    return _normalise(response)


def check_file(
    origin: str,
    token: str,
    *,
    fetcher: Optional[Callable[..., dict[str, Any]]] = None,
) -> VerificationResult:
    """Fetch `/.well-known/seo-verify-<token>` and look for the token in it."""
    url = f"{_origin_of(origin)}{file_path_for(token)}"
    try:
        response = _fetch(url, fetcher)
    except URLSafetyError as exc:
        return VerificationResult(False, "file", f"unsafe URL: {exc}", _now())
    except Exception as exc:
        return VerificationResult(False, "file", f"fetch failed: {type(exc).__name__}", _now())

    if response.status != 200:
        return VerificationResult(
            False, "file", f"HTTP {response.status} for {url}", _now()
        )

    # Bounded: the file should hold a token, and a huge body is either a
    # catch-all 200 page or someone being clever.
    text = response.text[:MAX_VERIFY_FILE_BYTES].strip()
    if secrets.compare_digest(text, token):
        return VerificationResult(True, "file", "verification file matched", _now())
    if token in text:
        # A CMS may wrap the token in a template. Accept it, but say so: this is
        # weaker evidence than an exact match.
        return VerificationResult(
            True, "file", "token found inside a larger response body", _now()
        )
    return VerificationResult(False, "file", "token not present in the response", _now())


_META_RE = re.compile(
    rf"<meta[^>]+name\s*=\s*[\"']?{re.escape(VERIFY_NAME)}[\"']?[^>]*>",
    re.I,
)
_CONTENT_RE = re.compile(r"content\s*=\s*[\"']([^\"']*)[\"']", re.I)


def check_meta(
    origin: str,
    token: str,
    *,
    fetcher: Optional[Callable[..., dict[str, Any]]] = None,
    html: Optional[str] = None,
) -> VerificationResult:
    """Look for the verification meta tag on the home page.

    Parsed with BeautifulSoup, falling back to a regex only if the parse finds
    nothing - a page whose `<head>` is malformed enough to confuse the parser
    may still carry a perfectly good tag, and failing a real owner's
    verification over someone else's broken markup is the worse error.
    """
    if html is None:
        url = _origin_of(origin) + "/"
        try:
            response = _fetch(url, fetcher)
        except URLSafetyError as exc:
            return VerificationResult(False, "meta", f"unsafe URL: {exc}", _now())
        except Exception as exc:
            return VerificationResult(
                False, "meta", f"fetch failed: {type(exc).__name__}", _now()
            )
        if response.status != 200:
            return VerificationResult(
                False, "meta", f"HTTP {response.status} for {url}", _now()
            )
        html = response.text

    found: list[str] = []
    try:
        from bs4 import BeautifulSoup

        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all("meta"):
            name = (tag.get("name") or "").strip().lower()
            if name == VERIFY_NAME:
                found.append((tag.get("content") or "").strip())
    except Exception:  # pragma: no cover - parser blow-up
        found = []

    if not found:
        for match in _META_RE.finditer(html):
            content = _CONTENT_RE.search(match.group(0))
            if content:
                found.append(content.group(1).strip())

    for content in found:
        if secrets.compare_digest(content, token):
            return VerificationResult(True, "meta", "meta tag matched", _now())
    if found:
        return VerificationResult(
            False, "meta", "meta tag present but the token did not match", _now()
        )
    return VerificationResult(False, "meta", "no verification meta tag found", _now())


def check_gsc(
    origin: str,
    *,
    properties: Optional[list[Any]] = None,
    connected: bool = True,
) -> VerificationResult:
    """Decide what a connected account's Search Console properties prove.

    Takes the properties rather than fetching them: the token store, the
    refresh dance and the HTTP call all live in `app.gsc` and `app.oauth`, and
    keeping them out of here is what lets the decision - which is the part with
    the security consequence - be tested exhaustively without a network or a
    database.

    The consequence worth stating: a property the account merely *added* proves
    nothing, because anyone can add any domain to their own Search Console. The
    failure message says so explicitly, since "not found" would send a customer
    hunting for a typo that is not there.
    """
    from app import gsc  # local import: verification must not depend on HTTP

    if not connected:
        return VerificationResult(
            False,
            "gsc",
            "no Google account is connected for this site; connect one or use "
            + ", ".join(SELF_SERVE_METHODS),
            _now(),
        )
    found = list(properties or [])
    owner = gsc.owning_property(found, origin)
    if owner is not None:
        return VerificationResult(
            True,
            "gsc",
            f"Search Console property {owner.site_url} ({owner.permission_level})",
            _now(),
        )
    weak = gsc.unverified_match(found, origin)
    if weak is not None:
        return VerificationResult(
            False,
            "gsc",
            f"the connected account has {weak.site_url} as "
            f"{weak.permission_level}, which does not prove ownership; verify "
            "the property in Search Console first",
            _now(),
        )
    return VerificationResult(
        False,
        "gsc",
        f"no Search Console property of the connected account covers {origin} "
        f"({len(found)} propert{'y' if len(found) == 1 else 'ies'} visible)",
        _now(),
    )


def verify(
    origin: str,
    token: str,
    method: str,
    **io: Any,
) -> VerificationResult:
    """Run one verification method. Never raises for a failed check.

    A failure is data - it goes in the UI next to the instructions - so only a
    programming error (an unknown method) raises.
    """
    if method == "dns_txt":
        return check_dns_txt(origin, token, lookup=io.get("lookup"))
    if method == "file":
        return check_file(origin, token, fetcher=io.get("fetcher"))
    if method == "meta":
        return check_meta(origin, token, fetcher=io.get("fetcher"), html=io.get("html"))
    if method == "gsc":
        return check_gsc(
            origin,
            properties=io.get("properties"),
            connected=io.get("connected", io.get("properties") is not None),
        )
    raise ValueError(f"unknown verification method: {method!r}")


# ---------------------------------------------------------------------------
# The capability.
# ---------------------------------------------------------------------------


class VerifiableSite(Protocol):
    """What `authorise` needs. A `models.Site` satisfies it.

    Typed as a Protocol rather than the model so this module does not depend on
    SQLAlchemy, and so a test can authorise an in-memory site without a
    database - which matters, because a test backdoor into `authorise` would
    defeat the point of the capability.
    """

    origin: str
    verified_at: Optional[datetime]
    verify_method: Optional[str]


@dataclass(frozen=True)
class CrawlAuthorisation:
    """Proof that a crawl of `origin` is allowed. Only `authorise()` makes one.

    `app.crawl` requires one of these to fetch anything. Holding one means the
    verification check has already happened; there is no way to reach the
    network path without passing it.
    """

    origin: str
    method: str
    verified_at: datetime

    def covers(self, url: str) -> bool:
        """Whether this authorisation extends to a URL.

        Scheme is ignored (an http->https redirect is not a change of owner)
        and apex/www are treated as one site, matching how the vendored crawler
        decides what is on-site. Anything else is a different domain, and an
        authorisation for one site must not become a licence to crawl another.
        """
        try:
            target = host_of(url)
            mine = host_of(self.origin)
        except ValueError:
            return False
        return bool(is_same_site_host(target, mine))


def verification_age(site: VerifiableSite, *, now: Optional[datetime] = None):
    if site.verified_at is None:
        return None
    moment = now or _now()
    verified_at = site.verified_at
    if verified_at.tzinfo is None:
        verified_at = verified_at.replace(tzinfo=timezone.utc)
    return moment - verified_at


def is_due_for_reverification(site: VerifiableSite, *, now: Optional[datetime] = None) -> bool:
    """True once verification is old enough to re-check, before it expires."""
    age = verification_age(site, now=now)
    return age is None or age >= REVERIFY_AFTER


def authorise(site: VerifiableSite, *, now: Optional[datetime] = None) -> CrawlAuthorisation:
    """Mint a crawl authorisation, or refuse with a reason the owner can act on."""
    if site.verified_at is None:
        raise SiteNotVerified(
            f"{site.origin} has never been verified; publish the verification "
            "record and re-check before any crawl"
        )
    age = verification_age(site, now=now)
    if age is not None and age > VERIFICATION_TTL:
        days = age.days
        raise SiteNotVerified(
            f"{site.origin} last verified {days} days ago, past the "
            f"{VERIFICATION_TTL.days}-day limit; re-verify before crawling"
        )
    verified_at = site.verified_at
    if verified_at.tzinfo is None:
        verified_at = verified_at.replace(tzinfo=timezone.utc)
    return CrawlAuthorisation(
        origin=site.origin,
        method=site.verify_method or "unknown",
        verified_at=verified_at,
    )
