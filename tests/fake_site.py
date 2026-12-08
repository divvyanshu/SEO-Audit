"""A fake stock site, served through the vendored crawler's fetcher hook.

Shaped like the thing this product is for: a handful of hand-written pages and
a large block of structurally identical ticker pages, which is exactly the case
where auditing every page is waste.
"""

from __future__ import annotations

from typing import Optional

ORIGIN = "https://altstock.example.in"

TICKERS = [
    "reliance", "tcs", "infosys", "hdfcbank", "icicibank", "sbin",
    "itc", "lt", "axisbank", "bhartiartl", "wipro", "maruti",
    "sunpharma", "titan", "nestleind", "ultracemco", "powergrid", "ntpc",
]

STATIC_PAGES = ("/", "/about", "/contact", "/pricing")


def _ticker_html(symbol: str) -> str:
    """Deliberately missing a meta description, so every ticker page has the
    same finding. That is the point: one template, one defect, N pages."""
    return f"""<!doctype html><html lang="en"><head>
    <title>{symbol.upper()} share price</title>
    </head><body><h1>{symbol.upper()}</h1>
    <p>Live price and fundamentals for {symbol.upper()}.</p>
    <a href="/stocks/{symbol}/financials">Financials</a>
    <a href="/">Home</a>
    </body></html>"""


def _financials_html(symbol: str) -> str:
    return f"""<!doctype html><html lang="en"><head>
    <title>{symbol.upper()} financials</title>
    <meta name="description" content="Quarterly and annual financials.">
    </head><body><h1>{symbol.upper()} financials</h1>
    <p>Revenue, profit and margins.</p><a href="/stocks/{symbol}">Back</a>
    </body></html>"""


def _home_html() -> str:
    links = "".join(f'<a href="/stocks/{t}">{t}</a>' for t in TICKERS)
    return f"""<!doctype html><html lang="en"><head>
    <title>AltStock</title>
    <meta name="description" content="Indian stock market data.">
    </head><body><h1>AltStock</h1>{links}
    <a href="/about">About</a><a href="/contact">Contact</a>
    <a href="/pricing">Pricing</a></body></html>"""


def _plain_html(name: str) -> str:
    return f"""<!doctype html><html lang="en"><head>
    <title>{name}</title>
    <meta name="description" content="{name} page.">
    </head><body><h1>{name}</h1><p>Some text about {name}.</p>
    <a href="/">Home</a></body></html>"""


def all_urls() -> list[str]:
    urls = [f"{ORIGIN}{p}" for p in STATIC_PAGES]
    urls += [f"{ORIGIN}/stocks/{t}" for t in TICKERS]
    urls += [f"{ORIGIN}/stocks/{t}/financials" for t in TICKERS]
    return urls


def _sitemap_xml() -> str:
    entries = "".join(f"<url><loc>{u}</loc></url>" for u in all_urls())
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"{entries}</urlset>"
    )


def html_for(path: str) -> Optional[str]:
    if path in ("", "/"):
        return _home_html()
    if path in ("/about", "/contact", "/pricing"):
        return _plain_html(path.strip("/").capitalize())
    parts = [p for p in path.split("/") if p]
    # Any symbol, not only the ones in TICKERS: a real site adds listings, and
    # tests about a growing site need pages for the new ones to exist.
    if len(parts) == 2 and parts[0] == "stocks":
        return _ticker_html(parts[1])
    if len(parts) == 3 and parts[0] == "stocks" and parts[2] == "financials":
        return _financials_html(parts[1])
    return None


def make_fetcher(*, with_sitemap: bool = True, robots_body: Optional[str] = None):
    """Build a fetcher for `crawl_site`, and a log of what it requested.

    The log is what makes cost claims testable: the point of clustering is
    fetching far fewer pages than the site has, and that is only believable if
    a test can count the requests.
    """
    requested: list[str] = []

    def fetcher(url: str) -> dict:
        requested.append(url)
        from urllib.parse import urlsplit

        parts = urlsplit(url)
        path = parts.path

        def resp(body: str, ctype: str, status: int = 200) -> dict:
            return {
                "status": status,
                "headers": {"Content-Type": ctype},
                "body": body.encode("utf-8"),
                "url": url,
            }

        if path == "/robots.txt":
            if robots_body is not None:
                return resp(robots_body, "text/plain")
            body = "User-agent: *\nAllow: /\n"
            if with_sitemap:
                body += f"Sitemap: {ORIGIN}/sitemap.xml\n"
            return resp(body, "text/plain")

        if path == "/sitemap.xml":
            if not with_sitemap:
                return resp("not found", "text/plain", status=404)
            return resp(_sitemap_xml(), "application/xml")

        html = html_for(path)
        if html is None:
            return resp("not found", "text/html", status=404)
        return resp(html, "text/html; charset=utf-8")

    fetcher.requested = requested  # type: ignore[attr-defined]
    return fetcher


# ---------------------------------------------------------------------------
# Building a plan without crawling, for tests about what happens AFTER a crawl.
# ---------------------------------------------------------------------------


def urls_under(origin: str) -> list[str]:
    """The same site shape served from another origin."""
    return [u.replace(ORIGIN, origin.rstrip("/")) for u in all_urls()]


def auth_for(origin: str, *, verified_days_ago: int = 0):
    """A crawl authorisation for the fake site.

    Minted through the real `verification.authorise`, not constructed directly.
    A test helper that fabricated the capability would make the tests pass
    while leaving the gate untested - so this builds a verified site and goes
    through the same door production uses.
    """
    import datetime as dt
    from dataclasses import dataclass
    from typing import Optional

    from app.verification import authorise

    @dataclass
    class _Site:
        origin: str
        verified_at: Optional[dt.datetime]
        verify_method: Optional[str]

    verified_at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(
        days=verified_days_ago
    )
    return authorise(_Site(origin=origin, verified_at=verified_at, verify_method="dns_txt"))


def inventory_for(origin: str, *, complete: bool = True):
    """A ready-made inventory, so a test can plan without any fetching."""
    from app.crawl import Inventory

    urls = urls_under(origin)
    return Inventory(
        origin=origin,
        urls=tuple(sorted(urls)),
        complete=complete,
        pages_fetched=0,
        sitemap_urls_count=len(urls) if complete else 0,
        meta={"source": "tests.fake_site"},
    )


def auditor_for(origin: str):
    """An auditor that serves this fake site's HTML for any origin."""
    from urllib.parse import urlsplit

    from app.audit import audit_html

    def run(url: str):
        html = html_for(urlsplit(url).path)
        assert html is not None, f"fake site has no page at {url}"
        return audit_html(html, url)

    return run


def audit_for(origin: str, *, budget: int = 8, complete: bool = True):
    """A finished SiteAudit for `origin`, with no network and no crawl."""
    from app.crawl import audit_site, plan_site

    plan = plan_site(
        auth_for(origin),
        budget=budget,
        inventory=inventory_for(origin, complete=complete),
    )
    return audit_site(plan, auditor=auditor_for(origin))
