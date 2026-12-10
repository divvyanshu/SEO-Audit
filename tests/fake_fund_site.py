"""A second fake site, deliberately unlike the first one.

`fake_site` is a stock-quote site: bare markup, a sitemap, one big block of
`/stocks/{slug}` pages. If the pipeline only ever sees that shape then "it
works for a second tenant" is a claim about one site's HTML.

So this one differs in every way that could plausibly be load-bearing:

* **URL shapes.** `/mutual-funds/{slug}` and `/insights/{slug}`, not `/stocks/`.
* **Markup idioms.** Chrome in `<nav>`, `<header>` and `<footer>`, content in
  `<main>`, articles in `<article>`, quote data in a `<table>` rather than
  paragraphs. The page model's chrome-skipping and lead-paragraph extraction
  have to earn their keep rather than coincide with site one's layout.
* **No sitemap.** `robots.txt` advertises none, so the inventory is built by
  following links and comes back incomplete - which is what makes tenant two's
  pattern counts a lower bound while tenant one's are not.
* **Different findings.** Its editorial pages trip the trust-signal and
  compliance-adjacent checks that site one's ticker pages never reach.

Nothing here is registered anywhere, imported by `app/`, or named in a
configuration file. It is a website; the product's knowledge of it is zero.
"""

from __future__ import annotations

from typing import Optional

ORIGIN = "https://fundlens.example.in"

# More schemes than the default discovery budget can reach. That is the point:
# with no sitemap, link discovery is truncated, the inventory comes back
# incomplete, and every pattern count this site produces is a lower bound -
# the opposite of `fake_site`, which advertises a sitemap and can be
# enumerated exactly. A product that only ever saw the enumerable case would
# never have to be honest about the difference.
_HOUSES = ("bluechip", "midcap", "smallcap", "balanced", "corporate-bond",
           "liquid", "nifty-index", "sensex-index", "banking", "technology",
           "healthcare", "consumption", "gilt", "arbitrage", "dividend-yield",
           "focused-equity", "flexi-cap", "elss-tax-saver", "short-duration",
           "credit-risk")
SCHEMES = [f"{house}-fund" for house in _HOUSES] + [
    f"{house}-fund-direct" for house in _HOUSES
]

# Each insight page is (slug, title, byline?, date?, extra body). The variations
# are what make the vertical checks fire differently page by page, which is the
# behaviour a per-pattern report is supposed to surface.
INSIGHTS = [
    ("quarterly-market-note", "What the quarter told us", True, True, ""),
    ("sip-or-lumpsum", "SIP or lumpsum, and why the answer moves", True, True, ""),
    ("rate-cycle-explainer", "Reading the rate cycle", False, True, ""),
    ("unsigned-outlook", "The year ahead for Indian equities", False, False, ""),
    (
        "should-you-invest-now",
        "Should you invest now, or wait",
        True,
        True,
        "Our recommendation for most readers is to stagger entries. "
        "Should you invest a lumpsum today, the answer depends on your horizon. ",
    ),
    (
        "assured-growth-claim",
        "The plan some distributors are pitching",
        True,
        True,
        "A pitch doing the rounds offers an assured return of fourteen per cent "
        "and calls it a sure shot. ",
    ),
]

# Campaign landing pages: no nav, no footer, no site chrome at all. A
# distributor's ad landing page really does look like this, and it is the one
# page shape where the generous disclaimer check has nothing to find - the
# others are let off by the "Disclaimer" link in the navigation, which is the
# behaviour that check intends.
CAMPAIGNS = ["start-an-sip", "switch-your-elss"]

STATIC_PAGES = ("/", "/about", "/disclaimer")

# Boilerplate that satisfies the disclaimer and registration checks, used on
# most pages but deliberately not all - a site where every page is clean would
# not exercise anything.
_FOOTER_CLEAN = (
    "<footer><p>This page is for informational purposes only and is not "
    "investment advice. Mutual fund investments are subject to market risk; "
    "read all scheme related documents carefully. SEBI registration INA000123456."
    "</p></footer>"
)
_FOOTER_BARE = "<footer><p>FundLens. All rights reserved.</p></footer>"

_NAV = (
    "<nav><a href='/'>Home</a><a href='/about'>About</a>"
    "<a href='/disclaimer'>Disclaimer</a></nav>"
)


def _filler(topic: str, words: int = 280) -> str:
    """Enough prose to clear the editorial word floor, deterministically."""
    sentence = (
        f"The {topic} story this month is less about direction and more about "
        f"dispersion, with flows into {topic} schemes steady while valuations "
        f"stayed uneven across market capitalisations. "
    )
    body = ""
    count = 0
    per = len(sentence.split())
    while count < words:
        body += sentence
        count += per
    return body


def _scheme_html(slug: str) -> str:
    """A fund page: a price with no "as on", and nothing machine-readable.

    Missing a meta description too, and the opening paragraph is long enough to
    quote back - so this template produces a description proposal where site
    one's ticker pages produce none.
    """
    pretty = slug.replace("-", " ").title()
    return f"""<!doctype html><html lang="en"><head>
    <title>{pretty} NAV and portfolio</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    </head><body>{_NAV}
    <header><p>Scheme data updated through the day.</p></header>
    <main><h1>{pretty}</h1>
    <p>Net asset value, portfolio allocation and rolling returns for the
    {pretty}, an open-ended scheme for Indian investors.</p>
    <table><tbody>
    <tr><th>NAV</th><td>&#8377;142.80</td></tr>
    <tr><th>AUM</th><td>&#8377;4,210 crore</td></tr>
    <tr><th>Expense ratio</th><td>0.84%</td></tr>
    </tbody></table>
    <a href="/insights/quarterly-market-note">Latest note</a>
    </main>{_FOOTER_CLEAN}</body></html>"""


def _insight_html(slug: str, title: str, byline: bool, dated: bool, extra: str) -> str:
    meta_date = (
        '<meta name="article:published_time" content="2026-11-18T09:30:00+05:30">'
        if dated
        else ""
    )
    author = "<p class='byline'>By Meera Iyer</p>" if byline else ""
    footer = _FOOTER_BARE if "should-you-invest" in slug else _FOOTER_CLEAN
    topic = slug.split("-")[0]
    return f"""<!doctype html><html lang="en"><head>
    <title>{title}</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="{title} - a note for long-term investors.">
    {meta_date}
    </head><body>{_NAV}
    <main><article><h1>{title}</h1>{author}
    <p>{extra}{_filler(topic)}</p>
    <a href="/">Home</a>
    </article></main>{footer}</body></html>"""


def _campaign_html(slug: str) -> str:
    pretty = slug.replace("-", " ").capitalize()
    return f"""<!doctype html><html lang="en"><head>
    <title>{pretty} today</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    </head><body><main><h1>{pretty}</h1>
    <p>We recommend a systematic investment plan for first-time investors who
    want to begin with a small monthly amount in an equity scheme.</p>
    <p>Our top pick for the coming quarter is a diversified mutual fund with a
    ten-year record, and the paperwork takes about four minutes.</p>
    </main></body></html>"""


def _home_html() -> str:
    schemes = "".join(f'<a href="/mutual-funds/{s}">{s}</a>' for s in SCHEMES)
    insights = "".join(f'<a href="/insights/{s}">{t}</a>' for s, t, *_ in INSIGHTS)
    campaigns = "".join(f'<a href="/campaign/{s}">{s}</a>' for s in CAMPAIGNS)
    return f"""<!doctype html><html lang="en"><head>
    <title>FundLens - mutual fund research, scheme analytics and portfolio notes for Indian investors</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="Mutual fund research for Indian investors.">
    </head><body>{_NAV}
    <main><h1>FundLens</h1>
    <p>Scheme analytics and portfolio notes for Indian mutual fund investors.</p>
    {schemes}{insights}{campaigns}</main>{_FOOTER_CLEAN}</body></html>"""


def _plain_html(name: str) -> str:
    return f"""<!doctype html><html lang="en"><head>
    <title>{name} - FundLens</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="{name} page.">
    </head><body>{_NAV}<main><h1>{name}</h1>
    <p>About the {name} page and how to reach us.</p>
    </main>{_FOOTER_CLEAN}</body></html>"""


def all_urls() -> list[str]:
    urls = [f"{ORIGIN}{p}" for p in STATIC_PAGES]
    urls += [f"{ORIGIN}/mutual-funds/{s}" for s in SCHEMES]
    urls += [f"{ORIGIN}/insights/{s}" for s, *_ in INSIGHTS]
    urls += [f"{ORIGIN}/campaign/{s}" for s in CAMPAIGNS]
    return urls


def html_for(path: str) -> Optional[str]:
    if path in ("", "/"):
        return _home_html()
    if path == "/about":
        return _plain_html("About")
    if path == "/disclaimer":
        return _plain_html("Disclaimer")
    parts = [p for p in path.split("/") if p]
    if len(parts) == 2 and parts[0] == "mutual-funds":
        return _scheme_html(parts[1])
    if len(parts) == 2 and parts[0] == "campaign":
        return _campaign_html(parts[1])
    if len(parts) == 2 and parts[0] == "insights":
        for slug, title, byline, dated, extra in INSIGHTS:
            if slug == parts[1]:
                return _insight_html(slug, title, byline, dated, extra)
        # An unknown insight slug still gets a page: a growing site adds notes.
        return _insight_html(parts[1], parts[1].replace("-", " "), True, True, "")
    return None


def make_fetcher(*, robots_body: Optional[str] = None):
    """A fetcher for `crawl_site`, with no sitemap on offer."""
    requested: list[str] = []

    def fetcher(url: str) -> dict:
        requested.append(url)
        from urllib.parse import urlsplit

        path = urlsplit(url).path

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
            # No Sitemap line: discovery has to follow links, and the resulting
            # inventory is explicitly incomplete.
            return resp("User-agent: *\nAllow: /\n", "text/plain")
        if path == "/sitemap.xml":
            return resp("not found", "text/plain", status=404)

        html = html_for(path)
        if html is None:
            return resp("not found", "text/html", status=404)
        return resp(html, "text/html; charset=utf-8")

    fetcher.requested = requested  # type: ignore[attr-defined]
    return fetcher


def auditor_for(origin: str = ORIGIN):
    from urllib.parse import urlsplit

    from app.audit import audit_html

    def run(url: str):
        html = html_for(urlsplit(url).path)
        assert html is not None, f"the fund site has no page at {url}"
        return audit_html(html, url)

    return run
