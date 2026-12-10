"""One parse of a page, shared by every vertical check.

The seam hands each check the raw HTML, which is the right contract - a check
should not depend on another check having run first - but nine checks parsing
the same document nine times is nine times the cost on a crawl that fetches
hundreds of pages. So the parse is memoised on (html, url) with a tiny cache:
the checks for one page run back to back, so a cache of two is enough to turn
nine parses into one, and nothing is held once the crawl moves on.

What the page model exposes is deliberately narrow:

* **Visible text, lowercased.** `<script>`, `<style>`, `<template>` and
  `<svg>` are dropped; the footer is NOT, because on an Indian finance site the
  disclaimer almost always lives there. A check for a missing disclaimer that
  ignored footers would fire on every well-built page.
* **JSON-LD, parsed and flattened.** `@graph` and top-level arrays are
  unwrapped so a check can ask "is there an author anywhere in the structured
  data" without walking three shapes.
* **Dates, as datetimes.** From JSON-LD, the usual meta tags and `<time
  datetime>`, because a date a machine cannot read is a date neither Google nor
  an answer engine can use.
* **Page kind.** Every vertical check is gated on it. A contact page does not
  need a byline, a quote page does not need a publication date, and a check
  that fires on every page is noise that teaches people to ignore the report.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

_DROP_TAGS = ("script", "style", "noscript", "template", "svg", "iframe")

# Paths and headings that mean "this page is about one instrument". Kept as
# data because this is the one piece of the module that is about a particular
# shape of site rather than about HTML.
_QUOTE_PATH_HINTS = (
    "/stocks/",
    "/stock/",
    "/share-price",
    "/shareprice",
    "/company/",
    "/companies/",
    "/scrip/",
    "/quote/",
    "/quotes/",
    "/mutual-funds/",
    "/mutual-fund/",
    "/nav/",
)
_QUOTE_TITLE_HINTS = (
    "share price",
    "stock price",
    "share prices",
    "live price",
    "nav today",
    "quote",
)
_QUOTE_BODY_HINTS = (
    "52 week high",
    "52-week high",
    "market cap",
    "day's range",
    "open interest",
)

# An editorial page is one whose point is the words. The threshold is low on
# purpose: this gates checks that ask for a byline and a date, and a 250-word
# market note still wants both.
EDITORIAL_WORD_FLOOR = 250

_DATE_META_NAMES = (
    "date",
    "pubdate",
    "publish-date",
    "publication_date",
    "publishdate",
    "article:published_time",
    "article:modified_time",
    "dc.date",
    "dc.date.issued",
    "last-modified",
    "lastmod",
)

_WHITESPACE = re.compile(r"\s+")

# Where a lead paragraph is NOT looked for. A cookie notice in a <header> is
# the first paragraph on plenty of pages and is nobody's summary of anything.
_CHROME_TAGS = ("nav", "header", "footer", "aside")
# Short enough to admit a one-line standfirst, long enough to skip "Share:".
LEAD_MIN_CHARS = 40


@lru_cache(maxsize=512)
def _term(needle: str) -> re.Pattern[str]:
    """One vocabulary term, as a whole-word pattern that tolerates a plural.

    Whole-word so "ist" does not match "exist", and plural-tolerant so a
    vocabulary lists `guaranteed return` once instead of listing the singular
    and the plural as two terms. That matters more than it looks: the matched
    term becomes the finding's evidence, which feeds the fingerprint, so two
    spellings of one phrase would be two identities for one problem - and a
    copy edit from "returns" to "return" would read as a fix plus a new
    finding in the weekly digest.
    """
    return re.compile(r"\b" + re.escape(needle) + r"s?\b")


def matches(text: str, needle: str) -> bool:
    return _term(needle).search(text) is not None


def _soup(html: str):
    from bs4 import BeautifulSoup

    try:
        return BeautifulSoup(html, "lxml")
    except Exception:  # pragma: no cover - lxml is a hard dependency
        return BeautifulSoup(html, "html.parser")


def _parse_moment(value: Any) -> Optional[datetime]:
    """Read one date string, or give up quietly.

    Quietly because a page with a malformed date is a page with no readable
    date, which is already what the date check reports. Guessing at
    "15-03-2026" would mean guessing at the day/month order too.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        # Date-only prefix of a longer string, e.g. "2026-03-15 09:30 IST".
        try:
            parsed = datetime.fromisoformat(text[:10])
        except ValueError:
            return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _flatten_jsonld(payload: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if isinstance(payload, list):
        for item in payload:
            out.extend(_flatten_jsonld(item))
    elif isinstance(payload, dict):
        out.append(payload)
        graph = payload.get("@graph")
        if graph is not None:
            out.extend(_flatten_jsonld(graph))
    return out


@dataclass(frozen=True)
class PageView:
    """What a vertical check gets to look at."""

    url: str
    path: str
    title: str
    text: str  # visible text, lowercased, whitespace collapsed
    word_count: int
    # The first substantial paragraph, in the case the page wrote it. Every
    # other text field here is lowercased, because every check only matches
    # against it; this one exists to be quoted back INTO a page by a fix
    # proposal, and re-capitalising lowercased prose is guessing.
    lead: str = ""
    jsonld: tuple[dict[str, Any], ...] = ()
    has_article_element: bool = False
    author_signals: tuple[str, ...] = ()
    dates: tuple[datetime, ...] = ()
    date_sources: tuple[str, ...] = ()
    has_time_element: bool = False

    # -- page kinds ---------------------------------------------------------

    @property
    def is_quote_page(self) -> bool:
        """A page about one instrument: a stock, a fund, an index."""
        path = self.path.lower()
        # Paths are matched as substrings because a path is not prose: a
        # segment either appears or it does not.
        if any(hint in path for hint in _QUOTE_PATH_HINTS):
            return True
        # Title and body hints go through `matches`, which is whole-word and
        # plural-tolerant, for the reason the rest of this module does. A
        # substring test reads "market capitalisation" as "market cap" and
        # classifies an analysis piece as a quote page - which then exempts it
        # from the byline and date checks and asks it for instrument
        # structured data it has no instrument for. An unsigned, undated page
        # about where to put money is the exact case the trust-signal checks
        # exist for, so misclassifying one is worse than missing a quote page.
        title = self.title.lower()
        if any(matches(title, hint) for hint in _QUOTE_TITLE_HINTS):
            return True
        return any(matches(self.text, hint) for hint in _QUOTE_BODY_HINTS)

    @property
    def is_editorial(self) -> bool:
        """A page whose point is the words: a note, an analysis, a news item."""
        if self.is_quote_page:
            return False
        return self.has_article_element or self.word_count >= EDITORIAL_WORD_FLOOR

    def contains_any(self, needles: Iterable[str]) -> list[str]:
        """Every needle present, in the order given, so results are stable."""
        return [needle for needle in needles if matches(self.text, needle)]

    def first_present(self, needles: Iterable[str]) -> Optional[str]:
        for needle in needles:
            if matches(self.text, needle):
                return needle
        return None

    def occurrences(self, needle: str) -> int:
        return len(_term(needle).findall(self.text))

    def newest_date(self) -> Optional[datetime]:
        return max(self.dates) if self.dates else None


def _author_signals(soup) -> tuple[str, ...]:
    """Every way this page says who wrote it, named rather than counted.

    Named because the finding is more useful when it can say what was looked
    for, and because a test that asserts on a list is a test that breaks when
    the detection quietly changes.
    """
    found: list[str] = []
    if soup.find("meta", attrs={"name": re.compile(r"^author$", re.I)}):
        found.append("meta[name=author]")
    if soup.find("link", attrs={"rel": re.compile("author", re.I)}):
        found.append("link[rel=author]")
    if soup.find(attrs={"itemprop": re.compile(r"^author$", re.I)}):
        found.append("itemprop=author")
    if soup.find(attrs={"rel": re.compile(r"^author$", re.I)}):
        found.append("rel=author")
    if soup.find(attrs={"class": re.compile(r"(author|byline)", re.I)}):
        found.append("class~=author")
    if soup.find(attrs={"id": re.compile(r"(author|byline)", re.I)}):
        found.append("id~=author")
    return tuple(found)


def _lead_paragraph(soup) -> str:
    """The page's own first substantial paragraph, in its original case.

    Taken from `<article>` or `<main>` when either exists, because that is
    where the page itself says its content begins. Chrome is skipped: the
    first `<p>` in a document is as often a cookie notice as a summary.
    """
    root = soup.find("article") or soup.find("main") or soup.body or soup
    for node in root.find_all("p"):
        if node.find_parent(_CHROME_TAGS) is not None:
            continue
        text = _WHITESPACE.sub(" ", node.get_text(" ", strip=True))
        if len(text) >= LEAD_MIN_CHARS:
            return text
    return ""


def _jsonld_blocks(soup) -> tuple[dict[str, Any], ...]:
    blocks: list[dict[str, Any]] = []
    for node in soup.find_all("script", attrs={"type": re.compile("ld\\+json", re.I)}):
        raw = node.string or node.get_text() or ""
        try:
            payload = json.loads(raw)
        except (ValueError, TypeError):
            continue  # invalid JSON-LD is the vendored engine's finding, not ours
        blocks.extend(_flatten_jsonld(payload))
    return tuple(blocks)


def _dates(soup, blocks: tuple[dict[str, Any], ...]) -> tuple[tuple[datetime, ...], tuple[str, ...]]:
    found: list[datetime] = []
    sources: list[str] = []

    def take(value: Any, source: str) -> None:
        moment = _parse_moment(value)
        if moment is not None:
            found.append(moment)
            sources.append(source)

    for block in blocks:
        for key in ("datePublished", "dateModified", "uploadDate"):
            take(block.get(key), f"jsonld.{key}")

    for name in _DATE_META_NAMES:
        for attr in ("name", "property"):
            node = soup.find("meta", attrs={attr: re.compile(f"^{re.escape(name)}$", re.I)})
            if node is not None:
                take(node.get("content"), f"meta[{attr}={name}]")

    for node in soup.find_all("time"):
        take(node.get("datetime"), "time[datetime]")

    return tuple(found), tuple(sources)


@lru_cache(maxsize=2)
def _build(html: str, url: str) -> PageView:
    soup = _soup(html)
    for tag in _DROP_TAGS:
        for node in soup.find_all(tag):
            node.decompose()

    text = _WHITESPACE.sub(" ", soup.get_text(" ", strip=True)).lower()
    title_node = soup.find("title")
    title = (title_node.get_text(" ", strip=True) if title_node else "") or ""
    blocks = _jsonld_blocks(_soup(html))  # re-parse: the first soup lost the scripts
    dates, date_sources = _dates(soup, blocks)

    return PageView(
        url=url,
        path=urlsplit(url).path or "/",
        title=title,
        text=text,
        word_count=len([word for word in text.split(" ") if word]),
        lead=_lead_paragraph(soup),
        jsonld=blocks,
        has_article_element=soup.find("article") is not None,
        author_signals=_author_signals(soup) or _jsonld_author_signals(blocks),
        dates=dates,
        date_sources=date_sources,
        has_time_element=soup.find("time") is not None,
    )


def _jsonld_author_signals(blocks: tuple[dict[str, Any], ...]) -> tuple[str, ...]:
    for block in blocks:
        author = block.get("author")
        if author:
            return ("jsonld.author",)
    return ()


def page_view(html: str, url: str, facts: Optional[dict[str, Any]] = None) -> PageView:
    """The memoised page model. `facts` refines the word count when present.

    The vendored engine counts words properly - main content, not navigation -
    so its number is preferred over the one counted here, which exists only so
    the model stands up when a check is called directly in a test.
    """
    view = _build(html, url)
    engine_words = (facts or {}).get("word_count")
    if isinstance(engine_words, int) and engine_words > 0:
        return PageView(**{**view.__dict__, "word_count": engine_words})
    return view


def page_kind(view: PageView) -> str:
    """One word for what this page is: quote, editorial or other.

    A single word rather than two booleans because it crosses a module
    boundary into `facts`, and two flags that can disagree ("quote and
    editorial") would be a shape nobody downstream should have to reason about.
    """
    if view.is_quote_page:
        return "quote"
    return "editorial" if view.is_editorial else "other"


__all__ = [
    "EDITORIAL_WORD_FLOOR",
    "LEAD_MIN_CHARS",
    "PageView",
    "matches",
    "page_kind",
    "page_view",
]
