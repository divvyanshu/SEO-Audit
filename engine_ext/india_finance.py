"""The vertical checks: Indian financial-content sites (build spec SS8).

This is the part a general SEO tool does not have. Everything here is about
one question - would a careful Indian retail investor, or a search engine
deciding whether to trust a YMYL finance page, find what it needs on this
page - and it splits into three groups.

**Compliance-adjacent flags.** Disclosure, promissory language, SEBI
registration. Every one of these is A FLAG FOR HUMAN REVIEW AND NOTHING MORE.
No message here says a page is compliant, non-compliant, or violates
anything, because this tool cannot know: compliance depends on who published
the page, what they are registered as, and what else they said. The product
would be actively dangerous if a customer read "SEBI-compliant" off a
dashboard and stopped asking their lawyer. So each message names the pattern
it matched and says who has to decide.

The corollary is that these checks are allowed to be over-sensitive. A page
warning readers *against* schemes that promise guaranteed returns matches the
promissory-language check, and the message says so. A false positive that a
human dismisses in five seconds is the correct trade when the alternative is
missing the real one.

**Trust signals.** Author attribution and dates. Finance is the canonical
YMYL category, and an unsigned, undated page about where to put money is a
page both readers and search engines discount. These are heuristics, flagged
as heuristics, because Google publishes no rule that says "finance articles
must have a byline".

**Data honesty.** A price with no "as on" timestamp, a company page with
nothing machine-readable. Our own house rule - observed is not inferred -
applied outward: a page that shows a number should say when the number is
from.

Every check is gated on page kind. A contact page needs no byline, a quote
page needs no publication date, and a check that fires on every page of a site
is noise that teaches people to close the report.

Evidence is the matched *term*, never the surrounding sentence. Evidence feeds
the fingerprint, so a sentence would mean the finding changes identity every
time a copywriter touches the paragraph - and drift detection would report a
fix and a regression that never happened.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from engine_ext.pagemodel import PageView, page_view

# ---------------------------------------------------------------------------
# Vocabularies. Data, not logic, so they can be reviewed by someone who knows
# the domain without reading Python.
# ---------------------------------------------------------------------------

# Language that promises an outcome. SEBI's advertising norms for registered
# intermediaries treat assured-return claims as a problem; whether THIS page
# has one is a question for a human, which is why the finding says so.
PROMISSORY_TERMS = (
    "guaranteed return",
    "guaranteed profit",
    "assured return",
    "risk-free return",
    "risk free return",
    "riskless return",
    "double your money",
    "triple your money",
    "sure shot",
    "sure-shot",
    "no risk of loss",
    "100% safe investment",
    "cannot lose money",
)

# Recommendation-shaped content: the page is telling someone what to do with
# money, rather than describing an instrument.
ADVICE_TERMS = (
    "target price",
    "price target",
    "stock tip",
    "buy call",
    "sell call",
    "should you buy",
    "should you invest",
    "we recommend",
    "our recommendation",
    "our top pick",
    "top pick for",
    "intraday tip",
    "multibagger",
    "best stocks to buy",
    "accumulate on dips",
)

# Any of these means a reader is told, somewhere on the page, that this is not
# personalised advice. Deliberately generous: the check exists to catch pages
# with nothing at all, not to grade the wording.
DISCLAIMER_TERMS = (
    "disclaimer",
    "not investment advice",
    "not financial advice",
    "no investment advice",
    "for informational purposes",
    "for information purposes",
    "for educational purposes",
    "consult your financial advisor",
    "consult your financial adviser",
    "consult a financial advisor",
    "consult a registered investment adviser",
    "do your own research",
    "subject to market risk",
)

# SEBI registration numbers: research analyst (INH), investment adviser (INA),
# stock broker (INZ), plus the plain-language form.
REGISTRATION_PATTERN = re.compile(r"\bin[haz]\s?\d{6,12}\b", re.I)
REGISTRATION_TERMS = (
    "sebi registered",
    "sebi registration",
    "sebi reg. no",
    "sebi reg no",
    "research analyst registration",
    "investment adviser registration",
    "investment advisor registration",
)

MUTUAL_FUND_TERMS = (
    "mutual fund",
    "systematic investment plan",
    "equity scheme",
    "debt scheme",
    "index fund",
)
MUTUAL_FUND_RISK_TERMS = (
    "subject to market risk",
    "scheme related document",
    "scheme information document",
    "read all scheme",
)

# A figure that looks like money or a market statistic.
PRICE_PATTERN = re.compile(
    r"(?:\u20b9|\brs\.?\s?|\binr\s?)\s?\d|\b52[\s-]week\b|\bmarket cap\b", re.I
)
AS_OF_TERMS = (
    "as on",
    "as of",
    "as at",
    "last updated",
    "last refreshed",
    "updated on",
    "updated at",
    "data as",
    "ist",
    "closing price on",
)

# How old a dated page has to be before saying so is useful. Eighteen months
# is chosen so that a yearly-updated explainer is not nagged every quarter,
# while a page carrying numbers from two financial years ago is.
STALE_AFTER = timedelta(days=548)

HEURISTIC_NOTE = "This is a heuristic, not a search engine rule."
REVIEW_NOTE = (
    "This is a flag for human review, not a legal determination: whether any "
    "disclosure obligation applies here depends on who published the page and "
    "what they are registered as."
)


def _now() -> datetime:
    """Indirected so the staleness check can be tested without waiting."""
    return datetime.now(timezone.utc)


def _finding(
    check_id: str,
    severity: str,
    message: str,
    *,
    evidence: Optional[str] = None,
    count: Optional[int] = None,
    is_heuristic: bool = False,
) -> dict[str, Any]:
    return {
        "id": check_id,
        "severity": severity,
        "message": message,
        "evidence": evidence,
        "count": count,
        "is_heuristic": is_heuristic,
    }


def _view(html: str, url: str, facts: Optional[dict[str, Any]]) -> PageView:
    return page_view(html, url, facts)


# ---------------------------------------------------------------------------
# Compliance-adjacent flags. Read the module docstring before changing any
# message in this section.
# ---------------------------------------------------------------------------


def check_promissory_language(*, html: str, url: str, facts: dict[str, Any], **_: Any):
    """Assured-return language anywhere on the page.

    Not gated on page kind: this is the one pattern worth surfacing wherever
    it appears, including in a marketing banner on a quote page.
    """
    view = _view(html, url, facts)
    out = []
    for term in view.contains_any(PROMISSORY_TERMS):
        out.append(
            _finding(
                "fin-promissory-return-language",
                "high",
                f'The page uses the phrase "{term}", which promises an investment '
                "outcome. Promissory-return language is the first thing a "
                "reviewer looks for on an Indian finance page, so it is worth "
                "a deliberate decision rather than an accident of copywriting. "
                "A page that uses the phrase to warn readers about such claims "
                f"will also match. {REVIEW_NOTE}",
                evidence=term,
                count=view.occurrences(term) or None,
                is_heuristic=True,
            )
        )
    return out


def check_advice_without_disclaimer(*, html: str, url: str, facts: dict[str, Any], **_: Any):
    """Recommendation-shaped content with no "this is not advice" anywhere."""
    view = _view(html, url, facts)
    cue = view.first_present(ADVICE_TERMS)
    if cue is None:
        return []
    if view.first_present(DISCLAIMER_TERMS) is not None:
        return []
    return [
        _finding(
            "fin-advice-without-disclaimer",
            "medium",
            f'This page reads as a recommendation (it says "{cue}") and carries '
            "no disclaimer, risk statement or \u201cnot personalised advice\u201d "
            "note anywhere in its text, footer included. Readers acting on it "
            f"have nothing telling them what it is and is not. {REVIEW_NOTE}",
            evidence=cue,
            is_heuristic=True,
        )
    ]


def check_registration_not_stated(*, html: str, url: str, facts: dict[str, Any], **_: Any):
    """Recommendation-shaped content with no registration identity on the page."""
    view = _view(html, url, facts)
    cue = view.first_present(ADVICE_TERMS)
    if cue is None:
        return []
    if REGISTRATION_PATTERN.search(view.text) or view.first_present(REGISTRATION_TERMS):
        return []
    return [
        _finding(
            "fin-advisory-registration-not-stated",
            "medium",
            f'This page gives recommendation-style content ("{cue}") and states '
            "no SEBI registration number or registered capacity. Readers "
            "cannot tell who is speaking or in what capacity, and the question "
            f"of whether one is required here is not one this tool can answer. {REVIEW_NOTE}",
            evidence=cue,
            is_heuristic=True,
        )
    ]


def check_mutual_fund_risk_statement(*, html: str, url: str, facts: dict[str, Any], **_: Any):
    """Mutual-fund content with no market-risk statement."""
    view = _view(html, url, facts)
    cue = view.first_present(MUTUAL_FUND_TERMS)
    if cue is None:
        return []
    if view.first_present(MUTUAL_FUND_RISK_TERMS) or "disclaimer" in view.text:
        return []
    return [
        _finding(
            "fin-mutual-fund-risk-statement-missing",
            "medium",
            f'This page discusses mutual funds ("{cue}") with no market-risk '
            "statement and no reference to scheme documents anywhere in its "
            "text. The standard Indian formulation - that investments are "
            "subject to market risks and scheme documents should be read - is "
            f"absent. {REVIEW_NOTE}",
            evidence=cue,
            is_heuristic=True,
        )
    ]


# ---------------------------------------------------------------------------
# Trust signals.
# ---------------------------------------------------------------------------


def check_author_attribution(*, html: str, url: str, facts: dict[str, Any], **_: Any):
    """An editorial finance page with nothing saying who wrote it."""
    view = _view(html, url, facts)
    if not view.is_editorial or view.author_signals:
        return []
    return [
        _finding(
            "fin-no-author-attribution",
            "medium",
            "This page is written content about money with no author "
            "attribution a machine can find: no byline markup, no "
            "meta[name=author], no author in the structured data. Financial "
            "advice is the clearest case of content where readers weigh who "
            f"is saying it. {HEURISTIC_NOTE}",
            is_heuristic=True,
        )
    ]


def check_content_date(*, html: str, url: str, facts: dict[str, Any], **_: Any):
    """An editorial finance page with no machine-readable date."""
    view = _view(html, url, facts)
    if not view.is_editorial or view.dates:
        return []
    return [
        _finding(
            "fin-no-content-date",
            "medium",
            "This page carries no machine-readable publication or update date: "
            "no <time datetime>, no article:published_time, nothing in the "
            "structured data. A market view is only interpretable against the "
            "date it was written, and a date rendered only as prose is a date "
            f"nothing can read. {HEURISTIC_NOTE}",
            is_heuristic=True,
        )
    ]


def check_stale_content_date(*, html: str, url: str, facts: dict[str, Any], **_: Any):
    """A dated page whose newest date is well over a year old."""
    view = _view(html, url, facts)
    if not view.is_editorial:
        return []
    newest = view.newest_date()
    if newest is None or _now() - newest <= STALE_AFTER:
        return []
    stamp = newest.date().isoformat()
    return [
        _finding(
            "fin-content-date-stale",
            "low",
            f"The newest date on this page is {stamp}, more than "
            f"{STALE_AFTER.days // 30} months ago. Tax slabs, scheme rules and "
            "company fundamentals all moved since; a reader cannot tell "
            "whether this was left deliberately as an archive or simply "
            f"forgotten. {HEURISTIC_NOTE}",
            evidence=stamp,
            is_heuristic=True,
        )
    ]


# ---------------------------------------------------------------------------
# Data honesty.
# ---------------------------------------------------------------------------


def check_quote_as_of_timestamp(*, html: str, url: str, facts: dict[str, Any], **_: Any):
    """A page showing prices with nothing saying when they are from."""
    view = _view(html, url, facts)
    if not view.is_quote_page or not PRICE_PATTERN.search(view.text):
        return []
    if view.first_present(AS_OF_TERMS) or view.has_time_element:
        return []
    return [
        _finding(
            "fin-quote-without-as-of-timestamp",
            "medium",
            "This page shows prices or market statistics with no \u201cas on\u201d "
            "timestamp and no <time> element. A reader cannot tell a live "
            "quote from a cached one, and neither can a crawler deciding how "
            f"often the page is worth revisiting. {HEURISTIC_NOTE}",
            is_heuristic=True,
        )
    ]


def check_instrument_structured_data(*, html: str, url: str, facts: dict[str, Any], **_: Any):
    """A page about one instrument with no structured data at all."""
    view = _view(html, url, facts)
    if not view.is_quote_page or view.jsonld:
        return []
    return [
        _finding(
            "fin-instrument-without-structured-data",
            "low",
            "This page is about one instrument and carries no JSON-LD at all, "
            "so nothing on it identifies the company, the fund or the "
            "publisher to a machine. Google publishes no rich result for "
            "share prices, so this is not about a rich snippet: it is about "
            "answer engines and aggregators being able to tell what the page "
            f"is about. {HEURISTIC_NOTE}",
            is_heuristic=True,
        )
    ]


# What each of these checks is, in the same shape the vendored engine uses for
# its own: {check_id: (class, description)}, class being "review" or
# "attention". Declared here, beside the functions, so one file still lists
# everything this product checks beyond the engine.
#
# A test runs every check in this module and asserts that each id it emits
# appears here, so the declaration cannot drift from the code.
CATALOGUE: dict[str, tuple[str, str]] = {
    "fin-promissory-return-language": (
        "attention",
        "The page uses language that promises or assures a return. Whether "
        "that is acceptable depends on who published it, what it is selling "
        "and which rules apply to them, which this cannot know - so this is a "
        "flag for a person to read, not a finding about the law.",
    ),
    "fin-advice-without-disclaimer": (
        "attention",
        "The page reads as advice about what to buy or sell and carries no "
        "visible disclaimer. Whether one is required here is a question for "
        "the publisher and their advisers; what is reported is only that the "
        "page does not appear to have one.",
    ),
    "fin-advisory-registration-not-stated": (
        "attention",
        "The page gives recommendations without stating a registration. Many "
        "publishers state theirs as a matter of course; whether this one must "
        "is not something a page can be read for.",
    ),
    "fin-mutual-fund-risk-statement-missing": (
        "attention",
        "The page discusses mutual funds without the market-risk statement "
        "that Indian fund material customarily carries. Reported as absent "
        "from the page, not as an obligation unmet.",
    ),
    "fin-no-author-attribution": (
        "review",
        "No author is identified. For financial writing, who wrote it is part "
        "of what makes it credible to a reader and to a search engine judging "
        "whether the page has anybody behind it.",
    ),
    "fin-no-content-date": (
        "review",
        "No publication or update date is visible. A reader cannot tell "
        "whether a view on a company is current or three years old.",
    ),
    "fin-content-date-stale": (
        "review",
        "The page carries a date, and it is old enough that the numbers in it "
        "are probably no longer the numbers. The page may still be right; it "
        "is worth a look rather than a rewrite.",
    ),
    "fin-quote-without-as-of-timestamp": (
        "review",
        "A price or level appears with no 'as of' time beside it. A quote "
        "without a timestamp is a number a reader has no way to date.",
    ),
    "fin-instrument-without-structured-data": (
        "review",
        "The page is about one instrument and carries no JSON-LD, so nothing "
        "on it tells a machine which company, fund or publisher it concerns. "
        "Not about a rich result - Google publishes none for share prices - "
        "but about answer engines being able to tell what the page is about.",
    ),
}


# The compliance-adjacent ones. These are flags for a person to read and
# decide on; nothing in this product asserts that a page complies with any
# rule or breaks one, and the API says so beside every one of them.
FLAG_ONLY = frozenset(
    {
        "fin-promissory-return-language",
        "fin-advice-without-disclaimer",
        "fin-advisory-registration-not-stated",
        "fin-mutual-fund-risk-statement-missing",
    }
)


CHECKS = (
    check_promissory_language,
    check_advice_without_disclaimer,
    check_registration_not_stated,
    check_mutual_fund_risk_statement,
    check_author_attribution,
    check_content_date,
    check_stale_content_date,
    check_quote_as_of_timestamp,
    check_instrument_structured_data,
)

__all__ = [
    "ADVICE_TERMS",
    "CATALOGUE",
    "FLAG_ONLY",
    "CHECKS",
    "DISCLAIMER_TERMS",
    "MUTUAL_FUND_TERMS",
    "PROMISSORY_TERMS",
    "STALE_AFTER",
]
