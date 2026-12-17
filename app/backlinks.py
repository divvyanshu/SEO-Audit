"""Who links to a customer's site, and what that is worth knowing.

Milestone 21. Every check before this one looked at the customer's own pages.
This is the first thing in the product about the rest of the web, and it is
built under a hard constraint: **this service cannot discover a backlink.** It
cannot crawl the web, it has no index, and nothing in this architecture should
grow one - `engine/url_safety.py` exists to keep every fetch narrow and
ownership-verified, which is the opposite of a crawler.

Search Console knows who links to a verified site. Its API does not say: the
Links report is the web interface only, with a CSV export. So the data arrives
the one authorised way it can, by the customer exporting it and uploading it.
No scraping, no third party, nothing fetched that we were not invited to fetch.

**What the export is.** Three aggregate reports, not a list of links:

    top linking sites   a domain, and how many pages it links from
    top linked pages    one of our URLs, and how many links point at it
    top linking text    an anchor phrase, and how often it is used

None of them pairs a source URL with a target URL. Reconstructing those pairs
would be inventing rows the data does not contain, so `BacklinkRow` stores the
three shapes as they are and `kind` says which report a row came from.

**What this module will not do.** It does not place links. Not in comments,
forum profiles, Web 2.0 properties, private blog networks or paid
marketplaces. That is link spam under Google's own policies, it is the fastest
route to a manual action on exactly the kind of regulated financial site this
vertical serves, and it would mean writing to sites the customer does not own -
a worse version of the rule this codebase already keeps about not writing to
sites it does own. What it does instead is read what is already there, say what
is concentrated or fragile about it, and find the links that are being wasted.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

__all__ = [
    "KINDS",
    "MIXABLE_SOURCES",
    "UPLOAD_SOURCES",
    "SOURCES",
    "MONEY_ANCHOR_HINTS",
    "BacklinkParseError",
    "UnknownExport",
    "ParsedRow",
    "detect_kind",
    "own_pages",
    "parse_export",
    "gap_report",
    "profile",
    "reclaimable",
    "risks",
]

# The three reports, by the name this codebase uses for them. Permanent, like
# a check id: they are stored in `backlink_rows.kind` and will appear in an
# export, so renaming one rewrites history.
KINDS = ("linking_site", "linked_page", "linking_text")

# Where a row may have come from. Declared rather than assumed because a paid
# index measures a different thing from Search Console - a different crawl, a
# different definition of a link, a different update cadence - and a profile
# mixing the two with no column saying which is which is a number nobody can
# check. A later adapter adds its name here and nothing else changes.
SOURCES: dict[str, str] = {
    "gsc_export": (
        "The customer's own Search Console Links report, exported from the "
        "web interface and uploaded. Authorised, and as current as the export."
    ),
    "dataforseo_gap": (
        "A paid lookup against DataForSEO's backlink index, used only to find "
        "domains linking to competitors. A different crawl from Search "
        "Console's, with a different definition of a link, so its numbers are "
        "never added to a GSC export's."
    ),
}

# Sources a customer can upload a file for. Declared apart from `SOURCES`
# because the two are not the same set and conflating them is a live bug: a
# paid index is a source of rows, but nobody uploads a DataForSEO file, and a
# route that accepted one would hand index data to a parser written for a
# Search Console export and store whatever came out.
UPLOAD_SOURCES = frozenset({"gsc_export"})

# Which sources may be mixed in one figure. Nothing may, and that is the point
# of declaring it: the two indexes disagree about what a link is, so a
# "referring domains" number assembled from both would be a number with no
# definition behind it. A profile is built from one source at a time.
MIXABLE_SOURCES: frozenset[frozenset[str]] = frozenset()

# Header aliases, because the export is localised and the column names have
# changed before. Lower-cased, punctuation-stripped, matched as a set so column
# order does not matter.
_HEADER_ALIASES: dict[str, tuple[frozenset[str], ...]] = {
    "linking_site": (
        frozenset({"site", "linking pages", "target pages"}),
        frozenset({"site", "linking pages"}),
        frozenset({"domain", "linking pages"}),
    ),
    "linked_page": (
        frozenset({"page", "incoming links", "linking sites"}),
        frozenset({"page", "incoming links"}),
        frozenset({"target page", "incoming links"}),
    ),
    "linking_text": (
        frozenset({"link text", "target pages"}),
        frozenset({"link text", "links"}),
        frozenset({"anchor text", "target pages"}),
    ),
}

# Anchor phrases worth a human look on a financial site. Not a blocklist and
# not a verdict: an anchor reading "guaranteed returns" may be somebody else's
# editorial choice that the customer cannot control, and over-optimised anchors
# are a pattern a person judges, not a rule a parser enforces. Same posture as
# the compliance checks in `engine_ext`: flag, explain, stop.
MONEY_ANCHOR_HINTS = (
    "guaranteed",
    "multibagger",
    "best stocks",
    "best shares",
    "sure shot",
    "assured return",
    "double your money",
    "tips",
    "jackpot",
)


class BacklinkParseError(Exception):
    """The upload was not a readable export."""


class UnknownExport(BacklinkParseError):
    """The header matched none of the three reports.

    Raised rather than guessed. A misread export would silently file linking
    domains as anchor phrases, and the resulting profile would look plausible.
    """


@dataclass(frozen=True)
class ParsedRow:
    kind: str
    key: str
    links: int
    sites: Optional[int]


def _norm(name: str) -> str:
    return re.sub(r"[^a-z ]", "", name.strip().lower()).strip()


def _as_int(value: str) -> Optional[int]:
    """A count, or None when the cell does not hold one.

    Exports carry thousands separators, non-breaking spaces and the odd dash
    for "no data". None rather than 0 for anything unreadable: zero is a claim.
    """
    cleaned = re.sub(r"[^0-9]", "", (value or "").replace(" ", " "))
    if not cleaned:
        return None
    return int(cleaned)


def detect_kind(header: Iterable[str]) -> Optional[str]:
    """Which of the three reports this header belongs to, or None."""
    seen = {_norm(h) for h in header if _norm(h)}
    for kind, alias_sets in _HEADER_ALIASES.items():
        for alias in alias_sets:
            if alias <= seen:
                return kind
    return None


def parse_export(text: str, *, kind: Optional[str] = None) -> list[ParsedRow]:
    """Read one exported report into rows.

    `kind` may be given when the caller already knows, but it is still checked
    against the header: a file posted as one report and shaped like another is
    a mistake worth refusing rather than importing.
    """
    if kind is not None and kind not in KINDS:
        raise BacklinkParseError(f"unknown report kind: {kind}")
    # utf-8-sig: Search Console writes a BOM, and a BOM left in place turns the
    # first column name into something no alias matches.
    body = text.lstrip("﻿")
    reader = csv.reader(io.StringIO(body))
    try:
        header = next(reader)
    except StopIteration:
        raise BacklinkParseError("the file is empty") from None

    detected = detect_kind(header)
    if detected is None:
        raise UnknownExport(
            "this does not look like a Search Console links export; its "
            f"columns were {header!r}. Export 'Top linking sites', 'Top "
            "linked pages' or 'Top linking text' and upload that file."
        )
    if kind is not None and kind != detected:
        raise BacklinkParseError(
            f"this file looks like a {detected} report, not {kind}"
        )

    # Positions, read from the header rather than assumed, so a reordered or
    # localised export still lands in the right columns.
    names = [_norm(h) for h in header]

    def column(*candidates: str) -> Optional[int]:
        for candidate in candidates:
            if candidate in names:
                return names.index(candidate)
        return None

    key_at = column("site", "domain", "page", "target page", "link text", "anchor text")
    links_at = column("linking pages", "incoming links", "links", "target pages")
    sites_at = column("linking sites")
    if key_at is None:
        raise UnknownExport(f"no subject column in {header!r}")

    rows: list[ParsedRow] = []
    for raw in reader:
        if not raw or key_at >= len(raw):
            continue
        key = raw[key_at].strip()
        if not key:
            continue
        links = _as_int(raw[links_at]) if links_at is not None and links_at < len(raw) else None
        sites = _as_int(raw[sites_at]) if sites_at is not None and sites_at < len(raw) else None
        rows.append(
            ParsedRow(
                kind=detected,
                key=key,
                # 0 only when the export genuinely said so is impossible to
                # tell apart from unreadable, so an unreadable count becomes 0
                # here and the row is kept: losing the domain entirely would be
                # worse than losing its count.
                links=links or 0,
                sites=sites if detected == "linked_page" else None,
            )
        )
    return rows


def own_pages(rows: Iterable[ParsedRow], *, origin: str) -> list[str]:
    """The linked pages that really are this site's, and only those.

    The security boundary of this whole feature. `linked_page` keys come out
    of a CSV a customer uploaded, which is user input of the most dangerous
    kind: a list of URLs that something downstream is going to fetch. Search
    Console only reports the site's own pages there, but nothing stops a file
    containing `http://169.254.169.254/` or somebody else's login page.

    So the host must match the verified origin exactly. `engine/url_safety.py`
    would already refuse a private address, and ownership verification already
    gates whole-site runs; this is the third layer, and the one that knows
    *which* site asked. A subdomain is not a match: ownership was verified for
    one origin, and `blog.example.in` is a different host from `example.in`
    even when the same person owns both.
    """
    wanted = urlsplit(origin).netloc.lower()
    out: list[str] = []
    for row in rows:
        if row.kind != "linked_page":
            continue
        parts = urlsplit(row.key.strip())
        if parts.scheme not in ("http", "https"):
            continue
        if parts.netloc.lower() != wanted:
            continue
        out.append(row.key.strip())
    return out


def reclaimable(
    rows: Iterable[ParsedRow],
    *,
    origin: str,
    status_of,
    limit: int = 50,
) -> dict[str, Any]:
    """Links pointing at pages that no longer answer.

    The one piece of off-page work this product can do honestly end to end:
    somebody linked to a page, the page now 404s or redirects, and that link
    is doing nothing. Finding it needs no index and no third party - the
    linked pages are the customer's own, on a site whose ownership is already
    verified, so fetching them is the thing this service is for.

    `status_of` is injected rather than imported so a test does not reach the
    network, and so the caller decides what a fetch costs. It returns an HTTP
    status, or None when the page could not be reached at all.

    Redirects are reported, not scolded: a 301 to the right replacement is a
    link working as intended, and only a person reading the target can tell
    that from a redirect to the homepage, which throws the link away.
    """
    rows = list(rows)
    links_by_url = {
        row.key.strip(): row.links for row in rows if row.kind == "linked_page"
    }
    checked: list[dict[str, Any]] = []
    pages = own_pages(rows, origin=origin)
    skipped = sum(1 for r in rows if r.kind == "linked_page") - len(pages)
    for url in pages[:limit]:
        status = status_of(url)
        if status is None or status >= 400 or 300 <= status < 400:
            checked.append(
                {
                    "url": url,
                    "status": status,
                    "links_at_risk": links_by_url.get(url, 0),
                    "what_it_means": (
                        "Could not be reached at all."
                        if status is None
                        else "Gone: every link pointing here is wasted."
                        if status >= 400
                        else "Redirects. Worth checking it lands somewhere "
                        "relevant rather than on the homepage."
                    ),
                }
            )
    return {
        "checked": len(pages[:limit]),
        "linked_pages_in_export": len(links_by_url),
        # Said out loud: a URL in the export that is not on this site was not
        # checked, and silence about that would read as "all clear".
        "skipped_not_this_site": skipped,
        "truncated": len(pages) > limit,
        "reclaimable": sorted(
            checked, key=lambda row: -row["links_at_risk"]
        ),
    }


def gap_report(found, *, ours: str, competitors: list[str]) -> dict[str, Any]:
    """What a paid gap lookup found, said carefully.

    `found` is a `dataforseo.GapResult`; it is passed in rather than fetched so
    this module stays free of the network and of credentials, and so the cost
    of a call is always the caller's decision.

    Every figure here is the index's, and the response says so. The rows are
    prospects, not verdicts: a domain that links to three competitors and not
    to this site may be a trade publication worth pitching, or a directory
    nobody should pay for, or a site that linked to a competitor once in 2019.
    This product cannot tell those apart and does not pretend to.
    """
    rows = [
        {
            "domain": row.domain,
            "links_to": list(row.links_to),
            "links_to_count": len(row.links_to),
            "rank": row.rank,
            "backlinks": row.backlinks,
        }
        for row in found.rows
    ]
    # Ordered by how many of the competitors a domain links to. A domain that
    # links to all of them is likelier to cover the sector than one that links
    # to a single competitor for a reason of its own.
    rows.sort(key=lambda r: (-r["links_to_count"], -(r["rank"] or 0), r["domain"]))
    return {
        "source": "dataforseo_gap",
        "source_means": SOURCES["dataforseo_gap"],
        "measured_by": "DataForSEO's index, not by us and not by Search Console",
        "ours": ours,
        "competitors": list(competitors),
        "returned": found.returned,
        "total": found.total,
        "truncated": found.truncated,
        "prospects": rows,
        "what_this_is_not": (
            "A list of domains to buy links from. These are domains that "
            "already link to competitors; whether any of them is worth "
            "approaching, and how, is a judgement about the publication and "
            "the pitch, not about this number."
        ),
    }


def profile(rows: Iterable[ParsedRow]) -> dict[str, Any]:
    """What the uploaded reports add up to.

    Every figure here is "as reported by the export". None of it is this
    service's own measurement, and the route says so: a backlink count the
    product did not observe is exactly the kind of number milestone 20 stopped
    it from inventing.
    """
    by_kind: dict[str, list[ParsedRow]] = {kind: [] for kind in KINDS}
    for row in rows:
        by_kind.setdefault(row.kind, []).append(row)

    domains = by_kind["linking_site"]
    pages = by_kind["linked_page"]
    anchors = by_kind["linking_text"]
    total_links = sum(row.links for row in domains)
    return {
        "referring_domains": len(domains),
        "links_from_reports": total_links,
        "linked_pages": len(pages),
        "anchor_phrases": len(anchors),
        "top_domains": [
            {"domain": row.key, "links": row.links}
            for row in sorted(domains, key=lambda r: -r.links)[:10]
        ],
        "top_linked_pages": [
            {"url": row.key, "links": row.links, "linking_sites": row.sites}
            for row in sorted(pages, key=lambda r: -r.links)[:10]
        ],
    }


def risks(rows: Iterable[ParsedRow]) -> list[dict[str, Any]]:
    """Flags for a person, never a verdict.

    Each one says what was observed and what a person should decide about it.
    None of them says a profile is unnatural, penalised or spammy: whether a
    link profile is a problem depends on the industry, the site's age and what
    its competitors look like, none of which is in a CSV.
    """
    rows = list(rows)
    domains = [r for r in rows if r.kind == "linking_site"]
    anchors = [r for r in rows if r.kind == "linking_text"]
    out: list[dict[str, Any]] = []

    total = sum(r.links for r in domains)
    if total and domains:
        top = max(domains, key=lambda r: r.links)
        share = top.links / total
        if share >= 0.5:
            out.append(
                {
                    "id": "backlink-concentration",
                    "class": "attention",
                    "flag_only": True,
                    "observed": (
                        f"{share:.0%} of the links in this export come from one "
                        f"domain ({top.key})."
                    ),
                    "decide": (
                        "Whether that is fragile depends on what the domain is. "
                        "One partner site or a syndication deal explains it; a "
                        "single directory does not. This product does not judge "
                        "which."
                    ),
                }
            )

    if len(domains) == 1 and total:
        out.append(
            {
                "id": "backlink-single-referrer",
                "class": "attention",
                "flag_only": True,
                "observed": "The export lists exactly one referring domain.",
                "decide": (
                    "Either the site genuinely has one, or only part of the "
                    "report was exported. Check the export before reading this "
                    "as a profile."
                ),
            }
        )

    flagged = [
        row.key
        for row in anchors
        if any(hint in row.key.lower() for hint in MONEY_ANCHOR_HINTS)
    ]
    if flagged:
        out.append(
            {
                "id": "backlink-anchor-language",
                "class": "attention",
                "flag_only": True,
                "observed": (
                    "Anchor text pointing at this site includes promotional "
                    f"financial language: {', '.join(sorted(flagged)[:5])}."
                ),
                "decide": (
                    "A person should read these. Anchor text is written by "
                    "whoever linked, so some of it is outside the site owner's "
                    "control, and this product does not say whether a page "
                    "complies with any rule or breaks one."
                ),
            }
        )
    return out
